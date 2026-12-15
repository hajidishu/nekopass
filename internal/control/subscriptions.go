package control

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

var billingZone = time.FixedZone("CST", 8*60*60)

// Month arithmetic clamps the day to the target month rather than Go AddDate's
// overflow into the following month. The anchor prevents February drift.
func addBillingMonths(t time.Time, months int) time.Time {
	t = t.In(billingZone)
	first := time.Date(t.Year(), t.Month()+time.Month(months), 1, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), billingZone)
	last := time.Date(first.Year(), first.Month()+1, 0, 0, 0, 0, 0, billingZone).Day()
	return time.Date(first.Year(), first.Month(), min(t.Day(), last), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), billingZone)
}

type subscriptionState struct {
	PlanID                 int64
	Managed                bool
	Expires, BillingAnchor *time.Time

	// These fields only track traffic resets and usage accounting.
	NextReset  *time.Time
	ResetIndex int
	Epoch      int64
}

// Find the first monthly anniversary strictly after at. Always calculate from
// the purchase day so a short month doesn't shift later anniversaries.
func nextMonthlyIndex(anchor, at time.Time) int {
	anchor, at = anchor.In(billingZone), at.In(billingZone)
	index := max(1, (at.Year()-anchor.Year())*12+int(at.Month()-anchor.Month()))
	if !addBillingMonths(anchor, index).After(at) {
		index++
	}
	return index
}

// Keep future paid periods, giving up only the remainder of this billing month.
// The actual reset schedule and the number of traffic resets are irrelevant.
func renewalBase(now, anchor, expires time.Time) time.Time {
	boundary := addBillingMonths(anchor, nextMonthlyIndex(anchor, now))
	if !boundary.Before(expires) {
		return now
	}
	return expires.Add(-boundary.Sub(now))
}

func subscriptionForUpdate(ctx context.Context, tx pgx.Tx, uid int64) (subscriptionState, error) {
	return lockSubscription(ctx, tx, uid, false)
}

func lockSubscription(ctx context.Context, tx pgx.Tx, uid int64, skipLocked bool) (subscriptionState, error) {
	var sub subscriptionState
	query := `SELECT COALESCE(plan_id,0),subscription_managed,subscription_expires_at,next_reset_at,billing_anchor_at,reset_index,quota_epoch FROM users WHERE id=$1 AND enabled FOR NO KEY UPDATE`
	if skipLocked {
		query += " SKIP LOCKED"
	}
	err := tx.QueryRow(ctx, query, uid).Scan(&sub.PlanID, &sub.Managed, &sub.Expires, &sub.NextReset, &sub.BillingAnchor, &sub.ResetIndex, &sub.Epoch)
	return sub, err
}

func purchasedDates(now time.Time, sub subscriptionState, samePlan bool, cycle string) (*time.Time, *time.Time, error) {
	months, ok := billingMonths[cycle]
	if !ok {
		return nil, nil, errors.New("不支持的付款周期")
	}
	if months == 0 {
		return nil, nil, nil
	} // One-time quota: permanent, no automatic resets.
	base := now
	if samePlan && sub.Managed && sub.BillingAnchor != nil {
		if sub.Expires == nil {
			// A recurring subscription made permanent by an administrator stays permanent.
			next := addBillingMonths(now, 1)
			return nil, &next, nil
		}
		if sub.Expires.After(now) {
			base = renewalBase(now, *sub.BillingAnchor, *sub.Expires)
		}
	}
	expires := addBillingMonths(base, months)
	if expires.After(addBillingMonths(now, 1200)) {
		return nil, nil, errors.New("累计套餐时长不能超过 100 年")
	}
	next := addBillingMonths(now, 1)
	if next.After(expires) {
		next = expires
	}
	return &expires, &next, nil
}

func resetDueSubscription(ctx context.Context, tx pgx.Tx, uid int64, sub *subscriptionState, now time.Time) (bool, error) {
	due := sub.NextReset
	if !sub.Managed || due == nil || due.After(now) {
		return false, nil
	}
	if sub.Expires != nil && !sub.Expires.After(now) {
		_, e := tx.Exec(ctx, "UPDATE users SET next_reset_at=NULL,resources_revision=resources_revision+1 WHERE id=$1", uid)
		sub.NextReset = nil
		return false, e
	}
	if sub.BillingAnchor == nil {
		return false, errors.New("subscription billing anchor missing")
	}
	anchor := *sub.BillingAnchor
	// An early reset replaces the next scheduled reset. Several early resets
	// in one month must not consume additional future monthly slots.
	index := nextMonthlyIndex(anchor, *due)
	if sub.ResetIndex >= index {
		index++
	}
	starts := []int64{due.Unix()}
	next := addBillingMonths(anchor, index)
	for !next.After(now) {
		// Capture every missed boundary for late traffic reports.
		starts = append(starts, next.Unix())
		index++
		next = addBillingMonths(anchor, index)
	}
	if sub.Expires != nil && next.After(*sub.Expires) {
		next = *sub.Expires
	}
	periods := int64(len(starts))
	_, e := tx.Exec(ctx, `UPDATE users SET quota_epoch=quota_epoch+$4,traffic_base_bytes=0,actual_traffic_base_bytes=0,
 resources_revision=resources_revision+1,next_reset_at=$2,reset_index=$3 WHERE id=$1`,
		uid, next, index, periods)
	if e != nil {
		return false, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO usage_periods(user_id,epoch,started_unix)
 SELECT $1,$2+ordinality,started FROM unnest($3::bigint[]) WITH ORDINALITY AS period(started,ordinality)
 ON CONFLICT(user_id,epoch) DO UPDATE SET started_unix=excluded.started_unix`, uid, sub.Epoch, starts); e != nil {
		return false, e
	}
	sub.Epoch += periods
	sub.NextReset = &next
	sub.ResetIndex = index
	return true, nil
}

func (s *Server) RunSubscriptionClock(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if e := s.renewDueSubscriptions(ctx, time.Now()); e != nil && ctx.Err() == nil {
			slog.Error("automatic renewal", "error", e)
		}
		if e := s.resetDueSubscriptions(ctx, time.Now()); e != nil && ctx.Err() == nil {
			slog.Error("subscription reset", "error", e)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) resetDueSubscriptions(ctx context.Context, now time.Time) error {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, "SELECT id FROM users WHERE enabled AND subscription_managed AND next_reset_at<=$1 ORDER BY id LIMIT 200 FOR UPDATE SKIP LOCKED", now)
	if e != nil {
		return e
	}
	ids, e := pgx.CollectRows(rows, pgx.RowTo[int64])
	if e != nil {
		return e
	}
	for _, id := range ids {
		sub, e := subscriptionForUpdate(ctx, tx, id)
		if e != nil {
			return e
		}
		_, e = resetDueSubscription(ctx, tx, id, &sub, now)
		if e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
