package control

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func setupTrafficReset(t *testing.T, f *securityFixture, normal, expires time.Time) {
	t.Helper()
	anchor := addBillingMonths(normal, -1)
	if _, err := f.p.Exec(t.Context(), `UPDATE users SET subscription_managed=true,
 subscription_expires_at=$2,next_reset_at=$3,billing_anchor_at=$4,reset_index=1,
 traffic_base_bytes=750,actual_traffic_base_bytes=600 WHERE id=$1`, f.user, expires, normal, anchor); err != nil {
		t.Fatal(err)
	}
}

func TestAdminTrafficResetPreservesSubscriptionAndUsage(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	normal := now.Add(48 * time.Hour)
	for normal.In(billingZone).Day() > 28 {
		normal = normal.Add(24 * time.Hour)
	}
	expires := addBillingMonths(normal, 11)
	override := now.Add(24 * time.Hour)
	setupTrafficReset(t, f, normal, expires)
	path := fmt.Sprintf("admin/users/%d/traffic-reset", f.user)
	var revision int64
	if err := f.p.QueryRow(ctx, "SELECT resources_revision FROM users WHERE id=$1", f.user).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	save := func(actor, version int64, at time.Time, want int) {
		t.Helper()
		securityStatus(t, f.request(actor, path, "PUT", map[string]any{
			"next_reset_at": at, "expected_resources_revision": version,
		}), want)
	}
	save(f.user, revision, override, 403)
	save(f.admin, revision, now.Add(-time.Hour), 400)
	save(f.admin, revision, expires, 400)
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/users/%d/traffic-reset", f.other), "PUT", map[string]any{
		"next_reset_at": override, "expected_resources_revision": 0,
	}), 400)
	save(f.admin, revision, override, 200)
	save(f.admin, revision, override.Add(time.Hour), 409)

	var profile []struct {
		ExpiresAt   time.Time `json:"expires_at"`
		NextResetAt time.Time `json:"next_reset_at"`
		Traffic     int64     `json:"traffic_bytes"`
		Actual      int64     `json:"actual_traffic_bytes"`
	}
	response := f.request(f.user, "users", "GET", nil)
	securityStatus(t, response, 200)
	if err := json.Unmarshal(response.Body.Bytes(), &profile); err != nil || len(profile) != 1 ||
		!profile[0].ExpiresAt.Equal(expires) || !profile[0].NextResetAt.Equal(override) ||
		profile[0].Traffic != 750 || profile[0].Actual != 600 {
		t.Fatalf("saving a date changed resources or did not show the override: %+v, %v", profile, err)
	}
	var logged bool
	if err := f.p.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_resource_changes WHERE user_id=$1 AND actor_id=$2
 AND (before_state->>'next_reset_at')::timestamptz=$3 AND (after_state->>'next_reset_at')::timestamptz=$4)`,
		f.user, f.admin, normal, override).Scan(&logged); err != nil || !logged {
		t.Fatal("missing date change audit", err)
	}

	// Simulate the control restarting after the adjusted date, before the regular date.
	later := override.Add(time.Hour)
	for range 2 {
		if err := f.s.resetDueSubscriptions(ctx, later); err != nil {
			t.Fatal(err)
		}
	}
	var epoch, used, actual, started int64
	var storedExpiry, next, storedAnchor time.Time
	anchor := addBillingMonths(normal, -1)
	if err := f.p.QueryRow(ctx, `SELECT u.quota_epoch,u.traffic_base_bytes,u.actual_traffic_base_bytes,
 u.subscription_expires_at,u.next_reset_at,u.billing_anchor_at,p.started_unix
 FROM users u JOIN usage_periods p ON p.user_id=u.id AND p.epoch=u.quota_epoch WHERE u.id=$1`, f.user).
		Scan(&epoch, &used, &actual, &storedExpiry, &next, &storedAnchor, &started); err != nil {
		t.Fatal(err)
	}
	if epoch != 1 || used != 0 || actual != 0 || started != override.Unix() ||
		!next.Equal(addBillingMonths(anchor, 2)) || !storedExpiry.Equal(expires) || !storedAnchor.Equal(anchor) {
		t.Fatalf("incorrect early reset: epoch=%d used=%d/%d start=%d expiry=%v next=%v anchor=%v",
			epoch, used, actual, started, storedExpiry, next, storedAnchor)
	}
	tx, err := f.p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	sub, err := subscriptionForUpdate(ctx, tx, f.user)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := purchasedDates(later, sub, true, "monthly")
	want := addBillingMonths(expires.Add(-normal.Sub(later)), 1)
	if err != nil || !got.Equal(want) {
		t.Fatalf("early reset changed purchased duration: got %v want %v (%v)", got, want, err)
	}
	plan, err := salePlanForUpdate(ctx, tx, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, "INSERT INTO wallet_accounts(user_id,balance_cents) VALUES($1,1000)", f.user); err != nil {
		t.Fatal(err)
	}
	if _, _, err = completePurchase(ctx, tx, f.user, plan, sub, "monthly", Secret(), 1000, 1000, later, false); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var retained int64
	if err = f.p.QueryRow(ctx, `SELECT subscription_expires_at,next_reset_at,billing_anchor_at,
 (SELECT balance_cents FROM wallet_accounts WHERE user_id=$1) FROM users WHERE id=$1`, f.user).
		Scan(&storedExpiry, &next, &storedAnchor, &retained); err != nil {
		t.Fatal(err)
	}
	if !storedExpiry.Equal(want) || !next.Equal(addBillingMonths(later, 1)) || !storedAnchor.Equal(later) || retained != 0 {
		t.Fatalf("paid renewal did not clear the adjustment or keep dates and payment correct: %v %v %v %d",
			storedExpiry, next, storedAnchor, retained)
	}
}

func TestPostponedTrafficResetKeepsRenewalAndLateUsageSeparate(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	normal := now.Add(-48 * time.Hour)
	anchor := addBillingMonths(normal, -1)
	following := addBillingMonths(anchor, 2)
	expires := addBillingMonths(anchor, 12)
	override := now.Add(-time.Hour)
	setupTrafficReset(t, f, normal, expires)
	if _, err := f.p.Exec(ctx, "UPDATE users SET next_reset_at=$2 WHERE id=$1", f.user, override); err != nil {
		t.Fatal(err)
	}
	base := subscriptionState{Managed: true, Expires: &expires, BillingAnchor: &anchor, NextReset: &following}
	want, _, _ := purchasedDates(now, base, true, "monthly")
	pending := subscriptionState{Managed: true, Expires: &expires, NextReset: &override, BillingAnchor: &anchor, ResetIndex: 1}
	got, _, err := purchasedDates(now, pending, true, "monthly")
	if err != nil || !got.Equal(*want) {
		t.Fatalf("postponement changed purchased duration: got %v want %v (%v)", got, want, err)
	}
	if err = f.s.resetDueSubscriptions(ctx, override.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var epoch int64
	if err = f.p.QueryRow(ctx, "SELECT quota_epoch FROM users WHERE id=$1", f.user).Scan(&epoch); err != nil || epoch != 0 {
		t.Fatalf("ordinary date reset traffic despite the postponement: %d, %v", epoch, err)
	}

	token := Secret()
	var node, route int64
	if err = f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash) VALUES($1,$2) RETURNING id", Secret(), Hash(token)).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, table := range []string{"traffic_reports", "billing_routes", "incremental_usage", "rule_usage", "rule_traffic_minute", "rules"} {
			_, _ = f.p.Exec(ctx, "DELETE FROM "+table+" WHERE node_id=$1", node)
		}
		_, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node)
	})
	testAuthorize(t, f.p, f.user, node)
	res := f.request(f.admin, fmt.Sprintf("admin/users/%d/rules", f.user), "POST",
		RuleInput{NodeID: node, Targets: []string{"203.0.113.10:80"}, Enabled: true})
	securityStatus(t, res, 200)
	var rule struct{ ID int64 }
	if err = json.Unmarshal(res.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	if _, err = f.p.Exec(ctx, "INSERT INTO incremental_nodes VALUES($1)", node); err != nil {
		t.Fatal(err)
	}
	if err = f.p.QueryRow(ctx, `INSERT INTO billing_routes(node_id,rule_id,user_id,egress_id,rate)
 VALUES($1,$2,$3,0,10000) RETURNING id`, node, rule.ID, f.user).Scan(&route); err != nil {
		t.Fatal(err)
	}
	batch := &pb.TrafficBatch{ReportId: make([]byte, 16), Deltas: []*pb.TrafficDelta{
		{RouteId: route, OccurredUnix: override.Unix() - 1, Bytes: 80},
		{RouteId: route, OccurredUnix: override.Unix(), Bytes: 20},
	}}
	rand.Read(batch.ReportId)
	srv := &StreamServer{Server: f.s}
	for range 2 {
		if err = srv.recordTraffic(ctx, Hash(token), batch); err != nil {
			t.Fatal(err)
		}
	}
	var oldTraffic, newTraffic int64
	var next, storedExpiry time.Time
	if err = f.p.QueryRow(ctx, `SELECT quota_epoch,next_reset_at,subscription_expires_at,
 (SELECT traffic FROM incremental_usage WHERE node_id=$2 AND user_id=$1 AND epoch=0),
 (SELECT traffic FROM incremental_usage WHERE node_id=$2 AND user_id=$1 AND epoch=1)
 FROM users WHERE id=$1`, f.user, node).Scan(&epoch, &next, &storedExpiry, &oldTraffic, &newTraffic); err != nil {
		t.Fatal(err)
	}
	if epoch != 1 || !next.Equal(following) || !storedExpiry.Equal(expires) || oldTraffic != 80 || newTraffic != 20 {
		t.Fatalf("late traffic was not split at the adjusted time: %d %v %v %d %d", epoch, next, storedExpiry, oldTraffic, newTraffic)
	}
}

func TestRepeatedTrafficResetsPreservePaidMonths(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	anchor := time.Now().Truncate(time.Second)
	normal, expiry := addBillingMonths(anchor, 1), addBillingMonths(anchor, 12)
	var revision int64
	if err := f.p.QueryRow(ctx, `UPDATE users SET subscription_managed=true, billing_anchor_at=$2,
 subscription_expires_at=$3,next_reset_at=$4,reset_index=1 WHERE id=$1 RETURNING resources_revision`, f.user, anchor, expiry, normal).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("admin/users/%d/traffic-reset", f.user)
	for i := 1; i <= 100; i++ {
		due := anchor.Add(time.Duration(i) * time.Hour)
		securityStatus(t, f.request(f.admin, path, "PUT", map[string]any{
			"next_reset_at": due, "expected_resources_revision": revision,
		}), 200)
		if err := f.s.resetDueSubscriptions(ctx, due); err != nil {
			t.Fatal(err)
		}
		revision += 2
	}
	tx, err := f.p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	sub, err := subscriptionForUpdate(ctx, tx, f.user)
	if err != nil {
		t.Fatal(err)
	}
	second := addBillingMonths(anchor, 2)
	if sub.Epoch != 100 || !sub.NextReset.Equal(second) || !sub.BillingAnchor.Equal(anchor) || !sub.Expires.Equal(expiry) {
		t.Fatalf("repeated resets shifted the calendar: %+v", sub)
	}
	for _, now := range []time.Time{anchor.Add(101 * time.Hour), normal, normal.Add(10 * 24 * time.Hour)} {
		boundary := normal
		if !now.Before(normal) {
			boundary = second
		}
		want := addBillingMonths(expiry.Add(-boundary.Sub(now)), 1)
		got, _, err := purchasedDates(now, sub, true, "monthly")
		if err != nil || !got.Equal(want) {
			t.Fatalf("renewing at %v: got %v, want %v: %v", now, got, want, err)
		}
	}
}

func TestTrafficResetDoesNotTriggerAutoRenew(t *testing.T) {
	f, now := prepareAutoRenew(t)
	ctx := t.Context()
	due := now.Add(-time.Hour)
	var revision int64
	if err := f.p.QueryRow(ctx, "SELECT resources_revision FROM users WHERE id=$1", f.user).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/users/%d/traffic-reset", f.user), "PUT", map[string]any{
		"next_reset_at": due, "expected_resources_revision": revision,
	}), 200)
	for _, at := range []time.Time{due, now.Add(-2 * time.Minute), now, now.Add(time.Minute)} {
		if err := f.s.renewDueSubscriptions(ctx, at); err != nil {
			t.Fatal(err)
		}
		if err := f.s.resetDueSubscriptions(ctx, at); err != nil {
			t.Fatal(err)
		}
		var balance int
		var expires time.Time
		if err := f.p.QueryRow(ctx, `SELECT balance_cents,subscription_expires_at FROM users u JOIN wallet_accounts w ON w.user_id=u.id WHERE u.id=$1`, f.user).Scan(&balance, &expires); err != nil {
			t.Fatal(err)
		}
		wantAmount, wantEnd := 5000, now.Add(-time.Minute)
		if !at.Before(now) {
			wantAmount, wantEnd = 4000, addBillingMonths(now, 1)
		}
		if balance != wantAmount || !expires.Equal(wantEnd) {
			t.Fatalf("at %v: balance %d expiry %v", at, balance, expires)
		}
	}
}
