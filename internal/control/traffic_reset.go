package control

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Server) saveTrafficReset(w http.ResponseWriter, r *http.Request) {
	uid, ok := resourceID(w, r)
	if !ok {
		return
	}
	var in struct {
		NextResetAt               time.Time `json:"next_reset_at"`
		ExpectedResourcesRevision *int64    `json:"expected_resources_revision"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.NextResetAt.IsZero() || in.ExpectedResourcesRevision == nil || *in.ExpectedResourcesRevision < 0 {
		fail(w, 400, "请填写有效的重置时间和用户资源版本")
		return
	}
	ctx := r.Context()
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	sub, err := subscriptionForUpdate(ctx, tx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "用户不存在或已停用")
		return
	}
	if err != nil {
		s.dbError(w, err)
		return
	}
	var revision int64
	var enabled bool
	if err = tx.QueryRow(ctx, "SELECT resources_revision,enabled FROM user_entitlements WHERE id=$1", uid).Scan(&revision, &enabled); err != nil {
		s.dbError(w, err)
		return
	}
	if revision != *in.ExpectedResourcesRevision {
		fail(w, 409, "用户资源或套餐周期已变化，请重新打开编辑窗口")
		return
	}
	now := time.Now()
	if !enabled || !sub.Managed || sub.NextReset == nil || sub.BillingAnchor == nil || sub.ResetIndex < 1 || !sub.NextReset.After(now) {
		fail(w, 400, "当前套餐没有可调整的流量重置时间")
		return
	}
	next := in.NextResetAt.Truncate(time.Second)
	if !next.After(now) {
		fail(w, 400, "重置时间必须晚于当前时间")
		return
	}
	if sub.Expires != nil && !next.Before(*sub.Expires) {
		fail(w, 400, "重置时间必须早于套餐到期时间")
		return
	}
	before, err := resourceSnapshot(ctx, tx, uid)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if err = tx.QueryRow(ctx, `UPDATE users SET next_reset_at=$2,resources_revision=resources_revision+1
 WHERE id=$1 RETURNING resources_revision`, uid, next).Scan(&revision); err != nil {
		s.dbError(w, err)
		return
	}
	if err = recordUserResources(ctx, tx, uid, current(r).ID, before); err != nil {
		s.dbError(w, err)
		return
	}
	if err = finishRules(ctx, tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"next_reset_at": next, "resources_revision": revision})
}
