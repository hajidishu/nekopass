package control

import (
	"context"
	"github.com/jackc/pgx/v5"
	"net/http"
	"strconv"
	"time"
)

const upsertDaily = ` ON CONFLICT(day,user_id,rule_id,node_id,egress_id,rate)
 DO UPDATE SET traffic=traffic_daily.traffic+excluded.traffic`
const historyDays = `(SELECT COALESCE((config->>'traffic_history_days')::int,30) FROM site_settings WHERE id=1)`
const historyStart = `(now() AT TIME ZONE 'Asia/Shanghai')::date + 1 - ` + historyDays

func (s *Server) pruneDaily(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `WITH expired AS (
 SELECT ctid FROM traffic_daily WHERE day<`+historyStart+` ORDER BY day LIMIT $1 FOR UPDATE SKIP LOCKED)
 DELETE FROM traffic_daily t USING expired WHERE t.ctid=expired.ctid`, ruleTrafficPruneLimit)
	return tag.RowsAffected(), err
}

func (s *Server) trafficDetails(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var day any
	if v := q.Get("day"); v != "" {
		d, err := time.Parse(time.DateOnly, v)
		if err != nil {
			fail(w, 400, "日期无效")
			return
		}
		day = d
	}
	var rule int64
	var page = 1
	var err error
	if v := q.Get("rule_id"); v != "" {
		rule, err = strconv.ParseInt(v, 10, 64)
		if err != nil || rule < 1 {
			fail(w, 400, "规则编号无效")
			return
		}
	}
	if v := q.Get("page"); v != "" {
		page, err = strconv.Atoi(v)
		if err != nil || page < 1 || page > 1000000 {
			fail(w, 400, "页码无效")
			return
		}
	}
	uid := ruleActor(r).ID
	const filter = ` FROM traffic_daily WHERE user_id=$1 AND day>=` + historyStart + `
 AND ($2::bigint=0 OR rule_id=$2) AND ($3::date IS NULL OR day=$3)`
	var total, actual int64
	var charged *int64
	var days int
	ctx := r.Context()
	err = s.Pool.QueryRow(ctx, `SELECT count(*),COALESCE(sum(traffic),0)::bigint,
 CASE WHEN min(rate)>=0 THEN ceil(sum(traffic*rate)/10000)::bigint END,`+historyDays+filter, uid, rule, day).Scan(&total, &actual, &charged, &days)
	if err != nil {
		s.dbError(w, err)
		return
	}
	rows, err := s.Pool.Query(ctx, `SELECT to_char(d.day,'YYYY-MM-DD') AS day,d.rule_id,COALESCE(r.name,'') AS rule_name,
 d.node_id,COALESCE(n.name,'') AS ingress,d.egress_id,COALESCE(e.name,'') AS egress,d.rate,
 d.traffic::bigint AS actual,CASE WHEN d.rate>=0 THEN ceil(d.traffic*d.rate/10000)::bigint END AS charged
 FROM (SELECT * `+filter+` ORDER BY day DESC,rule_id,node_id,egress_id,rate LIMIT 50 OFFSET $4) d
 LEFT JOIN rules r ON r.id=d.rule_id AND r.user_id=d.user_id
 LEFT JOIN nodes n ON n.id=d.node_id LEFT JOIN nodes e ON e.id=d.egress_id
 ORDER BY d.day DESC,d.rule_id,d.node_id,d.egress_id,d.rate`, uid, rule, day, (page-1)*50)
	if err != nil {
		s.dbError(w, err)
		return
	}
	items, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "actual": actual, "charged": charged, "days": days})
}
