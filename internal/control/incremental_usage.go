package control

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/nekopass/nekopass/internal/handshakereplay"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func recordAgentHeartbeat(ctx context.Context, db reportDB, node int64, report *pb.AgentMessage, hash string) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var currentHash string
	err = tx.QueryRow(ctx, "SELECT token_hash FROM nodes WHERE id=$1 FOR UPDATE", node).Scan(&currentHash)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && hash != "" && currentHash != hash {
		return status.Error(codes.Unauthenticated, "invalid node token")
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "INSERT INTO incremental_nodes(node_id) VALUES($1) ON CONFLICT DO NOTHING", node)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 0 {
		// Retain billed usage and release unused legacy reservations at cutover.
		if _, err = tx.Exec(ctx, `UPDATE grants g SET issued=charged_bytes,spent=charged_bytes,released=0,
 unlimited_spent=0,unlimited_open=false FROM users u WHERE g.node_id=$1 AND g.user_id=u.id AND g.quota_epoch=u.quota_epoch`, node); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE nodes SET instance_id='',last_seen=now(),first_connected_at=COALESCE(first_connected_at,now()),
 applied_revision=$2,sync_error=$3,active_connections=$4,protocol_version=$5,acme_ack=$6 WHERE id=$1`,
		node, report.AppliedRevision, truncate(report.Error, 4000), report.ActiveConnections, report.ProtocolVersion, report.AcmeAck); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *StreamServer) ReportTraffic(ctx context.Context, batch *pb.TrafficBatch) (*pb.TrafficReceipt, error) {
	token, err := agentToken(ctx)
	if err != nil {
		return nil, err
	}
	if err = s.recordTraffic(ctx, Hash(token), batch); err != nil {
		return nil, err
	}
	return &pb.TrafficReceipt{ReportId: batch.ReportId}, nil
}

func (s *StreamServer) recordTraffic(ctx context.Context, hash string, batch *pb.TrafficBatch) error {
	if len(batch.GetReportId()) != 16 || len(batch.Deltas) == 0 || len(batch.Deltas) > pb.MaxTrafficDeltas {
		return status.Error(codes.InvalidArgument, "invalid traffic batch")
	}
	var reportID pgtype.UUID
	copy(reportID.Bytes[:], batch.ReportId)
	reportID.Valid = true
	routes := make([]int64, 0, len(batch.Deltas))
	times := make([]int64, 0, len(batch.Deltas))
	counts := make([]int64, 0, len(batch.Deltas))
	for _, delta := range batch.Deltas {
		if delta.GetRouteId() <= 0 || delta.OccurredUnix <= 0 || delta.Bytes <= 0 {
			return status.Error(codes.InvalidArgument, "invalid traffic delta")
		}
		routes = append(routes, delta.RouteId)
		times = append(times, delta.OccurredUnix)
		counts = append(counts, delta.Bytes)
	}
	tx, err := s.Server.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	node, err := incrementalCredential(ctx, tx, hash)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "INSERT INTO traffic_reports(node_id,report_id) VALUES($1,$2) ON CONFLICT DO NOTHING", node, reportID)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT count(*)=(SELECT count(DISTINCT id) FROM unnest($2::bigint[]) d(id))
 FROM billing_routes WHERE node_id=$1 AND id=ANY($2)`, node, routes).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return status.Error(codes.InvalidArgument, "unknown billing route")
	}
	// Serialize with epoch changes while choosing the period for each delta.
	if _, err = tx.Exec(ctx, `SELECT id FROM users WHERE id IN
 (SELECT user_id FROM billing_routes WHERE id=ANY($1::bigint[])) ORDER BY id FOR NO KEY UPDATE`, routes); err != nil {
		return err
	}
	now := time.Now()
	rows, err := tx.Query(ctx, `SELECT id FROM users WHERE enabled AND subscription_managed AND next_reset_at<=$2 AND id IN
 (SELECT user_id FROM billing_routes WHERE id=ANY($1::bigint[])) ORDER BY id`, routes, now)
	if err != nil {
		return err
	}
	due, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range due {
		sub, err := subscriptionForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err = resetDueSubscription(ctx, tx, id, &sub, now); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO incremental_usage(node_id,user_id,epoch,traffic,weighted_bytes)
 SELECT $1,r.user_id,p.epoch,sum(d.bytes)::bigint,sum(d.bytes::numeric*r.rate)
 FROM unnest($2::bigint[],$3::bigint[],$4::bigint[]) d(route,occurred,bytes)
 JOIN billing_routes r ON r.id=d.route
 CROSS JOIN LATERAL (SELECT epoch FROM usage_periods WHERE user_id=r.user_id
  ORDER BY (started_unix<=d.occurred) DESC,
   CASE WHEN started_unix<=d.occurred THEN -epoch ELSE epoch END LIMIT 1) p
 GROUP BY r.user_id,p.epoch
 ON CONFLICT(node_id,user_id,epoch) DO UPDATE SET traffic=incremental_usage.traffic+excluded.traffic,
 weighted_bytes=incremental_usage.weighted_bytes+excluded.weighted_bytes`, node, routes, times, counts); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO rule_usage(node_id,rule_id,user_id,traffic)
 SELECT $1,r.rule_id,r.user_id,sum(d.bytes)::bigint
 FROM unnest($2::bigint[],$3::bigint[]) d(route,bytes) JOIN billing_routes r ON r.id=d.route
 GROUP BY r.rule_id,r.user_id ORDER BY r.rule_id
 ON CONFLICT(node_id,rule_id) DO UPDATE SET traffic=rule_usage.traffic+excluded.traffic`, node, routes, counts); err != nil {
		return err
	}
	// Share the billing transaction and report ID deduplication. Keep fractional
	// rates intact until display; a retry must never count twice.
	if _, err = tx.Exec(ctx, `INSERT INTO traffic_daily(day,user_id,rule_id,node_id,egress_id,rate,traffic)
 SELECT (to_timestamp(d.occurred) AT TIME ZONE 'Asia/Shanghai')::date,r.user_id,r.rule_id,$1,r.egress_id,r.rate,sum(d.bytes)
 FROM unnest($2::bigint[],$3::bigint[],$4::bigint[]) d(route,occurred,bytes)
 JOIN billing_routes r ON r.id=d.route
 WHERE d.occurred>=extract(epoch FROM ((`+historyStart+`)::timestamp AT TIME ZONE 'Asia/Shanghai'))
 AND d.occurred<=extract(epoch FROM now())+300
 GROUP BY 1,2,3,5,6 ORDER BY 1,2,3,5,6
 `+upsertDaily, node, routes, times, counts); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO rule_traffic_minute(bucket_at,node_id,rule_id,user_id,traffic_bytes)
 SELECT date_trunc('minute',to_timestamp(d.occurred),'UTC'),$1,r.rule_id,r.user_id,sum(d.bytes)::bigint
 FROM unnest($2::bigint[],$3::bigint[],$4::bigint[]) d(route,occurred,bytes)
 JOIN billing_routes r ON r.id=d.route
 WHERE d.occurred>=extract(epoch FROM now()-interval '48 hours') AND d.occurred<=extract(epoch FROM now())+300
 GROUP BY 1,r.rule_id,r.user_id
 ON CONFLICT(bucket_at,node_id,rule_id) DO UPDATE SET traffic_bytes=rule_traffic_minute.traffic_bytes+excluded.traffic_bytes`, node, routes, times, counts); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func incrementalCredential(ctx context.Context, tx pgx.Tx, hash string) (int64, error) {
	var node int64
	var incremental bool
	err := tx.QueryRow(ctx, `SELECT n.id,EXISTS(SELECT 1 FROM incremental_nodes WHERE node_id=n.id)
 FROM nodes n WHERE token_hash=$1 FOR KEY SHARE`, hash).Scan(&node, &incremental)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, status.Error(codes.Unauthenticated, "invalid node token")
	}
	if err == nil && !incremental {
		return 0, status.Error(codes.FailedPrecondition, "connect with the incremental reporting protocol first")
	}
	return node, err
}

func (s *StreamServer) ClaimHandshake(ctx context.Context, claim *pb.HandshakeClaim) (*pb.HandshakeReceipt, error) {
	token, err := agentToken(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if len(claim.GetDigest()) != 32 || claim.ExpiresUnix <= now || claim.ExpiresUnix > now+handshakereplay.PastSeconds+handshakereplay.FutureSeconds+2 {
		return nil, status.Error(codes.InvalidArgument, "invalid handshake claim")
	}
	tx, err := s.Server.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	node, err := incrementalCredential(ctx, tx, Hash(token))
	if err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO tunnel_handshake_claims(node_id,digest,expires_unix)
 VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, node, claim.Digest, claim.ExpiresUnix)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &pb.HandshakeReceipt{Claimed: tag.RowsAffected() == 1}, nil
}

func appendBillingRoutes(ctx context.Context, tx pgx.Tx, node int64, rules []*pb.Rule) error {
	type route struct{ rule, egress, rate int64 }
	var ruleIDs, userIDs, exits, rates []int64
	refs := make(map[route]*int64)
	add := func(r *pb.Rule, egress, rate int64, destination *int64) {
		ruleIDs = append(ruleIDs, r.Id)
		userIDs = append(userIDs, r.UserId)
		exits = append(exits, egress)
		rates = append(rates, rate)
		refs[route{r.Id, egress, rate}] = destination
	}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if rule.EgressGroupId == 0 {
			add(rule, rule.EgressNodeId, rule.TrafficRate, &rule.BillingRouteId)
		}
		for _, peer := range rule.EgressPeers {
			add(rule, peer.NodeId, peer.TrafficRate, &peer.BillingRouteId)
		}
	}
	if len(refs) == 0 {
		return nil
	}
	const input = "unnest($2::bigint[],$3::bigint[],$4::bigint[],$5::bigint[]) d(rule_id,user_id,egress_id,rate)"
	if _, err := tx.Exec(ctx, `INSERT INTO billing_routes(node_id,rule_id,user_id,egress_id,rate)
 SELECT $1,d.rule_id,d.user_id,d.egress_id,d.rate FROM `+input+`
 WHERE NOT EXISTS(SELECT 1 FROM billing_routes b WHERE (b.node_id,b.rule_id,b.egress_id,b.rate)=($1,d.rule_id,d.egress_id,d.rate))
 ON CONFLICT DO NOTHING`, node, ruleIDs, userIDs, exits, rates); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT b.id,b.rule_id,b.egress_id,b.rate FROM `+input+`
 JOIN billing_routes b ON (b.node_id,b.rule_id,b.egress_id,b.rate)=($1,d.rule_id,d.egress_id,d.rate)`, node, ruleIDs, userIDs, exits, rates)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var key route
		if err = rows.Scan(&id, &key.rule, &key.egress, &key.rate); err != nil {
			return err
		}
		*refs[key] = id
	}
	return rows.Err()
}
