package control

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestIncrementalBillingCutoverAndLateConcurrentReports(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	token := Secret()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,ingress_rate) VALUES($1,$2,12500) RETURNING id",
		Secret(), Hash(token)).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, table := range []string{"traffic_daily", "traffic_reports", "billing_routes", "incremental_usage", "rule_usage", "grants"} {
			_, _ = f.p.Exec(ctx, "DELETE FROM "+table+" WHERE node_id=$1", node)
		}
		_, _ = f.p.Exec(ctx, "DELETE FROM rules WHERE node_id=$1", node)
		_, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node)
	})
	testAuthorize(t, f.p, f.user, node)
	rulesPath := fmt.Sprintf("admin/users/%d/rules", f.user)
	securityStatus(t, f.request(f.admin, rulesPath, "POST", RuleInput{NodeID: node, Targets: []string{"203.0.113.10:80"}, Enabled: true}), 200)
	if _, err := f.p.Exec(ctx, `INSERT INTO grants(node_id,user_id,issued,spent,charged_bytes,traffic)
 VALUES($1,$2,1000,400,300,320)`, node, f.user); err != nil {
		t.Fatal(err)
	}
	srv := &StreamServer{Server: f.s}
	heartbeat := &pb.AgentMessage{ProtocolVersion: pb.CurrentVersion}
	config, err := srv.exchangeWithCredential(ctx, f.p, node, heartbeat, Hash(token))
	if err != nil || len(config.Rules) != 1 || config.Rules[0].BillingRouteId <= 0 || config.Users[0].Issued != 0 {
		t.Fatal("incremental node did not get its route without a grant", config, err)
	}
	route, rule := config.Rules[0].BillingRouteId, config.Rules[0].Id
	var held, charged int64
	if err = f.p.QueryRow(ctx, "SELECT issued-released,charged_bytes FROM current_grants WHERE node_id=$1 AND user_id=$2", node, f.user).Scan(&held, &charged); err != nil || held != 300 || charged != 300 {
		t.Fatal("cutover lost old usage or retained its reservation", held, charged, err)
	}
	now := time.Now().Unix()
	if _, err = f.p.Exec(ctx, "UPDATE users SET quota_epoch=quota_epoch+1,quota_bytes=125 WHERE id=$1", f.user); err != nil {
		t.Fatal(err)
	}
	securityStatus(t, f.request(f.admin, fmt.Sprintf("%s/%d", rulesPath, rule), "DELETE", nil), 200)
	makeBatch := func(occurred, bytes int64) *pb.TrafficBatch {
		id := make([]byte, 16)
		rand.Read(id)
		return &pb.TrafficBatch{ReportId: id, Deltas: []*pb.TrafficDelta{{RouteId: route, OccurredUnix: occurred, Bytes: bytes}}}
	}
	before, after := makeBatch(now-2, 101), makeBatch(now+1, 100)
	other := makeBatch(now+1, 1)
	invalid := makeBatch(now, 1)
	invalid.Deltas[0].RouteId = -1
	if err = srv.recordTraffic(ctx, Hash(token), invalid); status.Code(err) != codes.InvalidArgument {
		t.Fatal("invalid traffic accepted", err)
	}
	var wg sync.WaitGroup
	for _, batch := range []*pb.TrafficBatch{before, before, after, after, other} {
		wg.Go(func() {
			if err := srv.recordTraffic(ctx, Hash(token), batch); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for actor, want := range map[int64]int64{f.user: 202, f.other: 0} {
		w := f.request(actor, fmt.Sprintf("rules/traffic?rule_id=%d", rule), "GET", nil)
		securityStatus(t, w, 200)
		var result struct{ Actual, Charged, Total, Days int64 }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Actual != want || result.Days != 30 || result.Total > 2 || result.Charged != (want*125+99)/100 {
			t.Fatal(w.Body.String(), err)
		}
	}
	var old, current, actual, total, receipts int64
	if err = f.p.QueryRow(ctx, `SELECT
 (SELECT ceil(weighted_bytes/10000)::bigint FROM incremental_usage WHERE node_id=$1 AND user_id=$2 AND epoch=0),
 (SELECT charged_bytes FROM current_grants WHERE node_id=$1 AND user_id=$2),
 (SELECT traffic FROM current_grants WHERE node_id=$1 AND user_id=$2),
 (SELECT traffic FROM rule_usage WHERE node_id=$1 AND rule_id=$3),
 (SELECT count(*) FROM traffic_reports WHERE node_id=$1)`, node, f.user, rule).Scan(&old, &current, &actual, &total, &receipts); err != nil ||
		old != 127 || current != 127 || actual != 101 || total != 202 || receipts != 3 {
		t.Fatal("incorrect periods, weighting, rule total or deduplication", old, current, actual, total, receipts, err)
	}
	config, err = srv.exchangeWithCredential(ctx, f.p, node, heartbeat, Hash(token))
	if err != nil || !config.Users[0].QuotaBlocked || len(config.Rules) != 0 {
		t.Fatal("quota or deletion was not applied", config, err)
	}
	if _, err = srv.exchangeWithCredential(ctx, f.p, node, &pb.AgentMessage{ProtocolVersion: 38, InstanceId: Secret()}, Hash(token)); status.Code(err) != codes.Unauthenticated {
		t.Fatal("legacy accounting accepted after cutover", err)
	}
	auth := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
	claim := &pb.HandshakeClaim{Digest: make([]byte, 32), ExpiresUnix: now + 20}
	first, err := srv.ClaimHandshake(auth, claim)
	if err != nil || !first.GetClaimed() {
		t.Fatal("initial claim failed", err)
	}
	second, err := (&StreamServer{Server: New(f.p)}).ClaimHandshake(auth, claim)
	if err != nil || second.GetClaimed() {
		t.Fatal("another control process accepted the same claim", err)
	}
	if _, err = f.p.Exec(ctx, "UPDATE nodes SET token_hash=$2 WHERE id=$1", node, Hash(Secret())); err != nil {
		t.Fatal(err)
	}
	if _, err = srv.ReportTraffic(auth, before); status.Code(err) != codes.Unauthenticated {
		t.Fatal("revoked node got an acknowledgement", err)
	}
}

func TestRenameRuleOnlyChangesName(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	var node, rule int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash) VALUES($1,$2) RETURNING id", Secret(), Secret()).Scan(&node); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("admin/users/%d/rules", f.user)
	testAuthorize(t, f.p, f.user, node)
	input := RuleInput{NodeID: node, Targets: []string{"203.0.113.10:80"}, Enabled: true, Name: "before"}
	securityStatus(t, f.request(f.admin, path, "POST", input), 200)
	if err := f.p.QueryRow(ctx, `UPDATE rules SET speed_mbps=9,ip_limit=2,connection_limit=4
 WHERE node_id=$1 RETURNING id`, node).Scan(&rule); err != nil {
		t.Fatal(err)
	}
	request := fmt.Sprintf("rules/%d/name", rule)
	securityStatus(t, f.request(f.other, request, "PATCH", map[string]string{"name": "wrong owner"}), 404)
	securityStatus(t, f.request(f.user, request, "PATCH", map[string]string{"name": " 用户改名 "}), 200)
	securityStatus(t, f.request(f.admin, fmt.Sprintf("%s/%d/name", path, rule), "PATCH", map[string]string{"name": "管理员改名"}), 200)
	var name string
	var speed, ip, connections int64
	if err := f.p.QueryRow(ctx, "SELECT name,speed_mbps,ip_limit,connection_limit FROM rules WHERE id=$1", rule).
		Scan(&name, &speed, &ip, &connections); err != nil || name != "管理员改名" || speed != 9 || ip != 2 || connections != 4 {
		t.Fatal("rename changed independent limits", name, speed, ip, connections, err)
	}
}
