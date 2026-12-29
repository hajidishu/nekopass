package control

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/store"
)

func TestRuleTrafficReportBatchesAndRetries(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var node, rule int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash) VALUES($1,$2) RETURNING id", Secret(), Secret()).Scan(&node); err != nil {
		t.Fatal(err)
	}
	testAuthorize(t, f.p, f.user, node)
	path := fmt.Sprintf("admin/users/%d/rules", f.user)
	securityStatus(t, f.request(f.admin, path, "POST", RuleInput{NodeID: node, Targets: []string{"127.0.0.1:80"}, Enabled: true}), 200)
	if err := f.p.QueryRow(ctx, "SELECT id FROM rules WHERE node_id=$1 AND user_id=$2", node, f.user).Scan(&rule); err != nil {
		t.Fatal(err)
	}
	stream := &StreamServer{Server: f.s}
	report := &pb.AgentMessage{ProtocolVersion: 10, InstanceId: Secret(), RuleUsage: []*pb.RuleUsage{
		{RuleId: rule, Traffic: 30}, {RuleId: rule, Traffic: 70},
	}}
	for range 3 {
		if _, err := stream.exchange(ctx, f.p, node, report); err != nil {
			t.Fatal(err)
		}
	}
	var count, bytes int64
	if err := f.p.QueryRow(ctx, "SELECT count(*),sum(traffic_bytes)::bigint FROM rule_traffic_minute WHERE node_id=$1 AND rule_id=$2", node, rule).Scan(&count, &bytes); err != nil || count != 1 || bytes != 70 {
		t.Fatalf("bucket after replay: %d rows, %d bytes, %v", count, bytes, err)
	}
	report.RuleUsage = []*pb.RuleUsage{{RuleId: rule, Traffic: 90}}
	// DDNS validation runs after the chart and rule counters have been written.
	report.DdnsStatus = &pb.DDNSStatus{Generation: 1, State: "invalid"}
	if _, err := stream.exchange(ctx, f.p, node, report); err == nil {
		t.Fatal("accepted invalid DDNS status")
	}
	report.DdnsStatus = nil
	var cumulative int64
	if err := f.p.QueryRow(ctx, "SELECT traffic FROM rule_usage WHERE node_id=$1 AND rule_id=$2", node, rule).Scan(&cumulative); err != nil || cumulative != 70 {
		t.Fatal("failed report advanced the rule baseline", cumulative, err)
	}
	if _, err := stream.exchange(ctx, f.p, node, report); err != nil {
		t.Fatal(err)
	}
	chartPath := fmt.Sprintf("rules/stats?rule_id=%d", rule)
	for _, request := range []struct {
		actor int64
		path  string
	}{{f.user, chartPath}, {f.admin, fmt.Sprintf("admin/users/%d/%s", f.user, chartPath)}} {
		response := f.request(request.actor, request.path, "GET", nil)
		securityStatus(t, response, 200)
		var points []struct{ Bytes int64 }
		if err := json.Unmarshal(response.Body.Bytes(), &points); err != nil {
			t.Fatal(err)
		}
		var total int64
		for _, point := range points {
			total += point.Bytes
		}
		if total != 90 {
			t.Fatalf("chart shows %d bytes, want 90", total)
		}
	}
	securityStatus(t, f.request(f.other, chartPath, "GET", nil), 404)
}

func TestRuleTrafficUpgradeAndDiskReclamation(t *testing.T) {
	root := testDB(t)
	ctx := context.Background()
	name := fmt.Sprintf("rule_traffic_test_%d", time.Now().UnixNano())
	schema := pgx.Identifier{name}.Sanitize()
	if _, err := root.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = root.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") })
	config := root.Config()
	config.ConnConfig.RuntimeParams["search_path"] = name
	p, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err = store.Migrate(ctx, p); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := p.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	// Restore the schema-41 tables in this isolated schema and seed both histories.
	exec(`DROP VIEW rule_traffic_chart;
 DROP VIEW rule_outbound_routes;
 DROP TABLE traffic_daily;
 ALTER TABLE nodes DROP COLUMN maintenance_revision,DROP COLUMN reserved_ports,DROP COLUMN reserved_ranges,DROP COLUMN source_ip;
 ALTER TABLE rules DROP COLUMN admission_revision;
 CREATE OR REPLACE VIEW current_grants AS
 SELECT g.* FROM grants g JOIN users u ON u.id=g.user_id AND u.quota_epoch=g.quota_epoch
 UNION ALL SELECT g.* FROM deleted_node_grants g JOIN users u ON u.id=g.user_id AND u.quota_epoch=g.quota_epoch;
 DROP TRIGGER record_usage_period ON users;
 DROP FUNCTION record_usage_period();
 ALTER TABLE users RENAME COLUMN billing_anchor_at TO reset_anchor_at;
 ALTER TABLE node_probe_counters DROP CONSTRAINT node_probe_counters_pkey, DROP COLUMN machine_id, DROP COLUMN metrics, DROP COLUMN updated_at, DROP COLUMN last_seen, DROP COLUMN active_connections;
 ALTER TABLE node_probe_counters ADD PRIMARY KEY(node_id);
 ALTER TABLE node_probe_history DROP COLUMN machine_id;
 ALTER TABLE node_probe_history ADD PRIMARY KEY(node_id,reported_at);
 ALTER TABLE node_probe_traffic_hourly DROP COLUMN machine_id;
 ALTER TABLE node_probe_traffic_hourly ADD PRIMARY KEY(node_id,bucket_at);
 DROP SEQUENCE node_ddns_task_seq;
 ALTER TABLE node_ddns_observations DROP CONSTRAINT node_ddns_observations_node_id_task_id_fkey;
 ALTER TABLE node_ddns DROP COLUMN task_id, ADD PRIMARY KEY(node_id);
 ALTER TABLE node_ip_state DROP COLUMN task_id, ADD PRIMARY KEY(node_id);
 DROP TABLE incremental_nodes,traffic_reports,billing_routes,usage_periods,incremental_usage,tunnel_handshake_claims,node_ddns_observations;
 ALTER TABLE node_ip_recovery DROP COLUMN observation, DROP COLUMN durable, DROP COLUMN v6_status, DROP COLUMN v6_observation;
 DROP TABLE rule_traffic_retirement,rule_traffic_minute;
 ALTER TABLE rule_events_legacy RENAME TO rule_events;
 DELETE FROM schema_version WHERE version>=42;
 CREATE TABLE usage_events(id bigserial PRIMARY KEY,node_id bigint NOT NULL,user_id bigint NOT NULL,traffic_bytes bigint NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
 INSERT INTO usage_events(node_id,user_id,traffic_bytes) VALUES(1,1,50);
 INSERT INTO rule_events(node_id,rule_id,user_id,traffic_bytes,created_at) VALUES(1,1,1,40,now()-interval '1 hour');
 INSERT INTO rule_events(node_id,rule_id,user_id,traffic_bytes,created_at)
 SELECT 1,1,1,1,now()-interval '2 days' FROM generate_series(1,20000);`)
	for range 2 {
		if err = store.Migrate(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO rule_traffic_minute(bucket_at,node_id,rule_id,user_id,traffic_bytes) VALUES
 (date_trunc('minute',now(),'UTC'),1,1,1,60), (date_trunc('minute',now(),'UTC'),1,2,1,61);
 INSERT INTO rule_traffic_minute(bucket_at,node_id,rule_id,user_id,traffic_bytes)
 SELECT date_trunc('minute',now()-interval '3 days','UTC'),1,i,1,99 FROM generate_series(1,10001) AS i;`)
	chart := func(want int64) {
		t.Helper()
		var got int64
		if err := p.QueryRow(ctx, `SELECT sum(traffic_bytes)::bigint FROM rule_traffic_chart WHERE observed_at>now()-interval '24 hours' AND rule_id=1`).Scan(&got); err != nil || got != want {
			t.Fatalf("chart totals %d, want %d: %v", got, want, err)
		}
	}
	chart(100)
	var legacyOID uint32
	var legacyBytes int64
	var usageDropped bool
	if err := p.QueryRow(ctx, "SELECT 'rule_events_legacy'::regclass::oid,pg_total_relation_size('rule_events_legacy'),to_regclass('usage_events') IS NULL").Scan(&legacyOID, &legacyBytes, &usageDropped); err != nil || legacyBytes == 0 || !usageDropped {
		t.Fatal("upgrade did not leave only the legacy rule history", legacyBytes, usageDropped, err)
	}
	s := New(p)
	if retired, err := s.retireLegacyRuleTraffic(ctx); err != nil || retired {
		t.Fatal("legacy rule history retired early", retired, err)
	}
	for _, want := range []int64{ruleTrafficPruneLimit, 1, 0} {
		if deleted, err := s.pruneRuleTraffic(ctx); err != nil || deleted != want {
			t.Fatalf("prune removed %d, want %d: %v", deleted, want, err)
		}
	}
	chart(100)
	exec(`UPDATE rule_traffic_retirement SET drop_after=now()-interval '1 second';
 UPDATE rule_events_legacy SET created_at=now()-interval '2 days' WHERE traffic_bytes=40;`)
	lock, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "LOCK TABLE rule_events_legacy IN ACCESS SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	if retired, err := s.retireLegacyRuleTraffic(ctx); err == nil || retired {
		t.Fatal("retired legacy table while a reader held a lock", retired, err)
	}
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	chart(60)
	if retired, err := s.retireLegacyRuleTraffic(ctx); err != nil || !retired {
		t.Fatal("legacy retirement did not retry", retired, err)
	}
	if retired, err := s.retireLegacyRuleTraffic(ctx); err != nil || retired {
		t.Fatal("legacy retirement did not remain complete", retired, err)
	}
	if err = store.Migrate(ctx, p); err != nil {
		t.Fatal(err)
	}
	var diskReclaimed bool
	if err := p.QueryRow(ctx, "SELECT pg_total_relation_size($1::oid) IS NULL AND to_regclass('usage_events') IS NULL", legacyOID).Scan(&diskReclaimed); err != nil || !diskReclaimed {
		t.Fatal("legacy tables still occupy space after retirement or repeated migration", err)
	}
	chart(60)
}
