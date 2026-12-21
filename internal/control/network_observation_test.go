package control

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/nekopass/nekopass/internal/agent"
	"google.golang.org/grpc"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nekopass/nekopass/internal/ddns"
	"github.com/nekopass/nekopass/internal/iprecovery"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestPanelProcessesDDNSAndStoresIPRecoveryTasks(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,protocol_version) VALUES($1,$2,$3) RETURNING id",
		Secret(), Secret(), pb.CurrentVersion).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(context.Background(), "DELETE FROM nodes WHERE id=$1", node) })
	dns := ddns.DefaultConfig()
	dns.Enabled = true
	dns.RecordName, dns.Token, dns.ZoneID = "node.example.test", "dns-test-token", strings.Repeat("a", 32)
	path := fmt.Sprintf("admin/nodes/%d", node)
	securityStatus(t, f.request(f.admin, path+"/ddns", "PUT", dns), 200)
	recovery := iprecovery.DefaultConfig()
	recovery.Enabled = true
	recovery.TargetIP, recovery.AuthToken, recovery.AccountID = "1.1.1.1", "recovery-test-token", "account"
	recovery.InstanceID, recovery.RegionName = "i-test", "ap-southeast-1"
	securityStatus(t, f.request(f.admin, path+"/ip-recovery", "PUT", recovery), 200)
	server := &StreamServer{Server: f.s}
	report := &pb.AgentMessage{ProtocolVersion: pb.CurrentVersion}
	config, err := server.exchange(ctx, f.p, node, report)
	if err != nil {
		t.Fatal(err)
	}
	dnsConfig, recoveryConfig := config.Node.Ddns, config.Node.IpRecovery
	if !dnsConfig.GetEnabled() || dnsConfig.Token != "" || !recoveryConfig.GetEnabled() || recoveryConfig.AuthToken != "" {
		t.Fatal("Agent got provider credentials or lost probe settings")
	}
	now := time.Now().Unix()
	report.DdnsStatus = &pb.DDNSStatus{Generation: dnsConfig.Generation, State: "ok", ObservedIpv4: "203.0.113.7", CheckedUnix: now}
	report.IpRecoveryStatus = &pb.IPRecoveryStatus{Generation: recoveryConfig.Generation, State: "unreachable", CheckedUnix: now}
	if _, err = server.exchange(ctx, f.p, node, report); err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+dns.Token {
			t.Error("panel did not use the stored Cloudflare credential")
		}
		if r.Method == http.MethodPost {
			var record struct{ Content string }
			if err := json.NewDecoder(r.Body).Decode(&record); err != nil || record.Content != "203.0.113.7" {
				t.Error("panel did not use the observed IP", err)
			}
			writes.Add(1)
		}
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	}))
	defer cf.Close()
	if err = f.s.reconcileDDNS(ctx, &ddns.Client{APIBase: cf.URL, API: cf.Client()}); err != nil {
		t.Fatal(err)
	}
	var address string
	if err = f.p.QueryRow(ctx, "SELECT status->>'ipv4' FROM node_ddns WHERE node_id=$1", node).Scan(&address); err != nil || address != "203.0.113.7" || writes.Load() != 1 {
		t.Fatal("panel failed to reconcile DNS from the observation", address, writes.Load(), err)
	}
	var state string
	if err = f.p.QueryRow(ctx, "SELECT observation->>'state' FROM node_ip_recovery WHERE node_id=$1", node).Scan(&state); err != nil || state != "unreachable" {
		t.Fatal("reachability sample was not persisted", state, err)
	}
	task := iprecovery.Durable{Generation: recoveryConfig.Generation, Pending: true, OldIP: "203.0.113.7", TaskTag: "fixture"}
	if err = (recoveryStore{ctx: ctx, s: f.s, node: node}).SaveRecovery("", task); err != nil {
		t.Fatal(err)
	}
	restored, err := (recoveryStore{ctx: ctx, s: New(f.p), node: node}).LoadRecovery("")
	if err != nil || restored != task {
		t.Fatal("an in-progress IP change did not survive a panel restart", restored, err)
	}
}

func TestDDNSIndependentRecords(t *testing.T) {
	testDDNSRecords(t, false)
}

func TestDDNSSharedSourceAcrossDomains(t *testing.T) {
	testDDNSRecords(t, true)
}

func testDDNSRecords(t *testing.T, shared bool) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,protocol_version) VALUES($1,$2,$3) RETURNING id", Secret(), Secret(), pb.CurrentVersion).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(context.Background(), "DELETE FROM nodes WHERE id=$1", node) })
	path := fmt.Sprintf("admin/nodes/%d/ddns", node)
	dns := ddns.DefaultConfig()
	dns.Enabled = true
	dns.Token = "fixture"
	dns.ZoneID = strings.Repeat("a", 32)
	dns.Device = "eth0"
	dns.Selection = "index"
	for _, suffix := range []string{"", "/preview", "/1/run"} {
		securityStatus(t, f.request(f.user, path+suffix, "POST", dns), 403)
	}
	securityStatus(t, f.request(f.user, path+"/1", "DELETE", nil), 403)
	for i := 1; i <= 2; i++ {
		dns.RecordName = fmt.Sprintf("ip%d.example.test", i)
		dns.Ordinal = i
		if shared {
			dns.Ordinal = 1
		}
		securityStatus(t, f.request(f.admin, path, "POST", dns), 200)
	}
	securityStatus(t, f.request(f.admin, path, "POST", dns), 409)
	server := &StreamServer{Server: f.s}
	report := &pb.AgentMessage{ProtocolVersion: pb.CurrentVersion}
	snapshot, err := server.exchange(ctx, f.p, node, report)
	if err != nil {
		t.Fatal(err)
	}
	tasks := snapshot.Node.DdnsTasks
	if len(tasks) != 2 || tasks[0].TaskId == tasks[1].TaskId {
		t.Fatal(tasks)
	}
	for i, task := range tasks {
		ordinal := i + 1
		if shared {
			ordinal = 1
		}
		if task.Token != "" || task.ZoneId != "" || task.Device != "eth0" || task.Ordinal != int32(ordinal) {
			t.Fatal(task)
		}
		report.DdnsReports = append(report.DdnsReports, &pb.DDNSStatus{TaskId: task.TaskId, Generation: 1, CheckedUnix: time.Now().Unix(), ObservedIpv4: fmt.Sprintf("203.0.113.%d", ordinal)})
	}
	if _, err = server.exchange(ctx, f.p, node, report); err != nil {
		t.Fatal(err)
	}
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"success":true,"result":[]}`) }))
	defer cf.Close()
	for range 2 {
		if err = f.s.reconcileDDNS(ctx, &ddns.Client{APIBase: cf.URL, API: cf.Client()}); err != nil {
			t.Fatal(err)
		}
	}
	for i, task := range tasks {
		var ip, baseline string
		if err = f.p.QueryRow(ctx, "SELECT status->>'ipv4',ipv4 FROM node_ddns JOIN node_ip_state USING(node_id,task_id) WHERE node_id=$1 AND task_id=$2", node, task.TaskId).Scan(&ip, &baseline); err != nil || ip != report.DdnsReports[i].ObservedIpv4 || baseline != ip {
			t.Fatal(ip, baseline, err)
		}
	}
	first := fmt.Sprintf("%s/%d", path, tasks[0].TaskId)
	securityStatus(t, f.request(f.admin, first+"/run", "POST", map[string]any{}), 200)
	securityStatus(t, f.request(f.admin, first, "DELETE", nil), 200)
	snapshot, err = server.exchange(ctx, f.p, node, report)
	if err != nil || len(snapshot.Node.DdnsTasks) != 1 || snapshot.Node.DdnsTasks[0].Generation != 1 {
		t.Fatal("stale report revived removed record or affected sibling", err)
	}
}

func TestDDNSPreviewThroughAgent(t *testing.T) {
	f := newSecurityFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	token := Secret()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,protocol_version,last_seen) VALUES($1,$2,$3,now()) RETURNING id", Secret(), Hash(token), pb.CurrentVersion).Scan(&node); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(context.Background(), "DELETE FROM nodes WHERE id=$1", node) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterControlServer(srv, &StreamServer{Server: f.s})
	go srv.Serve(ln)
	defer srv.Stop()
	e := agent.NewEngine(0)
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, e, "http://"+ln.Addr().String(), token) }()
	defer func() { cancel(); <-done; e.Close() }()
	path := fmt.Sprintf("admin/nodes/%d/ddns/preview", node)
	for _, body := range []map[string]any{{}, {"config": ddns.Config{IPSource: "interface", IPv4: true, Selection: "cidr", Match: "127.0.0.1/32", IgnorePrivateIPs: false}}} {
		w := f.request(f.admin, path, "POST", body)
		securityStatus(t, w, 200)
		var result pb.DDNSPreviewResult
		if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Error != "" {
			t.Fatal(err, result.Error)
		}
		if body["config"] == nil {
			if len(result.Addresses) == 0 {
				t.Fatal("missing interfaces")
			}
		} else if result.Ip != "127.0.0.1" || result.LocalIp != result.Ip || result.Device == "" {
			t.Fatal("preview did not match source", result.String())
		}
	}
	var count int
	if err = f.p.QueryRow(ctx, "SELECT count(*) FROM node_ddns WHERE node_id=$1", node).Scan(&count); err != nil || count != 0 {
		t.Fatal("preview persisted a task", err)
	}
}

func TestDDNSZoneConflicts(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,protocol_version) VALUES($1,$2,$3) RETURNING id", Secret(), Secret(), pb.CurrentVersion).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(context.Background(), "DELETE FROM nodes WHERE id=$1", node) })
	path := fmt.Sprintf("admin/nodes/%d/ddns", node)
	cfg := ddns.DefaultConfig()
	cfg.Enabled = true
	cfg.RecordName = "shared.example.test"
	cfg.Token = "fixture"
	cfg.Selection = "ip"
	cfg.Match = "10.0.0.5"
	cfg.IPSource = "interface"
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 400)
	cfg.IPSource = "api"
	cfg.IPv6 = true
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 400)
	cfg.IPv6 = false
	cfg.ZoneID = strings.Repeat("a", 32)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 200)
	cfg.ZoneID = strings.Repeat("A", 32)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 409)
	cfg.ZoneID = strings.Repeat("b", 32)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 200)
	cfg.ZoneID = strings.Repeat("c", 32)
	cfg.RecordID = strings.Repeat("a", 32)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 200)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 409)
	cfg.RecordID = strings.Repeat("b", 32)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 200)
	cfg.ZoneID = strings.Repeat("d", 32)
	securityStatus(t, f.request(f.admin, path, "POST", cfg), 200)
}

func TestDDNSZoneDiscoveryByCredential(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token != "a" && token != "b" {
			t.Error("unexpected credential")
			return
		}
		fmt.Fprintf(w, `{"success":true,"result":[{"id":"%s","name":"shared.example.test"}]}`, strings.Repeat(token, 32))
	}))
	defer srv.Close()
	cfg := ddns.Config{Token: "a", RecordName: "shared.example.test"}
	other := cfg
	other.Token = "b"
	explicit := cfg
	explicit.Token = "explicit"
	explicit.ZoneID = strings.Repeat("c", 32)
	zones, err := resolveDDNSZones(t.Context(), &ddns.Client{APIBase: srv.URL, API: srv.Client()}, cfg, []ddns.Config{explicit, other, other})
	if err != nil || calls.Load() != 2 || zones["a"] != strings.Repeat("a", 32) || zones["b"] != strings.Repeat("b", 32) {
		t.Fatal("unexpected zone discovery", err)
	}
}
