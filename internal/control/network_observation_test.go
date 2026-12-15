package control

import (
	"context"
	"encoding/json"
	"fmt"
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
