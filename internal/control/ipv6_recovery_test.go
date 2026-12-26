package control

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/nekopass/nekopass/internal/ddns"
	"github.com/nekopass/nekopass/internal/iprecovery"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testV6Cloud struct {
	ips           []string
	puts, deletes int
	removed       string
}

func (c *testV6Cloud) Resolve(_ context.Context, cfg iprecovery.Config) (iprecovery.Instance, error) {
	return iprecovery.Instance{ID: cfg.InstanceID, Type: "ec2"}, nil
}
func (c *testV6Cloud) Addresses(context.Context, iprecovery.Config) ([]string, error) {
	return c.ips, nil
}
func (c *testV6Cloud) Assign(context.Context, iprecovery.Config) error { c.puts++; return nil }
func (c *testV6Cloud) Unassign(_ context.Context, _ iprecovery.Config, ip string) error {
	c.deletes++
	c.removed = ip
	return nil
}
func TestIPv6RecoveryAndFollowDNS(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	var id int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,protocol_version) VALUES($1,$2,$3) RETURNING id", Secret(), Secret(), pb.CurrentVersion).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(context.Background(), "DELETE FROM nodes WHERE id=$1", id) })
	path := fmt.Sprintf("admin/nodes/%d/", id)
	cfg := iprecovery.DefaultConfig()
	cfg.IPv6Enabled = true
	cfg.IPv6Ordinals = []int{1, 2}
	cfg.IPv6Target = "2001:db8::10"
	cfg.ShareGroupToken = "test"
	cfg.RegionName = "us-east-1"
	cfg.InstanceID = "i-test"
	cfg.IPv6Threshold = 1
	securityStatus(t, f.request(f.admin, path+"ip-recovery", "PUT", cfg), 200)
	dns := ddns.DefaultConfig()
	dns.IPSource = "recovery"
	dns.IPv4 = false
	dns.IPv6 = true
	dns.RecordName = "recover.example.test"
	dns.Token = "fixture"
	dns.ZoneID = "12345678901234567890123456789012"
	dns.Enabled = true
	securityStatus(t, f.request(f.admin, path+"ddns", "POST", dns), 200)
	stream := StreamServer{Server: f.s}
	report := &pb.AgentMessage{ProtocolVersion: pb.CurrentVersion}
	out, err := stream.exchange(ctx, f.p, id, report)
	if err != nil {
		t.Fatal(err)
	}
	const old = "2001:db8::1"
	const next = "2001:db8::3"
	const second = "2001:db8::2"
	provider := &testV6Cloud{ips: []string{old, second}}
	if ids, err := f.s.dueV6(ctx); err != nil || len(ids) == 0 {
		t.Fatal("no scheduled slots", ids, err)
	}
	if err = f.s.processV6(ctx, id, provider); err != nil {
		t.Fatal(err)
	}
	out, err = stream.exchange(ctx, f.p, id, report)
	if err != nil || len(out.Node.Ipv6Slots) != 2 || out.Node.Ipv6Slots[0].SourceIp != old || out.Node.Ipv6Slots[1].SourceIp != second || out.Node.Ipv6Slots[0].ShareGroupToken != "" || out.Node.IpRecovery.Enabled || len(out.Node.DdnsTasks) != 0 {
		t.Fatal("wrong probe configuration", err)
	}
	n := time.Now().Unix() - 10
	step := func(src string, ok bool) iprecovery.IPv6State {
		n++
		state := "unreachable"
		if ok {
			state = "healthy"
		}
		report.Ipv6Reports = []*pb.IPRecoveryStatus{
			{Ordinal: 1, Generation: out.Node.Ipv6Slots[0].Generation, State: state, OldIp: src, CheckedUnix: n, Reachable: ok},
			{Ordinal: 2, Generation: out.Node.Ipv6Slots[1].Generation, State: "healthy", OldIp: second, CheckedUnix: n, Reachable: true},
		}
		if _, err := stream.exchange(ctx, f.p, id, report); err != nil {
			t.Fatal(err)
		}
		if err := f.s.processV6(ctx, id, provider); err != nil {
			t.Fatal(err)
		}
		var book iprecovery.SlotBook
		if err := f.p.QueryRow(ctx, "SELECT v6_status FROM node_ip_recovery WHERE node_id=$1", id).Scan(&book); err != nil {
			t.Fatal(err)
		}
		if sibling := book.Slots[2]; sibling.Current != second || sibling.Failures != 0 || sibling.State != "healthy" || sibling.CheckedUnix != n {
			t.Fatal("second slot affected", sibling)
		}
		return book.Slots[1]
	}
	if v := step(old, false); provider.puts != 1 || v.Phase != "assign" {
		t.Fatal(v)
	}
	provider.ips = []string{old, second, next}
	if v := step(old, false); v.Phase != "verify" {
		t.Fatal(v)
	}
	if v := step(next, true); v.Phase != "dns" {
		t.Fatal(v)
	}
	step(next, true)
	if provider.deletes != 0 {
		t.Fatal("removed before DNS")
	}
	if err := f.s.syncRecoveryDNS(ctx); err != nil {
		t.Fatal(err)
	}
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var rec struct{ Type, Content string }
			if json.NewDecoder(r.Body).Decode(&rec) != nil || rec.Type != "AAAA" || rec.Content != next {
				t.Error("incorrect AAAA")
			}
		}
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	}))
	defer cf.Close()
	if err = f.s.reconcileDDNS(ctx, &ddns.Client{APIBase: cf.URL, API: cf.Client()}); err != nil {
		t.Fatal(err)
	}
	if v := step(next, true); provider.deletes != 1 || v.Phase != "remove" {
		t.Fatal(v)
	}
	provider.ips = []string{second, next}
	if v := step(next, true); v.Current != next || v.State != "cooldown" {
		t.Fatal(v)
	}
	if ip, e := f.s.recoveryAddress(ctx, id, true, 1); e != nil || ip != next {
		t.Fatal(ip, e)
	}

	if ip, e := f.s.recoveryAddress(ctx, id, true, 2); e != nil || ip != second || provider.removed != old || provider.puts != 1 {
		t.Fatal("wrong slot changed", ip, e)
	}
	if _, err = f.p.Exec(ctx, `UPDATE node_ip_recovery SET v6_status=jsonb_set(v6_status,'{refresh_at}','0') WHERE node_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err = f.s.processV6(ctx, id, provider); err != nil {
		t.Fatal(err)
	}
	out, err = stream.exchange(ctx, f.p, id, report)
	if err != nil || len(out.Node.Ipv6Slots) != 2 || out.Node.Ipv6Slots[0].SourceIp != next || out.Node.Ipv6Slots[1].SourceIp != second {
		t.Fatal("slot order changed after refresh", err)
	}
	if _, err = f.p.Exec(ctx, `UPDATE node_ip_recovery SET v6_status=jsonb_set(v6_status,'{slots,1,phase}','"uncertain"') WHERE node_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	securityStatus(t, f.request(f.admin, path+"ip-recovery/reset?family=6&ordinal=1", "POST", map[string]any{}), 200)
	dns.RecordName = "other.example.test"
	dns.Ordinal = 2
	securityStatus(t, f.request(f.admin, path+"ddns", "POST", dns), 200)
	dns.RecordName = "missing.example.test"
	dns.Ordinal = 3
	securityStatus(t, f.request(f.admin, path+"ddns", "POST", dns), 409)
}
