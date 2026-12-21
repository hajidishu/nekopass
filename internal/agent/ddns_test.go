package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nekopass/nekopass/internal/ddns"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/protobuf/proto"
)

func waitDDNS(t *testing.T, e *Engine, generation int64, state string) *pb.DDNSStatus {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		r := e.ddnsStatus.Load()
		if r != nil && r.Generation == generation && r.State == state {
			return r
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("DDNS did not reach generation %d state %s: %v", generation, state, e.ddnsStatus.Load())
	return nil
}

func TestDDNSInterfaceReportsAddressesWithoutProviderCalls(t *testing.T) {
	var writes atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip4" || r.URL.Path == "/ip6" {
			t.Error("interface discovery contacted public IP service")
			http.Error(w, "unexpected", 500)
			return
		}
		if r.Method != http.MethodGet {
			var record struct {
				Content string `json:"content"`
			}
			if json.NewDecoder(r.Body).Decode(&record) != nil || record.Content != "10.0.0.7" && record.Content != "fd00::7" {
				t.Error("local interface address lost during DNS update")
			}
			writes.Add(1)
		}
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	}))
	defer server.Close()
	makeEngine := func() *Engine {
		e := NewEngine(0)
		e.ddnsClient = func() *ddns.Client {
			return &ddns.Client{APIBase: server.URL, API: server.Client(), IPv4: server.Client(), IPv6: server.Client(), InterfaceIPs: func() ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("fd00::7")}, nil
			}}
		}
		return e
	}
	engine := makeEngine()
	defer engine.Close()
	config := &pb.ControlMessage{Node: defaultNodeConfig()}
	config.Node.Enabled = false
	config.Node.Ddns = &pb.DDNSConfig{Enabled: true, Generation: 1, Provider: "cloudflare", RecordName: "node.example.test", Token: "fixture-token", ZoneId: strings.Repeat("a", 32), Ipv4: true, Ipv6: true, IntervalSeconds: 60, Ttl: 300, Ipv4Url: server.URL + "/ip4", Ipv6Url: server.URL + "/ip6", IpSource: ddns.IPSourceInterface, IgnorePrivateIps: false}
	if err := engine.Apply(config); err != nil {
		t.Fatal(err)
	}
	status := waitDDNS(t, engine, 1, "ok")
	if status.ObservedIpv4 != "10.0.0.7" || status.ObservedIpv6 != "fd00::7" || writes.Load() != 0 {
		t.Fatal("interface DDNS did not update both families", status)
	}
}

func TestNodeDDNSObservationLifecycle(t *testing.T) {
	var writes, lookups atomic.Int32
	var fail6 atomic.Bool
	var ip4 atomic.Value
	ip4.Store("203.0.113.7")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip4" || r.URL.Path == "/ip6" {
			lookups.Add(1)
			if r.Header.Get("Authorization") != "" {
				t.Error("token leaked to IP source")
			}
			if r.URL.Path == "/ip6" {
				if fail6.Load() {
					http.Error(w, "unavailable", 503)
				} else {
					fmt.Fprint(w, "2001:db8::7")
				}
			} else {
				fmt.Fprint(w, ip4.Load().(string))
			}
			return
		}
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("API token missing")
		}
		if r.Method == "GET" {
			fmt.Fprint(w, `{"success":true,"result":[]}`)
			return
		}
		var record map[string]any
		if json.NewDecoder(r.Body).Decode(&record) != nil || record["proxied"] != false {
			t.Error("wrong DNS request")
		}
		writes.Add(1)
		fmt.Fprint(w, `{"success":true,"result":{}}`)
	}))
	defer s.Close()
	newEngine := func() *Engine {
		e := NewEngine(0)
		e.ddnsClient = func() *ddns.Client {
			return &ddns.Client{APIBase: s.URL, API: s.Client(), IPv4: s.Client(), IPv6: s.Client()}
		}
		return e
	}
	e := newEngine()
	defer e.Close()
	cfg := &pb.ControlMessage{Node: defaultNodeConfig()}
	cfg.Node.Enabled = false // DNS also runs on a forwarding-disabled node.
	cfg.Node.Ddns = &pb.DDNSConfig{Enabled: true, Generation: 1, Provider: "cloudflare", RecordName: "node.example.com", Token: "fixture-token", ZoneId: strings.Repeat("a", 32), Ipv4: true, Ipv6: true, IntervalSeconds: 60, Ttl: 300, Ipv4Url: s.URL + "/ip4", Ipv6Url: s.URL + "/ip6"}
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	r := waitDDNS(t, e, 1, "ok")
	if r.ObservedIpv4 != "203.0.113.7" || r.ObservedIpv6 != "2001:db8::7" || writes.Load() != 0 {
		t.Fatal("dual stack update failed")
	}
	for range 5 {
		if err := e.Apply(proto.Clone(cfg).(*pb.ControlMessage)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(40 * time.Millisecond)
	if lookups.Load() != 2 {
		t.Fatal("unchanged controller pushes restarted DNS polling")
	}
	fail6.Store(true)
	ip4.Store("203.0.113.8")
	cfg.Node.Ddns.Generation = 2
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	r = waitDDNS(t, e, 2, "partial")
	if r.ObservedIpv4 != "203.0.113.8" || r.ObservedIpv6 != "" || r.Error == "" || strings.Contains(r.Error, "fixture-token") {
		t.Fatal("partial failure report invalid")
	}
	// A stale canceled worker cannot overwrite the next generation.
	e.publishDDNS(context.Background(), &pb.DDNSStatus{Generation: 1, State: "error"})
	if e.ddnsStatus.Load().Generation != 2 {
		t.Fatal("stale generation accepted")
	}
	saved := proto.Clone(cfg).(*pb.ControlMessage)
	e2 := e
	saved.Node.Ddns.Enabled = false
	saved.Node.Ddns.Generation = 3
	if err := e2.Apply(saved); err != nil {
		t.Fatal(err)
	}
	waitDDNS(t, e2, 3, "disabled")
	before := lookups.Load()
	time.Sleep(40 * time.Millisecond)
	if lookups.Load() != before {
		t.Fatal("disabled DDNS continued fetching addresses")
	}
	report, err := e2.Report()
	if err != nil || report.ProtocolVersion != pb.CurrentVersion {
		t.Fatal("DDNS protocol capability missing")
	}
}

func TestClosingNodeCancelsInFlightDDNS(t *testing.T) {
	entered := make(chan struct{})
	canceled := make(chan struct{})
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(canceled) }))
	defer s.Close()
	e := NewEngine(0)
	defer e.Close()
	e.ddnsClient = func() *ddns.Client {
		return &ddns.Client{APIBase: s.URL, API: s.Client(), IPv4: s.Client(), IPv6: s.Client()}
	}
	cfg := &pb.ControlMessage{Node: defaultNodeConfig()}
	cfg.Node.Ddns = &pb.DDNSConfig{Enabled: true, Generation: 1, Provider: "cloudflare", RecordName: "node.example.com", Token: "fixture-token", Ipv4: true, IntervalSeconds: 60, Ttl: 300, Ipv4Url: s.URL, Ipv6Url: s.URL}
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request not started")
	}
	done := make(chan struct{})
	go func() { e.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("node shutdown blocked on DNS")
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("DNS request not canceled")
	}
}

func TestDDNSRetryDoesNotPublishTransientAddressFailure(t *testing.T) {
	var attempts atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	var released atomic.Bool
	defer func() {
		if !released.Swap(true) {
			close(release)
		}
	}()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip4" {
			n := attempts.Add(1)
			if n == 2 {
				close(entered)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			if n < 3 {
				http.Error(w, "temporary", 503)
				return
			}
			fmt.Fprint(w, "203.0.113.7")
			return
		}
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	}))
	defer server.Close()
	engine := NewEngine(0)
	defer engine.Close()
	engine.ddnsClient = func() *ddns.Client {
		return &ddns.Client{APIBase: server.URL, API: server.Client(), IPv4: server.Client()}
	}
	cfg := &pb.ControlMessage{Node: defaultNodeConfig()}
	cfg.Node.Ddns = &pb.DDNSConfig{Enabled: true, Generation: 1, Provider: "cloudflare", RecordName: "node.example.com", Token: "fixture-token", ZoneId: strings.Repeat("a", 32), Ipv4: true, IntervalSeconds: 60, Ttl: 300, Ipv4Url: server.URL + "/ip4"}
	if err := engine.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("second attempt not started")
	}
	if status := engine.ddnsStatus.Load(); status == nil || status.State != "pending" || status.Error != "" {
		t.Fatal("temporary error exposed before retries", status)
	}
	if !released.Swap(true) {
		close(release)
	}
	status := waitDDNS(t, engine, 1, "ok")
	if attempts.Load() != 3 || status.ObservedIpv4 != "203.0.113.7" || status.Error != "" {
		t.Fatal("retry did not recover", status)
	}
}

func TestDDNSIndependentTasks(t *testing.T) {
	testDDNSAgentTasks(t, false)
}

func TestDDNSSharedSource(t *testing.T) {
	testDDNSAgentTasks(t, true)
}

func testDDNSAgentTasks(t *testing.T, shared bool) {
	e := NewEngine(0)
	defer e.Close()
	e.ddnsClient = func() *ddns.Client {
		return &ddns.Client{InterfaceIPs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.2")}, nil
		}}
	}
	config := &pb.ControlMessage{Node: defaultNodeConfig()}
	for i := int64(1); i <= 2; i++ {
		ordinal := i
		if shared {
			ordinal = 1
		}
		config.Node.DdnsTasks = append(config.Node.DdnsTasks, &pb.DDNSConfig{TaskId: i, Generation: 1, Enabled: true, Ipv4: true, IpSource: "interface", Selection: "index", Ordinal: int32(ordinal)})
	}
	if err := e.Apply(config); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(3 * time.Second); ; {
		r, _ := e.Report()
		if len(r.DdnsReports) == 2 {
			for _, s := range r.DdnsReports {
				want := fmt.Sprintf("10.0.0.%d", s.TaskId+1)
				if shared {
					want = "10.0.0.2"
				}
				if s.ObservedIpv4 != want {
					t.Fatal(s)
				}
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("missing reports")
		}
		time.Sleep(time.Millisecond * 10)
	}
	config.Node.DdnsTasks = config.Node.DdnsTasks[1:]
	if err := e.Apply(config); err != nil {
		t.Fatal(err)
	}
	r, _ := e.Report()
	if len(r.DdnsReports) != 1 || r.DdnsReports[0].TaskId != 2 {
		t.Fatal("unrelated task restarted")
	}
}
