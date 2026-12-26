package iprecovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const old6 = "2001:db8::1"
const next6 = "2001:db8::2"

type fake6 struct {
	ins           Instance
	ips           []string
	puts, deletes int
	del           string
}

func (f *fake6) Resolve(context.Context, Config) (Instance, error)   { return f.ins, nil }
func (f *fake6) Addresses(context.Context, Config) ([]string, error) { return f.ips, nil }
func (f *fake6) Assign(context.Context, Config) error                { f.puts++; return nil }
func (f *fake6) Unassign(_ context.Context, _ Config, ip string) error {
	f.deletes++
	f.del = ip
	return nil
}
func config6() Config {
	c := DefaultConfig()
	c.IPv6Enabled = true
	c.IPv6Threshold = 2
	c.IPv6Target = "2001:db8::9"
	c.ShareGroupToken = "test"
	c.RegionName = "region"
	c.InstanceID = "i-test"
	return c
}
func TestIPv6RecoveryLifecycle(t *testing.T) {
	cfg := config6()
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	cloud := &fake6{ins: Instance{Type: "ec2", ID: "i-test"}, ips: []string{old6}}
	var state IPv6State
	var dns bool
	r := IPv6Runner{Config: cfg, API: cloud, Save: func(s IPv6State) error {
		b, _ := json.Marshal(s)
		state = IPv6State{}
		return json.Unmarshal(b, &state)
	}, DNSReady: func(_ context.Context, ip string) (bool, error) { return dns && ip == next6, nil }}
	n := int64(100)
	step := func(ip string, ok bool) {
		n += 5
		if err := r.Step(t.Context(), state, Sample6{Checked: n, Source: ip, Reachable: ok}, time.Unix(n, 0)); err != nil {
			t.Fatal(err)
		}
	}
	step(old6, false)
	step(old6, true)
	step(old6, false)
	if cloud.puts != 0 {
		t.Fatal("reset ignored")
	}
	step(old6, false)
	step(old6, false)
	if cloud.puts != 1 || state.Phase != "assign" {
		t.Fatal(state)
	}
	cloud.ips = []string{old6, next6}
	step(old6, false)
	step(next6, false)
	if state.DNSAddress() != old6 || state.Source(cfg) != next6 || cloud.deletes != 0 {
		t.Fatal(state)
	}
	step(next6, true)
	step(next6, true)
	if state.DNSAddress() != next6 || cloud.deletes != 0 {
		t.Fatal("removed before DNS")
	}
	dns = true
	step(next6, true)
	step(next6, true)
	if cloud.deletes != 1 || cloud.del != old6 {
		t.Fatal("wrong removal", cloud)
	}
	cloud.ips = []string{next6}
	step(next6, true)
	step(next6, false)
	step(next6, false)
	if state.Current != next6 || state.State != "cooldown" || cloud.puts != 1 {
		t.Fatal(state)
	}
}
func TestIPv6RecoveryGuards(t *testing.T) {
	cfg := config6()
	cfg.IPv6Threshold = 1
	cloud := &fake6{ins: Instance{Type: "ec2", ID: "i-test"}, ips: []string{old6, next6}}
	var s IPv6State
	r := IPv6Runner{Config: cfg, API: cloud, Save: func(v IPv6State) error { s = v; return nil }}
	step := func(v IPv6State, obs Sample6) {
		if err := r.Step(t.Context(), v, obs, time.Unix(obs.Checked, 0)); err != nil {
			t.Fatal(err)
		}
	}
	step(s, Sample6{Source: old6, Checked: 100})
	if cloud.puts != 0 || s.State != "error" {
		t.Fatal("ambiguous instance", s)
	}
	cloud.ips = []string{old6}
	step(IPv6State{}, Sample6{Source: old6, Checked: 110, Error: "local ICMP error"})
	if cloud.puts != 0 {
		t.Fatal("local errors triggered mutation")
	}
	step(IPv6State{}, Sample6{Source: old6, Checked: 120})
	cloud.ins.ID = "i-replaced"
	step(s, Sample6{Source: old6, Checked: 125})
	if s.Phase != "" || s.State != "cooldown" || cloud.deletes != 0 {
		t.Fatal(s)
	}
	r.Save = func(IPv6State) error { return errors.New("storage failed") }
	if r.Step(t.Context(), IPv6State{}, Sample6{Source: old6, Checked: 140}, time.Unix(140, 0)) == nil || cloud.puts != 1 {
		t.Fatal("mutation before persistence")
	}
	cfg.InstanceType = "lightsail"
	if cfg.Normalize() == nil {
		t.Fatal("IPv6 allowed for Lightsail")
	}
}
func TestIPv6RecoveryCloudRequests(t *testing.T) {
	var methods string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Share-Group-Token") != "test" || r.Header.Get("X-Region-Name") != "region" {
			t.Error("missing headers")
		}
		methods += r.Method
		if r.Method == "GET" {
			if r.URL.Path != "/ec2-instances/i-test" {
				t.Error(r.URL)
			}
			fmt.Fprint(w, `{"ipv6Addresses":["2001:db8::1"]}`)
			return
		}
		if r.URL.Path != "/ec2-instances/i-test/ipv6/addresses" {
			t.Error(r.URL)
		}
		if r.Method == "DELETE" && r.URL.Query().Get("address") != old6 {
			t.Error("missing address")
		}
	}))
	defer srv.Close()
	c := &Client{baseURL: srv.URL, http: srv.Client()}
	cfg := config6()
	if ips, e := c.Addresses(t.Context(), cfg); e != nil || len(ips) != 1 || ips[0] != old6 {
		t.Fatal(e)
	}
	if c.Assign(t.Context(), cfg) != nil || c.Unassign(t.Context(), cfg, old6) != nil || methods != "GETPUTDELETE" {
		t.Fatal(methods)
	}
}
