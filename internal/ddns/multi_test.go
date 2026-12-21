package ddns

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestDDNSMultiSelection(t *testing.T) {
	list := []Address{
		{"eth1", netip.MustParseAddr("10.0.0.11"), false},
		{"eth0", netip.MustParseAddr("10.0.0.12"), false},
		{"eth0", netip.MustParseAddr("10.0.0.2"), false},
		{"eth0", netip.MustParseAddr("2001:db8::1"), true},
		{"eth0", netip.MustParseAddr("2001:db8::2"), false},
	}
	for _, tc := range []struct {
		device, mode, match string
		n                   int
		v6, ignore          bool
		want                string
	}{
		{"eth0", "index", "", 2, false, false, "10.0.0.12"},
		{"eth1", "index", "", 2, false, false, ""},
		{"eth0", "ip", "10.0.0.11", 0, false, false, ""},
		{"eth1", "ip", "10.0.0.11", 0, false, false, "10.0.0.11"},
		{"", "cidr", "10.0.0.0/24", 2, false, false, "10.0.0.11"},
		{"", "regex", "[.]1[12]$", 2, false, false, "10.0.0.12"},
		{"eth0", "index", "", 1, true, true, "2001:db8::2"},
		{"eth0", "index", "", 1, true, false, "2001:db8::1"},
	} {
		cfg := Config{Device: tc.device, Selection: tc.mode, Match: tc.match, Ordinal: tc.n, IPv4: !tc.v6, IPv6: tc.v6, IgnoreTemporary: tc.ignore}
		if err := cfg.NormalizeDiscovery(); err != nil {
			t.Fatal(err)
		}
		got, err := selectSource(list, cfg, tc.v6)
		if (err != nil) != (tc.want == "") || err == nil && got.IP.String() != tc.want {
			t.Fatalf("%+v: %v %v", tc, got, err)
		}
	}
}

func TestDDNSBoundSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if host != "127.0.0.1" {
			t.Errorf("unexpected source %s", host)
		}
		fmt.Fprint(w, "203.0.113.5")
	}))
	defer srv.Close()
	c := newBoundClient(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	defer c.Close()
	if ip, err := c.Address(t.Context(), srv.URL, false); err != nil || ip != "203.0.113.5" {
		t.Fatal(ip, err)
	}
	cfg := Config{IPSource: "api", Selection: "ip", Match: "127.0.0.1", IPv4: true, IPv4URL: srv.URL}
	if _, _, err := c.Discover(t.Context(), cfg, false); err == nil {
		t.Fatal("public API accepted loopback source")
	}
}

func TestDDNSRecordBinding(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			if !strings.HasSuffix(r.URL.Path, "/dns_records") {
				fmt.Fprintf(w, `{"success":true,"result":{"id":"%s","name":"a.example.com","type":"A"}}`, b)
				return
			}
			fmt.Fprintf(w, `{"success":true,"result":[{"id":"%s","name":"a.example.com","type":"A"},{"id":"%s","name":"a.example.com","type":"A"}]}`, a, b)
			return
		}
		if r.Method != "PATCH" || !strings.HasSuffix(r.URL.Path, "/"+b) {
			t.Error("wrong record", r.Method, r.URL)
		}
		fmt.Fprint(w, `{"success":true,"result":{}}`)
	}))
	defer srv.Close()
	c := &Client{APIBase: srv.URL, API: srv.Client()}
	for _, id := range []string{"", b, strings.Repeat("c", 32)} {
		ok, err := c.Sync(t.Context(), Config{RecordName: "a.example.com", RecordID: id}, a, "A", "203.0.113.1")
		if ok != (id == b) || (err == nil) != ok {
			t.Fatal(id, ok, err)
		}
	}
}

func TestDDNSIndexIncludesFilteredAddresses(t *testing.T) {
	list := []Address{
		{"eth0", netip.MustParseAddr("203.0.113.11"), false},
		{"eth0", netip.MustParseAddr("203.0.113.2"), false},
		{"eth0", netip.MustParseAddr("10.0.0.1"), false},
		{"eth1", netip.MustParseAddr("10.0.0.2"), false},
		{"eth0", netip.MustParseAddr("::1"), false},
		{"eth0", netip.MustParseAddr("2001:db8::2"), false},
	}
	for _, family := range []bool{false, true} {
		for _, mode := range []string{"index", "cidr", "regex"} {
			cfg := Config{Device: "eth0", Selection: mode, Ordinal: 1, IPSource: IPSourceInterface, IgnorePrivateIPs: true}
			if mode == "cidr" {
				cfg.Match = "0.0.0.0/0"
				if family {
					cfg.Match = "::/0"
				}
			}
			if mode == "regex" {
				cfg.Match = ".*"
			}
			if _, err := selectSource(list, cfg, family); err == nil || !strings.Contains(err.Error(), "地址不可用") {
				t.Fatal("filtered address must retain its ordinal", err)
			}
			cfg.IgnorePrivateIPs = false
			if a, err := selectSource(list, cfg, family); err != nil || !isLocalAddress(a.IP) {
				t.Fatal("unfiltered first address", a, err)
			}
			cfg.Ordinal = 2
			for _, ignore := range []bool{false, true} {
				cfg.IgnorePrivateIPs = ignore
				want := "203.0.113.2"
				if family {
					want = "2001:db8::2"
				}
				if a, err := selectSource(list, cfg, family); err != nil || a.IP.String() != want {
					t.Fatal("second address moved", a, err)
				}
			}
		}
	}
}

func TestDDNSPrivateAPISource(t *testing.T) {
	list := []Address{{"lo", netip.MustParseAddr("127.0.0.1"), false}, {"eth0", netip.MustParseAddr("192.168.1.2"), false}}
	for mode, match := range map[string]string{"": "", "ip": "192.168.1.2", "cidr": "192.168.1.0/24", "regex": ".*", "index": ""} {
		cfg := DefaultConfig()
		cfg.Selection = mode
		cfg.Match = match
		cfg.Ordinal = 1
		cfg.Device = "*"
		if err := cfg.Normalize(); err != nil {
			t.Fatal(err)
		}
		a, err := selectSource(list, cfg, false)
		if err != nil || a.IP != list[1].IP || cfg.AllowsAddress(a.IP, false) {
			t.Fatal(mode, a, err)
		}
	}
}
