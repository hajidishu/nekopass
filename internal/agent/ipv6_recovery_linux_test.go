//go:build linux

package agent

import (
	"os"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

// Only run inside an isolated namespace with the documentation addresses
// specified below. No cloud or external network access is required.
func TestIPv6RecoveryBoundProbe(t *testing.T) {
	if os.Getenv("NEKOPASS_TEST_ISOLATED_V6") != "1" {
		t.Skip("requires isolated test interface")
	}
	cfg := &pb.IPRecoveryConfig{Enabled: true, Generation: 7, TargetIp: "2001:db8::9", SourceIp: "2001:db8::2"}
	status := observeV6(t.Context(), cfg)
	if !status.Reachable || status.OldIp != cfg.SourceIp || status.Generation != 7 {
		t.Fatal(status)
	}
	cfg.SourceIp = "2001:db8::3"
	if r := observeV6(t.Context(), cfg); r.State != "error" || r.Reachable {
		t.Fatal("nonexistent address accepted", r)
	}
	cfg.SourceIp = ""
	if r := observeV6(t.Context(), cfg); r.State != "error" || r.Reachable {
		t.Fatal("ambiguous addresses accepted", r)
	}
}

func TestIPv6SlotsBoundIndependently(t *testing.T) {
	if os.Getenv("NEKOPASS_TEST_ISOLATED_V6") != "1" {
		t.Skip("requires isolated test interface")
	}
	e := NewEngine(0)
	defer e.Close()
	cfg := &pb.ControlMessage{Node: defaultNodeConfig()}
	for i, src := range []string{"2001:db8::1", "2001:db8::2"} {
		cfg.Node.Ipv6Slots = append(cfg.Node.Ipv6Slots, &pb.IPRecoveryConfig{Enabled: true, Generation: 1, Ordinal: int32(i + 1), TargetIp: "2001:db8::9", SourceIp: src})
	}
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; {
		r, _ := e.Report()
		if len(r.Ipv6Reports) == 2 {
			for _, sample := range r.Ipv6Reports {
				if !sample.Reachable || sample.OldIp != cfg.Node.Ipv6Slots[sample.Ordinal-1].SourceIp {
					t.Fatal(sample)
				}
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("missing probes")
		}
		time.Sleep(time.Millisecond * 20)
	}
	sibling := e.v6Probes[2]
	cfg.Node.Ipv6Slots[0].SourceIp = "2001:db8::3"
	if err := e.Apply(cfg); err != nil || e.v6Probes[2] != sibling {
		t.Fatal("unrelated probe restarted", err)
	}
}
