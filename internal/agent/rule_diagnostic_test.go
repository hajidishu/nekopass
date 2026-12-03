package agent

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekopass/nekopass/internal/networkpolicy"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestRuleDiagnosticBlocksProtectedTargets(t *testing.T) {
	e := &Engine{}
	policy, err := networkpolicy.Compile([]string{"8.8.8.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	e.targetPolicy.Store(policy)
	blocked := map[netip.Addr]bool{netip.MustParseAddr("1.1.1.1"): true}
	for _, text := range []string{"127.0.0.1", "10.0.0.2", "::ffff:172.16.0.6", "169.254.169.254", "100.100.100.200", "::1", "fd00::10", "fe80::1%eth0", "ff02::3", "1.1.1.1", "8.8.8.8"} {
		if !e.diagnosticAddressDenied(netip.MustParseAddr(text), blocked) {
			t.Errorf("diagnostics permitted %s", text)
		}
	}
	if e.diagnosticAddressDenied(netip.MustParseAddr("1.0.0.1"), blocked) {
		t.Fatal("unrestricted public address rejected")
	}
	resolved, err := diagnosticProtectedAddresses(context.Background(), "example.test", []string{"::ffff:1.1.1.1"})
	if err != nil || !resolved[netip.MustParseAddr("1.1.1.1")] {
		t.Fatal("protected host address was not normalized", err)
	}
}

func TestRuleDiagnosticRejectsPrivateDNSAnswer(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	e, err := NewEngine(state, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rule := &pb.Rule{Id: 2, UserId: 1, Protocol: "tcp", Enabled: true, ListenHost: "127.0.0.1", Targets: []string{"localhost:443"}}
	config := &pb.ControlMessage{Revision: 10, Node: &pb.NodeConfig{Enabled: true, SecurityConfigured: true, NodeId: 5, MaxConnections: 16},
		Users: []*pb.UserPolicy{{Id: 1, Enabled: true, Issued: 1000}}, Rules: []*pb.Rule{rule}}
	if err = e.Apply(config); err != nil {
		t.Fatal(err)
	}
	task := &pb.RuleDiagnosticTask{RuleId: 2, UserId: 1, Revision: 10, IngressNodeId: 5, Target: rule.Targets[0]}
	result := e.ruleDiagnostic(ctx, task, "http://127.0.0.1:9443")
	if result.GetIngress().GetStatus() != pb.DiagnosticStatus_DIAGNOSTIC_OK || result.GetTarget().GetStatus() != pb.DiagnosticStatus_DIAGNOSTIC_POLICY {
		t.Fatalf("unexpected diagnostic result: %v", result)
	}
	if len(result.GetTarget().GetPingReplies()) != 0 {
		t.Fatal("diagnostic sent Ping to a private target")
	}
	task.Revision--
	result = e.ruleDiagnostic(ctx, task, "http://127.0.0.1:9443")
	if result.GetIngress().GetStatus() != pb.DiagnosticStatus_DIAGNOSTIC_CHANGED {
		t.Fatal("diagnostic accepted an obsolete rule revision")
	}
}
