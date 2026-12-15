package agent

import (
	"context"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"testing"
	"time"
)

func TestAgentRecoveryDisableCancelsBlockedPing(t *testing.T) {
	engine := NewEngine(0)
	defer engine.Close()
	entered := make(chan struct{})
	stopped := make(chan struct{})
	engine.ipRecoveryProbe = func(ctx context.Context, _ string) (bool, error) {
		close(entered)
		<-ctx.Done()
		close(stopped)
		return false, ctx.Err()
	}
	message := &pb.ControlMessage{Revision: 1, Node: defaultNodeConfig()}
	message.Node.IpRecovery = &pb.IPRecoveryConfig{Enabled: true, Generation: 1, TargetIp: "1.1.1.1", FailureThreshold: 3, CooldownSeconds: 300, InstanceType: "ec2", AuthToken: "fixture-token", AccountId: "fixture-account", RegionName: "ap-southeast-1", InstanceId: "i-fixture"}
	if err := engine.Apply(message); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("ping not started")
	}
	message.Revision = 2
	message.Node.IpRecovery.Enabled = false
	message.Node.IpRecovery.Generation = 2
	if err := engine.Apply(message); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("disable failed to stop ping")
	}
	report, err := engine.Report()
	if err != nil || report.IpRecoveryStatus == nil || report.IpRecoveryStatus.State != "disabled" || report.ProtocolVersion != pb.CurrentVersion {
		t.Fatal("disabled state not reported", err)
	}
}
