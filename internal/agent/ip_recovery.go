package agent

import (
	"context"
	"time"

	"github.com/nekopass/nekopass/internal/iprecovery"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/protobuf/proto"
)

func (e *Engine) configureIPRecovery(config *pb.IPRecoveryConfig) {
	if proto.Equal(e.ipRecoveryConfig, config) {
		return
	}
	if e.ipRecoveryCancel != nil {
		e.ipRecoveryCancel()
		e.ipRecoveryCancel = nil
	}
	if config == nil {
		e.ipRecoveryConfig = nil
		e.ipRecoveryStatus.Store(nil)
		return
	}
	e.ipRecoveryConfig = proto.Clone(config).(*pb.IPRecoveryConfig)
	e.ipRecoveryStatus.Store(&pb.IPRecoveryStatus{Generation: config.Generation, State: "disabled"})
	if !config.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ipRecoveryCancel = cancel
	e.wg.Add(1)
	go e.observeRecovery(ctx, e.ipRecoveryConfig)
}

func (e *Engine) observeRecovery(ctx context.Context, config *pb.IPRecoveryConfig) {
	defer e.wg.Done()
	tick := time.NewTicker(iprecovery.IntervalSeconds * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		reachable, err := e.ipRecoveryProbe(ctx, config.TargetIp)
		report := &pb.IPRecoveryStatus{Generation: config.Generation, CheckedUnix: time.Now().Unix(), Reachable: reachable, State: "healthy"}
		switch {
		case err != nil:
			report.State = "error"
		case !reachable:
			report.State = "unreachable"
		}
		e.mu.Lock()
		if !e.closed && ctx.Err() == nil {
			e.ipRecoveryStatus.Store(report)
		}
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (e *Engine) refreshNetworkAddresses() {
	wakes := []chan struct{}{e.ddnsWake, e.publicIPWake}
	for _, task := range e.ddnsTasks {
		wakes = append(wakes, task.wake)
	}
	for _, wake := range wakes {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}
