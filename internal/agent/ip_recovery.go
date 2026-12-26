package agent

import (
	"context"
	"github.com/nekopass/nekopass/internal/ddns"
	"github.com/nekopass/nekopass/internal/icmpcheck"
	"net/netip"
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

type v6Probe struct {
	cfg    *pb.IPRecoveryConfig
	cancel context.CancelFunc
	status *pb.IPRecoveryStatus
}

// Changing a source replaces only that slot's probe.
func (e *Engine) configureV6(configs []*pb.IPRecoveryConfig) {
	next := make(map[int32]*v6Probe, len(configs))
	for _, cfg := range configs {
		if !cfg.GetEnabled() || cfg.Ordinal <= 0 || !iprecovery.PublicIPv6(cfg.SourceIp) || next[cfg.Ordinal] != nil {
			continue
		}
		if old := e.v6Probes[cfg.Ordinal]; old != nil && proto.Equal(old.cfg, cfg) {
			next[cfg.Ordinal] = old
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		probe := &v6Probe{cfg: proto.Clone(cfg).(*pb.IPRecoveryConfig), cancel: cancel}
		next[cfg.Ordinal] = probe
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			tick := time.NewTicker(iprecovery.IntervalSeconds * time.Second)
			defer tick.Stop()
			for ctx.Err() == nil {
				status := observeV6(ctx, probe.cfg)
				e.mu.Lock()
				if !e.closed && ctx.Err() == nil {
					probe.status = status
				}
				e.mu.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
	}
	for ordinal, old := range e.v6Probes {
		if next[ordinal] != old {
			old.cancel()
		}
	}
	e.v6Probes = next
}

func observeV6(ctx context.Context, cfg *pb.IPRecoveryConfig) *pb.IPRecoveryStatus {
	status := &pb.IPRecoveryStatus{Ordinal: cfg.Ordinal, Generation: cfg.Generation, CheckedUnix: time.Now().Unix(), State: "error", Error: "IPv6 地址未在节点网卡上生效", OldIp: cfg.SourceIp}
	if !iprecovery.PublicIPv6(cfg.TargetIp) {
		return status
	}
	list, err := ddns.Interfaces(false)
	if err != nil {
		return status
	}
	var src netip.Addr
	for _, a := range list {
		if !iprecovery.PublicIPv6(a.IP.String()) || cfg.SourceIp != "" && cfg.SourceIp != a.IP.String() {
			continue
		}
		if src.IsValid() && a.IP != src {
			status.Error = "节点有多个 IPv6，未指定托管地址"
			return status
		}
		src = a.IP
	}
	if !src.IsValid() {
		return status
	}
	status.OldIp = src.String()
	if src.String() == cfg.TargetIp {
		status.Error = "检测地址与本机地址相同"
		return status
	}
	reply, err := icmpcheck.EchoFrom(ctx, netip.MustParseAddr(cfg.TargetIp), src, 24, nil)
	status.CheckedUnix = time.Now().Unix()
	if err != nil {
		status.Error = "IPv6 ICMP 检测不可用"
		return status
	}
	status.Error = ""
	status.Reachable = reply.Received
	status.State = "unreachable"
	if reply.Received {
		status.State = "healthy"
	}
	return status
}
