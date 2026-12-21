package agent

import (
	"context"
	"strings"
	"time"

	"github.com/nekopass/nekopass/internal/ddns"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/protobuf/proto"
)

type ddnsTask struct {
	config *pb.DDNSConfig
	cancel context.CancelFunc
	wake   chan struct{}
	status *pb.DDNSStatus
}

// Reconcile under Engine.mu. Editing one record must not restart the others.
func (e *Engine) configureTasks(configs []*pb.DDNSConfig) {
	if e.ddnsTasks == nil {
		e.ddnsTasks = make(map[int64]*ddnsTask)
	}
	wanted := map[int64]bool{}
	for _, cfg := range configs {
		if !cfg.GetEnabled() || cfg.TaskId <= 0 {
			continue
		}
		id := cfg.TaskId
		wanted[id] = true
		if old := e.ddnsTasks[id]; old != nil {
			if proto.Equal(old.config, cfg) {
				continue
			}
			old.cancel()
		}
		ctx, cancel := context.WithCancel(context.Background())
		t := &ddnsTask{config: proto.Clone(cfg).(*pb.DDNSConfig), cancel: cancel, wake: make(chan struct{}, 1)}
		e.ddnsTasks[id] = t
		e.wg.Add(1)
		go func() { defer e.wg.Done(); e.runDDNS(ctx, t.config, t.wake) }()
	}
	for id, t := range e.ddnsTasks {
		if !wanted[id] {
			t.cancel()
			delete(e.ddnsTasks, id)
		}
	}
}

// Called under Engine.mu; only the background loop performs network I/O.
func (e *Engine) configureDDNS(config *pb.DDNSConfig) {
	if proto.Equal(e.ddnsConfig, config) {
		return
	}
	if e.ddnsCancel != nil {
		e.ddnsCancel()
		e.ddnsCancel = nil
	}
	if config == nil {
		e.ddnsConfig = nil
		e.ddnsStatus.Store(nil)
		return
	}
	e.ddnsConfig = proto.Clone(config).(*pb.DDNSConfig)
	state := "disabled"
	if config.Enabled {
		state = "pending"
	}
	e.ddnsStatus.Store(&pb.DDNSStatus{TaskId: config.TaskId, Generation: config.Generation, State: state})
	if !config.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ddnsCancel = cancel
	e.wg.Add(1)
	go func() { defer e.wg.Done(); e.runDDNS(ctx, proto.Clone(config).(*pb.DDNSConfig), e.ddnsWake) }()
}

func ddnsConfiguration(c *pb.DDNSConfig) ddns.Config {
	return ddns.Config{Device: c.Device, Selection: c.Selection, Match: c.Match, Ordinal: int(c.Ordinal), IgnoreTemporary: c.IgnoreTemporary, Enabled: c.Enabled, Provider: c.Provider, RecordName: c.RecordName, ZoneID: c.ZoneId, Token: c.Token, IPv4: c.Ipv4, IPv6: c.Ipv6, IntervalSeconds: int(c.IntervalSeconds), TTL: int(c.Ttl), IPv4URL: c.Ipv4Url, IPv6URL: c.Ipv6Url, IPSource: c.IpSource, IgnorePrivateIPs: c.IgnorePrivateIps}
}

func (e *Engine) publishDDNS(ctx context.Context, status *pb.DDNSStatus) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || ctx.Err() != nil {
		return
	}
	if status.TaskId > 0 {
		if t := e.ddnsTasks[status.TaskId]; t != nil && t.config.Generation == status.Generation {
			t.status = proto.Clone(status).(*pb.DDNSStatus)
		}
		return
	}
	if e.ddnsConfig != nil && e.ddnsConfig.Generation == status.Generation {
		e.ddnsStatus.Store(proto.Clone(status).(*pb.DDNSStatus))
	}
}

func (e *Engine) runDDNS(ctx context.Context, config *pb.DDNSConfig, wake <-chan struct{}) {
	cfg := ddnsConfiguration(config)
	if err := cfg.NormalizeDiscovery(); err != nil {
		e.publishDDNS(ctx, &pb.DDNSStatus{TaskId: config.TaskId, Generation: config.Generation, State: "error", Error: "DDNS 配置无效"})
		return
	}
	client := e.ddnsClient()
	defer client.Close()
	status := &pb.DDNSStatus{TaskId: config.TaskId, Generation: config.Generation}
	for ctx.Err() == nil {
		// Allow three bounded address attempts per family.
		cycle, finishCycle := context.WithTimeout(ctx, 180*time.Second)
		now := time.Now()
		status.CheckedUnix = now.Unix()
		status.Error = ""
		status.ObservedIpv4, status.ObservedIpv6 = "", ""
		errors := []string{}
		successes := 0
		for _, family := range []struct {
			enabled, v6 bool
		}{{cfg.IPv4, false}, {cfg.IPv6, true}} {
			if !family.enabled {
				continue
			}
			label := "IPv4"
			if family.v6 {
				label = "IPv6"
			}
			ip, err := client.LookupAddress(cycle, cfg, family.v6)
			if err != nil {
				errors = append(errors, label+"："+err.Error())
				continue
			}
			if family.v6 {
				status.ObservedIpv6 = ip
			} else {
				status.ObservedIpv4 = ip
			}
			successes++
		}
		status.State = "ok"
		if len(errors) > 0 {
			status.State = "error"
			if successes > 0 {
				status.State = "partial"
			}
			status.Error = strings.Join(errors, "；")
		}
		status.CheckedUnix = time.Now().Unix()
		finishCycle()
		e.publishDDNS(ctx, status)
		timer := time.NewTimer(time.Duration(cfg.IntervalSeconds) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-wake:
			timer.Stop()
		}
	}
}

func (e *Engine) previewDDNS(ctx context.Context, task *pb.DDNSPreview, out chan<- *pb.DDNSPreviewResult) {
	if !e.ddnsPreviewRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer e.ddnsPreviewRunning.Store(false)
		start := time.Now()
		r := &pb.DDNSPreviewResult{Id: task.Id}
		if task.Config == nil {
			list, err := ddns.Interfaces(false)
			if err != nil {
				r.Error = err.Error()
			}
			for _, a := range list {
				if len(r.Addresses) >= 1024 {
					r.Addresses = nil
					r.Error = "节点地址超过 1024 个，无法显示完整序号列表"
					break
				}
				r.Addresses = append(r.Addresses, &pb.DDNSAddress{Device: a.Device, Ip: a.IP.String(), Temporary: a.Temporary})
			}
		} else {
			cfg := ddnsConfiguration(task.Config)
			if err := cfg.NormalizeDiscovery(); err != nil {
				r.Error = err.Error()
			} else {
				c := e.ddnsClient()
				defer c.Close()
				local, ip, err := c.Discover(ctx, cfg, cfg.IPv6)
				if err != nil {
					r.Error = err.Error()
				} else {
					r.Device = local.Device
					r.Ip = ip
					if local.IP.IsValid() {
						r.LocalIp = local.IP.String()
						if r.Device == "" {
							list, _ := ddns.Interfaces(false)
							for _, a := range list {
								if a.IP == local.IP {
									r.Device = a.Device
									break
								}
							}
						}
					}
				}
			}
		}
		r.ElapsedMs = time.Since(start).Milliseconds()
		select {
		case out <- r:
		case <-ctx.Done():
		}
	}()
}
