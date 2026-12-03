package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nekopass/nekopass/internal/icmpcheck"
	"github.com/nekopass/nekopass/internal/networkpolicy"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

var diagnosticTargetPolicy = func() *networkpolicy.Policy {
	policy, err := networkpolicy.Compile(networkpolicy.Defaults())
	if err != nil {
		panic(err)
	}
	return policy
}()

var errDiagnosticPolicy = errors.New("diagnostic target blocked")
var errDiagnosticChanged = errors.New("diagnostic rule changed")

func diagnosticCheck(status pb.DiagnosticStatus) *pb.DiagnosticCheck {
	return &pb.DiagnosticCheck{Status: status}
}

func (e *Engine) startRuleDiagnostic(ctx context.Context, task *pb.RuleDiagnosticTask, server string, out chan<- *pb.RuleDiagnosticResult) {
	if !e.diagnosticRunning.CompareAndSwap(false, true) {
		check := diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_BUSY)
		result := &pb.RuleDiagnosticResult{Id: task.Id, Ingress: check}
		if task.TargetOnly {
			result.Ingress, result.Target = nil, check
		}
		select {
		case out <- result:
		default:
		}
		return
	}
	go func() {
		checkCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
		defer cancel()
		result := e.ruleDiagnostic(checkCtx, task, server)
		e.diagnosticRunning.Store(false)
		select {
		case out <- result:
		case <-ctx.Done():
		}
	}()
}

func (e *Engine) diagnosticListener(task *pb.RuleDiagnosticTask) *ruleRuntime {
	if l := e.listeners[task.RuleId]; l != nil && l.ctx.Err() == nil {
		return l.runtime
	}
	if l := e.udpListeners[task.RuleId]; l != nil && l.ctx.Err() == nil {
		return l.runtime
	}
	for _, l := range e.tlsInbounds {
		if snap := l.snapshot.Load(); l.ctx.Err() == nil && snap != nil {
			if route := snap.routes[task.RuleId]; route != nil && route.l.ctx.Err() == nil {
				return route.l.runtime
			}
		}
	}
	return nil
}

// Call with e.mu held. Every socket check is tied to the same configuration
// snapshot and revalidates the node's current rule grant before sending traffic.
func (e *Engine) diagnosticRuleCurrent(task *pb.RuleDiagnosticTask) bool {
	node := e.node.Load()
	return task.Revision > 0 && task.Revision == e.diagnosticRevision && !e.closed && node.GetEnabled()
}

func (e *Engine) ruleDiagnostic(ctx context.Context, task *pb.RuleDiagnosticTask, server string) *pb.RuleDiagnosticResult {
	result := &pb.RuleDiagnosticResult{Id: task.Id}
	if task.TargetOnly {
		result.Target = e.diagnoseTarget(ctx, task, server)
		return result
	}
	e.mu.Lock()
	current := e.diagnosticRuleCurrent(task) && e.node.Load().GetNodeId() == task.IngressNodeId
	runtime := e.diagnosticListener(task)
	account := e.users[task.UserId]
	e.mu.Unlock()
	if !current || account == nil || !account.valid() {
		result.Ingress = diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_CHANGED)
		return result
	}
	if runtime == nil {
		result.Ingress = diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_NOT_LISTENING)
		return result
	}
	rule := runtime.group.Load()
	if rule.UserId != task.UserId || len(runtime.targets) == 0 || runtime.targets[0] != task.Target {
		result.Ingress = diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_CHANGED)
		return result
	}
	result.Ingress = diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_OK)
	if rule.EgressNodeId == 0 && rule.EgressGroupId == 0 {
		result.Target = e.diagnoseTarget(ctx, task, server)
		return result
	}
	peer := rule
	if rule.EgressGroupId != 0 {
		peer = e.egress.diagnosticPeer(rule, account)
	}
	if peer == nil || !account.billingAllowed(ruleRate(peer)) {
		result.Tunnel = diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_UNAVAILABLE)
		return result
	}
	e.mu.Lock()
	current = e.diagnosticRuleCurrent(task) && e.diagnosticListener(task) == runtime
	e.mu.Unlock()
	if !current {
		result.Tunnel = diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_CHANGED)
		return result
	}
	status := pb.DiagnosticStatus_DIAGNOSTIC_OK
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := probeEgress(probeCtx, peer, e.h2, &e.udpQueued); err != nil {
		status = diagnosticError(err, pb.DiagnosticStatus_DIAGNOSTIC_UNAVAILABLE)
	} else {
		result.EgressNodeId = peer.EgressNodeId
	}
	result.Tunnel = diagnosticCheck(status)
	return result
}

// Inspect the current group without advancing its load-balancing counters.
func (m *egressManager) diagnosticPeer(rule *pb.Rule, account *Account) *pb.Rule {
	m.mu.Lock()
	defer m.mu.Unlock()
	var standby *pb.Rule
	schedule := m.schedules[scheduleKey(rule)]
	for _, entry := range rule.EgressPeers {
		peer := peerRule(rule, entry)
		if !account.billingAllowed(ruleRate(peer)) {
			continue
		}
		if schedule != nil {
			if state := schedule.health[peerKey(peer)]; state != nil && state.blocked {
				continue
			}
		}
		if !entry.Standby {
			return peer
		}
		if standby == nil {
			standby = peer
		}
	}
	return standby
}

func (e *Engine) diagnosticTargetProtocol(task *pb.RuleDiagnosticTask) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.diagnosticRuleCurrent(task) {
		return ""
	}
	if task.TargetOnly {
		node, policy := e.node.Load(), e.tunnelPolicy.Load()
		if node.NodeId == task.IngressNodeId || !node.TunnelExitEnabled || policy == nil || policy.links[task.IngressNodeId] == "" {
			return ""
		}
		rule := policy.rules[task.RuleId]
		if rule != nil && slices.Contains(rule.Targets, task.Target) && tunnelRuleAllowed(policy, task.RuleId, task.IngressNodeId, task.UserId, rule.QuotaEpoch, task.Target) {
			return rule.Protocol
		}
		return ""
	}
	if runtime := e.diagnosticListener(task); runtime != nil && e.node.Load().GetNodeId() == task.IngressNodeId {
		rule := runtime.group.Load()
		if rule.UserId == task.UserId && rule.EgressNodeId == 0 && rule.EgressGroupId == 0 && slices.Contains(runtime.targets, task.Target) {
			if account := e.users[task.UserId]; account != nil && account.billingAllowed(ruleRate(rule)) {
				return rule.Protocol
			}
		}
	}
	return ""
}

func (e *Engine) diagnoseTarget(ctx context.Context, task *pb.RuleDiagnosticTask, server string) *pb.DiagnosticCheck {
	protocol := e.diagnosticTargetProtocol(task)
	if protocol != "tcp" && protocol != "udp" {
		return diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_CHANGED)
	}
	host, _, err := net.SplitHostPort(task.Target)
	if err != nil {
		return diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_POLICY)
	}
	endpoint, _, err := controlEndpoint(server)
	if err != nil {
		return diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_POLICY)
	}
	controlHost, _, _ := net.SplitHostPort(endpoint)
	protected := append(slices.Clone(task.ProtectedHosts), controlHost)
	blocked, err := diagnosticProtectedAddresses(ctx, host, protected)
	if err != nil {
		return diagnosticCheck(diagnosticError(err, pb.DiagnosticStatus_DIAGNOSTIC_POLICY))
	}
	addresses, err := diagnosticResolve(ctx, host)
	if err != nil {
		return diagnosticCheck(diagnosticError(err, pb.DiagnosticStatus_DIAGNOSTIC_DNS))
	}
	for _, address := range addresses {
		if e.diagnosticAddressDenied(address, blocked) {
			return diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_POLICY)
		}
	}
	// All replies belong to the same validated IP, even if DNS changes later.
	address := addresses[0]
	check := diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_OK)
	for index := range 4 {
		sentAt := time.Now()
		attempt, cancel := context.WithTimeout(ctx, time.Second)
		reply, err := icmpcheck.Echo(attempt, address, 32, func() error {
			if e.diagnosticTargetProtocol(task) != protocol {
				return errDiagnosticChanged
			}
			if e.diagnosticAddressDenied(address, blocked) {
				return errDiagnosticPolicy
			}
			return nil
		})
		cancel()
		if ctx.Err() != nil {
			return diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_TIMEOUT)
		}
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return diagnosticCheck(diagnosticError(err, pb.DiagnosticStatus_DIAGNOSTIC_PING_UNAVAILABLE))
		}
		check.PingReplies = append(check.PingReplies, &pb.DiagnosticPingReply{Received: reply.Received,
			ElapsedMs: int32(reply.Elapsed.Milliseconds()), HopLimit: int32(reply.HopLimit), Bytes: int32(reply.Bytes)})
		if index == 3 {
			break
		}
		delay := time.NewTimer(time.Until(sentAt.Add(time.Second)))
		select {
		case <-delay.C:
		case <-ctx.Done():
			delay.Stop()
			return diagnosticCheck(pb.DiagnosticStatus_DIAGNOSTIC_TIMEOUT)
		}
	}
	return check
}

func diagnosticResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap().WithZone("")}, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 || len(addresses) > 32 {
		return nil, errors.New("unexpected diagnostic DNS answer size")
	}
	return addresses, nil
}

func diagnosticProtectedAddresses(ctx context.Context, host string, protected []string) (map[netip.Addr]bool, error) {
	blocked := make(map[netip.Addr]bool)
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, address := range local {
		ip, _, _ := strings.Cut(address.String(), "/")
		if value, err := netip.ParseAddr(ip); err == nil {
			blocked[value.Unmap().WithZone("")] = true
		}
	}
	seen := map[string]bool{}
	for _, name := range protected {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if strings.EqualFold(strings.TrimSuffix(host, "."), name) {
			return nil, errDiagnosticPolicy
		}
		addresses, err := diagnosticResolve(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, ip := range addresses {
			blocked[ip.Unmap().WithZone("")] = true
		}
	}
	return blocked, nil
}

func (e *Engine) diagnosticAddressDenied(ip netip.Addr, blocked map[netip.Addr]bool) bool {
	ip = ip.Unmap().WithZone("")
	return blocked[ip] || diagnosticTargetPolicy.Denied(ip) || e.targetPolicy.Load().Denied(ip)
}

func diagnosticError(err error, fallback pb.DiagnosticStatus) pb.DiagnosticStatus {
	var networkError net.Error
	switch {
	case errors.Is(err, errDiagnosticChanged):
		return pb.DiagnosticStatus_DIAGNOSTIC_CHANGED
	case errors.Is(err, errDiagnosticPolicy):
		return pb.DiagnosticStatus_DIAGNOSTIC_POLICY
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &networkError) && networkError.Timeout():
		return pb.DiagnosticStatus_DIAGNOSTIC_TIMEOUT
	default:
		return fallback
	}
}
