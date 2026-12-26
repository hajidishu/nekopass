package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nekopass/nekopass/internal/ddns"
	"github.com/nekopass/nekopass/internal/handshakereplay"
	"github.com/nekopass/nekopass/internal/iprecovery"
	"github.com/nekopass/nekopass/internal/networkpolicy"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/release"
	"github.com/quic-go/quic-go/brutal"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/proto"
)

type listener struct {
	runtime *ruleRuntime
	rule    *pb.Rule
	ln      net.Listener
	ctx     context.Context
	cancel  context.CancelFunc
}
type Engine struct {
	muxMu       sync.Mutex
	muxCarriers map[string]int
	muxTotal    int

	diagnosticRevision int64
	diagnosticRunning  atomic.Bool

	clientTCPBrutal    *clientTCPBrutal
	brutalBudget       *brutal.Budget
	mu                 sync.Mutex
	usage              usageQueue
	replay             handshakereplay.Store
	users              map[int64]*Account
	listeners          map[int64]*listener
	tlsInbounds        map[int64]*tlsInboundListener
	udpListeners       map[int64]*udpListener
	udpQueued          atomic.Int64
	udpNonceMu         sync.Mutex
	udpNonces          map[string]time.Time
	nativeUDP          *nativeUDPListener
	randomUDP          *randomUDPListener
	revision           int64
	syncError          string
	wg                 sync.WaitGroup
	closed             bool
	maxConnections     atomic.Int64
	node               atomic.Pointer[pb.NodeConfig]
	targetPolicy       atomic.Pointer[networkpolicy.Policy]
	probe              atomic.Pointer[pb.Probe]
	connections        atomic.Int64
	tunnel             *tunnelListener
	tunnelPolicy       atomic.Pointer[tunnelPolicy]
	egress             *egressManager
	h2                 *h2Transport
	h3Listener         *h3Listener
	h2Certificate      atomic.Pointer[tls.Certificate]
	acmeAck            atomic.Int64
	challengeServers   map[int32]*http.Server
	v6Probes           map[int32]*v6Probe
	ipRecoveryConfig   *pb.IPRecoveryConfig
	ipRecoveryCancel   context.CancelFunc
	ipRecoveryStatus   atomic.Pointer[pb.IPRecoveryStatus]
	ipRecoveryProbe    func(context.Context, string) (bool, error)
	ddnsTasks          map[int64]*ddnsTask
	ddnsPreviewRunning atomic.Bool
	ddnsWake           chan struct{}
	publicIPWake       chan struct{}
	refreshAddresses   int64
	ddnsConfig         *pb.DDNSConfig
	ddnsCancel         context.CancelFunc
	ddnsStatus         atomic.Pointer[pb.DDNSStatus]
	publicIP           atomic.Pointer[pb.PublicIPStatus]
	publicIPCancel     context.CancelFunc
	ddnsClient         func() *ddns.Client
	updateDirectory    string
	updateStatus       *pb.UpdateStatus
}

var buffers = sync.Pool{New: func() any { b := make([]byte, BufferSize); return &b }}

func NewEngine(maxConnections int64) *Engine {
	e := &Engine{users: make(map[int64]*Account), listeners: make(map[int64]*listener)}
	e.h2 = newH2Transport()
	e.clientTCPBrutal = newClientTCPBrutal()
	e.brutalBudget = brutal.NewBudget(0)
	e.h2.h3.brutalBudget = e.brutalBudget
	e.h2.randomUDP.brutalBudget = e.brutalBudget
	e.udpListeners = map[int64]*udpListener{}
	e.udpNonces = map[string]time.Time{}
	e.ddnsClient = ddns.NewClient
	e.ipRecoveryProbe = iprecovery.Ping
	e.ddnsWake = make(chan struct{}, 1)
	e.publicIPWake = make(chan struct{}, 1)
	e.maxConnections.Store(maxConnections)
	e.egress = newEgressManager(e.h2, &e.udpQueued)
	e.replay = handshakereplay.NewMemory()
	return e
}
func (e *Engine) Apply(c *pb.ControlMessage) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("engine closed")
	}
	e.diagnosticRevision = 0
	if err := validateMuxControl(c); err != nil {
		return err
	}
	if err := validateBrutalControl(c); err != nil {
		return err
	}
	if c.Node != nil {
		policy, err := targetPolicy(c.Node.SecurityConfigured, c.Node.TargetDenyCidrs)
		if err != nil {
			return err
		}
		e.targetPolicy.Store(policy)
	}
	if err := e.configureUpdate(c.Update); err != nil {
		return err
	}
	return e.applyForwarding(c)
}

func (e *Engine) applyForwarding(c *pb.ControlMessage) error {
	restartListeners := false
	if c.Node != nil {
		old := e.node.Load()
		restartListeners = old != nil && (old.DialTimeoutSeconds != c.Node.DialTimeoutSeconds || old.IdleTimeoutSeconds != c.Node.IdleTimeoutSeconds || !slices.Equal(old.ProxyTrustedCidrs, c.Node.ProxyTrustedCidrs) || old.SecurityConfigured != c.Node.SecurityConfigured)
		e.node.Store(proto.Clone(c.Node).(*pb.NodeConfig))
		if e.clientTCPBrutal != nil {
			e.clientTCPBrutal.update(c.Node)
		}
		e.brutalBudget.SetRate(c.Node.BandwidthUpBps)
		e.maxConnections.Store(c.Node.MaxConnections)
		e.configureIPRecovery(c.Node.IpRecovery)
		e.configureV6(c.Node.Ipv6Slots)
		e.configureDDNS(c.Node.Ddns)
		e.configureTasks(c.Node.DdnsTasks)
		e.configurePublicIP(c.Node.ReportPublicIp && !c.Node.Ddns.GetEnabled() && len(e.ddnsTasks) == 0)
		if c.Node.RefreshAddressesUnix > e.refreshAddresses {
			if e.refreshAddresses != 0 || time.Now().Unix()-c.Node.RefreshAddressesUnix < 60 {
				e.refreshNetworkAddresses()
			}
			e.refreshAddresses = c.Node.RefreshAddressesUnix
		}
	} else {
		e.configureIPRecovery(nil)
		e.configureV6(nil)
		e.configureDDNS(nil)
		e.configureTasks(nil)
		e.configurePublicIP(false)
	}

	wantedUsers := map[int64]bool{}
	for _, p := range c.Users {
		wantedUsers[p.Id] = true
		a := e.users[p.Id]
		if a == nil {
			a = newAccount()
			e.users[p.Id] = a
		}
		a.configure(p)
	}
	for id, a := range e.users {
		if !wantedUsers[id] {
			a.configure(nil)
			delete(e.users, id)
		}
	}
	wanted := map[int64]*pb.Rule{}
	for _, r := range c.Rules {
		if r.TlsInboundId == 0 && (c.Node == nil || !c.Node.TlsInboundOnly) && networkIncludes(r.Protocol, "tcp") && (c.Node == nil && e.maxConnections.Load() > 0 || c.Node != nil && c.Node.Enabled) && r.Enabled && e.users[r.UserId] != nil && e.users[r.UserId].valid() {
			wanted[r.Id] = r
		}
	}
	for id, l := range e.listeners {
		r := wanted[id]
		if restartListeners || r == nil || !sameRuntimeRule(r, l.rule) {
			l.cancel()
			l.ln.Close()
			delete(e.listeners, id)
		}
	}
	var errs []string
	activeGroupRules := make([]*pb.Rule, 0, len(c.Rules))
	for _, r := range c.Rules {
		if a := e.users[r.UserId]; a != nil && a.valid() && (c.Node == nil || c.Node.Enabled) {
			activeGroupRules = append(activeGroupRules, r)
		}
	}
	e.egress.update(activeGroupRules)
	e.h2.Prune(c.Rules)
	if err := e.configureACME(c); err != nil {
		errs = append(errs, "certificate validation port unavailable")
	}
	if err := e.configureTunnel(c); err != nil {
		errs = append(errs, "tunnel: "+err.Error())
	}
	for id, r := range wanted {
		if e.listeners[id] != nil {
			e.listeners[id].runtime.group.Store(r)
			continue
		}
		address := net.JoinHostPort(r.ListenHost, strconv.Itoa(int(r.ListenPort)))
		ln, err := net.Listen("tcp", address)
		if err != nil {
			errs = append(errs, fmt.Sprintf("rule %d: %v", id, err))
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		l := &listener{rule: r, runtime: newRuleRuntime(r), ln: ln, ctx: ctx, cancel: cancel}
		l.runtime.configureNode(e.nodeConfiguration())
		l.runtime.egress = e.egress
		l.runtime.h2 = e.h2
		l.runtime.dialTarget = e.dialTarget
		e.listeners[id] = l
		a := e.users[r.UserId]
		e.wg.Add(1)
		go e.accept(l, a)
	}
	errs = append(errs, e.configureTLSInbounds(c, restartListeners)...)
	errs = append(errs, e.configureUDP(c)...)
	e.syncError = strings.Join(errs, "; ")
	e.diagnosticRevision = c.Revision
	if len(errs) == 0 {
		e.revision = c.Revision
	}
	return nil
}

func (e *Engine) accept(l *listener, a *Account) {
	defer e.wg.Done()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		active := e.connections.Add(1)
		if cap := e.maxConnections.Load(); cap > 0 && active > cap {
			e.connections.Add(-1)
			c.Close()
			continue
		}
		if !a.acquire() {
			e.connections.Add(-1)
			c.Close()
			continue
		}
		if !l.runtime.open() {
			a.active.Add(-1)
			e.connections.Add(-1)
			c.Close()
			continue
		}
		e.wg.Add(1)
		go func() {
			defer l.runtime.close()
			defer e.wg.Done()
			defer e.connections.Add(-1)
			defer a.active.Add(-1)
			e.forward(l, c, a)
		}()
	}
}
func (e *Engine) forward(l *listener, client net.Conn, a *Account) {
	defer client.Close()
	defer context.AfterFunc(l.ctx, func() { client.Close() })()
	trusted := l.rule.ProxyTrustedCidrs
	if node := e.node.Load(); node != nil && node.SecurityConfigured {
		trusted = node.ProxyTrustedCidrs
	}
	effective, addresses, err := readProxy(client, l.rule.ProxyAccept, trusted)
	if err != nil {
		return
	}
	e.forwardPrepared(l, effective, addresses, a)
}
func (e *Engine) forwardPrepared(l *listener, client net.Conn, addresses proxyAddresses, a *Account) {
	// A shared SNI listener must never terminate or wrap the client's TLS session.
	if l.rule.TlsInboundId != 0 && l.rule.OriginTls.GetEnabled() {
		return
	}

	activity := &atomic.Int64{}
	activity.Store(time.Now().UnixNano())
	ctx, cancel := context.WithCancel(context.WithValue(l.ctx, activityKey{}, activity))
	defer cancel()
	defer client.Close()
	ip := addresses.src.Addr().Unmap().String()
	if !a.addIP(ip) {
		return
	}
	defer a.removeIP(ip)
	if !l.runtime.addIP(ip) {
		return
	}
	defer l.runtime.removeIP(ip)
	if e.clientTCPBrutal != nil {
		stopBrutal := e.clientTCPBrutal.register(client)
		defer stopBrutal()
	}
	target, release, address, err := l.runtime.dialRoute(ctx)
	if err != nil {
		return
	}
	defer release()
	traffic := trafficSink{queue: &e.usage, route: connectionBillingRoute(target, l.rule), rate: connectionRate(target, l.rule)}
	if !a.billingAllowed(traffic.rate) {
		target.Close()
		return
	}
	if err = writeProxy(target, l.rule.ProxySend, addresses, e.node.Load().GetProxyNyanpassCompat()); err != nil {
		target.Close()
		return
	}
	if origin := l.rule.OriginTls; origin != nil && origin.Enabled {
		serverName := origin.ServerName
		if serverName == "" {
			serverName, _, _ = net.SplitHostPort(address)
		}
		tlsCfg := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, NextProtos: origin.Alpn}
		if len(origin.Alpn) == 0 {
			if secured, ok := client.(*tls.Conn); ok && secured.ConnectionState().NegotiatedProtocol != "" {
				tlsCfg.NextProtos = []string{secured.ConnectionState().NegotiatedProtocol}
			}
		}
		if origin.RootCa != "" {
			roots, e := x509.SystemCertPool()
			if e != nil {
				roots = x509.NewCertPool()
			}
			if !roots.AppendCertsFromPEM([]byte(origin.RootCa)) {
				target.Close()
				return
			}
			tlsCfg.RootCAs = roots
		}
		secured := tls.Client(target, tlsCfg)
		timeout := l.runtime.dialTimeout
		if timeout <= 0 {
			timeout = 8 * time.Second
		}
		handshakeCtx, done := context.WithTimeout(ctx, timeout)
		err = secured.HandshakeContext(handshakeCtx)
		done()
		if err != nil {
			target.Close()
			return
		}
		if inbound, ok := client.(*tls.Conn); ok && inbound.ConnectionState().NegotiatedProtocol != "" && secured.ConnectionState().NegotiatedProtocol != inbound.ConnectionState().NegotiatedProtocol {
			secured.Close()
			return
		}
		target = secured
	}
	defer target.Close()
	activity.Store(time.Now().UnixNano())
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				client.Close()
				target.Close()
				return
			case <-stopped:
				return
			case <-ticker.C:
				if !a.billingAllowed(traffic.rate) || (l.rule.EgressNodeId == 0 && l.rule.EgressGroupId == 0 && !e.targetAllowed(target)) || (l.runtime.idleTimeout > 0 && time.Since(time.Unix(0, activity.Load())) >= l.runtime.idleTimeout) {
					cancel()
				}
			}
		}
	}()
	result := make(chan error, 2)
	go func() { result <- copyData(ctx, target, client, a, traffic, l.runtime.limiter) }()
	go func() { result <- copyData(ctx, client, target, a, traffic, l.runtime.limiter) }()
	first := <-result
	if first != nil {
		cancel()
		client.Close()
		target.Close()
	} else {
		// Preserve TCP half-close, but don't retain half-closed connections indefinitely.
		_ = client.SetDeadline(time.Now().Add(30 * time.Second))
		_ = target.SetDeadline(time.Now().Add(30 * time.Second))
	}
	<-result
}

type activityKey struct{}
type trafficSink struct {
	queue *usageQueue
	route int64
	rate  int64
}

func copyData(ctx context.Context, dst, src net.Conn, a *Account, traffic trafficSink, limits ...*rate.Limiter) error {
	activity, _ := ctx.Value(activityKey{}).(*atomic.Int64)
	send := func(n int, write func(int) (int, error)) error {
		if !a.billingAllowed(traffic.rate) {
			return ErrQuota
		}
		if activity != nil {
			activity.Store(time.Now().UnixNano())
		}
		if err := a.limiter.WaitN(ctx, n); err != nil {
			return err
		}
		for _, limiter := range limits {
			if limiter != nil {
				if err := limiter.WaitN(ctx, n); err != nil {
					return err
				}
			}
		}
		if !a.billingAllowed(traffic.rate) {
			return ErrQuota
		}
		_ = dst.SetWriteDeadline(time.Now().Add(30 * time.Second))
		written, err := write(n)
		if written > 0 {
			traffic.queue.add(traffic.route, written)
			if activity != nil {
				activity.Store(time.Now().UnixNano())
			}
		}
		if err == nil && written != n {
			return io.ErrShortWrite
		}
		return err
	}
	if activity != nil {
		if handled, err := spliceStream(dst, src, send); handled {
			if err == nil {
				closeForwardWrite(dst)
			}
			return err
		}
	}
	holder := buffers.Get().(*[]byte)
	defer buffers.Put(holder)
	buf := *holder
	offset := 0
	write := func(size int) (int, error) {
		written, err := dst.Write(buf[offset : offset+size])
		offset += written
		return written, err
	}
	for {
		if activity == nil {
			_ = src.SetReadDeadline(time.Now().Add(5 * time.Minute))
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			offset = 0
			if err := send(n, write); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				closeForwardWrite(dst)
				return nil
			}
			return readErr
		}
	}
}

func closeForwardWrite(dst net.Conn) {
	if tcp, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = dst.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = tcp.CloseWrite()
	}
}
func (e *Engine) Report() (*pb.AgentMessage, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &pb.AgentMessage{ProtocolVersion: pb.CurrentVersion, AgentVersion: release.Version, UpdateSupported: e.updateDirectory != "", UpdateStatus: e.readUpdateStatus(), AcmeAck: e.acmeAck.Load(), Probe: e.probe.Load(), AppliedRevision: e.revision, Error: e.syncError, ActiveConnections: e.connections.Load(), DdnsStatus: e.ddnsStatus.Load(), PublicIp: e.publicIP.Load(), IpRecoveryStatus: e.ipRecoveryStatus.Load()}
	for _, probe := range e.v6Probes {
		if probe.status != nil {
			r.Ipv6Reports = append(r.Ipv6Reports, probe.status)
		}
	}
	for _, t := range e.ddnsTasks {
		if t.status != nil {
			r.DdnsReports = append(r.DdnsReports, t.status)
		}
	}
	return r, nil
}
func (e *Engine) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	e.configureV6(nil)
	if e.ipRecoveryCancel != nil {
		e.ipRecoveryCancel()
		e.ipRecoveryCancel = nil
	}
	if e.publicIPCancel != nil {
		e.publicIPCancel()
		e.publicIPCancel = nil
	}
	e.configureTasks(nil)
	if e.ddnsCancel != nil {
		e.ddnsCancel()
		e.ddnsCancel = nil
	}
	if e.tunnel != nil {
		e.tunnel.cancel()
		e.tunnel.ln.Close()
		e.tunnel = nil
	}
	if e.h3Listener != nil {
		e.h3Listener.Close()
		e.h3Listener = nil
	}
	if e.randomUDP != nil {
		e.randomUDP.Close()
		e.randomUDP = nil
	}
	if e.nativeUDP != nil {
		e.nativeUDP.cancel()
		e.nativeUDP.conn.Close()
		e.nativeUDP = nil
	}
	for _, l := range e.listeners {
		l.cancel()
		l.ln.Close()
	}
	for _, l := range e.tlsInbounds {
		l.cancel()
		l.ln.Close()
		for _, route := range l.snapshot.Load().routes {
			route.l.cancel()
		}
	}
	for _, l := range e.udpListeners {
		l.cancel()
		l.conn.Close()
	}
	e.mu.Unlock()
	e.egress.close()
	e.h2.Close()
	for _, server := range e.challengeServers {
		server.Close()
	}
	e.wg.Wait()
}
