package agent

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/nekopass/nekopass/internal/networkpolicy"
)

func (e *Engine) dialTarget(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{KeepAlive: 30 * time.Second, ControlContext: func(_ context.Context, _, resolved string, _ syscall.RawConn) error {
		return e.targetPolicy.Load().CheckResolved(resolved)
	}}
	// Bind only the final hop, never the control connection or tunnel itself.
	if src := e.node.Load().GetSourceIp(); src != "" {
		ip := net.ParseIP(src)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, errors.New("invalid outbound source IP")
		}
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: ip}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		}
		if ip.To4() != nil {
			network += "4"
		} else {
			network += "6"
		}
	}
	c, err := d.DialContext(ctx, network, address)
	if err == nil && !e.targetAllowed(c) {
		c.Close()
		return nil, errors.New("target rejected by administrator network policy")
	}
	return c, err
}

func (e *Engine) targetAllowed(c net.Conn) bool {
	p := e.targetPolicy.Load()
	return p == nil || p.CheckResolved(c.RemoteAddr().String()) == nil
}

// Compile before accepting configuration so malformed policies fail closed.
func targetPolicy(configured bool, values []string) (*networkpolicy.Policy, error) {
	if !configured {
		return nil, nil
	}
	return networkpolicy.Compile(values)
}
