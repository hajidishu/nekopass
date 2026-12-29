package agent

import (
	pb "github.com/nekopass/nekopass/internal/protocol"
	"net"
	"testing"
)

func TestSourceIPFinalDial(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := new(Engine)
	e.node.Store(&pb.NodeConfig{SourceIp: "127.0.0.1"})
	for _, network := range []string{"tcp", "udp"} {
		c, err := e.dialTarget(t.Context(), network, l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		host, _, _ := net.SplitHostPort(c.LocalAddr().String())
		c.Close()
		if host != "127.0.0.1" {
			t.Fatal(host)
		}
	}
	e.node.Store(&pb.NodeConfig{SourceIp: "::1"})
	if c, err := e.dialTarget(t.Context(), "tcp", l.Addr().String()); err == nil {
		c.Close()
		t.Fatal("unexpected source fallback")
	}
}
