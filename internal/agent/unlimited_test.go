package agent

import (
	"io"
	"net"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestUnlimitedNodeConnectionCap(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	engine := NewEngine(0)
	defer engine.Close()
	cfg := &pb.ControlMessage{Node: defaultNodeConfig(), Users: []*pb.UserPolicy{{Id: 1, Enabled: true, QuotaUnlimited: true}}, Rules: []*pb.Rule{{Id: 1, UserId: 1, Enabled: true, ListenHost: "127.0.0.1", TargetHost: "127.0.0.1", TargetPort: int32(target.Addr().(*net.TCPAddr).Port)}}}
	cfg.Node.MaxConnections = 2
	if err = engine.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	addr := engine.listeners[1].ln.Addr().String()
	connect := func() net.Conn {
		t.Helper()
		c, e := net.Dial("tcp", addr)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	exchange := func(c net.Conn) {
		t.Helper()
		if _, e := c.Write([]byte("x")); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 1)
		if _, e := io.ReadFull(c, b); e != nil {
			t.Fatal(e)
		}
	}
	a, b := connect(), connect()
	defer a.Close()
	defer b.Close()
	exchange(a)
	exchange(b)
	denied := connect()
	defer denied.Close()
	denied.Write([]byte("x"))
	if _, err = denied.Read(make([]byte, 1)); err == nil {
		t.Fatal("finite node cap not applied")
	}
	cfg.Node.MaxConnections = 0
	if err = engine.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	c := connect()
	defer c.Close()
	exchange(c)
}
