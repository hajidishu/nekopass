//go:build linux

package icmpcheck

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestEchoLoopbackReportsSizeAndHopLimit(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			if address == "::1" {
				listener, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Skip("IPv6 loopback unavailable", err)
				}
				listener.Close()
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			target := netip.MustParseAddr(address)
			reply, err := Echo(ctx, target, 32, nil)
			if err != nil || !reply.Received || reply.Bytes != 32 || reply.HopLimit < 1 || reply.HopLimit > 255 {
				t.Fatal("invalid echo reply", reply, err)
			}
			if target.Is6() {
				bound, err := EchoFrom(ctx, target, target, 24, nil)
				if err != nil || !bound.Received || bound.Bytes != 24 {
					t.Fatal("bound ICMPv6 probe", bound, err)
				}
			}
			denied := errors.New("fixture denied")
			reply, err = Echo(ctx, target, 32, func() error { return denied })
			if !errors.Is(err, denied) || reply.Received {
				t.Fatal("authorization did not stop the echo", reply, err)
			}
		})
	}
}
