//go:build linux

package icmpcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Echo sends a single request to a literal address. The caller can recheck
// authorization immediately before the first network operation on the target.
func Echo(ctx context.Context, target netip.Addr, payloadBytes int, authorize func() error) (Reply, error) {
	return EchoFrom(ctx, target, netip.Addr{}, payloadBytes, authorize)
}

func EchoFrom(ctx context.Context, target, source netip.Addr, payloadBytes int, authorize func() error) (Reply, error) {
	if err := ctx.Err(); err != nil {
		return Reply{}, err
	}
	target = target.Unmap()
	if !target.IsValid() || payloadBytes < 2 || payloadBytes > 32 {
		return Reply{}, errors.New("invalid ICMP echo request")
	}
	network, rawNetwork, bind, protocol := "udp4", "ip4:icmp", "0.0.0.0", 1
	var request, expected icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if target.Is6() {
		network, rawNetwork, bind, protocol = "udp6", "ip6:ipv6-icmp", "::", 58
		request, expected = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	if source.IsValid() {
		if source.BitLen() != target.BitLen() || source.IsUnspecified() {
			return Reply{}, errors.New("invalid source address")
		}
		bind = source.String()
	}
	conn, err := icmp.ListenPacket(network, bind)
	raw := err != nil
	if raw {
		conn, err = icmp.ListenPacket(rawNetwork, bind)
	}
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	payload := make([]byte, payloadBytes)
	if _, err = rand.Read(payload); err != nil {
		return Reply{}, err
	}
	id := int(payload[0])<<8 | int(payload[1])
	packet, err := (&icmp.Message{Type: request, Body: &icmp.Echo{ID: id, Seq: 1, Data: payload}}).Marshal(nil)
	if err != nil {
		return Reply{}, err
	}
	ip := net.IP(target.AsSlice())
	var dst net.Addr = &net.UDPAddr{IP: ip, Zone: target.Zone()}
	if raw {
		dst = &net.IPAddr{IP: ip, Zone: target.Zone()}
	}
	read := echoReader(conn, target.Is6())
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return Reply{}, err
	}
	if authorize != nil {
		if err = authorize(); err != nil {
			return Reply{}, err
		}
	}
	start := time.Now()
	if _, err = conn.WriteTo(packet, dst); err != nil {
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
		if !source.IsValid() && (errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETDOWN)) {
			return Reply{}, nil
		}
		return Reply{}, err
	}
	var buffer [1500]byte
	for {
		n, hops, peer, err := read(buffer[:])
		if err != nil {
			if ctx.Err() != nil {
				return Reply{}, ctx.Err()
			}
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				return Reply{}, nil
			}
			return Reply{}, err
		}
		address := peer.String()
		if host, _, err := net.SplitHostPort(address); err == nil {
			address = host
		}
		from, err := netip.ParseAddr(address)
		if err != nil || from.Unmap().WithZone("") != target.WithZone("") {
			continue
		}
		message, err := icmp.ParseMessage(protocol, buffer[:n])
		if err != nil || message.Type != expected {
			continue
		}
		echo, ok := message.Body.(*icmp.Echo)
		if ok && echo.Seq == 1 && bytes.Equal(echo.Data, payload) && (!raw || echo.ID == id) {
			return Reply{Received: true, Elapsed: time.Since(start), HopLimit: hops, Bytes: len(echo.Data)}, nil
		}
	}
}

func echoReader(conn *icmp.PacketConn, v6 bool) func([]byte) (int, int, net.Addr, error) {
	if v6 {
		p := conn.IPv6PacketConn()
		if p.SetControlMessage(ipv6.FlagHopLimit, true) == nil {
			return func(b []byte) (int, int, net.Addr, error) {
				n, cm, peer, err := p.ReadFrom(b)
				if cm != nil {
					return n, cm.HopLimit, peer, err
				}
				return n, 0, peer, err
			}
		}
	} else {
		p := conn.IPv4PacketConn()
		if p.SetControlMessage(ipv4.FlagTTL, true) == nil {
			return func(b []byte) (int, int, net.Addr, error) {
				n, cm, peer, err := p.ReadFrom(b)
				if cm != nil {
					return n, cm.TTL, peer, err
				}
				return n, 0, peer, err
			}
		}
	}
	return func(b []byte) (int, int, net.Addr, error) {
		n, peer, err := conn.ReadFrom(b)
		return n, 0, peer, err
	}
}
