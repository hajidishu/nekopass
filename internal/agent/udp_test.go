package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestUDPDirectPreservesDatagramsAndMetersPayloadOnly(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			echo.WriteToUDP(b[:n], addr)
		}
	}()
	engine := NewEngine(100)
	defer engine.Close()
	config := &pb.ControlMessage{Users: []*pb.UserPolicy{{Id: 1, Enabled: true, QuotaUnlimited: true}}, Rules: []*pb.Rule{{Id: 1, UserId: 1, Enabled: true, Protocol: "udp", ListenHost: "127.0.0.1", Targets: []string{echo.LocalAddr().String()}}}}
	if err = engine.applyFixture(config); err != nil {
		t.Fatal(err)
	}
	listener := engine.udpListeners[1]
	if listener == nil {
		t.Fatal("UDP listener missing")
	}
	client, err := net.DialUDP("udp", nil, listener.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	payloads := [][]byte{[]byte("hello"), {}, bytes.Repeat([]byte("x"), 45000)}
	var used int64
	for _, p := range payloads {
		client.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = client.Write(p); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 65535)
		n, err := client.Read(b)
		if err != nil || !bytes.Equal(b[:n], p) {
			t.Fatal("datagram boundary or empty packet lost", err)
		}
		used += int64(2 * len(p))
	}
	deadline := time.Now().Add(time.Second)
	for engine.fixtureBytes(1) != used && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if engine.fixtureBytes(1) != used {
		t.Fatal("UDP overhead charged or payload lost", engine.fixtureBytes(1), used)
	}
	config.Rules[0].Enabled = false
	if err = engine.applyFixture(config); err != nil {
		t.Fatal(err)
	}
	if engine.udpListeners[1] != nil {
		t.Fatal("paused UDP listener still present")
	}
}

func TestNativeUDPAuthenticationReassemblyAndReplay(t *testing.T) {
	source, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var queued atomic.Int64
	id, _ := randomNativeID()
	key := "fixture-native-auth-key"
	sender := newNativePeer(context.Background(), source, target.LocalAddr().(*net.UDPAddr), key, id, &queued, true)
	defer sender.Close()
	receiver := newNativePeer(context.Background(), target, source.LocalAddr().(*net.UDPAddr), key, id, &queued, false)
	defer receiver.Close()
	payload := bytes.Repeat([]byte("payload"), 700)
	if err = sender.send(nativeData, payload); err != nil {
		t.Fatal(err)
	}
	var packets [][]byte
	for i := 0; i < (len(payload)+nativePartSize-1)/nativePartSize; i++ {
		target.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 1500)
		n, _, err := target.ReadFromUDP(b)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, append([]byte{}, b[:n]...))
	}
	bad := append([]byte{}, packets[0]...)
	bad[len(bad)-1] ^= 1
	if _, _, _, _, _, _, _, _, ok := decodeNative(bad, key, true); ok {
		t.Fatal("forged packet accepted")
	}
	for i := len(packets) - 1; i >= 0; i-- {
		_, _, seq, kind, msg, index, total, body, ok := decodeNative(packets[i], key, true)
		if !ok {
			t.Fatal("valid MAC rejected")
		}
		receiver.receive(seq, kind, msg, index, total, body)
	}
	receiver.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 65535)
	n, err := receiver.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatal("out-of-order fragments corrupted", err)
	}
	for _, p := range packets {
		_, _, seq, kind, msg, index, total, body, _ := decodeNative(p, key, true)
		receiver.receive(seq, kind, msg, index, total, body)
	}
	if len(receiver.queue) != 0 || queued.Load() != 0 {
		t.Fatal("replayed data delivered or fragment memory retained")
	}
}

func TestNativeUDPUnknownProbeIsSilent(t *testing.T) {
	engine, _, config, _ := h2Fixture(t, "127.0.0.1:9")
	config.Node.TunnelProtocol = "plain_udp"
	config.EgressRules[0].Protocol = "udp"
	if err := engine.applyFixture(config); err != nil {
		t.Fatal(err)
	}
	if engine.syncError != "" {
		t.Fatal(engine.syncError)
	}
	conn, err := net.DialUDP("udp", nil, engine.nativeUDP.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	noise := make([]byte, 400)
	rand.Read(noise)
	conn.Write(noise)
	conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err = conn.Read(make([]byte, 1500)); err == nil {
		t.Fatal("untrusted UDP probe received a response")
	}
}

func TestUDPStreamTunnelTransportCombinations(t *testing.T) {
	for _, mode := range []string{"random_tcp", "random_h2", "plain_tcp", "tls_tcp", "plain_h2", "tls_h2", "plain_udp", "dtls_udp", "random_udp", "tls_h3"} {
		t.Run(mode, func(t *testing.T) {
			echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer echo.Close()
			go func() {
				b := make([]byte, 65535)
				for {
					n, addr, err := echo.ReadFromUDP(b)
					if err != nil {
						return
					}
					echo.WriteToUDP(b[:n], addr)
				}
			}()
			engine, transport, config, rule := h2Fixture(t, echo.LocalAddr().String())
			randomFixture(t, config, rule, "chacha20-poly1305")
			config.Node.TunnelProtocol = mode
			config.EgressRules[0].Protocol = "udp"
			rule.Protocol = "udp"
			rule.TunnelProtocol = mode
			rule.Tls.Fingerprint = "off"
			if err = engine.applyFixture(config); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			c, err := dialDatagramTunnel(ctx, ctx, rule, echo.LocalAddr().String(), transport, &engine.udpQueued)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if mode == "plain_udp" && c.(*nativePeer).queued != &engine.udpQueued {
				t.Fatal("native ingress created a per-session receive budget")
			}
			for _, p := range [][]byte{{}, []byte("udp packet"), bytes.Repeat([]byte("x"), 45000)} {
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = c.Write(p); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 65535)
				n, err := c.Read(b)
				if err != nil || !bytes.Equal(b[:n], p) {
					t.Fatal("UDP data corrupted", err, n, len(p))
				}
			}
		})
	}
}

func TestUDPQuotaPolicyKeepsFreeRoutesAvailable(t *testing.T) {
	a := testAccount(0)
	a.configure(&pb.UserPolicy{Enabled: true, QuotaBlocked: true})
	e := NewEngine(0)
	defer e.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := &udpAssociation{listener: &udpListener{runtime: &ruleRuntime{}}, ctx: ctx, cancel: cancel}
	if !e.allowUDPPacket(session, a, 32) {
		t.Fatal("zero-rate route was blocked")
	}
	session.rate = 10000
	if e.allowUDPPacket(session, a, 0) || ctx.Err() == nil {
		t.Fatal("paid route remained permitted after quota exhaustion")
	}
}
