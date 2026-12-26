//go:build !linux

package icmpcheck

import (
	"context"
	"errors"
	"net/netip"
)

func Echo(context.Context, netip.Addr, int, func() error) (Reply, error) {
	return Reply{}, errors.New("ICMP echo checks require a Linux agent")
}

func EchoFrom(context.Context, netip.Addr, netip.Addr, int, func() error) (Reply, error) {
	return Reply{}, errors.New("ICMP echo checks require a Linux agent")
}
