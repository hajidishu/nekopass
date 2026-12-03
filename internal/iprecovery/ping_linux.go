//go:build linux

package iprecovery

import (
	"context"
	"errors"
	"net/netip"

	"github.com/nekopass/nekopass/internal/icmpcheck"
)

func Ping(ctx context.Context, target string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	address, err := netip.ParseAddr(target)
	if err != nil || !address.Unmap().Is4() {
		return false, errors.New("检测 IPv4 地址无效")
	}
	result, err := icmpcheck.Echo(ctx, address.Unmap(), 24, nil)
	return result.Received, err
}
