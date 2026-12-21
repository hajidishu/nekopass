package ddns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Address struct {
	Device    string
	IP        netip.Addr
	Temporary bool
}

func temporaryIPv6() (map[string]bool, error) {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 6 {
			continue
		}
		flags, e := strconv.ParseUint(fields[4], 16, 32)
		if e == nil && flags&1 != 0 {
			result[fields[5]+fields[0]] = true
		}
	}
	return result, nil
}

func Interfaces(ignoreTemporary bool) ([]Address, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("无法读取网卡")
	}
	temporary, err := temporaryIPv6()
	if ignoreTemporary && err != nil {
		return nil, errors.New("无法判断 IPv6 临时地址")
	}
	var list []Address
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, errors.New("无法读取网卡地址")
		}
		for _, addr := range addresses {
			p, err := netip.ParsePrefix(addr.String())
			if err != nil {
				continue
			}
			ip := p.Addr().Unmap()
			if !(Config{IPSource: IPSourceInterface}).AllowsAddress(ip, ip.Is6()) {
				continue
			}
			list = append(list, Address{iface.Name, ip, ip.Is6() && temporary[iface.Name+fmt.Sprintf("%x", ip.As16())]})
		}
	}
	return list, nil
}

func selectSource(list []Address, cfg Config, v6 bool) (Address, error) {
	filter := cfg
	filter.IPSource = IPSourceInterface
	// Preserve numbering when the private-address checkbox changes.
	if cfg.Selection == "index" || cfg.Selection == "cidr" || cfg.Selection == "regex" || cfg.IPSource == IPSourceAPI {
		filter.IgnorePrivateIPs = false
	}
	prefix, _ := netip.ParsePrefix(cfg.Match)
	var re *regexp.Regexp
	if cfg.Selection == "regex" {
		var err error
		re, err = regexp.Compile(cfg.Match)
		if err != nil {
			return Address{}, err
		}
	}
	var candidates []Address
	for _, a := range list {
		if cfg.IPSource == IPSourceAPI && a.IP.IsLoopback() {
			continue
		}
		if cfg.Device != "" && cfg.Device != "*" && cfg.Device != a.Device || !filter.AllowsAddress(a.IP, v6) || cfg.IgnoreTemporary && a.Temporary {
			continue
		}
		if cfg.Selection == "ip" && a.IP.String() != cfg.Match || cfg.Selection == "cidr" && !prefix.Contains(a.IP) || re != nil && !re.MatchString(a.IP.String()) {
			continue
		}
		candidates = append(candidates, a)
	}
	SortAddresses(candidates, cfg.Selection == "")
	n := max(cfg.Ordinal, 1)
	if n > len(candidates) {
		return Address{}, errors.New("未找到符合条件的网卡地址或序号超出范围")
	}
	chosen := candidates[n-1]
	if cfg.IPSource == IPSourceInterface && cfg.Selection != "ip" && cfg.IgnorePrivateIPs && isLocalAddress(chosen.IP) {
		return Address{}, fmt.Errorf("第 %d 个地址不可用", n)
	}
	return chosen, nil
}

// SortAddresses keeps the panel's ordinal list and Agent selection in sync.
func SortAddresses(candidates []Address, preferPublic bool) {
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if preferPublic {
			if isLocalAddress(a.IP) != isLocalAddress(b.IP) {
				return !isLocalAddress(a.IP)
			}
			if a.IP.IsLoopback() != b.IP.IsLoopback() {
				return !a.IP.IsLoopback()
			}
		}
		if a.IP == b.IP {
			return a.Device < b.Device
		}
		return a.IP.Less(b.IP)
	})
}

func (c Config) CustomSource() bool { return c.Device != "" || c.Selection != "" || c.IgnoreTemporary }

func (c *Client) Discover(ctx context.Context, cfg Config, v6 bool) (Address, string, error) {
	var local Address
	if cfg.IPSource == IPSourceInterface || cfg.Device != "" || cfg.Selection != "" || (v6 && cfg.IgnoreTemporary) {
		var list []Address
		var err error
		if c.InterfaceIPs != nil {
			var addresses []netip.Addr
			addresses, err = c.InterfaceIPs()
			for _, ip := range addresses {
				list = append(list, Address{IP: ip.Unmap()})
			}
		} else {
			list, err = Interfaces(v6 && cfg.IgnoreTemporary)
		}
		if err != nil {
			return local, "", errors.New("无法读取网卡 IP 地址或临时地址标志")
		}
		local, err = selectSource(list, cfg, v6)
		if err != nil {
			return local, "", err
		}
		if cfg.IPSource == IPSourceInterface {
			return local, local.IP.String(), nil
		}
		c = newBoundClient(&net.TCPAddr{IP: net.IP(local.IP.AsSlice())})
		defer c.Close()
	} else {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if a, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok {
				local.IP = a.AddrPort().Addr().Unmap()
			}
		}})
	}
	url := cfg.IPv4URL
	if v6 {
		url = cfg.IPv6URL
	}
	ip, err := c.Address(ctx, url, v6)
	return local, ip, err
}

func (c *Client) LookupAddress(ctx context.Context, cfg Config, v6 bool) (string, error) {
	return addressWithRetry(ctx, func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		_, ip, err := c.Discover(ctx, cfg, v6)
		return ip, err
	})
}

func selectInterfaceAddress(addresses []netip.Addr, cfg Config, v6 bool) (string, error) {
	var list []Address
	for _, ip := range addresses {
		list = append(list, Address{IP: ip.Unmap()})
	}
	a, err := selectSource(list, cfg, v6)
	if err != nil {
		return "", err
	}
	return a.IP.String(), nil
}
