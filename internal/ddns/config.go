package ddns

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

type Config struct {
	Device           string `json:"device"`
	Selection        string `json:"selection"`
	Match            string `json:"match"`
	Ordinal          int    `json:"ordinal"`
	IgnoreTemporary  bool   `json:"ignore_temporary"`
	RecordID         string `json:"record_id"`
	Enabled          bool   `json:"enabled"`
	Provider         string `json:"provider"`
	RecordName       string `json:"record_name"`
	ZoneID           string `json:"zone_id"`
	Token            string `json:"token"`
	IPv4             bool   `json:"ipv4"`
	IPv6             bool   `json:"ipv6"`
	IntervalSeconds  int    `json:"interval_seconds"`
	TTL              int    `json:"ttl"`
	IPv4URL          string `json:"ipv4_url"`
	IPv6URL          string `json:"ipv6_url"`
	IPSource         string `json:"ip_source"`
	IgnorePrivateIPs bool   `json:"ignore_private_ips"`
}

const (
	IPSourceAPI       = "api"
	IPSourceInterface = "interface"
	IPSourceRecovery  = "recovery"
)

func DefaultConfig() Config {
	return Config{Provider: "cloudflare", IPv4: true, IntervalSeconds: 300, TTL: 300, IPv4URL: "https://api.ipify.org", IPv6URL: "https://api6.ipify.org", IPSource: IPSourceAPI, IgnorePrivateIPs: true}
}

var zoneID = regexp.MustCompile(`^[a-fA-F0-9]{32}$`)

func (c *Config) Normalize() error {
	c.RecordName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.RecordName), "."))
	c.ZoneID = strings.ToLower(strings.TrimSpace(c.ZoneID))
	c.RecordID = strings.ToLower(strings.TrimSpace(c.RecordID))
	c.Token = strings.TrimSpace(c.Token)
	d := DefaultConfig()
	if c.Provider == "" {
		c.Provider = d.Provider
	}
	if c.TTL == 0 {
		c.TTL = d.TTL
	}
	if c.IPv4 == c.IPv6 {
		return errors.New("每条 DDNS 任务只能选择一种记录类型")
	}
	if c.Provider != "cloudflare" {
		return errors.New("目前支持 Cloudflare")
	}
	if err := c.NormalizeDiscovery(); err != nil {
		return err
	}
	if c.TTL != 1 && (c.TTL < 60 || c.TTL > 86400) {
		return errors.New("TTL 须为 1（自动）或 60–86400 秒")
	}
	if c.RecordID != "" && (!zoneID.MatchString(c.RecordID) || c.IPv4 == c.IPv6) {
		return errors.New("指定 Record ID 须填写 32 位十六进制字符并只选择一种地址类型")
	}
	if c.ZoneID != "" && !zoneID.MatchString(c.ZoneID) {
		return errors.New("Zone ID 须为 32 位十六进制字符")
	}
	if len(c.Token) > 512 || strings.ContainsAny(c.Token, "\r\n\x00") {
		return errors.New("Cloudflare Token 格式无效")
	}
	if c.RecordName != "" && !ValidDomain(c.RecordName) {
		return errors.New("DDNS 须填写完整域名，不含协议、端口或通配符")
	}
	if c.Enabled && (c.RecordName == "" || c.Token == "" || !c.IPv4 && !c.IPv6) {
		return errors.New("启用 DDNS 需要域名、Token，并至少选择一个 IP 类型")
	}
	return nil
}

func (c *Config) NormalizeDiscovery() error {
	if !c.IPv6 {
		c.IgnoreTemporary = false
	}
	recoveryOrdinal := c.Ordinal
	c.Device = strings.TrimSpace(c.Device)
	c.Match = strings.TrimSpace(c.Match)
	if len(c.Device) > 64 || strings.ContainsAny(c.Device, "/\x00\r\n") || len(c.Match) > 256 || c.Ordinal < 0 || c.Ordinal > 65535 {
		return errors.New("网卡或地址选择条件无效")
	}
	switch c.Selection {
	case "", "auto":
		c.Selection = ""
		c.Ordinal = 0
		c.Match = ""
	case "index":
		if c.Ordinal < 1 {
			return errors.New("地址序号从 1 开始")
		}
		c.Match = ""
	case "ip", "cidr":
		if c.IPv4 == c.IPv6 {
			return errors.New("指定地址或网段时请只选择一种 IP 类型")
		}
		if c.Selection == "ip" {
			a, err := netip.ParseAddr(c.Match)
			if err != nil || a.Zone() != "" || a.Is4In6() || a.Is6() != c.IPv6 {
				return errors.New("源 IP 与记录类型不符")
			}
			c.Match = a.String()
			c.Ordinal = 0
		} else {
			p, err := netip.ParsePrefix(c.Match)
			if err != nil || p.Addr().Is6() != c.IPv6 {
				return errors.New("网段与记录类型不符")
			}
		}
	case "regex":
		if _, err := regexp.Compile(c.Match); err != nil || c.Match == "" {
			return errors.New("地址正则表达式无效")
		}
	default:
		return errors.New("地址选择方式无效")
	}
	d := DefaultConfig()
	if c.IPSource == "" {
		c.IPSource = d.IPSource
	}
	if c.IPSource == IPSourceRecovery {
		c.Device = ""
		c.Selection = ""
		c.Match = ""
		c.Ordinal = 0
		if c.IPv6 {
			c.Ordinal = max(1, recoveryOrdinal)
		}
		c.IgnoreTemporary = false
	} else if c.IPSource != IPSourceAPI && c.IPSource != IPSourceInterface {
		return errors.New("IP 获取方式无效")
	}
	if c.IPSource == IPSourceAPI {
		c.IgnorePrivateIPs = false
	}
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = d.IntervalSeconds
	}
	if c.IntervalSeconds < 60 || c.IntervalSeconds > 86400 {
		return errors.New("检查间隔须为 60–86400 秒")
	}
	if c.IPv4URL == "" {
		c.IPv4URL = d.IPv4URL
	}
	if c.IPv6URL == "" {
		c.IPv6URL = d.IPv6URL
	}
	if c.IPSource == IPSourceAPI {
		for _, family := range []struct {
			enabled bool
			source  string
		}{{c.IPv4, c.IPv4URL}, {c.IPv6, c.IPv6URL}} {
			if !family.enabled {
				continue
			}
			source := family.source
			u, err := url.Parse(source)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(source) > 2048 || strings.ContainsAny(source, "\r\n\x00") {
				return errors.New("IP 获取地址须为 HTTPS URL")
			}
		}
	}
	return nil
}

// ValidateSelection applies to new saves and previews. Keep decoding older
// control messages independently so incompatible selectors cannot stop forwarding.
func (c Config) ValidateSelection() error {
	if c.Selection != "ip" {
		return nil
	}
	if c.IPSource == IPSourceInterface {
		return errors.New("网卡获取不支持指定固定 IP")
	}
	a, err := netip.ParseAddr(c.Match)
	if err != nil || !a.IsGlobalUnicast() {
		return errors.New("公网查询需要有效的本地单播地址")
	}
	return nil
}

// AllowsAddress is shared by node discovery and controller report validation.
// Link-local addresses need an interface scope and cannot serve as DNS targets.
func (c Config) AllowsAddress(address netip.Addr, v6 bool) bool {
	if !address.IsValid() || address.Zone() != "" || address.Is4In6() || address.Is6() != v6 || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() {
		return false
	}
	if !address.IsGlobalUnicast() && !address.IsLoopback() {
		return false
	}
	// An explicit local source bypasses the interface filter only. The
	// address returned by a public discovery API must still be public.
	return !isLocalAddress(address) || c.IPSource == IPSourceInterface && (!c.IgnorePrivateIPs || c.Selection == "ip" && c.Match == address.String())
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

func isLocalAddress(address netip.Addr) bool {
	return address.IsPrivate() || address.IsLoopback() || sharedAddressSpace.Contains(address)
}

func ValidDomain(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil || !strings.Contains(name, ".") {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, ch := range part {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}
