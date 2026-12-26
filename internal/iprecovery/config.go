package iprecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

const IntervalSeconds = 5

type Config struct {
	IPv6Enabled      bool   `json:"ipv6_enabled"`
	IPv6Target       string `json:"ipv6_target"`
	IPv6Ordinals     []int  `json:"ipv6_ordinals"`
	IPv6Source       string `json:"-"` // Resolved per slot, never supplied by the administrator.
	IPv6Threshold    int    `json:"ipv6_threshold"`
	IPv6Cooldown     int    `json:"ipv6_cooldown"`
	Enabled          bool   `json:"enabled"`
	TargetIP         string `json:"target_ip"`
	FailureThreshold int    `json:"failure_threshold"`
	CooldownSeconds  int    `json:"cooldown_seconds"`
	InstanceType     string `json:"instance_type"`
	BindingMode      string `json:"binding_mode"`
	ProfileID        string `json:"profile_id"`
	AuthToken        string `json:"auth_token"`
	ShareGroupToken  string `json:"share_group_token"`
	AccountID        string `json:"account_id"`
	RegionName       string `json:"region_name"`
	InstanceID       string `json:"instance_id"`
	StaticIP         bool   `json:"static_ip"`
	Generation       int64  `json:"-"`
	ResetSequence    int64  `json:"-"`
}

func DefaultConfig() Config {
	return Config{IPv6Ordinals: []int{1}, IPv6Threshold: 6, IPv6Cooldown: 300, FailureThreshold: 6, CooldownSeconds: 300, InstanceType: "ec2", BindingMode: "instance"}
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,255}$`)

func PublicIPv4(value string) bool {
	a, err := netip.ParseAddr(value)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate()
}
func (c *Config) Normalize() error {
	c.TargetIP = strings.TrimSpace(c.TargetIP)
	c.AuthToken = strings.TrimSpace(c.AuthToken)
	c.ShareGroupToken = strings.TrimSpace(c.ShareGroupToken)
	c.AccountID = strings.TrimSpace(c.AccountID)
	c.RegionName = strings.TrimSpace(c.RegionName)
	c.InstanceID = strings.TrimSpace(c.InstanceID)
	c.ProfileID = strings.TrimSpace(c.ProfileID)
	if c.BindingMode == "" {
		c.BindingMode = "instance"
	}
	if c.BindingMode != "instance" && c.BindingMode != "profile" {
		return errors.New("绑定方式须为固定实例或跟随实例档案")
	}
	if c.InstanceType == "" {
		c.InstanceType = "ec2"
	}
	if c.FailureThreshold == 0 {
		c.FailureThreshold = 6
	}
	if c.CooldownSeconds == 0 {
		c.CooldownSeconds = 300
	}
	if c.InstanceType != "ec2" && c.InstanceType != "lightsail" {
		return errors.New("实例类型须为 EC2 或 Lightsail")
	}
	if c.FailureThreshold < 1 || c.FailureThreshold > 720 || c.CooldownSeconds < 30 || c.CooldownSeconds > 86400 {
		return errors.New("连续失败次数须为 1–720，冷却时间须为 30–86400 秒")
	}
	if c.TargetIP != "" && !PublicIPv4(c.TargetIP) {
		return errors.New("检测目标须为公网 IPv4 地址")
	}
	for _, v := range []string{c.AccountID, c.RegionName, c.InstanceID, c.ProfileID} {
		if v != "" && !identifier.MatchString(v) {
			return errors.New("账号、地区或实例标识格式无效")
		}
	}
	for _, v := range []string{c.AuthToken, c.ShareGroupToken} {
		if len(v) > 4096 {
			return errors.New("小助理凭证过长")
		}
		for _, r := range v {
			if r < 33 || r > 126 {
				return errors.New("小助理凭证不能包含空白或非 ASCII 字符")
			}
		}
	}
	seen := make(map[int]bool)
	for _, n := range c.IPv6Ordinals {
		if n < 1 || n > 65535 || seen[n] {
			return errors.New("IPv6 序号须为不重复的 1–65535 整数")
		}
		seen[n] = true
	}
	if c.IPv6Enabled && len(seen) == 0 {
		return errors.New("至少需要一个 IPv6 序号")
	}
	c.IPv6Target = strings.TrimSpace(c.IPv6Target)
	if c.IPv6Threshold == 0 {
		c.IPv6Threshold = 6
	}
	if c.IPv6Cooldown == 0 {
		c.IPv6Cooldown = 300
	}
	if c.IPv6Enabled {
		if c.InstanceType != "ec2" {
			return errors.New("仅 EC2 支持 IPv6 自动更换")
		}
		if c.IPv6Threshold < 1 || c.IPv6Threshold > 720 || c.IPv6Cooldown < 30 || c.IPv6Cooldown > 86400 {
			return errors.New("IPv6 失败次数或冷却时间无效")
		}
		if !PublicIPv6(c.IPv6Target) {
			return errors.New("检测目标须为公网 IPv6 地址")
		}
		c.IPv6Target = netip.MustParseAddr(c.IPv6Target).String()
		if c.IPv6Source != "" {
			if !PublicIPv6(c.IPv6Source) {
				return errors.New("托管地址须为公网 IPv6")
			}
			c.IPv6Source = netip.MustParseAddr(c.IPv6Source).String()
			if c.IPv6Target == c.IPv6Source {
				return errors.New("检测目标与托管地址相同")
			}
		}
	}
	active := c.Enabled || c.IPv6Enabled
	if c.Enabled && c.TargetIP == "" || active && c.AuthToken == "" && c.ShareGroupToken == "" {
		return errors.New("请填写检测 IP、实例信息以及小助理认证 Token 或分享组 Token")
	}
	if active && c.BindingMode == "profile" && c.ProfileID == "" {
		return errors.New("请填写小助理实例档案 ID")
	}
	if active && c.BindingMode == "instance" && (c.AccountID == "" && c.ShareGroupToken == "" || c.RegionName == "" || c.InstanceID == "") {
		return errors.New("请填写小助理账号、地区和实例标识；使用分享凭证时账号可留空")
	}
	return nil
}

// ResourceKey intentionally excludes credentials and config revision. Updating
// a token or threshold must not forget an in-flight cloud operation.
func (c Config) ResourceKey() string {
	resource := []string{c.InstanceType, c.AccountID, c.RegionName, c.InstanceID}
	if c.BindingMode == "profile" {
		resource = []string{c.InstanceType, "profile", c.ProfileID}
	}
	b, _ := json.Marshal(resource)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Instance is an immutable cloud operation target, without authentication secrets.
type Instance struct {
	Type       string `json:"instance_type"`
	AccountID  string `json:"account_id"`
	RegionName string `json:"region_name"`
	ID         string `json:"instance_id"`
}

func (c Config) ForInstance(instance Instance) Config {
	if instance.Type != "" {
		c.InstanceType = instance.Type
	}
	c.BindingMode = "instance"
	c.ProfileID = ""
	c.AccountID, c.RegionName, c.InstanceID = instance.AccountID, instance.RegionName, instance.ID
	return c
}
