package iprecovery

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"
)

func PublicIPv6(value string) bool {
	a, err := netip.ParseAddr(value)
	return err == nil && a.Is6() && a.Zone() == "" && a.As16()[0]&0xe0 == 0x20
}

type IPv6API interface {
	Resolve(context.Context, Config) (Instance, error)
	Addresses(context.Context, Config) ([]string, error)
	Assign(context.Context, Config) error
	Unassign(context.Context, Config, string) error
}

func (c *Client) Addresses(ctx context.Context, cfg Config) ([]string, error) {
	var data struct {
		Camel []string `json:"ipv6Addresses"`
		Snake []string `json:"ipv6_addresses"`
	}
	if err := c.call(ctx, cfg, http.MethodGet, instancePath(cfg), nil, &data); err != nil {
		return nil, err
	}
	addresses := data.Camel
	if addresses == nil {
		addresses = data.Snake
	}
	if addresses == nil {
		return nil, errors.New("小助理未返回实例 IPv6 列表")
	}
	for i, v := range addresses {
		if !PublicIPv6(v) {
			return nil, errors.New("实例 IPv6 地址格式异常")
		}
		addresses[i] = netip.MustParseAddr(v).String()
	}
	return addresses, nil
}

func (c *Client) Assign(ctx context.Context, cfg Config) error {
	if cfg.InstanceType != "ec2" || cfg.InstanceID == "" {
		return errors.New("需要 EC2 实例")
	}
	return c.call(ctx, cfg, http.MethodPut, instancePath(cfg)+"/ipv6/addresses", nil, nil)
}
func (c *Client) Unassign(ctx context.Context, cfg Config, old string) error {
	if cfg.InstanceType != "ec2" || cfg.InstanceID == "" || !PublicIPv6(old) {
		return errors.New("旧 IPv6 地址无效")
	}
	return c.call(ctx, cfg, http.MethodDelete, instancePath(cfg)+"/ipv6/addresses?address="+url.QueryEscape(old), nil, nil)
}

// IPv6State is persisted by the panel before either mutation. Only the
// original address is eligible for removal, never other addresses on the ENI.
type IPv6State struct {
	Status
	Current string   `json:"current"`
	Phase   string   `json:"phase,omitempty"`
	Before  []string `json:"before,omitempty"`
}

func (s IPv6State) Source(cfg Config) string {
	if s.Phase == "verify" || s.Phase == "dns" || s.Phase == "remove" || s.Phase == "uncertain" && s.Current == s.NewIP && s.NewIP != "" {
		return s.NewIP
	}
	if s.Current != "" && cfg.IPv6Source != "" {
		return s.Current
	}
	return cfg.IPv6Source
}
func (s IPv6State) DNSAddress() string {
	if s.Phase == "dns" || s.Phase == "remove" {
		return s.NewIP
	}
	return s.Current
}

type Sample6 struct {
	Checked   int64  `json:"checked"`
	Source    string `json:"source"`
	Reachable bool   `json:"reachable"`
	Error     string `json:"error"`
}

type IPv6Runner struct {
	DeferChange bool
	Config      Config
	API         IPv6API
	Save        func(IPv6State) error
	DNSReady    func(context.Context, string) (bool, error)
}

// Step consumes a fresh, source-bound observation. While an operation is
// unresolved only read-only reconciliation runs, even after panel restart.
func (r IPv6Runner) Step(ctx context.Context, s IPv6State, o Sample6, now time.Time) error {
	cfg := r.Config
	if !cfg.IPv6Enabled || cfg.InstanceType != "ec2" {
		return nil
	}
	if o.Checked <= s.CheckedUnix || o.Checked < now.Unix()-20 || o.Checked > now.Unix()+5 {
		return nil
	}
	if src := s.Source(cfg); src != "" && o.Source != src && o.Error == "" {
		return nil
	}
	s.Generation = cfg.Generation
	previousChecked := s.CheckedUnix
	s.CheckedUnix = o.Checked
	s.Reachable = o.Reachable
	emit := func(state, msg string) error {
		s.State, s.Error = state, msg
		return r.Save(s)
	}
	if s.Phase == "uncertain" {
		return emit("uncertain", s.Error)
	}
	if s.Phase != "" && now.Unix()-s.LastAttemptUnix > 600 {
		if s.Phase == "remove" {
			s.Current = s.NewIP
		}
		s.Phase = "uncertain"
		return emit("uncertain", "IPv6 换址超时，已停止自动操作")
	}
	if s.Phase == "" {
		if previousChecked > 0 && o.Checked-previousChecked > 20 {
			s.Failures = 0
		}
		if o.Error != "" || !PublicIPv6(o.Source) {
			s.Failures = 0
			return emit("error", o.Error)
		}
		if s.Current != o.Source {
			s.Current = o.Source
			s.Failures = 0
		}
		if o.Reachable {
			s.Failures = 0
		} else {
			s.Failures = min(s.Failures+1, cfg.IPv6Threshold)
		}
		if now.Unix() < s.CooldownUntilUnix {
			return emit("cooldown", "")
		}
		if o.Reachable {
			return emit("healthy", "")
		}
		if s.Failures < cfg.IPv6Threshold || r.DeferChange {
			return emit("unreachable", "")
		}
		s.Failures = 0
		s.LastAttemptUnix = now.Unix()
		s.CooldownUntilUnix = s.LastAttemptUnix + int64(cfg.IPv6Cooldown)
	}
	inst, err := r.API.Resolve(ctx, cfg)
	if err != nil {
		return emit("error", "无法解析 EC2 实例或档案")
	}
	if s.Phase != "" && (inst.ID != s.InstanceID || inst.AccountID != s.AccountID || inst.RegionName != s.RegionName) {
		s.Phase = ""
		s.Before = nil
		s.Current = ""
		s.OldIP = ""
		s.NewIP = ""
		s.Failures = 0
		s.CooldownUntilUnix = now.Unix() + int64(cfg.IPv6Cooldown)
		return emit("cooldown", "档案已切换，原实例任务已停止")
	}
	if (s.Phase == "verify" || s.Phase == "dns") && (o.Error != "" || !o.Reachable || o.Source != s.NewIP) {
		return emit("waiting", "等待节点使用新 IPv6 连通检测目标")
	}
	s.InstanceID, s.AccountID, s.RegionName = inst.ID, inst.AccountID, inst.RegionName
	target := cfg.ForInstance(inst)
	ips, err := r.API.Addresses(ctx, target)
	if err != nil {
		return emit("error", err.Error())
	}
	switch s.Phase {
	case "":
		if !slices.Contains(ips, s.Current) || cfg.IPv6Source == "" && len(ips) != 1 {
			return emit("error", "实例与节点地址不一致，或有多个未指定的 IPv6")
		}
		s.Before = ips
		s.OldIP = s.Current
		s.NewIP = ""
		s.Phase = "assign"
		if err = emit("changing", ""); err != nil {
			return err
		}
		if err = r.API.Assign(ctx, target); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != 408 {
				s.Phase = ""
				s.Before = nil
				return emit("error", err.Error())
			}
			return emit("waiting", "分配请求结果待确认")
		}
		return nil
	case "assign":
		added := ""
		for _, ip := range ips {
			if slices.Contains(s.Before, ip) {
				continue
			}
			if added != "" {
				s.Phase = "uncertain"
				return emit("uncertain", "发现多个新增 IPv6，已保留原地址")
			}
			added = ip
		}
		if added == "" {
			return emit("waiting", "等待小助理返回新 IPv6")
		}
		if !slices.Contains(ips, s.OldIP) {
			s.Phase = "uncertain"
			return emit("uncertain", "原 IPv6 已不存在")
		}
		s.NewIP = added
		s.Phase = "verify"
		return emit("waiting", "等待新 IPv6 生效")
	case "verify", "dns", "remove":
		if !slices.Contains(ips, s.NewIP) {
			s.Phase = "uncertain"
			return emit("uncertain", "实例已不再持有新 IPv6")
		}
		if s.Phase == "verify" {
			s.Phase = "dns"
			return emit("waiting", "正在同步 AAAA 记录")
		}
		if s.Phase == "dns" {
			if s.OldIP == s.NewIP || !slices.Contains(s.Before, s.OldIP) || slices.Contains(s.Before, s.NewIP) || !PublicIPv6(s.NewIP) {
				s.Phase = "uncertain"
				return emit("uncertain", "无法确认托管地址归属")
			}
			ready, err := r.DNSReady(ctx, s.NewIP)
			if err != nil || !ready {
				return emit("waiting", "等待关联的 AAAA 记录同步成功")
			}
			if !slices.Contains(ips, s.OldIP) {
				s.Phase = "uncertain"
				return emit("uncertain", "原 IPv6 已发生变化")
			}
			s.Phase = "remove"
			if err = emit("changing", ""); err != nil {
				return err
			}
			if err = r.API.Unassign(ctx, target, s.OldIP); err != nil {
				var apiErr *APIError
				if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != 408 {
					s.Current = s.NewIP
					s.Phase = "uncertain"
					return emit("uncertain", "新 IPv6 已生效，旧地址解绑失败："+err.Error())
				}
				return emit("waiting", "解绑请求待确认，主 IPv6 可能无法解绑")
			}
			return nil
		}
		if slices.Contains(ips, s.OldIP) {
			return emit("waiting", "等待旧 IPv6 解绑")
		}
		s.Current = s.NewIP
		s.Before = nil
		s.Phase = ""
		s.LastChangedUnix = now.Unix()
		s.CooldownUntilUnix = s.LastChangedUnix + int64(cfg.IPv6Cooldown)
		return emit("cooldown", "")
	}
	return emit("error", "未知 IPv6 任务状态")
}
