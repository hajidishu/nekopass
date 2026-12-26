package iprecovery

import (
	"errors"
	"slices"
)

// The provider order seeds the slots. A successful replacement inherits its
// predecessor's number, even when EC2 appends it at the end of the list.
type SlotBook struct {
	Slots     map[int]IPv6State `json:"slots"`
	Addresses []string          `json:"addresses"`
	Instance  Instance          `json:"instance"`
	RefreshAt int64             `json:"refresh_at"`
	Changed   int64             `json:"last_changed_unix"`
}

func (b *SlotBook) Configure(prev, cfg Config) error {
	changed := prev.ResourceKey() != cfg.ResourceKey()
	slots := make(map[int]IPv6State)
	for n, v := range b.Slots {
		if v.Phase != "" && (changed || !slices.Contains(cfg.IPv6Ordinals, n)) {
			return errors.New("换址任务尚未结束，不能移除该序号或切换实例")
		}
	}
	if changed {
		*b = SlotBook{}
	}
	for _, n := range cfg.IPv6Ordinals {
		v := b.Slots[n]
		if !cfg.IPv6Enabled || prev.IPv6Target != cfg.IPv6Target {
			v.Failures = 0
		}
		if v.Phase == "" {
			v.State = "pending"
			v.Error = ""
		}
		slots[n] = v
	}
	b.Slots = slots
	b.RefreshAt = 0
	return nil
}

func (b SlotBook) Busy(except int) bool {
	for n, v := range b.Slots {
		if n != except && v.Phase != "" && v.Phase != "uncertain" {
			return true
		}
	}
	return false
}

// Reconcile only while no change is in flight. Never count a temporary
// extra address between assignment and unassignment as another slot.
func (b *SlotBook) Bind(inst Instance, ips []string, cfg Config, now int64) error {
	if b.Busy(0) {
		return nil
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		if !PublicIPv6(ip) || seen[ip] {
			return errors.New("实例 IPv6 列表异常")
		}
		seen[ip] = true
	}
	replaced := b.Instance.ID != "" && b.Instance != inst
	if replaced {
		b.Addresses = nil
		for n := range b.Slots {
			b.Slots[n] = IPv6State{Status: Status{CooldownUntilUnix: now + int64(cfg.IPv6Cooldown)}}
		}
	}
	b.Instance = inst
	// A pre-upgrade explicit source has priority over the provider's order.
	if len(b.Addresses) == 0 {
		b.Addresses = slices.Clone(ips)
		if first := b.Slots[1].Current; first != "" {
			if i := slices.Index(b.Addresses, first); i >= 0 {
				b.Addresses[0], b.Addresses[i] = first, b.Addresses[0]
			} else {
				b.Addresses = append([]string{first}, b.Addresses...)
			}
		}
	} else {
		for _, ip := range ips {
			if !slices.Contains(b.Addresses, ip) {
				b.Addresses = append(b.Addresses, ip)
			}
		}
	}
	for _, n := range cfg.IPv6Ordinals {
		v := b.Slots[n]
		if v.Phase != "" {
			continue
		}
		if n > len(b.Addresses) || !seen[b.Addresses[n-1]] {
			v.Current = ""
			v.Failures = 0
			v.State = "error"
			v.Error = "实例未分配此序号的 IPv6"
		} else {
			ip := b.Addresses[n-1]
			if v.Current != ip || v.Error == "实例未分配此序号的 IPv6" {
				v.Current = ip
				v.Failures = 0
				v.State = "checking"
				v.Error = ""
			}
		}
		b.Slots[n] = v
	}
	return nil
}
