package agent

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"golang.org/x/time/rate"
)

const BufferSize = 32 << 10

var ErrQuota = errors.New("forwarding is disabled or quota is exhausted")

type Account struct {
	mu      sync.Mutex
	policy  *pb.UserPolicy
	limiter *rate.Limiter
	active  atomic.Int64
	ips     map[string]int
}

func newAccount() *Account {
	return &Account{limiter: rate.NewLimiter(1, BufferSize)}
}

func (a *Account) configure(p *pb.UserPolicy) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.policy = p
	if p == nil {
		return
	}
	limit := rate.Limit(p.SpeedBps)
	if p.SpeedBps == 0 {
		limit = rate.Inf
	}
	a.limiter.SetLimit(limit)
	a.limiter.SetBurst(int(max(int64(BufferSize), min(p.SpeedBps/100, 1<<20))))
}

func (a *Account) validLocked() bool {
	return a.policy != nil && a.policy.Enabled && (a.policy.ExpiresUnix == 0 || time.Now().Unix() < a.policy.ExpiresUnix)
}

func (a *Account) valid() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.validLocked()
}

func (a *Account) acquire() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.validLocked() || a.policy.MaxConnections > 0 && a.active.Load() >= a.policy.MaxConnections {
		return false
	}
	a.active.Add(1)
	return true
}

func (a *Account) billingAllowed(rate int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.validLocked() && (rate == 0 || !a.policy.QuotaBlocked)
}

func (a *Account) addIP(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.validLocked() {
		return false
	}
	if a.ips == nil {
		a.ips = map[string]int{}
	}
	if a.ips[ip] == 0 && a.policy.IpLimit > 0 && len(a.ips) >= int(a.policy.IpLimit) {
		return false
	}
	a.ips[ip]++
	return true
}
func (a *Account) removeIP(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ips[ip]--
	if a.ips[ip] <= 0 {
		delete(a.ips, ip)
	}
}
