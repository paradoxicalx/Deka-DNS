package api

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	loginHashSlots = 4 // concurrent Argon2id verifications (about 64 MiB each)

	loginIPWindow      = 10 * time.Minute
	loginIPMaxFailures = 10
	loginIPBlock       = 10 * time.Minute

	loginUserWindow      = 10 * time.Minute
	loginUserMaxFailures = 20
	loginUserBlock       = time.Minute

	loginLimiterMaxEntries = 10_000
)

type loginLimiterConfig struct {
	Window      time.Duration
	MaxFailures int
	Block       time.Duration
	MaxEntries  int
}

type loginEntry struct {
	count        int
	windowStart  time.Time
	blockedUntil time.Time
}

// loginLimiter counts failed logins per key inside a sliding window and blocks the key for a
// fixed duration once MaxFailures is reached. Its memory is bounded by MaxEntries.
type loginLimiter struct {
	mu      sync.Mutex
	cfg     loginLimiterConfig
	now     func() time.Time
	entries map[string]*loginEntry
}

func newLoginLimiter(cfg loginLimiterConfig) *loginLimiter {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = loginLimiterMaxEntries
	}
	return &loginLimiter{cfg: cfg, now: time.Now, entries: make(map[string]*loginEntry)}
}

// blockedFor returns how long key stays blocked, or 0 when it may attempt a login.
func (l *loginLimiter) blockedFor(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		return 0
	}
	if remaining := e.blockedUntil.Sub(l.now()); remaining > 0 {
		return remaining
	}
	return 0
}

// recordFailure registers one failed attempt and reports whether this call started a new block.
func (l *loginLimiter) recordFailure(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e := l.entries[key]
	if e == nil {
		l.makeRoomLocked(now)
		e = &loginEntry{windowStart: now}
		l.entries[key] = e
	}
	if now.Before(e.blockedUntil) {
		return false
	}
	if now.Sub(e.windowStart) > l.cfg.Window {
		e.count = 0
		e.windowStart = now
	}
	e.count++
	if e.count >= l.cfg.MaxFailures {
		e.blockedUntil = now.Add(l.cfg.Block)
		e.count = 0
		e.windowStart = now
		return true
	}
	return false
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *loginLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// makeRoomLocked keeps the map below MaxEntries: expired entries go first, then entries
// that are not currently blocking anyone, and only as a last resort an arbitrary one.
func (l *loginLimiter) makeRoomLocked(now time.Time) {
	if len(l.entries) < l.cfg.MaxEntries {
		return
	}
	for k, e := range l.entries {
		if !now.Before(e.blockedUntil) && now.Sub(e.windowStart) > l.cfg.Window {
			delete(l.entries, k)
		}
	}
	for k, e := range l.entries {
		if len(l.entries) < l.cfg.MaxEntries {
			return
		}
		if !now.Before(e.blockedUntil) {
			delete(l.entries, k)
		}
	}
	for k := range l.entries {
		if len(l.entries) < l.cfg.MaxEntries {
			return
		}
		delete(l.entries, k)
	}
}

// loginClientKey derives the throttling key from the TCP peer address. Forwarded headers are
// deliberately ignored because the control plane is reached directly. IPv6 clients are grouped
// by /64 so rotating addresses inside one prefix does not evade the limit.
func loginClientKey(remoteAddr string) string {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}
