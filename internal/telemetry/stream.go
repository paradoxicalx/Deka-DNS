package telemetry

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/deka-dns/deka-dns/internal/edge"
)

const (
	// DefaultStreamMaxPerSec is the default per-subscriber live stream rate cap (events/sec).
	DefaultStreamMaxPerSec = 50
	// MaxStreamMaxPerSec is the upper bound for per-subscriber live stream rate cap (events/sec).
	MaxStreamMaxPerSec = 100

	defaultStreamBufSize = 128
	maxStreamDomainLen   = 512
)

var _ EventPublisher = (*StreamHub)(nil)

// StreamFilter specifies server-side RAM filtering and throttling options for a live query subscriber.
type StreamFilter struct {
	Domain      string `json:"domain,omitempty"`
	ClientIP    string `json:"client_ip,omitempty"`
	SubnetGroup string `json:"subnet_group,omitempty"`
	QType       string `json:"qtype,omitempty"`
	Rcode       string `json:"rcode,omitempty"`
	Action      string `json:"action,omitempty"`
	OnlyBlocked bool   `json:"only_blocked,omitempty"`
	MaxPerSec   int    `json:"max_per_sec,omitempty"`
	Paused      bool   `json:"paused,omitempty"`
}

// StreamMessage wraps a matched query event delivered to a live WebSocket subscriber.
type StreamMessage struct {
	Event   edge.QueryEvent `json:"event"`
	Dropped uint64          `json:"dropped,omitempty"`
}

// CompiledFilter is a validated, pre-normalized filter evaluated in RAM against edge.QueryEvent.
type CompiledFilter struct {
	hasDomain          bool
	domainWildcard     bool
	domainPattern      string
	domainPatternRunes []rune
	domainPatternASCII bool
	hasClientPrefix    bool
	clientPrefix    netip.Prefix
	subnetGroup     string
	qtype           string
	rcode           string
	action          string
	onlyBlocked     bool
	maxPerSec       int
	paused          bool
}

// CompileFilter validates and normalizes f into a CompiledFilter.
// Patterns containing '*' or '?' perform full wildcard glob matching; literal domain patterns
// perform case-insensitive substring matching (with "." matching root queries exactly).
// ClientIP accepts either a CIDR prefix or a single IPv4/IPv6 address.
func CompileFilter(f StreamFilter) (CompiledFilter, error) {
	var cf CompiledFilter

	if rawDomain := strings.TrimSpace(f.Domain); rawDomain != "" {
		norm := normalizeDomain(rawDomain)
		if len(norm) > maxStreamDomainLen {
			return CompiledFilter{}, fmt.Errorf("domain filter exceeds %d bytes", maxStreamDomainLen)
		}
		cf.hasDomain = true
		cf.domainPattern = norm
		cf.domainWildcard = strings.ContainsAny(norm, "*?")
		if cf.domainWildcard {
			cf.domainPatternASCII = isASCII(norm)
			cf.domainPatternRunes = []rune(norm)
		}
	}

	if rawIP := strings.TrimSpace(f.ClientIP); rawIP != "" {
		pfx, err := parseFilterPrefix(rawIP)
		if err != nil {
			return CompiledFilter{}, err
		}
		cf.hasClientPrefix = true
		cf.clientPrefix = pfx
	}

	cf.subnetGroup = strings.ToLower(strings.TrimSpace(f.SubnetGroup))
	if q := strings.TrimSpace(f.QType); q != "" {
		cf.qtype = normalizeToken(q)
	}
	if r := strings.TrimSpace(f.Rcode); r != "" {
		cf.rcode = normalizeToken(r)
	}
	if a := strings.TrimSpace(f.Action); a != "" {
		cf.action = strings.ToLower(a)
	}
	cf.onlyBlocked = f.OnlyBlocked

	maxPerSec := f.MaxPerSec
	if maxPerSec <= 0 {
		maxPerSec = DefaultStreamMaxPerSec
	} else if maxPerSec > MaxStreamMaxPerSec {
		maxPerSec = MaxStreamMaxPerSec
	}
	cf.maxPerSec = maxPerSec
	cf.paused = f.Paused

	return cf, nil
}

// MaxPerSec returns the normalized per-second delivery cap in [1, 100].
func (cf CompiledFilter) MaxPerSec() int {
	return cf.maxPerSec
}

// Paused reports whether delivery is paused for this filter.
func (cf CompiledFilter) Paused() bool {
	return cf.paused
}

// Match reports whether ev satisfies all compiled filter predicates.
func (cf CompiledFilter) Match(ev edge.QueryEvent) bool {
	if cf.paused {
		return false
	}
	if cf.hasDomain {
		dom := normalizeDomain(ev.Domain)
		if cf.domainWildcard {
			if !matchGlob(cf.domainPattern, cf.domainPatternRunes, cf.domainPatternASCII, dom) {
				return false
			}
		} else if cf.domainPattern == "." {
			if dom != "." {
				return false
			}
		} else if !strings.Contains(dom, cf.domainPattern) {
			return false
		}
	}
	if cf.hasClientPrefix {
		addr, err := netip.ParseAddr(strings.TrimSpace(ev.ClientIP))
		if err != nil || !cf.clientPrefix.Contains(addr.Unmap()) {
			return false
		}
	}
	if cf.subnetGroup != "" && strings.ToLower(strings.TrimSpace(ev.SubnetGroup)) != cf.subnetGroup {
		return false
	}
	if cf.qtype != "" && normalizeToken(ev.QType) != cf.qtype {
		return false
	}
	if cf.rcode != "" && normalizeToken(ev.Rcode) != cf.rcode {
		return false
	}
	if cf.action != "" && strings.ToLower(strings.TrimSpace(ev.Action)) != cf.action {
		return false
	}
	if cf.onlyBlocked && !isBlockedEvent(ev.Action, ev.RuleSource) {
		return false
	}
	return true
}

// Subscriber represents an active live stream consumer with its own filter, throttle window, and bounded queue.
type Subscriber struct {
	hub     *StreamHub
	ch      chan StreamMessage
	dropped atomic.Uint64

	mu          sync.Mutex
	filter      CompiledFilter
	windowInit  bool
	windowSec   int64
	windowCount int
	closed      bool
}

// C returns the read-only channel delivering filtered StreamMessage entries.
func (s *Subscriber) C() <-chan StreamMessage {
	return s.ch
}

// UpdateFilter validates and atomically swaps the subscriber's live filter without disconnecting.
func (s *Subscriber) UpdateFilter(f StreamFilter) error {
	cf, err := CompileFilter(f)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("telemetry stream subscriber is closed")
	}
	s.filter = cf
	return nil
}

// Dropped returns the cumulative count of matched events dropped due to rate-limiting or a full channel.
func (s *Subscriber) Dropped() uint64 {
	return s.dropped.Load()
}

// Close unsubscribes and closes the subscriber's channel idempotently.
func (s *Subscriber) Close() {
	if s == nil {
		return
	}
	if s.hub != nil {
		s.hub.Unsubscribe(s)
		return
	}
	s.closeOnce()
}

func (s *Subscriber) closeOnce() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
}

func (s *Subscriber) deliver(events []edge.QueryEvent, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.filter.paused {
		return
	}

	nowSec := now.Unix()
	if !s.windowInit || s.windowSec != nowSec {
		s.windowInit = true
		s.windowSec = nowSec
		s.windowCount = 0
	}

	for _, ev := range events {
		if !s.filter.Match(ev) {
			continue
		}
		if s.windowCount >= s.filter.maxPerSec {
			s.dropped.Add(1)
			continue
		}
		msg := StreamMessage{
			Event:   ev,
			Dropped: s.dropped.Load(),
		}
		select {
		case s.ch <- msg:
			s.windowCount++
		default:
			s.dropped.Add(1)
		}
	}
}

// StreamHub fans out drained QueryEvent batches to live subscribers using per-subscriber
// RAM filtering, per-second rate throttling, and non-blocking bounded channels.
type StreamHub struct {
	bufSize int
	nowFn   func() time.Time
	maxSubs int

	mu     sync.RWMutex
	subs   map[*Subscriber]struct{}
	closed bool
}

// defaultMaxSubscribers bounds live stream subscribers per node. Every subscriber evaluates its
// filter against every drained event, so an unbounded number lets a few clients burn the CPU the
// control plane needs for telemetry ingestion.
const defaultMaxSubscribers = 64

// ErrTooManySubscribers is returned by Subscribe when the hub is at its subscriber limit.
var ErrTooManySubscribers = errors.New("telemetry stream: too many live subscribers")

// SetMaxSubscribers changes the subscriber limit; values below 1 restore the default.
func (h *StreamHub) SetMaxSubscribers(n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n < 1 {
		n = defaultMaxSubscribers
	}
	h.maxSubs = n
}

// NewStreamHub constructs a StreamHub with per-subscriber channel buffer size bufSize.
// If bufSize <= 0, a default buffer size of 128 is used.
func NewStreamHub(bufSize int) *StreamHub {
	if bufSize <= 0 {
		bufSize = defaultStreamBufSize
	}
	return &StreamHub{
		bufSize: bufSize,
		nowFn:   time.Now,
		maxSubs: defaultMaxSubscribers,
		subs:    make(map[*Subscriber]struct{}),
	}
}

// Subscribe validates f and registers a new live Subscriber on the hub.
func (h *StreamHub) Subscribe(f StreamFilter) (*Subscriber, error) {
	cf, err := CompileFilter(f)
	if err != nil {
		return nil, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil, errors.New("telemetry stream hub is closed")
	}
	if len(h.subs) >= h.maxSubs {
		return nil, ErrTooManySubscribers
	}

	sub := &Subscriber{
		hub:    h,
		ch:     make(chan StreamMessage, h.bufSize),
		filter: cf,
	}
	h.subs[sub] = struct{}{}
	return sub, nil
}

// Unsubscribe removes sub from the hub and closes its channel idempotently.
func (h *StreamHub) Unsubscribe(sub *Subscriber) {
	if sub == nil || sub.hub != h {
		return
	}
	h.mu.Lock()
	if h.subs != nil {
		delete(h.subs, sub)
	}
	h.mu.Unlock()

	sub.closeOnce()
}

// SubscriberCount returns the number of active subscribers.
func (h *StreamHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

// Publish evaluates each subscriber's CompiledFilter in RAM before enforcing per-subscriber
// rate limits and non-blocking channel sends. Slow or disconnected subscribers never block Publish.
func (h *StreamHub) Publish(events []edge.QueryEvent) {
	if len(events) == 0 {
		return
	}

	h.mu.RLock()
	if h.closed || len(h.subs) == 0 {
		h.mu.RUnlock()
		return
	}
	subs := make([]*Subscriber, 0, len(h.subs))
	for s := range h.subs {
		subs = append(subs, s)
	}
	now := h.nowFn()
	h.mu.RUnlock()

	for _, s := range subs {
		s.deliver(events, now)
	}
}

// Close closes the hub and all currently active subscribers idempotently.
func (h *StreamHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	subs := make([]*Subscriber, 0, len(h.subs))
	for s := range h.subs {
		subs = append(subs, s)
	}
	h.subs = nil
	h.mu.Unlock()

	for _, s := range subs {
		s.closeOnce()
	}
}

func parseFilterPrefix(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid client_ip CIDR %q: %w", raw, err)
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		return pfx.Masked(), nil
	}

	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid client_ip %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// matchGlob matches pattern against s where '*' matches zero or more runes (including '.')
// and '?' matches any single rune, using linear two-pointer backtracking without regex overhead.
func matchGlob(pattern string, patternRunes []rune, patternASCII bool, s string) bool {
	if patternASCII && isASCII(s) {
		pi, ti := 0, 0
		starIdx, matchIdx := -1, 0

		for ti < len(s) {
			if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[ti]) {
				pi++
				ti++
			} else if pi < len(pattern) && pattern[pi] == '*' {
				starIdx = pi
				matchIdx = ti
				pi++
			} else if starIdx != -1 {
				pi = starIdx + 1
				matchIdx++
				ti = matchIdx
			} else {
				return false
			}
		}

		for pi < len(pattern) && pattern[pi] == '*' {
			pi++
		}
		return pi == len(pattern)
	}

	p := patternRunes
	if len(p) == 0 && len(pattern) > 0 {
		p = []rune(pattern)
	}
	t := []rune(s)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0

	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}

	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
