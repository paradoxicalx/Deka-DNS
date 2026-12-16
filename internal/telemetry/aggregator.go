package telemetry

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	// DefaultTopKCap caps unique domain and client IP buckets per UTC hour before folding into OtherBucket.
	DefaultTopKCap = 50000
	// OtherBucket is the overflow bucket key used when unique domains or client IPs exceed maxTopK in an hour.
	OtherBucket = "__other__"

	secondsPerHour      int64 = 3600
	seenRetentionHours  int64 = 2
	defaultFlushTimeout       = 5 * time.Second
	defaultStartTick          = 10 * time.Second
)

type qtypeKey struct {
	qtype string
	rcode string
}

type hourBucket struct {
	domains map[string]*store.DomainHourlyStat
	clients map[string]*store.ClientHourlyStat
	subnets map[string]*store.SubnetHourlyStat
	qtypes  map[qtypeKey]*store.QTypeHourlyStat
}

func newHourBucket() *hourBucket {
	return &hourBucket{
		domains: make(map[string]*store.DomainHourlyStat),
		clients: make(map[string]*store.ClientHourlyStat),
		subnets: make(map[string]*store.SubnetHourlyStat),
		qtypes:  make(map[qtypeKey]*store.QTypeHourlyStat),
	}
}

// Aggregator maintains exact in-memory hourly query rollups with a per-hour Top-K cardinality cap
// for domains and client IPs, overflowing excess unique keys into OtherBucket.
type Aggregator struct {
	store   *store.Store
	maxTopK int

	// Lock order invariant: flushMu -> mu (Ingest only acquires mu and never blocks on SQLite I/O).
	flushMu      sync.Mutex
	mu           sync.Mutex
	hours        map[int64]*hourBucket
	seenDomains  map[int64]map[string]struct{}
	seenClients  map[int64]map[string]struct{}
	latestHourTS int64
}

// NewAggregator constructs an hourly telemetry pre-aggregator writing to st.
// If maxTopK <= 0, DefaultTopKCap (50,000) is used.
func NewAggregator(st *store.Store, maxTopK int) *Aggregator {
	if maxTopK <= 0 {
		maxTopK = DefaultTopKCap
	}
	return &Aggregator{
		store:       st,
		maxTopK:     maxTopK,
		hours:       make(map[int64]*hourBucket),
		seenDomains: make(map[int64]map[string]struct{}),
		seenClients: make(map[int64]map[string]struct{}),
	}
}

// Ingest normalizes and folds query events into exact per-hour rollup deltas.
func (a *Aggregator) Ingest(events []edge.QueryEvent) {
	if len(events) == 0 {
		return
	}

	nowFallback := time.Now().Unix()
	maxReasonableTS := nowFallback + 86400

	a.mu.Lock()
	defer a.mu.Unlock()

	for _, ev := range events {
		ts := ev.Ts
		if ts <= 0 {
			ts = nowFallback
		}
		hourTS := utcHourFloor(ts)
		if ts <= maxReasonableTS && hourTS > a.latestHourTS {
			a.latestHourTS = hourTS
		}

		domain := a.resolveCapKeyLocked(a.seenDomains, hourTS, normalizeDomain(ev.Domain))
		clientIP := a.resolveCapKeyLocked(a.seenClients, hourTS, strings.TrimSpace(ev.ClientIP))
		subnetGroup := strings.TrimSpace(ev.SubnetGroup)
		qtype := normalizeToken(ev.QType)
		rcode := normalizeToken(ev.Rcode)

		blocked := isBlockedEvent(ev.Action, ev.RuleSource)
		isRefused := rcode == "REFUSED" || strings.EqualFold(strings.TrimSpace(ev.Action), "refuse")
		isError := rcode == "SERVFAIL" || rcode == "REFUSED"
		latencyUs := clampInt64(ev.LatencyUs)

		bucket := a.ensureHourBucketLocked(hourTS)

		dStat := bucket.domains[domain]
		if dStat == nil {
			dStat = &store.DomainHourlyStat{HourTS: hourTS, Domain: domain}
			bucket.domains[domain] = dStat
		}
		dStat.TotalCount++
		if blocked {
			dStat.BlockedCount++
		}
		if ev.CacheHit {
			dStat.CacheHitCount++
		}
		if isError {
			dStat.ErrorCount++
		}
		dStat.LatencySumUs += latencyUs

		cStat := bucket.clients[clientIP]
		if cStat == nil {
			cStat = &store.ClientHourlyStat{HourTS: hourTS, ClientIP: clientIP}
			bucket.clients[clientIP] = cStat
		}
		if clientIP != OtherBucket && subnetGroup != "" {
			cStat.SubnetGroup = subnetGroup
		}
		cStat.TotalCount++
		if blocked {
			cStat.BlockedCount++
		}
		if isError {
			cStat.ErrorCount++
		}
		if isRefused {
			cStat.RefusedCount++
		}
		if ts > cStat.LastSeenTS {
			cStat.LastSeenTS = ts
		}

		sStat := bucket.subnets[subnetGroup]
		if sStat == nil {
			sStat = &store.SubnetHourlyStat{HourTS: hourTS, SubnetGroup: subnetGroup}
			bucket.subnets[subnetGroup] = sStat
		}
		sStat.TotalCount++
		if blocked {
			sStat.BlockedCount++
		}
		if isError {
			sStat.ErrorCount++
		}

		qk := qtypeKey{qtype: qtype, rcode: rcode}
		qStat := bucket.qtypes[qk]
		if qStat == nil {
			qStat = &store.QTypeHourlyStat{HourTS: hourTS, QType: qtype, Rcode: rcode}
			bucket.qtypes[qk] = qStat
		}
		qStat.TotalCount++
	}
}

// Flush atomically drains accumulated hourly deltas and persists them via UpsertHourlyRollups.
// If persistence fails, drained deltas are restored into the pending accumulator so no counts are lost.
func (a *Aggregator) Flush(ctx context.Context) error {
	if a.store == nil {
		return errors.New("telemetry aggregator: store is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	a.flushMu.Lock()
	defer a.flushMu.Unlock()

	a.mu.Lock()
	if len(a.hours) == 0 {
		a.pruneSeenSetsLocked()
		a.mu.Unlock()
		return nil
	}
	drained := a.hours
	a.hours = make(map[int64]*hourBucket)
	a.mu.Unlock()

	domains, clients, subnets, qtypes := flattenBuckets(drained)
	if err := a.store.UpsertHourlyRollups(ctx, domains, clients, subnets, qtypes); err != nil {
		a.mu.Lock()
		a.restoreBucketsLocked(drained)
		a.mu.Unlock()
		return err
	}

	a.mu.Lock()
	a.pruneSeenSetsLocked()
	a.mu.Unlock()
	return nil
}

// Start periodically flushes accumulated rollups on flushInterval and performs a final flush when ctx is cancelled.
func (a *Aggregator) Start(ctx context.Context, flushInterval time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	if flushInterval <= 0 {
		flushInterval = defaultStartTick
	}

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultFlushTimeout)
			_ = a.Flush(shutdownCtx)
			cancel()
			return
		case <-ticker.C:
			_ = a.Flush(ctx)
		}
	}
}

func (a *Aggregator) ensureHourBucketLocked(hourTS int64) *hourBucket {
	b := a.hours[hourTS]
	if b == nil {
		b = newHourBucket()
		a.hours[hourTS] = b
	}
	return b
}

func (a *Aggregator) resolveCapKeyLocked(seenByHour map[int64]map[string]struct{}, hourTS int64, key string) string {
	if key == OtherBucket {
		return OtherBucket
	}
	seen := seenByHour[hourTS]
	if seen == nil {
		seen = make(map[string]struct{})
		seenByHour[hourTS] = seen
	}
	if _, ok := seen[key]; ok {
		return key
	}
	if len(seen) < a.maxTopK {
		seen[key] = struct{}{}
		return key
	}
	return OtherBucket
}

func (a *Aggregator) restoreBucketsLocked(drained map[int64]*hourBucket) {
	for hourTS, src := range drained {
		dst := a.ensureHourBucketLocked(hourTS)
		for dom, s := range src.domains {
			key := a.resolveCapKeyLocked(a.seenDomains, hourTS, dom)
			cur := dst.domains[key]
			if cur == nil {
				cur = &store.DomainHourlyStat{HourTS: hourTS, Domain: key}
				dst.domains[key] = cur
			}
			cur.TotalCount += s.TotalCount
			cur.BlockedCount += s.BlockedCount
			cur.CacheHitCount += s.CacheHitCount
			cur.ErrorCount += s.ErrorCount
			cur.LatencySumUs += s.LatencySumUs
		}
		for ip, s := range src.clients {
			key := a.resolveCapKeyLocked(a.seenClients, hourTS, ip)
			cur := dst.clients[key]
			if cur == nil {
				cur = &store.ClientHourlyStat{HourTS: hourTS, ClientIP: key}
				dst.clients[key] = cur
			}
			if key != OtherBucket && cur.SubnetGroup == "" && s.SubnetGroup != "" {
				cur.SubnetGroup = s.SubnetGroup
			}
			cur.TotalCount += s.TotalCount
			cur.BlockedCount += s.BlockedCount
			cur.ErrorCount += s.ErrorCount
			cur.RefusedCount += s.RefusedCount
			if s.LastSeenTS > cur.LastSeenTS {
				cur.LastSeenTS = s.LastSeenTS
			}
		}
		for sg, s := range src.subnets {
			cur := dst.subnets[sg]
			if cur == nil {
				cur = &store.SubnetHourlyStat{HourTS: hourTS, SubnetGroup: sg}
				dst.subnets[sg] = cur
			}
			cur.TotalCount += s.TotalCount
			cur.BlockedCount += s.BlockedCount
			cur.ErrorCount += s.ErrorCount
		}
		for qk, s := range src.qtypes {
			cur := dst.qtypes[qk]
			if cur == nil {
				cur = &store.QTypeHourlyStat{HourTS: hourTS, QType: qk.qtype, Rcode: qk.rcode}
				dst.qtypes[qk] = cur
			}
			cur.TotalCount += s.TotalCount
		}
	}
}

func (a *Aggregator) pruneSeenSetsLocked() {
	if a.latestHourTS == 0 {
		return
	}
	cutoff := a.latestHourTS - seenRetentionHours*secondsPerHour
	for hr := range a.seenDomains {
		if hr < cutoff {
			if _, pending := a.hours[hr]; !pending {
				delete(a.seenDomains, hr)
			}
		}
	}
	for hr := range a.seenClients {
		if hr < cutoff {
			if _, pending := a.hours[hr]; !pending {
				delete(a.seenClients, hr)
			}
		}
	}
}

func flattenBuckets(buckets map[int64]*hourBucket) (
	[]store.DomainHourlyStat,
	[]store.ClientHourlyStat,
	[]store.SubnetHourlyStat,
	[]store.QTypeHourlyStat,
) {
	var domainCount, clientCount, subnetCount, qtypeCount int
	for _, b := range buckets {
		domainCount += len(b.domains)
		clientCount += len(b.clients)
		subnetCount += len(b.subnets)
		qtypeCount += len(b.qtypes)
	}

	domains := make([]store.DomainHourlyStat, 0, domainCount)
	clients := make([]store.ClientHourlyStat, 0, clientCount)
	subnets := make([]store.SubnetHourlyStat, 0, subnetCount)
	qtypes := make([]store.QTypeHourlyStat, 0, qtypeCount)

	for _, b := range buckets {
		for _, d := range b.domains {
			domains = append(domains, *d)
		}
		for _, c := range b.clients {
			clients = append(clients, *c)
		}
		for _, sn := range b.subnets {
			subnets = append(subnets, *sn)
		}
		for _, q := range b.qtypes {
			qtypes = append(qtypes, *q)
		}
	}

	slices.SortFunc(domains, func(a, b store.DomainHourlyStat) int {
		if c := cmp.Compare(a.HourTS, b.HourTS); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	slices.SortFunc(clients, func(a, b store.ClientHourlyStat) int {
		if c := cmp.Compare(a.HourTS, b.HourTS); c != 0 {
			return c
		}
		return cmp.Compare(a.ClientIP, b.ClientIP)
	})
	slices.SortFunc(subnets, func(a, b store.SubnetHourlyStat) int {
		if c := cmp.Compare(a.HourTS, b.HourTS); c != 0 {
			return c
		}
		return cmp.Compare(a.SubnetGroup, b.SubnetGroup)
	})
	slices.SortFunc(qtypes, func(a, b store.QTypeHourlyStat) int {
		if c := cmp.Compare(a.HourTS, b.HourTS); c != 0 {
			return c
		}
		if c := cmp.Compare(a.QType, b.QType); c != 0 {
			return c
		}
		return cmp.Compare(a.Rcode, b.Rcode)
	})

	return domains, clients, subnets, qtypes
}

func utcHourFloor(ts int64) int64 {
	return ts - ((ts%secondsPerHour + secondsPerHour) % secondsPerHour)
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	if d == "" || d == "." {
		return "."
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "."
	}
	return d
}

func normalizeToken(raw string) string {
	t := strings.ToUpper(strings.TrimSpace(raw))
	if t == "" {
		return "UNKNOWN"
	}
	return t
}

func isBlockedEvent(action, ruleSource string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "block", "blocked", "block_page_redirect", "nx_domain", "no_data", "cname_block", "cname":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(ruleSource)) {
	case "komdigi", "komdigi_rpz", "custom", "custom_blocklist":
		return true
	}
	return false
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
