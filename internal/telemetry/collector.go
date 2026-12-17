package telemetry

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	defaultCollectInterval        = 5 * time.Second
	secondsPer5mBucket      int64 = 300
	procStatPath                  = "/proc/stat"
	procMeminfoPath               = "/proc/meminfo"
)

// HostMetrics holds point-in-time host CPU, memory, and disk utilization metrics.
type HostMetrics struct {
	CPUPct      float64 `json:"cpu_pct"`
	MemUsedMB   float64 `json:"mem_used_mb"`
	MemTotalMB  float64 `json:"mem_total_mb"`
	DiskUsedPct float64 `json:"disk_used_pct"`
}

// HostStatsReader reads host resource utilization metrics for a target data directory.
type HostStatsReader interface {
	Read(ctx context.Context, dataDir string) (HostMetrics, error)
}

// EdgeStatsProvider queries deka-edge cumulative counters and runtime stats.
type EdgeStatsProvider interface {
	Stats(ctx context.Context) (edge.StatsResponse, error)
}

// UnboundStatsProvider queries Unbound stats_noreset key-value pairs.
type UnboundStatsProvider interface {
	Stats(ctx context.Context) (map[string]string, error)
}

// CollectorSnapshot captures the latest collected metrics and service health flags.
// When EdgeConfigured or UnboundConfigured is false, the corresponding provider was nil
// and LastEdgeError/LastUnboundError remains empty to distinguish unconfigured from failing.
type CollectorSnapshot struct {
	Metrics           store.NodeMetricsRaw `json:"metrics"`
	EdgeConfigured    bool                 `json:"edge_configured"`
	UnboundConfigured bool                 `json:"unbound_configured"`
	EdgeUp            bool                 `json:"edge_up"`
	UnboundUp         bool                 `json:"unbound_up"`
	LastEdgeError     string               `json:"last_edge_error"`
	LastUnboundError  string               `json:"last_unbound_error"`
	LastHostError     string               `json:"last_host_error"`
	LastStoreError    string               `json:"last_store_error"`
	LastCollectedAt   int64                `json:"last_collected_at"`
}

// DefaultHostStatsReader reads Linux /proc/stat, /proc/meminfo, and syscall.Statfs.
type DefaultHostStatsReader struct {
	mu        sync.Mutex
	hasPrev   bool
	prevTotal uint64
	prevIdle  uint64
}

// NewDefaultHostStatsReader constructs a stateful Linux host metrics reader.
func NewDefaultHostStatsReader() *DefaultHostStatsReader {
	return &DefaultHostStatsReader{}
}

// Read collects host CPU (delta since previous Read), memory, and disk utilization.
func (r *DefaultHostStatsReader) Read(ctx context.Context, dataDir string) (HostMetrics, error) {
	if ctx != nil && ctx.Err() != nil {
		return HostMetrics{}, ctx.Err()
	}

	var out HostMetrics
	var errs []error

	if rawStat, err := os.ReadFile(procStatPath); err != nil {
		errs = append(errs, fmt.Errorf("read %s: %w", procStatPath, err))
	} else if total, idle, err := ParseProcStat(string(rawStat)); err != nil {
		errs = append(errs, err)
	} else {
		r.mu.Lock()
		if r.hasPrev {
			out.CPUPct = ComputeCPUPct(r.prevTotal, r.prevIdle, total, idle)
		}
		r.prevTotal = total
		r.prevIdle = idle
		r.hasPrev = true
		r.mu.Unlock()
	}

	if rawMem, err := os.ReadFile(procMeminfoPath); err != nil {
		errs = append(errs, fmt.Errorf("read %s: %w", procMeminfoPath, err))
	} else if usedMB, totalMB, err := ParseProcMeminfo(string(rawMem)); err != nil {
		errs = append(errs, err)
	} else {
		out.MemUsedMB = usedMB
		out.MemTotalMB = totalMB
	}

	target := strings.TrimSpace(dataDir)
	if target == "" {
		target = "."
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		errs = append(errs, fmt.Errorf("statfs %q: %w", target, err))
	} else if st.Blocks > 0 {
		used := uint64(0)
		if st.Blocks > st.Bfree {
			used = st.Blocks - st.Bfree
		}
		total := used + st.Bavail
		if total == 0 {
			out.DiskUsedPct = 0
		} else {
			out.DiskUsedPct = clampPct(float64(used) / float64(total) * 100.0)
		}
	}

	return out, errors.Join(errs...)
}

// ParseProcStat parses the aggregate "cpu" line from Linux /proc/stat and returns
// (totalTicks, idlePlusIowaitTicks, error).
func ParseProcStat(raw string) (uint64, uint64, error) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 {
			return 0, 0, fmt.Errorf("parse /proc/stat: insufficient cpu fields (%d)", len(fields)-1)
		}
		// Linux /proc/stat columns: user nice system idle iowait irq softirq steal [guest guest_nice].
		// guest/guest_nice are already included in user/nice by the kernel, so sum up to steal (index 8).
		limit := len(fields)
		if limit > 9 {
			limit = 9
		}
		var total, idleAll uint64
		for i := 1; i < limit; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return 0, 0, fmt.Errorf("parse /proc/stat field %d: %w", i, err)
			}
			total += v
			if i == 4 || i == 5 {
				idleAll += v
			}
		}
		return total, idleAll, nil
	}
	return 0, 0, errors.New("parse /proc/stat: aggregate cpu line not found")
}

// ComputeCPUPct computes busy CPU percentage [0, 100] from two /proc/stat samples.
func ComputeCPUPct(prevTotal, prevIdle, currTotal, currIdle uint64) float64 {
	if currTotal <= prevTotal {
		return 0
	}
	deltaTotal := currTotal - prevTotal
	var deltaIdle uint64
	if currIdle > prevIdle {
		deltaIdle = currIdle - prevIdle
	}
	if deltaIdle > deltaTotal {
		deltaIdle = deltaTotal
	}
	busy := deltaTotal - deltaIdle
	return clampPct(float64(busy) / float64(deltaTotal) * 100.0)
}

// ParseProcMeminfo parses Linux /proc/meminfo and returns (memUsedMB, memTotalMB, error).
// It uses MemAvailable when present and falls back to MemFree + Buffers + Cached.
func ParseProcMeminfo(raw string) (float64, float64, error) {
	var (
		hasTotal, hasAvail                bool
		memTotal, memAvail                uint64
		memFree, buffers, cached          uint64
	)

	for _, line := range strings.Split(raw, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(key) {
		case "MemTotal":
			memTotal = val
			hasTotal = true
		case "MemAvailable":
			memAvail = val
			hasAvail = true
		case "MemFree":
			memFree = val
		case "Buffers":
			buffers = val
		case "Cached":
			cached = val
		}
	}

	if !hasTotal {
		return 0, 0, errors.New("parse /proc/meminfo: MemTotal not found")
	}

	avail := memAvail
	if !hasAvail {
		avail = memFree + buffers + cached
	}
	if avail > memTotal {
		avail = memTotal
	}
	used := memTotal - avail
	return float64(used) / 1024.0, float64(memTotal) / 1024.0, nil
}

type bucket5mAcc struct {
	bucketTS             int64
	samples              int64
	l1ActiveSamples      int64
	unboundActiveSamples int64
	qpsSum               float64
	qpsMax               float64
	l1HitRatioSum        float64
	unboundHitRatioSum   float64
	avgLatencyMsSum      float64
	p50LatencyMsSum      float64
	p95LatencyMsMax      float64
	p99LatencyMsMax      float64
	blockedSum           int64
	rrlDropsSum          int64
	rrlSlipsSum          int64
	refusedSum           int64
	servfailSum          int64
	cpuPctSum            float64
	memUsedMBSum         float64
	diskUsedPctSum       float64
}

func (b *bucket5mAcc) add(m store.NodeMetricsRaw) store.NodeMetrics5m {
	b.samples++
	b.qpsSum += m.QPS
	if b.samples == 1 || m.QPS > b.qpsMax {
		b.qpsMax = m.QPS
	}
	if m.L1HitRatio > 0 || m.QPS > 0 {
		b.l1ActiveSamples++
		b.l1HitRatioSum += m.L1HitRatio
	}
	if m.UnboundHitRatio > 0 || m.QPS > 0 {
		b.unboundActiveSamples++
		b.unboundHitRatioSum += m.UnboundHitRatio
	}
	b.avgLatencyMsSum += m.AvgLatencyMs
	b.p50LatencyMsSum += m.P50LatencyMs
	if m.P95LatencyMs > b.p95LatencyMsMax {
		b.p95LatencyMsMax = m.P95LatencyMs
	}
	if m.P99LatencyMs > b.p99LatencyMsMax {
		b.p99LatencyMsMax = m.P99LatencyMs
	}
	b.blockedSum += m.BlockedCount
	b.rrlDropsSum += m.RRLDrops
	b.rrlSlipsSum += m.RRLSlips
	b.refusedSum += m.RefusedCount
	b.servfailSum += m.ServfailCount
	b.cpuPctSum += m.CPUPct
	b.memUsedMBSum += m.MemUsedMB
	b.diskUsedPctSum += m.DiskUsedPct

	n := float64(b.samples)
	l1HitRatio := 0.0
	if b.l1ActiveSamples > 0 {
		l1HitRatio = b.l1HitRatioSum / float64(b.l1ActiveSamples)
	}
	unboundHitRatio := 0.0
	if b.unboundActiveSamples > 0 {
		unboundHitRatio = b.unboundHitRatioSum / float64(b.unboundActiveSamples)
	}
	return store.NodeMetrics5m{
		BucketTS:        b.bucketTS,
		QPSAvg:          b.qpsSum / n,
		QPSMax:          b.qpsMax,
		L1HitRatio:      l1HitRatio,
		UnboundHitRatio: unboundHitRatio,
		AvgLatencyMs:    b.avgLatencyMsSum / n,
		P50LatencyMs:    b.p50LatencyMsSum / n,
		P95LatencyMs:    b.p95LatencyMsMax,
		P99LatencyMs:    b.p99LatencyMsMax,
		BlockedCount:    b.blockedSum,
		RRLDrops:        b.rrlDropsSum,
		RRLSlips:        b.rrlSlipsSum,
		RefusedCount:    b.refusedSum,
		ServfailCount:   b.servfailSum,
		CPUPct:          b.cpuPctSum / n,
		MemUsedMB:       b.memUsedMBSum / n,
		DiskUsedPct:     b.diskUsedPctSum / n,
	}
}

// Collector polls deka-edge, Unbound, and host /proc metrics on a fixed interval,
// computes safe restart-aware counter deltas, and persists raw and 5m-rolled-up series.
type Collector struct {
	dataDir    string
	store      *store.Store
	edgeClient EdgeStatsProvider
	unboundMgr UnboundStatsProvider
	hostReader HostStatsReader
	interval   time.Duration

	collectMu       sync.Mutex
	hasPrevEdge     bool
	prevEdgeAt      time.Time
	prevEdge        edge.EdgeCounters
	hasPrevUnbound  bool
	prevUbQueries   uint64
	prevUbHits      uint64
	prevUbHist      map[string]uint64
	prevUbHistTotal uint64
	bucket5m        *bucket5mAcc

	edgeDropped atomic.Uint64

	snapMu   sync.RWMutex
	hasSnap  bool
	snapshot CollectorSnapshot
}

// NewCollector constructs a 5-second metrics collector.
// Nil hostReader defaults to NewDefaultHostStatsReader(); interval <= 0 defaults to 5s.
func NewCollector(
	dataDir string,
	st *store.Store,
	edgeClient EdgeStatsProvider,
	unboundMgr UnboundStatsProvider,
	hostReader HostStatsReader,
	interval time.Duration,
) *Collector {
	if hostReader == nil {
		hostReader = NewDefaultHostStatsReader()
	}
	if interval <= 0 {
		interval = defaultCollectInterval
	}
	return &Collector{
		dataDir:    strings.TrimSpace(dataDir),
		store:      st,
		edgeClient: edgeClient,
		unboundMgr: unboundMgr,
		hostReader: hostReader,
		interval:   interval,
	}
}

// CollectOnce polls configured providers, computes counter deltas, persists node_metrics_raw
// and node_metrics_5m (when store != nil), and updates the atomic health snapshot.
// Transient Edge/Unbound/host errors are recorded on the snapshot rather than aborting persistence.
func (c *Collector) CollectOnce(ctx context.Context, now time.Time) (store.NodeMetricsRaw, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return store.NodeMetricsRaw{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}

	c.collectMu.Lock()
	defer c.collectMu.Unlock()

	ts := now.Unix()
	raw := store.NodeMetricsRaw{TS: ts}
	snap := CollectorSnapshot{
		EdgeConfigured:    c.edgeClient != nil,
		UnboundConfigured: c.unboundMgr != nil,
		LastCollectedAt:   ts,
	}

	if c.edgeClient != nil {
		stats, err := c.edgeClient.Stats(ctx)
		if err != nil {
			snap.LastEdgeError = err.Error()
		} else {
			snap.EdgeUp = true
			c.edgeDropped.Store(stats.Counters.DroppedEvents)
			c.applyEdgeCountersLocked(&raw, stats.Counters, now)
		}
	}

	if c.unboundMgr != nil {
		ubStats, err := c.unboundMgr.Stats(ctx)
		if err != nil {
			snap.LastUnboundError = err.Error()
		} else {
			snap.UnboundUp = true
			c.applyUnboundStatsLocked(&raw, ubStats)
		}
	}

	if c.hostReader != nil {
		hm, err := c.hostReader.Read(ctx, c.dataDir)
		if err != nil {
			snap.LastHostError = err.Error()
		}
		raw.CPUPct = sanitizeFloat(hm.CPUPct)
		raw.MemUsedMB = sanitizeFloat(hm.MemUsedMB)
		raw.MemTotalMB = sanitizeFloat(hm.MemTotalMB)
		raw.DiskUsedPct = sanitizeFloat(hm.DiskUsedPct)
	}

	var persistErr error
	if c.store != nil {
		if err := c.store.InsertNodeMetricsRaw(ctx, raw); err != nil {
			persistErr = err
		} else {
			bucketTS := bucket5mFloor(ts)
			if c.bucket5m == nil || c.bucket5m.bucketTS != bucketTS {
				acc := &bucket5mAcc{bucketTS: bucketTS}
				if c.bucket5m == nil && ts > bucketTS {
					prior, listErr := c.store.ListNodeMetricsRaw(ctx, bucketTS, ts-1, 128)
					if listErr != nil {
						persistErr = listErr
					} else {
						for _, p := range prior {
							acc.add(p)
						}
					}
				}
				if persistErr == nil {
					c.bucket5m = acc
				}
			}
			if persistErr == nil {
				m5 := c.bucket5m.add(raw)
				if err := c.store.UpsertNodeMetrics5m(ctx, m5); err != nil {
					persistErr = err
				}
			}
		}
		if persistErr != nil {
			snap.LastStoreError = persistErr.Error()
		}
	}

	snap.Metrics = raw
	c.snapMu.Lock()
	c.snapshot = snap
	c.hasSnap = true
	c.snapMu.Unlock()

	return raw, persistErr
}

// Start polls CollectOnce immediately (unless ctx is already cancelled) and then on interval until ctx.Done().
func (c *Collector) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}

	_, _ = c.CollectOnce(ctx, time.Now())

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case tickAt := <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			_, _ = c.CollectOnce(ctx, tickAt)
		}
	}
}

// Latest returns the most recent CollectorSnapshot and whether at least one collection occurred.
func (c *Collector) Latest() (CollectorSnapshot, bool) {
	c.snapMu.RLock()
	defer c.snapMu.RUnlock()
	return c.snapshot, c.hasSnap
}

// EdgeUp reports whether deka-edge is configured and responded cleanly on the latest poll.
func (c *Collector) EdgeUp() bool {
	c.snapMu.RLock()
	defer c.snapMu.RUnlock()
	return c.hasSnap && c.snapshot.EdgeUp
}

// UnboundUp reports whether Unbound is configured and responded cleanly on the latest poll.
func (c *Collector) UnboundUp() bool {
	c.snapMu.RLock()
	defer c.snapMu.RUnlock()
	return c.hasSnap && c.snapshot.UnboundUp
}

// LastCollectError returns a combined summary of any errors from the latest collection, or "".
func (c *Collector) LastCollectError() string {
	c.snapMu.RLock()
	defer c.snapMu.RUnlock()
	if !c.hasSnap {
		return ""
	}
	var parts []string
	if c.snapshot.LastEdgeError != "" {
		parts = append(parts, "edge: "+c.snapshot.LastEdgeError)
	}
	if c.snapshot.LastUnboundError != "" {
		parts = append(parts, "unbound: "+c.snapshot.LastUnboundError)
	}
	if c.snapshot.LastHostError != "" {
		parts = append(parts, "host: "+c.snapshot.LastHostError)
	}
	if c.snapshot.LastStoreError != "" {
		parts = append(parts, "store: "+c.snapshot.LastStoreError)
	}
	return strings.Join(parts, "; ")
}

// EdgeDroppedEvents returns the latest cumulative dropped_events count observed from deka-edge STATS.
func (c *Collector) EdgeDroppedEvents() uint64 {
	return c.edgeDropped.Load()
}

func (c *Collector) applyEdgeCountersLocked(raw *store.NodeMetricsRaw, curr edge.EdgeCounters, now time.Time) {
	if !c.hasPrevEdge {
		if totalL1 := curr.CacheHits + curr.CacheMisses; totalL1 > 0 {
			raw.L1HitRatio = clampRatio(float64(curr.CacheHits) / float64(totalL1))
		}
		c.prevEdge = curr
		c.prevEdgeAt = now
		c.hasPrevEdge = true
		return
	}

	prev := c.prevEdge
	fullReset := curr.TotalQueries < prev.TotalQueries

	qDelta := counterDelta(curr.TotalQueries, prev.TotalQueries, fullReset)
	if elapsed := now.Sub(c.prevEdgeAt).Seconds(); elapsed > 0 {
		raw.QPS = sanitizeFloat(float64(qDelta) / elapsed)
	}

	hitsDelta := counterDelta(curr.CacheHits, prev.CacheHits, fullReset)
	missesDelta := counterDelta(curr.CacheMisses, prev.CacheMisses, fullReset)
	if totalL1 := hitsDelta + missesDelta; totalL1 > 0 {
		raw.L1HitRatio = clampRatio(float64(hitsDelta) / float64(totalL1))
	}

	blockedDelta := counterDelta(curr.BlockedKomdigi, prev.BlockedKomdigi, fullReset) +
		counterDelta(curr.BlockedCustom, prev.BlockedCustom, fullReset)
	raw.BlockedCount = clampInt64(blockedDelta)
	raw.RRLDrops = clampInt64(counterDelta(curr.RrlDrops, prev.RrlDrops, fullReset))
	raw.RRLSlips = clampInt64(counterDelta(curr.RrlSlips, prev.RrlSlips, fullReset))
	raw.RefusedCount = clampInt64(counterDelta(curr.RefusedCount, prev.RefusedCount, fullReset))
	raw.ServfailCount = clampInt64(counterDelta(curr.ServfailCount, prev.ServfailCount, fullReset))
	raw.DroppedEvents = clampInt64(counterDelta(curr.DroppedEvents, prev.DroppedEvents, fullReset))

	c.prevEdge = curr
	c.prevEdgeAt = now
}

func (c *Collector) applyUnboundStatsLocked(raw *store.NodeMetricsRaw, stats map[string]string) {
	hits, hasHits := parseUintStat(stats, "total.num.cachehits")
	queries, hasQueries := parseUintStat(stats, "total.num.queries")
	if !hasQueries {
		if misses, hasMisses := parseUintStat(stats, "total.num.cachemiss"); hasHits || hasMisses {
			queries = hits + misses
			hasQueries = true
		}
	}

	fullReset := false
	if hasQueries {
		if !c.hasPrevUnbound {
			if queries > 0 {
				raw.UnboundHitRatio = clampRatio(float64(hits) / float64(queries))
			}
		} else {
			fullReset = queries < c.prevUbQueries
			qDelta := counterDelta(queries, c.prevUbQueries, fullReset)
			hDelta := counterDelta(hits, c.prevUbHits, fullReset)
			if qDelta > 0 {
				raw.UnboundHitRatio = clampRatio(float64(hDelta) / float64(qDelta))
			}
		}
		c.prevUbQueries = queries
		c.prevUbHits = hits
		c.hasPrevUnbound = true
	}

	buckets := parseUnboundHistogram(stats)
	var currTotal uint64
	currMap := make(map[string]uint64, len(buckets))
	for _, b := range buckets {
		currTotal += b.count
		currMap[b.key] = b.count
	}

	// Prefer delta histogram between polls so latency percentiles reflect current interval behavior.
	effBuckets := buckets
	if len(buckets) > 0 && c.prevUbHist != nil && !fullReset && currTotal >= c.prevUbHistTotal {
		deltaTotal := currTotal - c.prevUbHistTotal
		if deltaTotal > 0 {
			deltaBuckets := make([]histogramBucket, 0, len(buckets))
			for _, b := range buckets {
				prevCnt := c.prevUbHist[b.key]
				if b.count > prevCnt {
					deltaBuckets = append(deltaBuckets, histogramBucket{
						key:   b.key,
						lo:    b.lo,
						hi:    b.hi,
						count: b.count - prevCnt,
					})
				}
			}
			if len(deltaBuckets) > 0 {
				effBuckets = deltaBuckets
			}
		}
	}
	if len(buckets) > 0 {
		c.prevUbHist = currMap
		c.prevUbHistTotal = currTotal
	} else if fullReset {
		c.prevUbHist = nil
		c.prevUbHistTotal = 0
	}

	raw.AvgLatencyMs = parseUnboundAvgLatencyMs(stats, buckets)
	if len(effBuckets) > 0 {
		raw.P50LatencyMs, raw.P95LatencyMs, raw.P99LatencyMs = computeHistogramPercentilesMs(effBuckets)
	} else if med, ok := parseFloatStat(stats, "total.recursion.time.median"); ok {
		ms := med * 1000.0
		raw.P50LatencyMs = ms
		raw.P95LatencyMs = ms
		raw.P99LatencyMs = ms
	} else if raw.AvgLatencyMs > 0 {
		raw.P50LatencyMs = raw.AvgLatencyMs
		raw.P95LatencyMs = raw.AvgLatencyMs
		raw.P99LatencyMs = raw.AvgLatencyMs
	}
}

type histogramBucket struct {
	key   string
	lo    float64
	hi    float64
	count uint64
}

func parseUnboundHistogram(stats map[string]string) []histogramBucket {
	var buckets []histogramBucket
	for k, v := range stats {
		if !strings.HasPrefix(k, "histogram.") {
			continue
		}
		rest := strings.TrimPrefix(k, "histogram.")
		loStr, hiStr, ok := strings.Cut(rest, ".to.")
		if !ok {
			continue
		}
		cnt, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		if err != nil || cnt == 0 {
			continue
		}
		lo, errLo := strconv.ParseFloat(loStr, 64)
		hi, errHi := strconv.ParseFloat(hiStr, 64)
		if errLo != nil || errHi != nil || lo < 0 || hi < lo || math.IsNaN(lo) || math.IsNaN(hi) || math.IsInf(hi, 0) {
			continue
		}
		buckets = append(buckets, histogramBucket{key: k, lo: lo, hi: hi, count: cnt})
	}
	slices.SortFunc(buckets, func(a, b histogramBucket) int {
		if c := cmp.Compare(a.lo, b.lo); c != 0 {
			return c
		}
		return cmp.Compare(a.hi, b.hi)
	})
	return buckets
}

func computeHistogramPercentilesMs(buckets []histogramBucket) (p50, p95, p99 float64) {
	var total uint64
	for _, b := range buckets {
		total += b.count
	}
	if total == 0 {
		return 0, 0, 0
	}
	quantileMs := func(q float64) float64 {
		target := q * float64(total)
		var cum uint64
		for _, b := range buckets {
			prevCum := float64(cum)
			cum += b.count
			if float64(cum) >= target {
				frac := (target - prevCum) / float64(b.count)
				if frac < 0 {
					frac = 0
				}
				if frac > 1 {
					frac = 1
				}
				return (b.lo + frac*(b.hi-b.lo)) * 1000.0
			}
		}
		return buckets[len(buckets)-1].hi * 1000.0
	}
	return quantileMs(0.50), quantileMs(0.95), quantileMs(0.99)
}

func parseFloatStat(stats map[string]string, key string) (float64, bool) {
	rawVal, ok := stats[key]
	if !ok {
		return 0, false
	}
	val, err := strconv.ParseFloat(strings.TrimSpace(rawVal), 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
		return 0, false
	}
	return val, true
}

func parseUnboundAvgLatencyMs(stats map[string]string, buckets []histogramBucket) float64 {
	for _, key := range []string{"total.recursion.time.avg", "total.recursion.time.median"} {
		if secs, ok := parseFloatStat(stats, key); ok {
			return secs * 1000.0
		}
	}

	// Fallback: compute weighted midpoint average from Unbound histogram.<lo>.to.<hi>=<count>.
	var totalCount uint64
	var weightedSecSum float64
	for _, b := range buckets {
		midpoint := (b.lo + b.hi) / 2.0
		totalCount += b.count
		weightedSecSum += midpoint * float64(b.count)
	}
	if totalCount > 0 {
		return (weightedSecSum / float64(totalCount)) * 1000.0
	}
	return 0
}

func parseUintStat(stats map[string]string, key string) (uint64, bool) {
	raw, ok := stats[key]
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func counterDelta(curr, prev uint64, fullReset bool) uint64 {
	if fullReset || curr < prev {
		return curr
	}
	return curr - prev
}

func bucket5mFloor(ts int64) int64 {
	return ts - ((ts%secondsPer5mBucket + secondsPer5mBucket) % secondsPer5mBucket)
}

func clampRatio(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func sanitizeFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}
