package telemetry

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
)

type mockEdgeStatsProvider struct {
	mu   sync.Mutex
	resp edge.StatsResponse
	err  error
}

func (m *mockEdgeStatsProvider) Set(resp edge.StatsResponse, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resp = resp
	m.err = err
}

func (m *mockEdgeStatsProvider) Stats(ctx context.Context) (edge.StatsResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return edge.StatsResponse{}, m.err
	}
	return m.resp, nil
}

type mockUnboundStatsProvider struct {
	mu   sync.Mutex
	resp map[string]string
	err  error
}

func (m *mockUnboundStatsProvider) Set(resp map[string]string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resp = resp
	m.err = err
}

func (m *mockUnboundStatsProvider) Stats(ctx context.Context) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	out := make(map[string]string, len(m.resp))
	for k, v := range m.resp {
		out[k] = v
	}
	return out, nil
}

type mockHostStatsReader struct {
	mu      sync.Mutex
	metrics HostMetrics
	err     error
}

func (m *mockHostStatsReader) Set(hm HostMetrics, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metrics = hm
	m.err = err
}

func (m *mockHostStatsReader) Read(ctx context.Context, dataDir string) (HostMetrics, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.metrics, m.err
}

type mockEdgeTelemetryProvider struct {
	mu      sync.Mutex
	batches []edge.DrainTelemetryResponse
	err     error
	calls   atomic.Int32
}

func (m *mockEdgeTelemetryProvider) Enqueue(resp edge.DrainTelemetryResponse) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches = append(m.batches, resp)
}

func (m *mockEdgeTelemetryProvider) DrainTelemetry(ctx context.Context, max int) (edge.DrainTelemetryResponse, error) {
	m.calls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return edge.DrainTelemetryResponse{}, m.err
	}
	if len(m.batches) == 0 {
		return edge.DrainTelemetryResponse{}, nil
	}
	next := m.batches[0]
	if max > 0 && len(next.Events) > max {
		trimmed := edge.DrainTelemetryResponse{
			DroppedEvents: next.DroppedEvents,
			Events:        append([]edge.QueryEvent(nil), next.Events[:max]...),
		}
		m.batches[0].Events = next.Events[max:]
		return trimmed, nil
	}
	m.batches = m.batches[1:]
	return next, nil
}

type mockEventPublisher struct {
	mu     sync.Mutex
	events []edge.QueryEvent
}

func (m *mockEventPublisher) Publish(events []edge.QueryEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, events...)
}

func (m *mockEventPublisher) Snapshot() []edge.QueryEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]edge.QueryEvent, len(m.events))
	copy(out, m.events)
	return out
}

func assertApprox(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	if math.IsNaN(got) || math.IsInf(got, 0) || math.Abs(got-want) > tol {
		t.Fatalf("%s = %v, want %v (±%v)", name, got, want, tol)
	}
}

func TestCollectorDeltasAndRestartReset(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	edgeMock := &mockEdgeStatsProvider{}
	unboundMock := &mockUnboundStatsProvider{}
	hostMock := &mockHostStatsReader{
		metrics: HostMetrics{
			CPUPct:      22.5,
			MemUsedMB:   1024,
			MemTotalMB:  4096,
			DiskUsedPct: 35.0,
		},
	}

	c := NewCollector(t.TempDir(), st, edgeMock, unboundMock, hostMock, 5*time.Second)

	t0 := time.Unix(1700002800, 0)

	// Poll 1: initial baseline (process already has non-zero cumulative counters).
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries:   1000,
			CacheHits:      600,
			CacheMisses:    200,
			BlockedKomdigi: 100,
			BlockedCustom:  20,
			RrlDrops:       5,
			ServfailCount:  2,
			DroppedEvents:  1,
		},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":        "500",
		"total.num.cachehits":      "300",
		"total.recursion.time.avg": "0.010000",
	}, nil)

	m1, err := c.CollectOnce(ctx, t0)
	if err != nil {
		t.Fatalf("CollectOnce poll 1 failed: %v", err)
	}
	assertApprox(t, "poll1.QPS", m1.QPS, 0, 1e-9)
	if m1.BlockedCount != 0 || m1.RRLDrops != 0 || m1.ServfailCount != 0 || m1.DroppedEvents != 0 {
		t.Fatalf("poll1 expected zero interval deltas, got %+v", m1)
	}
	if !c.EdgeUp() || !c.UnboundUp() || c.LastCollectError() != "" {
		t.Fatalf("expected EdgeUp & UnboundUp true with no error, got edge=%v unbound=%v err=%q",
			c.EdgeUp(), c.UnboundUp(), c.LastCollectError())
	}
	if got := c.EdgeDroppedEvents(); got != 1 {
		t.Fatalf("EdgeDroppedEvents after poll 1 = %d, want 1", got)
	}

	// Poll 2 (+5s): +500 total queries (100 QPS), +300 hits / +100 misses (0.75 L1 hit ratio),
	// +25 komdigi +5 custom (30 blocked), +10 rrl drops, +4 servfail, +2 dropped events.
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries:   1500,
			CacheHits:      900,
			CacheMisses:    300,
			BlockedKomdigi: 125,
			BlockedCustom:  25,
			RrlDrops:       15,
			ServfailCount:  6,
			DroppedEvents:  3,
		},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":        "600",
		"total.num.cachehits":      "380",
		"total.recursion.time.avg": "0.012500",
	}, nil)

	m2, err := c.CollectOnce(ctx, t0.Add(5*time.Second))
	if err != nil {
		t.Fatalf("CollectOnce poll 2 failed: %v", err)
	}
	assertApprox(t, "poll2.QPS", m2.QPS, 100.0, 1e-6)
	assertApprox(t, "poll2.L1HitRatio", m2.L1HitRatio, 0.75, 1e-6)
	assertApprox(t, "poll2.UnboundHitRatio", m2.UnboundHitRatio, 0.80, 1e-6)
	assertApprox(t, "poll2.AvgLatencyMs", m2.AvgLatencyMs, 12.5, 1e-6)
	if m2.BlockedCount != 30 || m2.RRLDrops != 10 || m2.ServfailCount != 4 || m2.DroppedEvents != 2 {
		t.Fatalf("poll2 unexpected deltas: %+v", m2)
	}
	if got := c.EdgeDroppedEvents(); got != 3 {
		t.Fatalf("EdgeDroppedEvents after poll 2 = %d, want 3", got)
	}

	// Poll 3 (+10s): simulate deka-edge restart where all counters reset below prev.
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries:   120,
			CacheHits:      80,
			CacheMisses:    20,
			BlockedKomdigi: 10,
			BlockedCustom:  5,
			RrlDrops:       7,
			ServfailCount:  1,
			DroppedEvents:  0,
		},
	}, nil)

	m3, err := c.CollectOnce(ctx, t0.Add(10*time.Second))
	if err != nil {
		t.Fatalf("CollectOnce poll 3 failed: %v", err)
	}
	assertApprox(t, "poll3.QPS", m3.QPS, 24.0, 1e-6)
	assertApprox(t, "poll3.L1HitRatio", m3.L1HitRatio, 0.80, 1e-6)
	if m3.BlockedCount != 15 || m3.RRLDrops != 7 || m3.ServfailCount != 1 || m3.DroppedEvents != 0 {
		t.Fatalf("poll3 unexpected reset deltas: %+v", m3)
	}

	rawRows, err := st.ListNodeMetricsRaw(ctx, t0.Unix(), t0.Add(10*time.Second).Unix(), 10)
	if err != nil {
		t.Fatalf("ListNodeMetricsRaw failed: %v", err)
	}
	if len(rawRows) != 3 {
		t.Fatalf("stored node_metrics_raw count = %d, want 3", len(rawRows))
	}
}

func TestParseProcStatAndMeminfo(t *testing.T) {
	stat1 := `cpu  1000 100 300 8000 200 50 50 0 0 0
cpu0 500 50 150 4000 100 25 25 0 0 0
`
	stat2 := `cpu  1300 100 400 8450 250 50 50 0 0 0
cpu0 650 50 200 4225 125 25 25 0 0 0
`
	tot1, idle1, err := ParseProcStat(stat1)
	if err != nil {
		t.Fatalf("ParseProcStat(stat1) failed: %v", err)
	}
	if tot1 != 9700 || idle1 != 8200 {
		t.Fatalf("stat1 = (%d, %d), want (9700, 8200)", tot1, idle1)
	}

	tot2, idle2, err := ParseProcStat(stat2)
	if err != nil {
		t.Fatalf("ParseProcStat(stat2) failed: %v", err)
	}
	if tot2 != 10600 || idle2 != 8700 {
		t.Fatalf("stat2 = (%d, %d), want (10600, 8700)", tot2, idle2)
	}

	// Delta total = 900, delta idle+iowait = 500 -> busy = 400 -> 44.444...%
	cpuPct := ComputeCPUPct(tot1, idle1, tot2, idle2)
	assertApprox(t, "cpuPct", cpuPct, 400.0/900.0*100.0, 1e-4)

	if same := ComputeCPUPct(tot2, idle2, tot2, idle2); same != 0 {
		t.Fatalf("ComputeCPUPct with zero delta = %v, want 0", same)
	}

	if _, _, err := ParseProcStat("intr 1 2 3\n"); err == nil {
		t.Fatal("expected error for missing cpu line")
	}

	memWithAvail := `MemTotal:       16777216 kB
MemFree:         2097152 kB
MemAvailable:   10485760 kB
Buffers:          524288 kB
Cached:          4194304 kB
`
	usedMB, totalMB, err := ParseProcMeminfo(memWithAvail)
	if err != nil {
		t.Fatalf("ParseProcMeminfo(avail) failed: %v", err)
	}
	assertApprox(t, "totalMB", totalMB, 16384.0, 1e-6)
	assertApprox(t, "usedMB", usedMB, 6144.0, 1e-6)

	memFallback := `MemTotal:        8388608 kB
MemFree:         1048576 kB
Buffers:          524288 kB
Cached:          2621440 kB
`
	usedFB, totalFB, err := ParseProcMeminfo(memFallback)
	if err != nil {
		t.Fatalf("ParseProcMeminfo(fallback) failed: %v", err)
	}
	assertApprox(t, "totalFB", totalFB, 8192.0, 1e-6)
	assertApprox(t, "usedFB", usedFB, 4096.0, 1e-6)

	if _, _, err := ParseProcMeminfo("MemFree: 1024 kB\n"); err == nil {
		t.Fatal("expected error when MemTotal is missing")
	}
}

func TestCollectorUnboundStatsAnd5mRollup(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	edgeMock := &mockEdgeStatsProvider{}
	unboundMock := &mockUnboundStatsProvider{}
	hostMock := &mockHostStatsReader{
		metrics: HostMetrics{CPUPct: 10, MemUsedMB: 512, MemTotalMB: 2048, DiskUsedPct: 40},
	}

	c := NewCollector(t.TempDir(), st, edgeMock, unboundMock, hostMock, 5*time.Second)

	// Align to exact 5m boundary: 1700002800 % 300 == 0? 1700002800 / 300 = 5666676.0!
	bucket1 := time.Unix(1700002800, 0)

	// Tick 1: QPS=0, Unbound hit ratio=0.5, histogram latency avg fallback
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{TotalQueries: 100},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":                  "100",
		"total.num.cachehits":                "50",
		"histogram.000000.000000.to.000000.010000": "2", // midpoint 5ms
		"histogram.000000.010000.to.000000.030000": "2", // midpoint 20ms -> avg 12.5ms
	}, nil)

	m1, err := c.CollectOnce(ctx, bucket1)
	if err != nil {
		t.Fatalf("tick 1 failed: %v", err)
	}
	assertApprox(t, "m1.UnboundHitRatio", m1.UnboundHitRatio, 0.5, 1e-6)
	assertApprox(t, "m1.AvgLatencyMs(hist)", m1.AvgLatencyMs, 12.5, 1e-6)

	// Tick 2 (+5s): Edge QPS=100, Blocked=10, RRL=2, Servfail=1; Unbound hit delta=150/200=0.75, avg=20ms
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries:   600,
			BlockedKomdigi: 10,
			RrlDrops:       2,
			ServfailCount:  1,
		},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":        "300",
		"total.num.cachehits":      "200",
		"total.recursion.time.avg": "0.020000",
	}, nil)
	hostMock.Set(HostMetrics{CPUPct: 40, MemUsedMB: 768, MemTotalMB: 2048, DiskUsedPct: 42}, nil)

	if _, err := c.CollectOnce(ctx, bucket1.Add(5*time.Second)); err != nil {
		t.Fatalf("tick 2 failed: %v", err)
	}

	// Tick 3 (+10s): Edge QPS=200, Blocked=20, RRL=4, Servfail=3; Unbound hit delta=300/400=0.75, avg=12.5ms
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries:   1600,
			BlockedKomdigi: 30,
			RrlDrops:       6,
			ServfailCount:  4,
		},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":        "700",
		"total.num.cachehits":      "500",
		"total.recursion.time.avg": "0.012500",
	}, nil)
	hostMock.Set(HostMetrics{CPUPct: 40, MemUsedMB: 1024, MemTotalMB: 2048, DiskUsedPct: 44}, nil)

	if _, err := c.CollectOnce(ctx, bucket1.Add(10*time.Second)); err != nil {
		t.Fatalf("tick 3 failed: %v", err)
	}

	// Tick 4 (+300s): next 5m bucket should start fresh without merging into bucket 1.
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries:   1600 + 290*50, // irrelevant, testing separate bucket
			BlockedKomdigi: 35,
		},
	}, nil)
	if _, err := c.CollectOnce(ctx, bucket1.Add(300*time.Second)); err != nil {
		t.Fatalf("tick 4 failed: %v", err)
	}

	rollups, err := st.ListNodeMetrics5m(ctx, bucket1.Unix(), bucket1.Add(300*time.Second).Unix(), 10)
	if err != nil {
		t.Fatalf("ListNodeMetrics5m failed: %v", err)
	}
	if len(rollups) != 2 {
		t.Fatalf("5m rollups count = %d, want 2", len(rollups))
	}

	b1 := rollups[0]
	if b1.BucketTS != bucket1.Unix() {
		t.Fatalf("bucket1 TS = %d, want %d", b1.BucketTS, bucket1.Unix())
	}
	assertApprox(t, "b1.QPSAvg", b1.QPSAvg, (0+100+200)/3.0, 1e-6)
	assertApprox(t, "b1.QPSMax", b1.QPSMax, 200.0, 1e-6)
	assertApprox(t, "b1.UnboundHitRatio", b1.UnboundHitRatio, (0.5+0.75+0.75)/3.0, 1e-6)
	assertApprox(t, "b1.AvgLatencyMs", b1.AvgLatencyMs, (12.5+20.0+12.5)/3.0, 1e-6)
	assertApprox(t, "b1.CPUPct", b1.CPUPct, 30.0, 1e-6)
	assertApprox(t, "b1.MemUsedMB", b1.MemUsedMB, (512+768+1024)/3.0, 1e-6)
	assertApprox(t, "b1.DiskUsedPct", b1.DiskUsedPct, 42.0, 1e-6)
	if b1.BlockedCount != 30 || b1.RRLDrops != 6 || b1.ServfailCount != 4 {
		t.Fatalf("b1 summed counts = (%d, %d, %d), want (30, 6, 4)", b1.BlockedCount, b1.RRLDrops, b1.ServfailCount)
	}

	b2 := rollups[1]
	if b2.BucketTS != bucket1.Add(300*time.Second).Unix() {
		t.Fatalf("bucket2 TS = %d, want %d", b2.BucketTS, bucket1.Add(300*time.Second).Unix())
	}
	if b2.BlockedCount != 5 {
		t.Fatalf("b2.BlockedCount = %d, want 5", b2.BlockedCount)
	}
}

func TestCollectorGracefulNilAndErrors(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Nil edge and unbound providers: unconfigured (no errors, not marked up).
	cNil := NewCollector(t.TempDir(), st, nil, nil, &mockHostStatsReader{
		metrics: HostMetrics{CPUPct: 5, MemUsedMB: 100, MemTotalMB: 1000, DiskUsedPct: 10},
	}, 5*time.Second)

	if _, err := cNil.CollectOnce(ctx, time.Unix(1700002800, 0)); err != nil {
		t.Fatalf("CollectOnce with nil providers failed: %v", err)
	}
	snap, ok := cNil.Latest()
	if !ok {
		t.Fatal("Latest() returned false after CollectOnce")
	}
	if snap.EdgeConfigured || snap.UnboundConfigured || cNil.EdgeUp() || cNil.UnboundUp() {
		t.Fatalf("unexpected configured/up flags for nil providers: %+v", snap)
	}
	if cNil.LastCollectError() != "" {
		t.Fatalf("expected empty LastCollectError for nil providers, got %q", cNil.LastCollectError())
	}

	// Failing providers recover cleanly on next poll without losing baseline.
	edgeMock := &mockEdgeStatsProvider{}
	unboundMock := &mockUnboundStatsProvider{}
	c := NewCollector(t.TempDir(), st, edgeMock, unboundMock, &mockHostStatsReader{}, 5*time.Second)

	edgeMock.Set(edge.StatsResponse{Counters: edge.EdgeCounters{TotalQueries: 100}}, nil)
	unboundMock.Set(map[string]string{"total.num.queries": "50", "total.num.cachehits": "25"}, nil)
	if _, err := c.CollectOnce(ctx, time.Unix(1700002800, 0)); err != nil {
		t.Fatalf("baseline poll failed: %v", err)
	}

	edgeMock.Set(edge.StatsResponse{}, errors.New("edge socket refused"))
	unboundMock.Set(nil, errors.New("unbound control timeout"))
	if _, err := c.CollectOnce(ctx, time.Unix(1700002805, 0)); err != nil {
		t.Fatalf("CollectOnce should not abort on transient provider errors: %v", err)
	}
	if c.EdgeUp() || c.UnboundUp() {
		t.Fatal("expected EdgeUp and UnboundUp false during outage")
	}
	snapErr, _ := c.Latest()
	if !snapErr.EdgeConfigured || !snapErr.UnboundConfigured || snapErr.LastEdgeError == "" || snapErr.LastUnboundError == "" {
		t.Fatalf("expected configured=true and error strings populated, got %+v", snapErr)
	}
	if c.LastCollectError() == "" {
		t.Fatal("expected non-empty LastCollectError during outage")
	}

	// Recover on tick +10s (10s elapsed since baseline at +0s -> 500 queries / 10s = 50 QPS).
	edgeMock.Set(edge.StatsResponse{Counters: edge.EdgeCounters{TotalQueries: 600}}, nil)
	unboundMock.Set(map[string]string{"total.num.queries": "150", "total.num.cachehits": "100"}, nil)
	mRec, err := c.CollectOnce(ctx, time.Unix(1700002810, 0))
	if err != nil {
		t.Fatalf("recovery poll failed: %v", err)
	}
	if !c.EdgeUp() || !c.UnboundUp() || c.LastCollectError() != "" {
		t.Fatalf("expected recovery to clear errors, got edge=%v unbound=%v err=%q",
			c.EdgeUp(), c.UnboundUp(), c.LastCollectError())
	}
	assertApprox(t, "mRec.QPS", mRec.QPS, 50.0, 1e-6)
}

func TestPipelineDrainOnceAndShutdown(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	agg := NewAggregator(st, 100)
	writer := NewQueryWriter(st, NewSampler(Config{Mode: ModeFull}), 50, time.Second, time.Minute)
	pub := &mockEventPublisher{}
	provider := &mockEdgeTelemetryProvider{}

	ev1 := edge.QueryEvent{
		Ts:          1700002810,
		ClientIP:    "192.168.88.10",
		SubnetGroup: "pppoe-1",
		Domain:      "example.com",
		QType:       "A",
		Rcode:       "NOERROR",
		Action:      "allow",
		RuleSource:  "unbound",
		LatencyUs:   1200,
		CacheHit:    false,
	}
	ev2 := edge.QueryEvent{
		Ts:          1700002811,
		ClientIP:    "192.168.88.11",
		SubnetGroup: "pppoe-1",
		Domain:      "blocked.bad",
		QType:       "A",
		Rcode:       "NOERROR",
		Action:      "block_page_redirect",
		RuleSource:  "komdigi_rpz",
		LatencyUs:   50,
		CacheHit:    false,
	}

	provider.Enqueue(edge.DrainTelemetryResponse{
		DroppedEvents: 7,
		Events:        []edge.QueryEvent{ev1, ev2},
	})

	p := NewPipeline(provider, agg, writer, pub, 100, 20*time.Millisecond)
	count, dropped, err := p.DrainOnce(ctx)
	if err != nil {
		t.Fatalf("DrainOnce failed: %v", err)
	}
	if count != 2 || dropped != 7 || p.EdgeDroppedEvents() != 7 {
		t.Fatalf("DrainOnce = (%d, %d, atomic=%d), want (2, 7, 7)", count, dropped, p.EdgeDroppedEvents())
	}

	gotPub := pub.Snapshot()
	if len(gotPub) != 2 || gotPub[0].Domain != "example.com" || gotPub[1].Domain != "blocked.bad" {
		t.Fatalf("publisher received %+v", gotPub)
	}

	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("agg.Flush failed: %v", err)
	}
	if err := writer.FlushNow(ctx); err != nil {
		t.Fatalf("writer.FlushNow failed: %v", err)
	}

	summary, err := st.QueryTelemetrySummary(ctx, 1700002800, 1700006400, 10)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary failed: %v", err)
	}
	if summary.TotalQueries != 2 || summary.BlockedQueries != 1 {
		t.Fatalf("summary = %+v, want total=2 blocked=1", summary)
	}

	rawRows, totalRaw, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 100})
	if err != nil {
		t.Fatalf("QueryRawEvents failed: %v", err)
	}
	if totalRaw != 2 || len(rawRows) != 2 {
		t.Fatalf("rawRows = (%d, %d), want (2, 2)", totalRaw, len(rawRows))
	}

	// Verify Start drains remaining events on shutdown cancellation.
	ev3 := edge.QueryEvent{
		Ts:          1700002812,
		ClientIP:    "192.168.88.12",
		SubnetGroup: "pppoe-1",
		Domain:      "shutdown-drain.test",
		QType:       "AAAA",
		Rcode:       "NOERROR",
		Action:      "allow",
		RuleSource:  "unbound",
		LatencyUs:   300,
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Start(runCtx)
	}()

	time.Sleep(40 * time.Millisecond)
	provider.Enqueue(edge.DrainTelemetryResponse{
		DroppedEvents: 9,
		Events:        []edge.QueryEvent{ev3},
	})
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Pipeline.Start did not exit after cancellation")
	}

	gotPubAfter := pub.Snapshot()
	if len(gotPubAfter) != 3 || gotPubAfter[2].Domain != "shutdown-drain.test" {
		t.Fatalf("expected final shutdown drain to deliver ev3, got %+v", gotPubAfter)
	}
	if p.EdgeDroppedEvents() != 9 {
		t.Fatalf("EdgeDroppedEvents after shutdown = %d, want 9", p.EdgeDroppedEvents())
	}

	// Verify SetPublisher + multi-batch shutdown drain when queued > maxBatch.
	pub2 := &mockEventPublisher{}
	p2 := NewPipeline(provider, nil, nil, nil, 2, 20*time.Millisecond)
	p2.SetPublisher(pub2)
	provider.Enqueue(edge.DrainTelemetryResponse{
		DroppedEvents: 11,
		Events: []edge.QueryEvent{
			{Ts: 1700002820, Domain: "b1.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
			{Ts: 1700002821, Domain: "b2.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
			{Ts: 1700002822, Domain: "b3.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
		},
	})
	runCtx2, cancel2 := context.WithCancel(ctx)
	cancel2()
	p2.Start(runCtx2)
	if got := pub2.Snapshot(); len(got) != 3 {
		t.Fatalf("multi-batch shutdown drain delivered %d events, want 3", len(got))
	}
	if p2.LastDrainError() != "" || p2.EdgeDroppedEvents() != 11 {
		t.Fatalf("p2 state: err=%q dropped=%d", p2.LastDrainError(), p2.EdgeDroppedEvents())
	}
}

func TestDefaultHostStatsReaderAndCollectorStart(t *testing.T) {
	reader := NewDefaultHostStatsReader()
	ctx := context.Background()

	hm1, err := reader.Read(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("DefaultHostStatsReader.Read #1 failed: %v", err)
	}
	if hm1.MemTotalMB <= 0 || hm1.DiskUsedPct < 0 || hm1.DiskUsedPct > 100 {
		t.Fatalf("unexpected host metrics #1: %+v", hm1)
	}

	hm2, err := reader.Read(ctx, "")
	if err != nil {
		t.Fatalf("DefaultHostStatsReader.Read #2 failed: %v", err)
	}
	if hm2.CPUPct < 0 || hm2.CPUPct > 100 || hm2.MemUsedMB <= 0 {
		t.Fatalf("unexpected host metrics #2: %+v", hm2)
	}

	st := openTestStore(t)
	edgeMock := &mockEdgeStatsProvider{
		resp: edge.StatsResponse{Counters: edge.EdgeCounters{TotalQueries: 42}},
	}
	c := NewCollector(t.TempDir(), st, edgeMock, nil, reader, 15*time.Millisecond)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Start(runCtx)
	}()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, ok := c.Latest(); ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if !c.EdgeUp() {
		t.Fatal("expected Collector.Start to perform initial poll with EdgeUp=true")
	}
}

func TestCollectorSeedsActive5mBucketOnRestart(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const bucketTS = int64(1700002800) // exact 300s boundary
	// Prior bucket sample (must NOT be folded into current bucketTS).
	if err := st.InsertNodeMetricsRaw(ctx, store.NodeMetricsRaw{
		TS: bucketTS - 5, QPS: 999, BlockedCount: 999, RRLDrops: 99, ServfailCount: 99,
	}); err != nil {
		t.Fatal(err)
	}
	// Two prior raw samples inside the active 5m bucket before control-plane restart.
	if err := st.InsertNodeMetricsRaw(ctx, store.NodeMetricsRaw{
		TS: bucketTS, QPS: 100, L1HitRatio: 0.60, UnboundHitRatio: 0.50, AvgLatencyMs: 10,
		BlockedCount: 10, RRLDrops: 2, ServfailCount: 1,
		CPUPct: 20, MemUsedMB: 500, MemTotalMB: 2048, DiskUsedPct: 40,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertNodeMetricsRaw(ctx, store.NodeMetricsRaw{
		TS: bucketTS + 5, QPS: 200, L1HitRatio: 0.80, UnboundHitRatio: 0.70, AvgLatencyMs: 20,
		BlockedCount: 25, RRLDrops: 3, ServfailCount: 4,
		CPUPct: 40, MemUsedMB: 700, MemTotalMB: 2048, DiskUsedPct: 42,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate restart: brand-new Collector on the same store.
	edgeMock := &mockEdgeStatsProvider{
		resp: edge.StatsResponse{
			Counters: edge.EdgeCounters{
				TotalQueries: 500,
				CacheHits:    450,
				CacheMisses:  50,
			},
		},
	}
	unboundMock := &mockUnboundStatsProvider{
		resp: map[string]string{
			"total.num.queries":        "200",
			"total.num.cachehits":      "180",
			"total.recursion.time.avg": "0.015000",
		},
	}
	hostMock := &mockHostStatsReader{
		metrics: HostMetrics{CPUPct: 30, MemUsedMB: 600, MemTotalMB: 2048, DiskUsedPct: 44},
	}

	c := NewCollector(t.TempDir(), st, edgeMock, unboundMock, hostMock, 5*time.Second)

	// Collect at T+15s: baseline poll gives QPS=0, L1=0.90, Unbound=0.90, counts=0.
	if _, err := c.CollectOnce(ctx, time.Unix(bucketTS+15, 0)); err != nil {
		t.Fatalf("CollectOnce after restart failed: %v", err)
	}

	rollups, err := st.ListNodeMetrics5m(ctx, bucketTS, bucketTS, 10)
	if err != nil {
		t.Fatalf("ListNodeMetrics5m failed: %v", err)
	}
	if len(rollups) != 1 {
		t.Fatalf("expected 1 5m rollup row, got %d", len(rollups))
	}
	got := rollups[0]
	if got.BlockedCount != 35 || got.RRLDrops != 5 || got.ServfailCount != 5 {
		t.Fatalf("expected seeded counts (35, 5, 5), got (%d, %d, %d)", got.BlockedCount, got.RRLDrops, got.ServfailCount)
	}
	assertApprox(t, "seeded.QPSMax", got.QPSMax, 200.0, 1e-6)
	assertApprox(t, "seeded.QPSAvg", got.QPSAvg, (100.0+200.0+0.0)/3.0, 1e-6)
	assertApprox(t, "seeded.L1HitRatio", got.L1HitRatio, (0.60+0.80+0.90)/3.0, 1e-6)
	assertApprox(t, "seeded.UnboundHitRatio", got.UnboundHitRatio, (0.50+0.70+0.90)/3.0, 1e-6)
	assertApprox(t, "seeded.CPUPct", got.CPUPct, 30.0, 1e-6)
	assertApprox(t, "seeded.MemUsedMB", got.MemUsedMB, 600.0, 1e-6)
	assertApprox(t, "seeded.DiskUsedPct", got.DiskUsedPct, 42.0, 1e-6)

	// Cancelled context must return ctx.Err() immediately without overwriting Latest snapshot.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.CollectOnce(cancelledCtx, time.Unix(bucketTS+20, 0)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from CollectOnce, got %v", err)
	}
	snap, ok := c.Latest()
	if !ok || snap.LastCollectedAt != bucketTS+15 {
		t.Fatalf("cancelled CollectOnce overwrote snapshot: ok=%v snap=%+v", ok, snap)
	}
}

func TestCollectorIdleTicksDoNotDiluteHitRatios(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	edgeMock := &mockEdgeStatsProvider{}
	unboundMock := &mockUnboundStatsProvider{}
	hostMock := &mockHostStatsReader{
		metrics: HostMetrics{CPUPct: 10, MemUsedMB: 256, MemTotalMB: 2048, DiskUsedPct: 20},
	}
	c := NewCollector(t.TempDir(), st, edgeMock, unboundMock, hostMock, 5*time.Second)

	t0 := time.Unix(1700002800, 0)
	// Tick 1: baseline with 80% L1 hit ratio and 60% Unbound hit ratio.
	edgeMock.Set(edge.StatsResponse{Counters: edge.EdgeCounters{TotalQueries: 100, CacheHits: 80, CacheMisses: 20}}, nil)
	unboundMock.Set(map[string]string{"total.num.queries": "100", "total.num.cachehits": "60"}, nil)
	if _, err := c.CollectOnce(ctx, t0); err != nil {
		t.Fatal(err)
	}

	// Tick 2 (+5s): completely idle (zero query delta on both edge and unbound).
	if _, err := c.CollectOnce(ctx, t0.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}

	// Tick 3 (+10s): active queries with 100% L1 hit ratio and 80% Unbound hit ratio.
	edgeMock.Set(edge.StatsResponse{Counters: edge.EdgeCounters{TotalQueries: 200, CacheHits: 180, CacheMisses: 20}}, nil)
	unboundMock.Set(map[string]string{"total.num.queries": "200", "total.num.cachehits": "140"}, nil)
	if _, err := c.CollectOnce(ctx, t0.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}

	rollups, err := st.ListNodeMetrics5m(ctx, t0.Unix(), t0.Unix(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rollups) != 1 {
		t.Fatalf("expected 1 rollup, got %d", len(rollups))
	}
	// Average over the 2 active samples (0.80 and 1.00 => 0.90), NOT diluted by tick 2's 0.0!
	assertApprox(t, "L1HitRatio", rollups[0].L1HitRatio, 0.90, 1e-6)
	assertApprox(t, "UnboundHitRatio", rollups[0].UnboundHitRatio, 0.70, 1e-6)
}

func TestCollectorLatencyPercentilesAndIncidents(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	edgeMock := &mockEdgeStatsProvider{}
	unboundMock := &mockUnboundStatsProvider{}
	hostMock := &mockHostStatsReader{
		metrics: HostMetrics{CPUPct: 15, MemUsedMB: 512, MemTotalMB: 2048, DiskUsedPct: 30},
	}
	c := NewCollector(t.TempDir(), st, edgeMock, unboundMock, hostMock, 5*time.Second)

	t0 := time.Unix(1700002800, 0)
	// Tick 1: baseline with 100 histogram queries in [0..10ms] and median fallback disabled.
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries: 100,
			RrlDrops:     5,
			RrlSlips:     2,
			RefusedCount: 10,
		},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":                        "100",
		"total.num.cachehits":                      "50",
		"histogram.000000.000000.to.000000.010000": "80",
		"histogram.000000.010000.to.000000.100000": "20",
	}, nil)

	m1, err := c.CollectOnce(ctx, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !(m1.P50LatencyMs > 0 && m1.P50LatencyMs <= m1.P95LatencyMs && m1.P95LatencyMs <= m1.P99LatencyMs) {
		t.Fatalf("expected monotonic P50<=P95<=P99, got p50=%v p95=%v p99=%v", m1.P50LatencyMs, m1.P95LatencyMs, m1.P99LatencyMs)
	}

	// Tick 2 (+5s): delta histogram puts tail spike into [100ms..200ms] while cumulative counts grow,
	// and edge reports RrlSlips +4, RefusedCount +15.
	edgeMock.Set(edge.StatsResponse{
		Counters: edge.EdgeCounters{
			TotalQueries: 300,
			RrlDrops:     9,
			RrlSlips:     6,
			RefusedCount: 25,
		},
	}, nil)
	unboundMock.Set(map[string]string{
		"total.num.queries":                        "200",
		"total.num.cachehits":                      "100",
		"histogram.000000.000000.to.000000.010000": "130", // +50
		"histogram.000000.010000.to.000000.100000": "60",  // +40
		"histogram.000000.100000.to.000000.200000": "10",  // +10 => delta 100 queries, p95/p99 inside 100..200ms!
	}, nil)

	m2, err := c.CollectOnce(ctx, t0.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if m2.RRLDrops != 4 || m2.RRLSlips != 4 || m2.RefusedCount != 15 {
		t.Fatalf("unexpected incident deltas: %+v", m2)
	}
	if m2.P95LatencyMs < 100.0 || m2.P99LatencyMs < m2.P95LatencyMs || m2.P99LatencyMs > 200.0 {
		t.Fatalf("expected delta histogram P95/P99 in [100,200]ms, got p50=%v p95=%v p99=%v", m2.P50LatencyMs, m2.P95LatencyMs, m2.P99LatencyMs)
	}

	// Verify 5m rollup keeps P50 avg, P95 max, P99 max, and sums RRLSlips & RefusedCount.
	rollups, err := st.ListNodeMetrics5m(ctx, t0.Unix(), t0.Unix(), 10)
	if err != nil || len(rollups) != 1 {
		t.Fatalf("ListNodeMetrics5m = (%v, %v)", rollups, err)
	}
	b := rollups[0]
	if b.RRLSlips != 4 || b.RefusedCount != 15 {
		t.Fatalf("expected rolled-up RRLSlips=4 RefusedCount=15, got %+v", b)
	}
	assertApprox(t, "rollup.P50LatencyMs", b.P50LatencyMs, (m1.P50LatencyMs+m2.P50LatencyMs)/2.0, 1e-6)
	assertApprox(t, "rollup.P95LatencyMs", b.P95LatencyMs, math.Max(m1.P95LatencyMs, m2.P95LatencyMs), 1e-6)
	assertApprox(t, "rollup.P99LatencyMs", b.P99LatencyMs, math.Max(m1.P99LatencyMs, m2.P99LatencyMs), 1e-6)
}
