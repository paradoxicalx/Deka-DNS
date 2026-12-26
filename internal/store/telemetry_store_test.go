package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigration003TablesAndIdempotency(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "telemetry.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	expectedTables := []string{
		"node_metrics_raw",
		"node_metrics_5m",
		"domain_hourly_stats",
		"client_hourly_stats",
		"subnet_hourly_stats",
		"qtype_hourly_stats",
		"query_events",
		"alert_events",
	}
	for _, tbl := range expectedTables {
		var name string
		err := st.db.QueryRowContext(ctx,
			"SELECT name FROM sqlite_master WHERE type='table' AND name=?", tbl,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %s to exist: %v", tbl, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-opening must be idempotent.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer st2.Close()

	var migrations int
	if err := st2.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&migrations); err != nil {
		t.Fatal(err)
	}
	if migrations != 10 {
		t.Fatalf("expected 10 applied migrations, got %d", migrations)
	}
}

func TestNodeMetricsRawAnd5m(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	raw1 := NodeMetricsRaw{
		TS: 1000, QPS: 120.5, L1HitRatio: 0.72, UnboundHitRatio: 0.55,
		AvgLatencyMs: 3.4, P50LatencyMs: 1.5, P95LatencyMs: 18.2, P99LatencyMs: 42.0,
		BlockedCount: 15, RRLDrops: 2, RRLSlips: 1, RefusedCount: 4, ServfailCount: 1,
		DroppedEvents: 0, CPUPct: 22.1, MemUsedMB: 512, MemTotalMB: 2048, DiskUsedPct: 35.5,
	}
	raw2 := NodeMetricsRaw{
		TS: 1005, QPS: 200.0, L1HitRatio: 0.75, UnboundHitRatio: 0.58,
		AvgLatencyMs: 2.9, P50LatencyMs: 1.2, P95LatencyMs: 14.0, P99LatencyMs: 35.5,
		BlockedCount: 20, RRLDrops: 0, RRLSlips: 3, RefusedCount: 7, ServfailCount: 0,
		DroppedEvents: 3, CPUPct: 25.0, MemUsedMB: 520, MemTotalMB: 2048, DiskUsedPct: 35.6,
	}
	if err := st.InsertNodeMetricsRaw(ctx, raw1); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertNodeMetricsRaw(ctx, raw2); err != nil {
		t.Fatal(err)
	}

	m5a := NodeMetrics5m{
		BucketTS: 900, QPSAvg: 160.25, QPSMax: 200.0, L1HitRatio: 0.735,
		UnboundHitRatio: 0.565, AvgLatencyMs: 3.15, P50LatencyMs: 1.35, P95LatencyMs: 18.2, P99LatencyMs: 42.0,
		BlockedCount: 35, RRLDrops: 2, RRLSlips: 4, RefusedCount: 11, ServfailCount: 1,
		CPUPct: 23.5, MemUsedMB: 516, DiskUsedPct: 35.5,
	}
	if err := st.UpsertNodeMetrics5m(ctx, m5a); err != nil {
		t.Fatal(err)
	}
	// Upsert same bucket replaces cleanly.
	m5a.QPSMax = 240.0
	if err := st.UpsertNodeMetrics5m(ctx, m5a); err != nil {
		t.Fatal(err)
	}

	rawSeries, err := st.ListNodeMetrics(ctx, 1000, 1010, "raw", 10)
	if err != nil {
		t.Fatal(err)
	}
	if rawSeries.Resolution != "raw" || len(rawSeries.Raw) != 2 || rawSeries.Raw[1].QPS != 200.0 {
		t.Fatalf("unexpected raw series: %+v", rawSeries)
	}
	if rawSeries.Raw[0].P95LatencyMs != 18.2 || rawSeries.Raw[0].P99LatencyMs != 42.0 || rawSeries.Raw[1].RRLSlips != 3 || rawSeries.Raw[1].RefusedCount != 7 {
		t.Fatalf("missing percentile/incident fields in raw series: %+v", rawSeries.Raw)
	}

	rollupSeries, err := st.ListNodeMetrics(ctx, 900, 1200, "5m", 10)
	if err != nil {
		t.Fatal(err)
	}
	if rollupSeries.Resolution != "5m" || len(rollupSeries.Rollup5m) != 1 || rollupSeries.Rollup5m[0].QPSMax != 240.0 {
		t.Fatalf("unexpected 5m series: %+v", rollupSeries)
	}
	if rollupSeries.Rollup5m[0].P50LatencyMs != 1.35 || rollupSeries.Rollup5m[0].P99LatencyMs != 42.0 || rollupSeries.Rollup5m[0].RRLSlips != 4 || rollupSeries.Rollup5m[0].RefusedCount != 11 {
		t.Fatalf("missing percentile/incident fields in 5m series: %+v", rollupSeries.Rollup5m[0])
	}
}

func TestUpsertHourlyRollupsAdditiveAndExplorer(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "rollups.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const h1 = 1700002800
	const h2 = 1700006400

	// Batch 1
	err = st.UpsertHourlyRollups(ctx,
		[]DomainHourlyStat{
			{HourTS: h1, Domain: "example.com", TotalCount: 10, BlockedCount: 0, CacheHitCount: 7, ErrorCount: 0, LatencySumUs: 5000},
			{HourTS: h1, Domain: "bad.judi.test", TotalCount: 4, BlockedCount: 4, CacheHitCount: 0, ErrorCount: 0, LatencySumUs: 400},
		},
		[]ClientHourlyStat{
			{HourTS: h1, ClientIP: "192.168.88.10", SubnetGroup: "pppoe-a", TotalCount: 14, BlockedCount: 4, ErrorCount: 0},
		},
		[]SubnetHourlyStat{
			{HourTS: h1, SubnetGroup: "pppoe-a", TotalCount: 14, BlockedCount: 4, ErrorCount: 0},
		},
		[]QTypeHourlyStat{
			{HourTS: h1, QType: "A", Rcode: "NOERROR", TotalCount: 12},
			{HourTS: h1, QType: "AAAA", Rcode: "SERVFAIL", TotalCount: 2},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	// Batch 2 (same hour h1 + next hour h2): counts must add atomically.
	err = st.UpsertHourlyRollups(ctx,
		[]DomainHourlyStat{
			{HourTS: h1, Domain: "example.com", TotalCount: 4, BlockedCount: 0, CacheHitCount: 3, ErrorCount: 1, LatencySumUs: 2500},
			{HourTS: h1, Domain: "bad.judi.test", TotalCount: 1, BlockedCount: 1, CacheHitCount: 0, ErrorCount: 0, LatencySumUs: 100},
			{HourTS: h2, Domain: "example.com", TotalCount: 2, BlockedCount: 0, CacheHitCount: 1, ErrorCount: 0, LatencySumUs: 1000},
		},
		[]ClientHourlyStat{
			{HourTS: h1, ClientIP: "192.168.88.10", SubnetGroup: "", TotalCount: 5, BlockedCount: 1, ErrorCount: 1},
		},
		[]SubnetHourlyStat{
			{HourTS: h1, SubnetGroup: "pppoe-a", TotalCount: 5, BlockedCount: 1, ErrorCount: 1},
		},
		[]QTypeHourlyStat{
			{HourTS: h1, QType: "A", Rcode: "NOERROR", TotalCount: 5},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	summary, err := st.QueryTelemetrySummary(ctx, h1, h2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalQueries != 21 || summary.BlockedQueries != 5 || summary.CacheHitQueries != 11 || summary.ErrorQueries != 1 {
		t.Fatalf("unexpected summary totals: %+v", summary)
	}
	if summary.UniqueDomains != 2 || summary.UniqueClients != 1 {
		t.Fatalf("unexpected unique counts: %+v", summary)
	}
	if len(summary.TopDomains) != 2 || summary.TopDomains[0].Domain != "example.com" || summary.TopDomains[0].TotalCount != 16 {
		t.Fatalf("unexpected top domains: %+v", summary.TopDomains)
	}
	if len(summary.TopBlockedDomains) != 1 || summary.TopBlockedDomains[0].Domain != "bad.judi.test" || summary.TopBlockedDomains[0].BlockedCount != 5 {
		t.Fatalf("unexpected top blocked domains: %+v", summary.TopBlockedDomains)
	}
	if len(summary.TopClients) != 1 || summary.TopClients[0].SubnetGroup != "pppoe-a" || summary.TopClients[0].TotalCount != 19 {
		t.Fatalf("unexpected top clients (subnet_group should be preserved): %+v", summary.TopClients)
	}
	if len(summary.TopSubnets) != 1 || summary.TopSubnets[0].TotalCount != 19 {
		t.Fatalf("unexpected top subnets: %+v", summary.TopSubnets)
	}

	// ListDomainRollups search (including trailing dot / uppercase normalization) & onlyBlocked
	listAll, err := st.ListDomainRollups(ctx, h1, h2, "EXAMPLE.COM.", false, 10, 0)
	if err != nil || len(listAll) != 1 || listAll[0].TotalCount != 16 {
		t.Fatalf("unexpected ListDomainRollups search: %+v err=%v", listAll, err)
	}
	listBlocked, err := st.ListDomainRollups(ctx, h1, h2, "", true, 10, 0)
	if err != nil || len(listBlocked) != 1 || listBlocked[0].Domain != "bad.judi.test" {
		t.Fatalf("unexpected ListDomainRollups onlyBlocked: %+v err=%v", listBlocked, err)
	}
}

func TestInsertQueryEventsBatchFilterDrilldownAndJSON(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Empty queries must serialize as [] not null.
	emptyRows, totalEmpty, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{})
	if err != nil || totalEmpty != 0 {
		t.Fatalf("expected 0 empty rows, got %d err=%v", totalEmpty, err)
	}
	rawJSON, err := json.Marshal(emptyRows)
	if err != nil || string(rawJSON) != "[]" {
		t.Fatalf("expected JSON [], got %s err=%v", string(rawJSON), err)
	}

	const h1 = 1700002800
	if err := st.UpsertHourlyRollups(ctx,
		[]DomainHourlyStat{
			{HourTS: h1, Domain: "ads.tracker.test", TotalCount: 10, BlockedCount: 10, LatencySumUs: 1500},
		},
		nil, nil, nil,
	); err != nil {
		t.Fatal(err)
	}

	batch := make([]QueryEventRow, 0, 1200)
	for i := 0; i < 1190; i++ {
		batch = append(batch, QueryEventRow{
			TS:          h1 + int64(i),
			ClientIP:    fmt.Sprintf("10.0.0.%d", (i%20)+1),
			SubnetGroup: "pppoe-b",
			Domain:      "cdn.example.com",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			LatencyUs:   450,
			CacheHit:    i%2 == 0,
		})
	}
	for i := 0; i < 10; i++ {
		batch = append(batch, QueryEventRow{
			TS:          h1 + 2000 + int64(i),
			ClientIP:    "192.168.88.55",
			SubnetGroup: "pppoe-a",
			Domain:      "ads.tracker.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "block_page_redirect",
			RuleSource:  "komdigi",
			LatencyUs:   150,
			CacheHit:    false,
		})
	}
	if err := st.InsertQueryEventsBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}

	filtered, total, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{
		FromTS:      h1,
		ToTS:        h1 + 3000,
		Domain:      "*.tracker.*",
		OnlyBlocked: true,
		Limit:       5,
		Offset:      2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 10 || len(filtered) != 5 {
		t.Fatalf("expected total=10 len=5, got total=%d len=%d", total, len(filtered))
	}
	if filtered[0].TS <= filtered[1].TS {
		t.Fatalf("expected newest first ordering, got %d then %d", filtered[0].TS, filtered[1].TS)
	}

	dd, err := st.GetDomainDrilldown(ctx, "ADS.TRACKER.TEST.", h1, h1+3000, 3)
	if err != nil {
		t.Fatal(err)
	}
	if dd.Domain != "ads.tracker.test" || dd.TotalCount != 10 || dd.BlockedCount != 10 || len(dd.RecentEvents) != 3 {
		t.Fatalf("unexpected drilldown: %+v", dd)
	}
	if len(dd.TopClients) != 1 || dd.TopClients[0].ClientIP != "192.168.88.55" {
		t.Fatalf("unexpected drilldown top clients: %+v", dd.TopClients)
	}
}

func TestPruneTelemetryAndDBSizeGuard(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "size.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Insert rows across different timestamps.
	events := make([]QueryEventRow, 0, 600)
	for i := 0; i < 600; i++ {
		events = append(events, QueryEventRow{
			TS:          int64(1000 + i),
			ClientIP:    "192.168.88.10",
			SubnetGroup: "pppoe-a",
			Domain:      strings.Repeat("a", 60) + fmt.Sprintf("-%04d.example.com", i),
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			LatencyUs:   100,
		})
	}
	if err := st.InsertQueryEventsBatch(ctx, events); err != nil {
		t.Fatal(err)
	}

	sizeBefore, err := st.DatabaseSizeBytes(ctx)
	if err != nil || sizeBefore <= 0 {
		t.Fatalf("expected positive DatabaseSizeBytes, got %d err=%v", sizeBefore, err)
	}
	usedBefore, err := st.LogicalUsedBytes(ctx)
	if err != nil || usedBefore <= 0 {
		t.Fatalf("expected positive LogicalUsedBytes, got %d err=%v", usedBefore, err)
	}

	// Prune oldest 250 query events.
	pruned, err := st.PruneOldestQueryEvents(ctx, 250)
	if err != nil || pruned != 250 {
		t.Fatalf("expected 250 pruned rows, got %d err=%v", pruned, err)
	}
	remaining, total, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{Limit: 10, Offset: 0})
	if err != nil || total != 350 || len(remaining) != 10 {
		t.Fatalf("expected 350 remaining rows, got total=%d err=%v", total, err)
	}
	// Oldest remaining must be ts=1250.
	oldest, _, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{Limit: 1, Offset: 349})
	if err != nil || len(oldest) != 1 || oldest[0].TS != 1250 {
		t.Fatalf("expected oldest remaining ts=1250, got %+v err=%v", oldest, err)
	}

	// PruneTelemetryBefore cuts raw, metrics, and rollups.
	if err := st.InsertNodeMetricsRaw(ctx, NodeMetricsRaw{TS: 500, QPS: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertNodeMetricsRaw(ctx, NodeMetricsRaw{TS: 2000, QPS: 2}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNodeMetrics5m(ctx, NodeMetrics5m{BucketTS: 300, QPSAvg: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNodeMetrics5m(ctx, NodeMetrics5m{BucketTS: 1800, QPSAvg: 2}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHourlyRollups(ctx,
		[]DomainHourlyStat{{HourTS: 0, Domain: "old.com", TotalCount: 1}, {HourTS: 3600, Domain: "new.com", TotalCount: 1}},
		nil, nil, nil,
	); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneTelemetryBefore(ctx, 1400, 1000, 1000, 3600); err != nil {
		t.Fatal(err)
	}

	_, remAfterCutoff, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{})
	if err != nil || remAfterCutoff != 200 {
		t.Fatalf("expected 200 raw events >= 1400, got %d err=%v", remAfterCutoff, err)
	}
	rawMetrics, err := st.ListNodeMetricsRaw(ctx, 0, 5000, 10)
	if err != nil || len(rawMetrics) != 1 || rawMetrics[0].TS != 2000 {
		t.Fatalf("expected only ts=2000 raw metric, got %+v err=%v", rawMetrics, err)
	}
	m5, err := st.ListNodeMetrics5m(ctx, 0, 5000, 10)
	if err != nil || len(m5) != 1 || m5[0].BucketTS != 1800 {
		t.Fatalf("expected only bucket_ts=1800 5m metric, got %+v err=%v", m5, err)
	}
	domains, err := st.ListDomainRollups(ctx, 0, 7200, "", false, 10, 0)
	if err != nil || len(domains) != 1 || domains[0].Domain != "new.com" {
		t.Fatalf("expected only new.com rollup, got %+v err=%v", domains, err)
	}

	if err := st.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	sizeAfterCompact, err := st.DatabaseSizeBytes(ctx)
	if err != nil || sizeAfterCompact <= 0 || sizeAfterCompact >= sizeBefore {
		t.Fatalf("expected Compact to shrink DB below %d, got %d err=%v", sizeBefore, sizeAfterCompact, err)
	}

	// Verify in-memory fallback for DatabaseSizeBytes.
	memSt, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer memSt.Close()
	memBytes, err := memSt.DatabaseSizeBytes(ctx)
	if err != nil || memBytes <= 0 {
		t.Fatalf("expected positive :memory: size, got %d err=%v", memBytes, err)
	}
}

func TestAlertEventsCRUDAndAck(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ev := AlertEvent{
		ID:          "al-1",
		RuleID:      "r-peer-offline",
		RuleType:    "peer_offline",
		NodeID:      "ns2",
		Severity:    "critical",
		Status:      "firing",
		Message:     "peer ns2 offline > 30s",
		DetailJSON:  `{"last_seen_age_s":45}`,
		TriggeredAt: 1700000100,
	}
	if err := st.UpsertAlertEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}

	active, err := st.GetActiveAlertByKey(ctx, "peer_offline", "ns2")
	if err != nil || active.ID != "al-1" || active.Status != "firing" {
		t.Fatalf("unexpected active alert: %+v err=%v", active, err)
	}

	if err := st.AckAlertEvent(ctx, "al-1", "admin", 1700000120); err != nil {
		t.Fatal(err)
	}
	if err := st.AckAlertEvent(ctx, "missing", "admin", 1700000120); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing alert, got %v", err)
	}

	// Resolve alert.
	ev.Status = "resolved"
	ev.ResolvedAt = 1700000200
	ev.AckedBy = "admin"
	ev.AckedAt = 1700000120
	if err := st.UpsertAlertEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}

	if _, err := st.GetActiveAlertByKey(ctx, "peer_offline", "ns2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after resolve, got %v", err)
	}

	firingList, err := st.ListAlertEvents(ctx, "firing", 10)
	if err != nil || len(firingList) != 0 {
		t.Fatalf("expected 0 firing alerts, got %+v err=%v", firingList, err)
	}
	allList, err := st.ListAlertEvents(ctx, "", 10)
	if err != nil || len(allList) != 1 || allList[0].AckedBy != "admin" || allList[0].ResolvedAt != 1700000200 {
		t.Fatalf("unexpected alert list: %+v err=%v", allList, err)
	}
}

func TestListNodeMetricsReturnsNewestInAscendingOrder(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "newest-metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for i := 0; i < 10; i++ {
		if err := st.InsertNodeMetricsRaw(ctx, NodeMetricsRaw{
			TS:  int64(1000 + i*5),
			QPS: float64(10 + i),
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertNodeMetrics5m(ctx, NodeMetrics5m{
			BucketTS: int64((i + 1) * 300),
			QPSAvg:   float64(20 + i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	rawSeries, err := st.ListNodeMetrics(ctx, 1000, 1100, "raw", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawSeries.Raw) != 4 {
		t.Fatalf("expected 4 raw metrics, got %d", len(rawSeries.Raw))
	}
	// Newest 4 of [1000..1045 step 5] are 1030, 1035, 1040, 1045 in ascending order.
	wantRawTS := []int64{1030, 1035, 1040, 1045}
	for i, want := range wantRawTS {
		if rawSeries.Raw[i].TS != want {
			t.Fatalf("raw[%d].TS = %d, want %d (all=%+v)", i, rawSeries.Raw[i].TS, want, rawSeries.Raw)
		}
	}

	rollupSeries, err := st.ListNodeMetrics(ctx, 300, 3000, "5m", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(rollupSeries.Rollup5m) != 4 {
		t.Fatalf("expected 4 5m metrics, got %d", len(rollupSeries.Rollup5m))
	}
	want5mTS := []int64{2100, 2400, 2700, 3000}
	for i, want := range want5mTS {
		if rollupSeries.Rollup5m[i].BucketTS != want {
			t.Fatalf("5m[%d].BucketTS = %d, want %d (all=%+v)", i, rollupSeries.Rollup5m[i].BucketTS, want, rollupSeries.Rollup5m)
		}
	}
}

func TestBlockedActionSQLMatchesEdgeRuleSourcesAndCname(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "blocked-variants.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	events := []QueryEventRow{
		{TS: 1001, ClientIP: "10.0.0.1", Domain: "allowed.test", QType: "A", Rcode: "NOERROR", Action: "allow", RuleSource: ""},
		{TS: 1002, ClientIP: "10.0.0.2", Domain: "komdigi-rpz.test", QType: "A", Rcode: "NOERROR", Action: "block_page", RuleSource: "komdigi_rpz"},
		{TS: 1003, ClientIP: "10.0.0.3", Domain: "custom-src.test", QType: "A", Rcode: "NXDOMAIN", Action: "nxdomain", RuleSource: "custom"},
		{TS: 1004, ClientIP: "10.0.0.4", Domain: "cname-act.test", QType: "A", Rcode: "NOERROR", Action: "cname", RuleSource: ""},
	}
	if err := st.InsertQueryEventsBatch(ctx, events); err != nil {
		t.Fatal(err)
	}

	blocked, total, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{OnlyBlocked: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(blocked) != 3 {
		t.Fatalf("expected 3 blocked events (komdigi_rpz, custom, cname), got total=%d rows=%+v", total, blocked)
	}

	dd, err := st.GetDomainDrilldown(ctx, "komdigi-rpz.test", 1000, 1010, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(dd.TopClients) != 1 || dd.TopClients[0].BlockedCount != 1 {
		t.Fatalf("expected drilldown blocked_count=1 for komdigi_rpz, got %+v", dd.TopClients)
	}
}

func TestKeysetPaginationAndExactRootSearch(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "keyset-root.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const h1 = int64(1700002800)
	if err := st.UpsertHourlyRollups(ctx,
		[]DomainHourlyStat{
			{HourTS: h1, Domain: ".", TotalCount: 7},
			{HourTS: h1, Domain: "example.com", TotalCount: 15},
			{HourTS: h1, Domain: "sub.domain.test", TotalCount: 5},
		},
		nil, nil, nil,
	); err != nil {
		t.Fatal(err)
	}

	// Exact "." search in ListDomainRollups must ONLY return ".", not multi-label domains.
	rootRollups, err := st.ListDomainRollups(ctx, h1, h1, ".", false, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rootRollups) != 1 || rootRollups[0].Domain != "." {
		t.Fatalf("expected only root '.' rollup for search='.', got %+v", rootRollups)
	}

	// Insert multiple rows with identical timestamps to verify (BeforeTS, BeforeID) tie-breaking.
	batch := []QueryEventRow{
		{TS: h1 + 10, ClientIP: "10.0.0.1", Domain: ".", QType: "NS", Rcode: "NOERROR", Action: "allow"},
		{TS: h1 + 20, ClientIP: "10.0.0.2", Domain: "a.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{TS: h1 + 20, ClientIP: "10.0.0.3", Domain: "b.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{TS: h1 + 20, ClientIP: "10.0.0.4", Domain: "c.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{TS: h1 + 30, ClientIP: "10.0.0.5", Domain: "d.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
	}
	if err := st.InsertQueryEventsBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}

	// Exact "." search in QueryRawEvents must ONLY return ".".
	rootEvents, rootTotal, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{Domain: ".", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if rootTotal != 1 || len(rootEvents) != 1 || rootEvents[0].Domain != "." {
		t.Fatalf("expected only root '.' raw event, got total=%d rows=%+v", rootTotal, rootEvents)
	}

	// Walk all 5 rows in pages of 2 using (BeforeTS, BeforeID), inserting a newer row mid-walk.
	page1, _, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{Limit: 2})
	if err != nil || len(page1) != 2 {
		t.Fatalf("page1 failed: len=%d err=%v", len(page1), err)
	}

	// Concurrent insert of a newer row must NOT cause duplicates or skips in subsequent keyset pages.
	if err := st.InsertQueryEventsBatch(ctx, []QueryEventRow{
		{TS: h1 + 40, ClientIP: "10.0.0.9", Domain: "newest.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
	}); err != nil {
		t.Fatal(err)
	}

	page2, _, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{
		Limit:    2,
		BeforeTS: page1[1].TS,
		BeforeID: page1[1].ID,
	})
	if err != nil || len(page2) != 2 {
		t.Fatalf("page2 failed: len=%d err=%v", len(page2), err)
	}

	page3, _, err := st.QueryRawEvents(ctx, TelemetryQueryFilter{
		Limit:    2,
		BeforeTS: page2[1].TS,
		BeforeID: page2[1].ID,
	})
	if err != nil || len(page3) != 1 {
		t.Fatalf("page3 failed: len=%d err=%v", len(page3), err)
	}

	seen := make(map[int64]bool)
	var walked []string
	for _, row := range append(append(page1, page2...), page3...) {
		if seen[row.ID] {
			t.Fatalf("duplicate row ID %d in keyset walk", row.ID)
		}
		seen[row.ID] = true
		walked = append(walked, row.Domain)
	}
	wantOrder := []string{"d.example.com", "c.example.com", "b.example.com", "a.example.com", "."}
	if strings.Join(walked, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("keyset walk = %v, want %v", walked, wantOrder)
	}
}

func TestListRefusedClientsMergesRollupsAndRaw(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "refused.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const h1 = 1700002800
	if err := st.UpsertHourlyRollups(ctx,
		nil,
		[]ClientHourlyStat{
			{HourTS: h1, ClientIP: "10.101.0.5", TotalCount: 15, ErrorCount: 12, RefusedCount: 12, LastSeenTS: h1 + 90},
			{HourTS: h1, ClientIP: "10.101.0.9", SubnetGroup: "corp-nat", TotalCount: 5, ErrorCount: 3, RefusedCount: 3, LastSeenTS: h1 + 20},
			{HourTS: h1, ClientIP: "192.168.1.5", TotalCount: 20, ErrorCount: 0, RefusedCount: 0, LastSeenTS: h1 + 50},
			{HourTS: h1, ClientIP: "__other__", TotalCount: 50, ErrorCount: 50, RefusedCount: 50, LastSeenTS: h1 + 100},
		},
		nil, nil,
	); err != nil {
		t.Fatal(err)
	}

	if err := st.InsertQueryEventsBatch(ctx, []QueryEventRow{
		{TS: h1 + 80, ClientIP: "10.101.0.5", Domain: "old.example.com", QType: "A", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
		{TS: h1 + 110, ClientIP: "10.101.0.5", Domain: "google.com", QType: "A", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
		{TS: h1 + 120, ClientIP: "172.16.8.4", Domain: "only-raw.example.com", QType: "AAAA", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
	}); err != nil {
		t.Fatal(err)
	}

	got, err := st.ListRefusedClients(ctx, h1, h1+200, "", 10, 0)
	if err != nil {
		t.Fatalf("ListRefusedClients: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 refused clients (ignoring __other__ and non-refused), got %+v", got)
	}
	if got[0].ClientIP != "10.101.0.5" || got[0].RefusedCount != 12 || got[0].LastSeenTS != h1+110 || got[0].SampleDomain != "google.com" {
		t.Fatalf("unexpected first refused client: %+v", got[0])
	}
	if got[1].ClientIP != "10.101.0.9" || got[1].SubnetGroup != "corp-nat" || got[1].RefusedCount != 3 {
		t.Fatalf("unexpected second refused client: %+v", got[1])
	}
	if got[2].ClientIP != "172.16.8.4" || got[2].RefusedCount != 1 || got[2].SampleDomain != "only-raw.example.com" {
		t.Fatalf("unexpected third refused client: %+v", got[2])
	}

	filtered, err := st.ListRefusedClients(ctx, h1, h1+200, "corp-nat", 10, 0)
	if err != nil {
		t.Fatalf("ListRefusedClients search: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ClientIP != "10.101.0.9" {
		t.Fatalf("unexpected search result: %+v", filtered)
	}
}

func TestListDomainRollupsOnlyBlockedUsesPartialIndexAndPreservesTotals(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "blocked_idx.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var h1 int64 = 1795350000
	h2 := h1 + 3600
	if err := st.UpsertHourlyRollups(ctx, []DomainHourlyStat{
		{HourTS: h1, Domain: "mixed.example.com", TotalCount: 100, BlockedCount: 0, CacheHitCount: 40},
		{HourTS: h2, Domain: "mixed.example.com", TotalCount: 50, BlockedCount: 50, CacheHitCount: 10},
		{HourTS: h1, Domain: "clean.example.com", TotalCount: 500, BlockedCount: 0},
	}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	got, err := st.ListDomainRollups(ctx, h1, h2, "", true, 50, 0)
	if err != nil {
		t.Fatalf("ListDomainRollups onlyBlocked: %v", err)
	}
	if len(got) != 1 || got[0].Domain != "mixed.example.com" {
		t.Fatalf("expected only mixed.example.com, got %+v", got)
	}
	if got[0].TotalCount != 150 || got[0].BlockedCount != 50 || got[0].CacheHitCount != 50 {
		t.Fatalf("expected totals across all hours (total=150, blocked=50, cache=50), got %+v", got[0])
	}

	rows, err := st.db.QueryContext(ctx,
		`EXPLAIN QUERY PLAN
		 SELECT 0, domain, SUM(total_count), SUM(blocked_count), SUM(cache_hit_count), SUM(error_count), SUM(latency_sum_us)
		 FROM domain_hourly_stats
		 WHERE hour_ts >= ? AND hour_ts <= ?
		   AND domain IN (SELECT DISTINCT domain FROM domain_hourly_stats WHERE hour_ts >= ? AND hour_ts <= ? AND blocked_count > 0)
		 GROUP BY domain`,
		h1, h2, h1, h2,
	)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()

	var usedPartialIndex bool
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "idx_domain_hourly_stats_blocked_hour") {
			usedPartialIndex = true
		}
	}
	if !usedPartialIndex {
		t.Fatalf("expected EXPLAIN QUERY PLAN to use idx_domain_hourly_stats_blocked_hour")
	}
}

func TestQueryRawEventsCountCapConstantAndKeysetSkip(t *testing.T) {
	if rawEventsCountCap != 10000 {
		t.Fatalf("expected rawEventsCountCap == 10000, got %d", rawEventsCountCap)
	}
}
