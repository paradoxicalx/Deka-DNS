package telemetry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
)

func TestDefaultConfigAndNormalization(t *testing.T) {
	def := DefaultConfig()
	if def.Mode != ModeAdaptive {
		t.Fatalf("DefaultConfig().Mode = %q, want %q", def.Mode, ModeAdaptive)
	}
	if def.RawMaxPerSec != 250 {
		t.Fatalf("DefaultConfig().RawMaxPerSec = %d, want 250", def.RawMaxPerSec)
	}
	if def.RawRetentionHours != 24 {
		t.Fatalf("DefaultConfig().RawRetentionHours = %d, want 24", def.RawRetentionHours)
	}
	if def.MetricsRawHours != 24 {
		t.Fatalf("DefaultConfig().MetricsRawHours = %d, want 24", def.MetricsRawHours)
	}
	if def.RollupRetentionDays != 90 {
		t.Fatalf("DefaultConfig().RollupRetentionDays = %d, want 90", def.RollupRetentionDays)
	}
	if def.MaxDBBytes != 2<<30 {
		t.Fatalf("DefaultConfig().MaxDBBytes = %d, want %d", def.MaxDBBytes, int64(2<<30))
	}

	s := NewSampler(Config{
		Mode:                SamplingMode("bogus"),
		RawMaxPerSec:        0,
		RawRetentionHours:   500, // clamped to 168
		MetricsRawHours:     -1,
		RollupRetentionDays: 0,
		MaxDBBytes:          -10,
	})
	got := s.Config()
	if got.Mode != ModeAdaptive || got.RawMaxPerSec != 250 || got.RawRetentionHours != 168 ||
		got.MetricsRawHours != 24 || got.RollupRetentionDays != 90 || got.MaxDBBytes != 2<<30 {
		t.Fatalf("unexpected normalized config: %+v", got)
	}

	s.UpdateConfig(Config{
		Mode:                ModeFull,
		RawMaxPerSec:        100,
		RawRetentionHours:   0, // defaults to 24
		MetricsRawHours:     12,
		RollupRetentionDays: 30,
		MaxDBBytes:          128 << 20,
	})
	got2 := s.Config()
	if got2.Mode != ModeFull || got2.RawMaxPerSec != 100 || got2.RawRetentionHours != 24 ||
		got2.MetricsRawHours != 12 || got2.RollupRetentionDays != 30 || got2.MaxDBBytes != 128<<20 {
		t.Fatalf("unexpected updated config: %+v", got2)
	}
}

func TestIsPriorityEvent(t *testing.T) {
	priorityCases := []edge.QueryEvent{
		{Action: "block", Rcode: "NOERROR"},
		{Action: "blocked", Rcode: "NOERROR"},
		{Action: "block_page_redirect", Rcode: "NOERROR"},
		{Action: "nx_domain", Rcode: "NXDOMAIN"},
		{Action: "no_data", Rcode: "NOERROR"},
		{Action: "cname_block", Rcode: "NOERROR"},
		{Action: "cname", Rcode: "NOERROR"},
		{Action: "allow", RuleSource: "komdigi", Rcode: "NOERROR"},
		{Action: "allow", RuleSource: "komdigi_rpz", Rcode: "NOERROR"},
		{Action: "allow", RuleSource: "custom", Rcode: "NOERROR"},
		{Action: "allow", RuleSource: "custom_blocklist", Rcode: "NOERROR"},
		{Action: "allow", RuleSource: "unbound", Rcode: "SERVFAIL"},
		{Action: "refuse", RuleSource: "acl", Rcode: "refused"},
	}
	for i, ev := range priorityCases {
		if !IsPriorityEvent(ev) {
			t.Fatalf("case %d: expected IsPriorityEvent(%+v) == true", i, ev)
		}
	}

	normalCases := []edge.QueryEvent{
		{Action: "allow", RuleSource: "unbound", Rcode: "NOERROR"},
		{Action: "allow", RuleSource: "l1_cache", Rcode: "NXDOMAIN"},
		{Action: "", RuleSource: "", Rcode: "NOERROR"},
	}
	for i, ev := range normalCases {
		if IsPriorityEvent(ev) {
			t.Fatalf("normal case %d: expected IsPriorityEvent(%+v) == false", i, ev)
		}
	}
}

func TestSamplerAdaptivePriorityBypassAndModes(t *testing.T) {
	cfg := DefaultConfig() // ModeAdaptive, RawMaxPerSec = 250
	s := NewSampler(cfg)
	t0 := time.Unix(1700000100, 0)

	var normalStored int
	var priorityStored int
	var priorityTotal int

	// 1,000 events in the same 1-second window:
	// Mix priority events before, during, and after the 250 normal budget is exhausted.
	for i := 0; i < 1000; i++ {
		var ev edge.QueryEvent
		switch {
		case i%10 == 0:
			priorityTotal++
			ev = edge.QueryEvent{Domain: "blocked.test", Action: "block_page_redirect", RuleSource: "komdigi", Rcode: "NOERROR"}
		case i%17 == 0:
			priorityTotal++
			ev = edge.QueryEvent{Domain: "custom.test", Action: "nx_domain", RuleSource: "custom_blocklist", Rcode: "NXDOMAIN"}
		case i%23 == 0:
			priorityTotal++
			ev = edge.QueryEvent{Domain: "broken.test", Action: "allow", RuleSource: "unbound", Rcode: "SERVFAIL"}
		case i%29 == 0:
			priorityTotal++
			ev = edge.QueryEvent{Domain: "denied.test", Action: "refuse", RuleSource: "acl", Rcode: "REFUSED"}
		default:
			ev = edge.QueryEvent{Domain: fmt.Sprintf("ok-%d.test", i), Action: "allow", RuleSource: "unbound", Rcode: "NOERROR"}
		}

		stored := s.ShouldStoreRaw(ev, t0)
		if IsPriorityEvent(ev) {
			if !stored {
				t.Fatalf("priority event #%d was dropped: %+v", i, ev)
			}
			priorityStored++
		} else if stored {
			normalStored++
		}
	}

	if normalStored != 250 {
		t.Fatalf("normalStored = %d, want 250", normalStored)
	}
	if priorityStored != priorityTotal || priorityTotal == 0 {
		t.Fatalf("priorityStored = %d/%d, want 100%%", priorityStored, priorityTotal)
	}

	// Next second resets normal budget.
	if !s.ShouldStoreRaw(edge.QueryEvent{Domain: "next-sec.test", Action: "allow", Rcode: "NOERROR"}, t0.Add(time.Second)) {
		t.Fatalf("expected normal budget reset on next second")
	}

	// ModeFull stores 100% of events.
	s.UpdateConfig(Config{Mode: ModeFull, RawMaxPerSec: 1})
	for i := 0; i < 500; i++ {
		if !s.ShouldStoreRaw(edge.QueryEvent{Domain: "full.test", Action: "allow", Rcode: "NOERROR"}, t0) {
			t.Fatalf("ModeFull dropped event #%d", i)
		}
	}

	// ModeRollupsOnly skips 100% of events, including priority events.
	s.UpdateConfig(Config{Mode: ModeRollupsOnly})
	for _, ev := range []edge.QueryEvent{
		{Domain: "ok.test", Action: "allow", Rcode: "NOERROR"},
		{Domain: "blocked.test", Action: "block", RuleSource: "komdigi", Rcode: "NOERROR"},
		{Domain: "err.test", Action: "allow", Rcode: "SERVFAIL"},
		{Domain: "ref.test", Action: "refuse", Rcode: "REFUSED"},
	} {
		if s.ShouldStoreRaw(ev, t0) {
			t.Fatalf("ModeRollupsOnly stored event %+v, want false", ev)
		}
	}
}

func TestSamplerConcurrentSafety(t *testing.T) {
	s := NewSampler(DefaultConfig())
	var wg sync.WaitGroup
	now := time.Unix(1700000200, 0)

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if i%50 == 0 && id == 0 {
					s.UpdateConfig(DefaultConfig())
				}
				_ = s.ShouldStoreRaw(edge.QueryEvent{
					Domain: fmt.Sprintf("c-%d-%d.test", id, i),
					Action: "allow",
					Rcode:  "NOERROR",
				}, now.Add(time.Duration(i/50)*time.Second))
			}
		}(g)
	}
	wg.Wait()
}

func TestQueryWriterBatchTimerShutdownAndDrop(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// 1. Batch flush on 500 events without waiting for a 10s flushInterval.
	samplerFull := NewSampler(Config{Mode: ModeFull})
	w := NewQueryWriter(st, samplerFull, 500, 10*time.Second, time.Hour)

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		w.Start(runCtx)
		close(done)
	}()

	batch500 := make([]edge.QueryEvent, 500)
	for i := 0; i < 500; i++ {
		batch500[i] = edge.QueryEvent{
			Ts:          1700001000 + int64(i),
			ClientIP:    " 10.1.0.2 ",
			SubnetGroup: " pppoe-a ",
			Domain:      fmt.Sprintf("HOST-%03d.Example.COM.", i),
			QType:       "aaaa",
			Rcode:       "noerror",
			Action:      "ALLOW",
			RuleSource:  "UNBOUND",
			LatencyUs:   150,
			CacheHit:    i%2 == 0,
		}
	}
	batch500[0].Domain = "." // root domain must remain "."
	w.Enqueue(batch500)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, total, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
		if err == nil && total == 500 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rows, allTotal, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 500})
	if err != nil {
		t.Fatalf("QueryRawEvents failed: %v", err)
	}
	if allTotal != 500 {
		t.Fatalf("expected 500 batch-flushed events, got %d", allTotal)
	}
	// Verify normalization on inserted rows.
	foundRoot := false
	for _, r := range rows {
		if r.Domain == "." {
			foundRoot = true
			if r.ClientIP != "10.1.0.2" || r.SubnetGroup != "pppoe-a" || r.QType != "AAAA" || r.Rcode != "NOERROR" || r.Action != "allow" || r.RuleSource != "unbound" {
				t.Fatalf("unexpected normalized root row: %+v", r)
			}
		}
	}
	if !foundRoot {
		t.Fatalf("expected root domain '.' row to be preserved, got %+v", rows)
	}

	// 2. Shutdown flush: enqueue 15 more events and cancel context immediately.
	extra := make([]edge.QueryEvent, 15)
	for i := range extra {
		extra[i] = edge.QueryEvent{
			Ts:     1700002000 + int64(i),
			Domain: fmt.Sprintf("shutdown-%d.test", i),
			QType:  "A",
			Rcode:  "NOERROR",
			Action: "allow",
		}
	}
	w.Enqueue(extra)
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("QueryWriter.Start did not exit after context cancellation")
	}

	_, totalAfterShutdown, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
	if err != nil || totalAfterShutdown != 515 {
		t.Fatalf("expected 515 events after shutdown flush, got %d err=%v", totalAfterShutdown, err)
	}

	// 3. Timer flush: short flushInterval (40ms) flushes < batchSize events.
	st2 := openTestStore(t)
	w2 := NewQueryWriter(st2, NewSampler(Config{Mode: ModeFull}), 500, 40*time.Millisecond, time.Hour)
	ctx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan struct{})
	go func() {
		w2.Start(ctx2)
		close(done2)
	}()
	w2.Enqueue([]edge.QueryEvent{{Ts: 1700003000, Domain: "timer.test", QType: "A", Rcode: "NOERROR", Action: "allow"}})
	timerDeadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(timerDeadline) {
		_, c, err := st2.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
		if err == nil && c == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_, c, err := st2.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
	if err != nil || c != 1 {
		t.Fatalf("expected 1 timer-flushed event, got %d err=%v", c, err)
	}
	cancel2()
	<-done2

	// 4. Non-blocking saturation tracks Dropped() atomically without blocking.
	w3 := NewQueryWriter(st2, NewSampler(Config{Mode: ModeFull}), 10, time.Second, time.Hour)
	flood := make([]edge.QueryEvent, 5000)
	for i := range flood {
		flood[i] = edge.QueryEvent{Ts: 1700004000, Domain: "flood.test", QType: "A", Rcode: "NOERROR", Action: "allow"}
	}
	w3.Enqueue(flood)
	if w3.Dropped() == 0 {
		t.Fatalf("expected Dropped() > 0 when queue is saturated")
	}
}

func TestQueryWriterRetentionAndDBSizeGuard(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Measure baseline empty DB size first.
	baseSize, err := st.DatabaseSizeBytes(ctx)
	if err != nil {
		t.Fatalf("DatabaseSizeBytes baseline failed: %v", err)
	}

	// Test Retention pruning first.
	now := time.Now().Unix()
	oldRawTS := now - 48*3600
	newRawTS := now - 2*3600
	if err := st.InsertQueryEventsBatch(ctx, []store.QueryEventRow{
		{TS: oldRawTS, ClientIP: "10.0.0.1", Domain: "old-raw.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{TS: newRawTS, ClientIP: "10.0.0.1", Domain: "new-raw.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertNodeMetricsRaw(ctx, store.NodeMetricsRaw{TS: now - 48*3600, QPS: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertNodeMetricsRaw(ctx, store.NodeMetricsRaw{TS: now - 3600, QPS: 2}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNodeMetrics5m(ctx, store.NodeMetrics5m{BucketTS: now - 100*86400, QPSAvg: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNodeMetrics5m(ctx, store.NodeMetrics5m{BucketTS: now - 3600, QPSAvg: 2}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHourlyRollups(ctx,
		[]store.DomainHourlyStat{
			{HourTS: now - 100*86400, Domain: "old-rollup.test", TotalCount: 1},
			{HourTS: now - 3600, Domain: "new-rollup.test", TotalCount: 1},
		},
		nil, nil, nil,
	); err != nil {
		t.Fatal(err)
	}

	sampler := NewSampler(Config{
		Mode:                ModeFull,
		RawRetentionHours:   24,
		MetricsRawHours:     24,
		RollupRetentionDays: 90,
		MaxDBBytes:          64 << 10, // tight 64 KiB cap while testing empty-safe guard below
	})
	w := NewQueryWriter(st, sampler, 500, time.Second, time.Minute)
	if err := w.RunRetention(ctx); err != nil {
		t.Fatalf("RunRetention failed: %v", err)
	}

	rawRem, rawTotal, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 10})
	if err != nil || rawTotal != 1 || rawRem[0].Domain != "new-raw.test" {
		t.Fatalf("expected only new-raw.test after retention, got total=%d rows=%+v err=%v", rawTotal, rawRem, err)
	}
	metricsRaw, err := st.ListNodeMetricsRaw(ctx, 0, now+100, 10)
	if err != nil || len(metricsRaw) != 1 || metricsRaw[0].QPS != 2 {
		t.Fatalf("expected only recent node_metrics_raw, got %+v err=%v", metricsRaw, err)
	}
	metrics5m, err := st.ListNodeMetrics5m(ctx, 0, now+100, 10)
	if err != nil || len(metrics5m) != 1 || metrics5m[0].QPSAvg != 2 {
		t.Fatalf("expected only recent node_metrics_5m, got %+v err=%v", metrics5m, err)
	}
	rollups, err := st.ListDomainRollups(ctx, 0, now+100, "", false, 10, 0)
	if err != nil || len(rollups) != 1 || rollups[0].Domain != "new-rollup.test" {
		t.Fatalf("expected only new-rollup.test, got %+v err=%v", rollups, err)
	}

	// Clean query_events completely and verify EnforceDBSizeGuard stops safely on empty table even when MaxDBBytes (64 KiB) < empty DB size.
	if _, err := st.PruneOldestQueryEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	prunedEmpty, err := w.EnforceDBSizeGuard(ctx)
	if err != nil || prunedEmpty != 0 {
		t.Fatalf("expected EnforceDBSizeGuard on empty query_events to return (0, nil), got (%d, %v)", prunedEmpty, err)
	}

	// Now test EnforceDBSizeGuard shrinking a large query_events table down below a tight byte limit,
	// deleting oldest rows and preserving newer rows.
	const totalRows = 1500
	rows := make([]store.QueryEventRow, 0, totalRows)
	for i := 0; i < totalRows; i++ {
		rows = append(rows, store.QueryEventRow{
			TS:          1700010000 + int64(i),
			ClientIP:    fmt.Sprintf("10.20.%d.%d", (i/250)%250, (i%250)+1),
			SubnetGroup: "pppoe-guard",
			Domain:      strings.Repeat("x", 80) + fmt.Sprintf("-%04d.guard.test", i),
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			RuleSource:  "unbound",
			LatencyUs:   42,
		})
	}
	if err := st.InsertQueryEventsBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckpointWAL(ctx); err != nil {
		t.Fatal(err)
	}

	sizeBefore, err := st.DatabaseSizeBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Set tight cap halfway between empty baseline and populated DB size.
	tightLimit := baseSize + (sizeBefore-baseSize)/2
	if tightLimit >= sizeBefore {
		t.Fatalf("expected DB to grow beyond baseline (base=%d, before=%d)", baseSize, sizeBefore)
	}
	sampler.UpdateConfig(Config{
		Mode:       ModeFull,
		MaxDBBytes: tightLimit,
	})

	prunedRows, err := w.EnforceDBSizeGuard(ctx)
	if err != nil {
		t.Fatalf("EnforceDBSizeGuard failed: %v", err)
	}
	if prunedRows <= 0 {
		t.Fatalf("expected prunedRows > 0, got %d", prunedRows)
	}

	sizeAfter, err := st.DatabaseSizeBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sizeAfter > tightLimit || sizeAfter >= sizeBefore {
		t.Fatalf("expected sizeAfter <= %d and < %d, got %d", tightLimit, sizeBefore, sizeAfter)
	}

	newest, remainingCount, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if remainingCount == 0 || remainingCount >= totalRows {
		t.Fatalf("expected partial preservation (0 < remaining < %d), got %d", totalRows, remainingCount)
	}
	if newest[0].TS != 1700010000+totalRows-1 {
		t.Fatalf("expected newest event ts=%d preserved, got %+v", 1700010000+totalRows-1, newest[0])
	}
	oldestRemaining, _, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1, Offset: remainingCount - 1})
	if err != nil || len(oldestRemaining) != 1 {
		t.Fatalf("failed querying oldest remaining event: %v", err)
	}
	if oldestRemaining[0].TS <= 1700010000 {
		t.Fatalf("expected oldest rows to be deleted, oldest remaining ts=%d", oldestRemaining[0].TS)
	}

	// Verify SQLite remains usable after guard compaction.
	if err := st.InsertQueryEventsBatch(ctx, []store.QueryEventRow{{
		TS: 1700099999, ClientIP: "10.0.0.99", Domain: "post-guard.test", QType: "A", Rcode: "NOERROR", Action: "allow",
	}}); err != nil {
		t.Fatalf("SQLite unusable after EnforceDBSizeGuard: %v", err)
	}
}

func TestQueryWriterCanceledFlushPreservesPending(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	w := NewQueryWriter(st, NewSampler(Config{Mode: ModeFull}), 500, time.Second, time.Hour)

	// 1. Seed pending + enqueue >= batchSize rows, then call FlushNow with an already-canceled context.
	w.flushMu.Lock()
	for i := 0; i < 100; i++ {
		w.pending = append(w.pending, store.QueryEventRow{
			TS:     1700020000 + int64(i),
			Domain: fmt.Sprintf("pending-%03d.test", i),
			QType:  "A",
			Rcode:  "NOERROR",
			Action: "allow",
		})
	}
	w.flushMu.Unlock()

	queued := make([]edge.QueryEvent, 550)
	for i := range queued {
		queued[i] = edge.QueryEvent{
			Ts:     1700020100 + int64(i),
			Domain: fmt.Sprintf("queued-%03d.test", i),
			QType:  "A",
			Rcode:  "NOERROR",
			Action: "allow",
		}
	}
	w.Enqueue(queued)

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if err := w.FlushNow(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from FlushNow(canceledCtx), got %v", err)
	}

	// Simulate an insert failure after batch pop by verifying prependPendingLocked + FlushNow recovery:
	// First flush with valid context must persist all 650 rows (100 pending + 550 queued) in FIFO order.
	if err := w.FlushNow(ctx); err != nil {
		t.Fatalf("FlushNow(ctx) recovery failed: %v", err)
	}
	rows, total, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("QueryRawEvents failed: %v", err)
	}
	if total != 650 || len(rows) != 650 {
		t.Fatalf("expected all 650 rows persisted after recovery, got total=%d len=%d", total, len(rows))
	}
	if rows[0].TS != 1700020649 || rows[len(rows)-1].TS != 1700020000 {
		t.Fatalf("expected FIFO ts range [1700020000..1700020649], got newest=%d oldest=%d", rows[0].TS, rows[len(rows)-1].TS)
	}

	// 2. Concurrent Start + rapid Enqueue >= batchSize while cancelling mid-flight must lose 0 non-dropped events.
	st2 := openTestStore(t)
	w2 := NewQueryWriter(st2, NewSampler(Config{Mode: ModeFull}), 200, 10*time.Millisecond, 15*time.Millisecond)
	runCtx, runCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		w2.Start(runCtx)
		close(done)
	}()

	const totalEnqueued = 2000
	var prodWG sync.WaitGroup
	prodWG.Add(1)
	go func() {
		defer prodWG.Done()
		for i := 0; i < totalEnqueued; i += 100 {
			chunk := make([]edge.QueryEvent, 100)
			for j := range chunk {
				idx := i + j
				chunk[j] = edge.QueryEvent{
					Ts:     1700030000 + int64(idx),
					Domain: fmt.Sprintf("race-%04d.test", idx),
					QType:  "A",
					Rcode:  "NOERROR",
					Action: "allow",
				}
			}
			w2.Enqueue(chunk)
			if i == 1000 {
				runCancel()
			}
			time.Sleep(time.Millisecond)
		}
	}()

	prodWG.Wait()
	runCancel()
	<-done

	// Any events enqueued after Start observed ctx.Done() are still safely in w2.queue and drained by FlushNow.
	if err := w2.FlushNow(ctx); err != nil {
		t.Fatalf("final FlushNow failed: %v", err)
	}
	_, persisted, err := st2.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
	if err != nil {
		t.Fatalf("QueryRawEvents failed: %v", err)
	}
	want := totalEnqueued - int(w2.Dropped())
	if persisted != want {
		t.Fatalf("expected %d persisted rows (enqueued=%d dropped=%d), got %d", want, totalEnqueued, w2.Dropped(), persisted)
	}
}

func TestQueryWriterEnforceDBSizeGuardCompactsBloatWithoutDeletingRows(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Insert 1,500 rows with long domains so DB file grows substantially.
	const totalRows = 1500
	rows := make([]store.QueryEventRow, 0, totalRows)
	for i := 0; i < totalRows; i++ {
		rows = append(rows, store.QueryEventRow{
			TS:          1700040000 + int64(i),
			ClientIP:    "10.30.0.1",
			SubnetGroup: "pppoe-bloat",
			Domain:      strings.Repeat("b", 80) + fmt.Sprintf("-%04d.bloat.test", i),
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			RuleSource:  "unbound",
			LatencyUs:   25,
		})
	}
	if err := st.InsertQueryEventsBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckpointWAL(ctx); err != nil {
		t.Fatal(err)
	}

	// Delete oldest 1,100 rows without Compact so .db retains freelist bloat while LogicalUsedBytes drops.
	deleted, err := st.PruneOldestQueryEvents(ctx, 1100)
	if err != nil || deleted != 1100 {
		t.Fatalf("expected 1100 pruned rows, got %d err=%v", deleted, err)
	}

	sizeBloated, err := st.DatabaseSizeBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	usedAfterPrune, err := st.LogicalUsedBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if usedAfterPrune >= sizeBloated {
		t.Fatalf("expected freelist bloat (used=%d < sizeBloated=%d)", usedAfterPrune, sizeBloated)
	}

	// Set MaxDBBytes strictly below bloated file size but comfortably above logical active bytes (+ SHM overhead).
	capBytes := usedAfterPrune + (sizeBloated-usedAfterPrune)/2
	if capBytes >= sizeBloated {
		t.Fatalf("expected capBytes=%d < sizeBloated=%d", capBytes, sizeBloated)
	}

	w := NewQueryWriter(st, NewSampler(Config{Mode: ModeFull, MaxDBBytes: capBytes}), 500, time.Second, time.Minute)
	prunedByGuard, err := w.EnforceDBSizeGuard(ctx)
	if err != nil {
		t.Fatalf("EnforceDBSizeGuard failed: %v", err)
	}
	if prunedByGuard != 0 {
		t.Fatalf("expected EnforceDBSizeGuard to reclaim bloat via Compact with 0 deleted rows, got pruned=%d", prunedByGuard)
	}

	sizeAfter, err := st.DatabaseSizeBytes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sizeAfter > capBytes || sizeAfter >= sizeBloated {
		t.Fatalf("expected sizeAfter <= %d and < %d, got %d", capBytes, sizeBloated, sizeAfter)
	}

	_, remaining, err := st.QueryRawEvents(ctx, store.TelemetryQueryFilter{Limit: 1})
	if err != nil || remaining != 400 {
		t.Fatalf("expected all 400 valid query_events preserved, got %d err=%v", remaining, err)
	}
}
