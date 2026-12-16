package telemetry

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "telemetry-agg.db"))
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func TestAggregatorTopKCapAndMultiFlushDGAFlood(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const maxTopK = 5
	const hour1 int64 = 1700002800
	agg := NewAggregator(st, maxTopK)

	var expectedTotal int64
	var expectedBlocked int64
	var expectedCacheHit int64
	var expectedError int64
	var expectedLatency int64

	// Batch 1: 10,000 distinct DGA domains + repeated hits, then Flush.
	batch1 := make([]edge.QueryEvent, 0, 10050)
	for i := 0; i < 10000; i++ {
		blocked := i%3 == 0
		cacheHit := !blocked && i%2 == 0
		rcode := "NOERROR"
		action := "allow"
		ruleSource := "unbound"
		if blocked {
			action = "block_page_redirect"
			ruleSource = "komdigi_rpz"
		} else if i%11 == 0 {
			rcode = "SERVFAIL"
			action = "servfail"
		}
		lat := uint64(100 + (i % 50))
		ev := edge.QueryEvent{
			Ts:          hour1 + int64(i%3500),
			ClientIP:    fmt.Sprintf("10.10.%d.%d", (i/250)%250, (i%250)+1),
			SubnetGroup: "pppoe-dga",
			Domain:      fmt.Sprintf("sub%05d.evil.test", i),
			QType:       "A",
			Rcode:       rcode,
			Action:      action,
			RuleSource:  ruleSource,
			LatencyUs:   lat,
			CacheHit:    cacheHit,
		}
		batch1 = append(batch1, ev)
		expectedTotal++
		if blocked {
			expectedBlocked++
		}
		if cacheHit {
			expectedCacheHit++
		}
		if rcode == "SERVFAIL" {
			expectedError++
		}
		expectedLatency += int64(lat)
	}
	// Repeat hits on the first domain to ensure already-seen Top-K keys do not overflow.
	for i := 0; i < 50; i++ {
		ev := edge.QueryEvent{
			Ts:          hour1 + 3550,
			ClientIP:    "10.10.0.1",
			SubnetGroup: "pppoe-dga",
			Domain:      "SUB00000.EVIL.TEST.",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "block",
			RuleSource:  "komdigi",
			LatencyUs:   200,
		}
		batch1 = append(batch1, ev)
		expectedTotal++
		expectedBlocked++
		expectedLatency += 200
	}

	agg.Ingest(batch1)
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("first Flush failed: %v", err)
	}

	// Batch 2: 15,000 more distinct domains in the SAME hour, then Flush.
	batch2 := make([]edge.QueryEvent, 0, 15000)
	for i := 10000; i < 25000; i++ {
		blocked := i%4 == 0
		rcode := "NOERROR"
		action := "allow"
		ruleSource := "unbound"
		if blocked {
			action = "nx_domain"
			ruleSource = "custom"
		} else if i%13 == 0 {
			rcode = "REFUSED"
			action = "refuse"
		}
		lat := uint64(80 + (i % 40))
		ev := edge.QueryEvent{
			Ts:          hour1 + int64(i%3599),
			ClientIP:    fmt.Sprintf("10.20.%d.%d", (i/250)%250, (i%250)+1),
			SubnetGroup: "pppoe-dga",
			Domain:      fmt.Sprintf("sub%05d.evil.test", i),
			QType:       "AAAA",
			Rcode:       rcode,
			Action:      action,
			RuleSource:  ruleSource,
			LatencyUs:   lat,
		}
		batch2 = append(batch2, ev)
		expectedTotal++
		if blocked {
			expectedBlocked++
		}
		if rcode == "REFUSED" {
			expectedError++
		}
		expectedLatency += int64(lat)
	}

	agg.Ingest(batch2)
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("second Flush failed: %v", err)
	}

	summary, err := st.QueryTelemetrySummary(ctx, hour1, hour1+3599, 100)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary failed: %v", err)
	}
	if summary.UniqueDomains != maxTopK+1 {
		t.Fatalf("expected at most %d unique domains (incl. __other__), got %d", maxTopK+1, summary.UniqueDomains)
	}
	if summary.UniqueClients != maxTopK+1 {
		t.Fatalf("expected at most %d unique clients (incl. __other__), got %d", maxTopK+1, summary.UniqueClients)
	}
	if summary.TotalQueries != expectedTotal {
		t.Fatalf("TotalQueries mismatch: got %d, want %d", summary.TotalQueries, expectedTotal)
	}
	if summary.BlockedQueries != expectedBlocked {
		t.Fatalf("BlockedQueries mismatch: got %d, want %d", summary.BlockedQueries, expectedBlocked)
	}
	if summary.CacheHitQueries != expectedCacheHit {
		t.Fatalf("CacheHitQueries mismatch: got %d, want %d", summary.CacheHitQueries, expectedCacheHit)
	}
	if summary.ErrorQueries != expectedError {
		t.Fatalf("ErrorQueries mismatch: got %d, want %d", summary.ErrorQueries, expectedError)
	}

	// Verify __other__ exists in both TopDomains and TopClients.
	domainRollups, err := st.ListDomainRollups(ctx, hour1, hour1+3599, "", false, 100, 0)
	if err != nil {
		t.Fatalf("ListDomainRollups failed: %v", err)
	}
	if len(domainRollups) != maxTopK+1 {
		t.Fatalf("expected %d domain rollup rows, got %d", maxTopK+1, len(domainRollups))
	}
	var gotOtherDomain bool
	var sumLat int64
	for _, d := range domainRollups {
		sumLat += d.LatencySumUs
		if d.Domain == OtherBucket {
			gotOtherDomain = true
		}
	}
	if !gotOtherDomain {
		t.Fatalf("expected %q domain bucket to be present", OtherBucket)
	}
	if sumLat != expectedLatency {
		t.Fatalf("LatencySumUs mismatch: got %d, want %d", sumLat, expectedLatency)
	}

	var gotOtherClient bool
	var clientTotalSum, clientBlockedSum, clientErrorSum int64
	for _, c := range summary.TopClients {
		clientTotalSum += c.TotalCount
		clientBlockedSum += c.BlockedCount
		clientErrorSum += c.ErrorCount
		if c.ClientIP == OtherBucket {
			gotOtherClient = true
		}
	}
	if !gotOtherClient {
		t.Fatalf("expected %q client bucket to be present", OtherBucket)
	}
	if clientTotalSum != expectedTotal || clientBlockedSum != expectedBlocked || clientErrorSum != expectedError {
		t.Fatalf("client sums mismatch: got (%d,%d,%d), want (%d,%d,%d)",
			clientTotalSum, clientBlockedSum, clientErrorSum,
			expectedTotal, expectedBlocked, expectedError)
	}
}

func TestAggregatorDefaultTopK50kScale(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// maxTopK <= 0 must default to DefaultTopKCap (50,000).
	agg := NewAggregator(st, 0)
	if agg.maxTopK != DefaultTopKCap {
		t.Fatalf("expected default maxTopK=%d, got %d", DefaultTopKCap, agg.maxTopK)
	}

	const hour1 int64 = 1700002800
	const totalEvents = 60000

	events := make([]edge.QueryEvent, 0, totalEvents)
	for i := 0; i < totalEvents; i++ {
		events = append(events, edge.QueryEvent{
			Ts:          hour1 + int64(i%3600),
			ClientIP:    fmt.Sprintf("100.64.0.%d", (i%100)+1),
			SubnetGroup: "cgnat",
			Domain:      fmt.Sprintf("d%05d.scale.test", i),
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			RuleSource:  "unbound",
			LatencyUs:   10,
		})
	}

	agg.Ingest(events)
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	summary, err := st.QueryTelemetrySummary(ctx, hour1, hour1+3599, 10)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary failed: %v", err)
	}
	if summary.UniqueDomains != DefaultTopKCap+1 {
		t.Fatalf("expected %d unique domains at 50k cap, got %d", DefaultTopKCap+1, summary.UniqueDomains)
	}
	if summary.TotalQueries != totalEvents {
		t.Fatalf("expected TotalQueries=%d, got %d", totalEvents, summary.TotalQueries)
	}
}

func TestAggregatorNormalizationSubnetsQTypesAndHourBuckets(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	agg := NewAggregator(st, 100)

	const h1 int64 = 1700002800
	const h2 int64 = 1700006400

	beforeHour := utcHourFloor(time.Now().Unix())
	agg.Ingest([]edge.QueryEvent{
		{
			Ts:          h1 + 3599,
			ClientIP:    " 192.168.10.2 ",
			SubnetGroup: " pppoe-west ",
			Domain:      " Example.COM. ",
			QType:       " a ",
			Rcode:       " noerror ",
			Action:      "allow",
			RuleSource:  "l1_cache",
			LatencyUs:   120,
			CacheHit:    true,
		},
		{
			Ts:          h1 + 10,
			ClientIP:    "192.168.10.2",
			SubnetGroup: "pppoe-west",
			Domain:      ".",
			QType:       "",
			Rcode:       "",
			Action:      "CNAME_BLOCK",
			RuleSource:  "Custom_Blocklist",
			LatencyUs:   80,
		},
		{
			Ts:          h1 + 20,
			ClientIP:    "192.168.10.3",
			SubnetGroup: "pppoe-west",
			Domain:      "nodata-only.test",
			QType:       "AAAA",
			Rcode:       "NOERROR",
			Action:      "no_data",
			RuleSource:  "",
			LatencyUs:   40,
		},
		{
			Ts:          h1 + 21,
			ClientIP:    "192.168.10.3",
			SubnetGroup: "pppoe-west",
			Domain:      "cname-only.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "cname",
			RuleSource:  "",
			LatencyUs:   40,
		},
		{
			Ts:          h1 + 22,
			ClientIP:    "192.168.10.3",
			SubnetGroup: "pppoe-west",
			Domain:      "redirect-only.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "block_page_redirect",
			RuleSource:  "",
			LatencyUs:   40,
		},
		{
			Ts:          h1 + 23,
			ClientIP:    "192.168.10.3",
			SubnetGroup: "pppoe-west",
			Domain:      "rulesource-only.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			RuleSource:  "komdigi_rpz",
			LatencyUs:   40,
		},
		{
			Ts:          h2,
			ClientIP:    "192.168.20.5",
			SubnetGroup: "pppoe-east",
			Domain:      "bad.example.net",
			QType:       "aaaa",
			Rcode:       "servfail",
			Action:      "servfail",
			RuleSource:  "unbound",
			LatencyUs:   500,
		},
		{
			Ts:          0, // falls back to current UTC hour
			ClientIP:    "192.168.30.1",
			SubnetGroup: "pppoe-south",
			Domain:      "",
			QType:       "TXT",
			Rcode:       "REFUSED",
			Action:      "refuse",
			RuleSource:  "policy",
			LatencyUs:   30,
		},
	})
	afterHour := utcHourFloor(time.Now().Unix())

	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	// Inspect h1+h2 summary
	sum, err := st.QueryTelemetrySummary(ctx, h1, h2+3599, 20)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary failed: %v", err)
	}
	if sum.TotalQueries != 7 || sum.BlockedQueries != 5 || sum.CacheHitQueries != 1 || sum.ErrorQueries != 1 {
		t.Fatalf("unexpected h1..h2 summary: %+v", sum)
	}
	if len(sum.HourlySeries) != 2 || sum.HourlySeries[0].HourTS != h1 || sum.HourlySeries[1].HourTS != h2 {
		t.Fatalf("unexpected hourly series buckets: %+v", sum.HourlySeries)
	}
	if len(sum.TopSubnets) != 2 {
		t.Fatalf("expected 2 subnets in h1..h2, got %+v", sum.TopSubnets)
	}

	// Root domain "." must stay "." and not become "".
	h1Domains, err := st.ListDomainRollups(ctx, h1, h1+3599, "", false, 100, 0)
	if err != nil {
		t.Fatalf("ListDomainRollups(h1) failed: %v", err)
	}
	var foundRoot bool
	blockedByDomain := make(map[string]int64, len(h1Domains))
	for _, d := range h1Domains {
		blockedByDomain[d.Domain] = d.BlockedCount
		if d.Domain == "." {
			foundRoot = true
			if d.TotalCount != 1 || d.BlockedCount != 1 {
				t.Fatalf("expected root domain '.' rollup (1 total, 1 blocked), got %+v", d)
			}
		}
	}
	if !foundRoot {
		t.Fatalf("expected root domain '.' in h1 rollups, got %+v", h1Domains)
	}
	for _, blockedDom := range []string{"nodata-only.test", "cname-only.test", "redirect-only.test", "rulesource-only.test"} {
		if blockedByDomain[blockedDom] != 1 {
			t.Fatalf("expected %s to count as blocked=1, got %d", blockedDom, blockedByDomain[blockedDom])
		}
	}

	// Verify normalized qtype/rcode breakdown (including UNKNOWN fallback).
	qtypes := make(map[string]int64)
	for _, q := range sum.QTypeBreakdown {
		qtypes[q.QType+":"+q.Rcode] = q.TotalCount
	}
	if qtypes["A:NOERROR"] != 4 || qtypes["AAAA:NOERROR"] != 1 || qtypes["UNKNOWN:UNKNOWN"] != 1 || qtypes["AAAA:SERVFAIL"] != 1 {
		t.Fatalf("unexpected qtype/rcode breakdown: %+v", qtypes)
	}

	// Verify Ts <= 0 event landed in current UTC hour (bracketed across top-of-hour boundaries) with domain ".".
	curSum, err := st.QueryTelemetrySummary(ctx, beforeHour, afterHour+3599, 20)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary current hour failed: %v", err)
	}
	if curSum.TotalQueries != 1 || curSum.ErrorQueries != 1 || len(curSum.HourlySeries) != 1 || curSum.TopDomains[0].Domain != "." {
		t.Fatalf("unexpected fallback current hour summary: %+v", curSum)
	}
	gotHour := curSum.HourlySeries[0].HourTS
	if gotHour != beforeHour && gotHour != afterHour {
		t.Fatalf("fallback hour_ts %d not in [%d, %d]", gotHour, beforeHour, afterHour)
	}
}

func TestAggregatorFlushFailureRestoresDeltas(t *testing.T) {
	st := openTestStore(t)
	agg := NewAggregator(st, 5)
	const hour1 int64 = 1700002800

	agg.Ingest([]edge.QueryEvent{
		{
			Ts:          hour1 + 100,
			ClientIP:    "10.0.0.1",
			SubnetGroup: "sub-a",
			Domain:      "alpha.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			RuleSource:  "unbound",
			LatencyUs:   100,
			CacheHit:    true,
		},
		{
			Ts:          hour1 + 101,
			ClientIP:    "10.0.0.2",
			SubnetGroup: "sub-a",
			Domain:      "beta.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "block",
			RuleSource:  "komdigi",
			LatencyUs:   50,
		},
	})

	// Force Flush failure using a cancelled context.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := agg.Flush(cancelledCtx); err == nil {
		t.Fatal("expected Flush with cancelled context to return error")
	}

	// Ingest another event after failed flush to test delta merge.
	agg.Ingest([]edge.QueryEvent{
		{
			Ts:          hour1 + 102,
			ClientIP:    "10.0.0.1",
			SubnetGroup: "sub-a",
			Domain:      "alpha.test",
			QType:       "A",
			Rcode:       "SERVFAIL",
			Action:      "servfail",
			RuleSource:  "unbound",
			LatencyUs:   250,
		},
	})

	// Retry Flush with a live context; zero counts may be lost.
	if err := agg.Flush(context.Background()); err != nil {
		t.Fatalf("recovery Flush failed: %v", err)
	}

	sum, err := st.QueryTelemetrySummary(context.Background(), hour1, hour1+3599, 20)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary failed: %v", err)
	}
	if sum.TotalQueries != 3 || sum.BlockedQueries != 1 || sum.CacheHitQueries != 1 || sum.ErrorQueries != 1 {
		t.Fatalf("unexpected totals after recovery flush: %+v", sum)
	}
	if len(sum.TopSubnets) != 1 || sum.TopSubnets[0].TotalCount != 3 {
		t.Fatalf("unexpected subnet totals after recovery flush: %+v", sum.TopSubnets)
	}

	// Also verify closed store returns an error and retains pending deltas in memory.
	agg.Ingest([]edge.QueryEvent{
		{
			Ts:          hour1 + 200,
			ClientIP:    "10.0.0.9",
			SubnetGroup: "sub-b",
			Domain:      "gamma.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			LatencyUs:   40,
		},
	})
	_ = st.Close()
	if err := agg.Flush(context.Background()); err == nil {
		t.Fatal("expected Flush on closed store to return error")
	}
	agg.mu.Lock()
	pendingBucket := agg.hours[hour1]
	agg.mu.Unlock()
	if pendingBucket == nil || pendingBucket.domains["gamma.test"] == nil || pendingBucket.domains["gamma.test"].TotalCount != 1 {
		t.Fatalf("expected failed Flush on closed store to restore pending delta for gamma.test")
	}
}

func TestAggregatorStartPeriodicAndShutdownFlush(t *testing.T) {
	st := openTestStore(t)
	agg := NewAggregator(st, 100)
	const hour1 int64 = 1700002800

	runCtx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		agg.Start(runCtx, 25*time.Millisecond)
	}()

	agg.Ingest([]edge.QueryEvent{
		{
			Ts:          hour1 + 5,
			ClientIP:    "172.16.0.1",
			SubnetGroup: "corp",
			Domain:      "periodic.test",
			QType:       "A",
			Rcode:       "NOERROR",
			Action:      "allow",
			LatencyUs:   100,
		},
	})

	// Wait for periodic flush.
	deadline := time.Now().Add(2 * time.Second)
	for {
		sum, err := st.QueryTelemetrySummary(context.Background(), hour1, hour1+3599, 10)
		if err == nil && sum.TotalQueries == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("periodic flush did not persist event in time")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Ingest a second event and cancel immediately to test shutdown final flush.
	agg.Ingest([]edge.QueryEvent{
		{
			Ts:          hour1 + 6,
			ClientIP:    "172.16.0.2",
			SubnetGroup: "corp",
			Domain:      "shutdown.test",
			QType:       "AAAA",
			Rcode:       "NOERROR",
			Action:      "allow",
			LatencyUs:   200,
		},
	})
	cancel()
	wg.Wait()

	sum, err := st.QueryTelemetrySummary(context.Background(), hour1, hour1+3599, 10)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary after shutdown failed: %v", err)
	}
	if sum.TotalQueries != 2 {
		t.Fatalf("expected 2 queries after shutdown final flush, got %d", sum.TotalQueries)
	}
}

func TestAggregatorEvictsOldHourSeenSets(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	agg := NewAggregator(st, 10)

	const h0 int64 = 1700002800
	const h3 int64 = h0 + 3*3600

	agg.Ingest([]edge.QueryEvent{
		{Ts: h0 + 10, ClientIP: "10.0.0.1", Domain: "old.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	})
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("first Flush failed: %v", err)
	}

	agg.mu.Lock()
	if _, ok := agg.seenDomains[h0]; !ok {
		agg.mu.Unlock()
		t.Fatalf("expected h0 to be tracked in seenDomains before advancing >2h")
	}
	agg.mu.Unlock()

	agg.Ingest([]edge.QueryEvent{
		{Ts: h3 + 10, ClientIP: "10.0.0.2", Domain: "new.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	})
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("second Flush failed: %v", err)
	}

	agg.mu.Lock()
	_, hasH0Domain := agg.seenDomains[h0]
	_, hasH0Client := agg.seenClients[h0]
	_, hasH3Domain := agg.seenDomains[h3]
	_, hasH3Client := agg.seenClients[h3]
	agg.mu.Unlock()

	if hasH0Domain || hasH0Client {
		t.Fatalf("expected seen sets for h0 (>2h old) to be evicted, got domain=%v client=%v", hasH0Domain, hasH0Client)
	}
	if !hasH3Domain || !hasH3Client {
		t.Fatalf("expected seen sets for latest hour h3 to remain, got domain=%v client=%v", hasH3Domain, hasH3Client)
	}

	// Far-future corrupted timestamp (year 2099) must NOT poison latestHourTS and evict h3.
	const year2099 int64 = 4070908800
	agg.Ingest([]edge.QueryEvent{
		{Ts: year2099 + 15, ClientIP: "10.0.0.99", Domain: "bogus-future.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	})
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("third Flush failed: %v", err)
	}

	agg.mu.Lock()
	_, stillHasH3Domain := agg.seenDomains[h3]
	_, stillHasH3Client := agg.seenClients[h3]
	latest := agg.latestHourTS
	agg.mu.Unlock()

	if !stillHasH3Domain || !stillHasH3Client {
		t.Fatalf("expected year-2099 bogus timestamp NOT to evict active hour h3 seen sets, got domain=%v client=%v", stillHasH3Domain, stillHasH3Client)
	}
	if latest != h3 {
		t.Fatalf("expected latestHourTS to remain %d after year-2099 event, got %d", h3, latest)
	}
}

func TestAggregatorConcurrentFlushSafety(t *testing.T) {
	st := openTestStore(t)
	const maxTopK = 5
	const hour1 int64 = 1700002800
	agg := NewAggregator(st, maxTopK)

	runCtx, cancel := context.WithCancel(context.Background())
	var startWG sync.WaitGroup
	startWG.Add(1)
	go func() {
		defer startWG.Done()
		agg.Start(runCtx, 5*time.Millisecond)
	}()

	const ingesters = 6
	const eventsPerIngester = 400
	const flushers = 4
	const flushesPerWorker = 10

	var wg sync.WaitGroup
	for g := 0; g < ingesters; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < eventsPerIngester; i++ {
				blocked := i%4 == 0
				action := "allow"
				ruleSource := "unbound"
				if blocked {
					action = "block"
					ruleSource = "komdigi"
				}
				agg.Ingest([]edge.QueryEvent{
					{
						Ts:          hour1 + int64(i%3500),
						ClientIP:    fmt.Sprintf("10.%d.0.%d", id, (i%20)+1),
						SubnetGroup: fmt.Sprintf("sub-%d", id%2),
						Domain:      fmt.Sprintf("g%d-d%03d.concurrent.test", id, i%30),
						QType:       "A",
						Rcode:       "NOERROR",
						Action:      action,
						RuleSource:  ruleSource,
						LatencyUs:   50,
						CacheHit:    !blocked && i%2 == 0,
					},
				})
			}
		}(g)
	}

	for f := 0; f < flushers; f++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < flushesPerWorker; j++ {
				if err := agg.Flush(context.Background()); err != nil {
					t.Errorf("concurrent Flush failed: %v", err)
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}

	wg.Wait()
	cancel()
	startWG.Wait()

	// Final explicit flush should be a clean no-op with zero remaining deltas.
	if err := agg.Flush(context.Background()); err != nil {
		t.Fatalf("final Flush failed: %v", err)
	}

	expectedTotal := int64(ingesters * eventsPerIngester)
	expectedBlocked := int64(ingesters * (eventsPerIngester / 4))

	sum, err := st.QueryTelemetrySummary(context.Background(), hour1, hour1+3599, 100)
	if err != nil {
		t.Fatalf("QueryTelemetrySummary failed: %v", err)
	}
	if sum.UniqueDomains > maxTopK+1 {
		t.Fatalf("expected at most %d unique domains (incl. __other__), got %d", maxTopK+1, sum.UniqueDomains)
	}
	if sum.UniqueClients > maxTopK+1 {
		t.Fatalf("expected at most %d unique clients (incl. __other__), got %d", maxTopK+1, sum.UniqueClients)
	}
	if sum.TotalQueries != expectedTotal {
		t.Fatalf("TotalQueries mismatch: got %d, want %d", sum.TotalQueries, expectedTotal)
	}
	if sum.BlockedQueries != expectedBlocked {
		t.Fatalf("BlockedQueries mismatch: got %d, want %d", sum.BlockedQueries, expectedBlocked)
	}
}

func TestAggregatorTracksRefusedCountAndLastSeen(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "agg-refused.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const hour1 = int64(1700002800)
	agg := NewAggregator(st, 0)
	agg.Ingest([]edge.QueryEvent{
		{Ts: hour1 + 10, ClientIP: "10.101.0.5", Domain: "one.test", QType: "A", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
		{Ts: hour1 + 30, ClientIP: "10.101.0.5", Domain: "two.test", QType: "A", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
		{Ts: hour1 + 20, ClientIP: "10.101.0.6", Domain: "err.test", QType: "A", Rcode: "SERVFAIL", Action: "servfail", RuleSource: "unbound"},
	})
	if err := agg.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	refused, err := st.ListRefusedClients(ctx, hour1, hour1+60, "", 10, 0)
	if err != nil {
		t.Fatalf("ListRefusedClients failed: %v", err)
	}
	if len(refused) != 1 || refused[0].ClientIP != "10.101.0.5" || refused[0].RefusedCount != 2 || refused[0].LastSeenTS != hour1+30 {
		t.Fatalf("unexpected refused clients from aggregator: %+v", refused)
	}
}
