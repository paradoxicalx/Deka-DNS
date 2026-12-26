package store

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

const dailyTestBase = int64(1766620800) // 2025-12-25 00:00 UTC

func seedDailyStore(t *testing.T, days int) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "daily.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rng := rand.New(rand.NewSource(7))
	for h := 0; h < days*24; h++ {
		ts := dailyTestBase + int64(h)*3600
		var doms []DomainHourlyStat
		var clients []ClientHourlyStat
		for i := 0; i < 40; i++ {
			if rng.Intn(3) == 0 {
				continue
			}
			d := DomainHourlyStat{HourTS: ts, Domain: fmt.Sprintf("d%d.example.id", i), TotalCount: int64(1 + rng.Intn(9)), CacheHitCount: 1, ErrorCount: int64(rng.Intn(2)), LatencySumUs: int64(rng.Intn(5000))}
			if i%7 == 0 {
				d.BlockedCount = int64(rng.Intn(3))
			}
			doms = append(doms, d)
			clients = append(clients, ClientHourlyStat{HourTS: ts, ClientIP: fmt.Sprintf("10.0.0.%d", i), SubnetGroup: fmt.Sprintf("g%d", i%3), TotalCount: d.TotalCount, BlockedCount: d.BlockedCount, ErrorCount: d.ErrorCount})
		}
		if err := st.UpsertHourlyRollups(context.Background(), doms, clients, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

type rollupAnswers struct {
	Summary          TelemetrySummary
	All, Blocked, LK []DomainHourlyStat
}

func askRollups(t *testing.T, st *Store, from, to int64) rollupAnswers {
	t.Helper()
	ctx := context.Background()
	var a rollupAnswers
	var err error
	if a.Summary, err = st.QueryTelemetrySummary(ctx, from, to, 10); err != nil {
		t.Fatal(err)
	}
	if a.All, err = st.ListDomainRollups(ctx, from, to, "", false, 15, 5); err != nil {
		t.Fatal(err)
	}
	if a.Blocked, err = st.ListDomainRollups(ctx, from, to, "", true, 50, 0); err != nil {
		t.Fatal(err)
	}
	if a.LK, err = st.ListDomainRollups(ctx, from, to, "d1", false, 50, 0); err != nil {
		t.Fatal(err)
	}
	return a
}

func buildAllDays(t *testing.T, st *Store, now time.Time) int {
	t.Helper()
	built := 0
	for i := 0; i < 100; i++ {
		n, err := st.BuildDailyRollups(context.Background(), now, 1)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return built
		}
		built += n
	}
	t.Fatal("daily rollups never finished")
	return built
}

func TestDailyRollupsGiveTheSameAnswersAsHourlyRows(t *testing.T) {
	st := seedDailyStore(t, 6)
	end := dailyTestBase + 6*86400
	ranges := [][2]int64{
		{0, 0}, {dailyTestBase, end}, {0, dailyTestBase + 3*86400 - 1}, {dailyTestBase + 2*86400, 0},
		{dailyTestBase + 5*3600 + 17, dailyTestBase + 4*86400 + 7*3600 + 5},
		{dailyTestBase + 86400, dailyTestBase + 2*86400 - 1}, {dailyTestBase + 86400, dailyTestBase + 2*86400 - 3600},
		{dailyTestBase + 3*3600, dailyTestBase + 9*3600}, {end, dailyTestBase}, {end + 86400, 0},
	}
	before := make([]rollupAnswers, len(ranges))
	for i, r := range ranges {
		before[i] = askRollups(t, st, r[0], r[1])
	}
	check := func(stage string) {
		t.Helper()
		for i, r := range ranges {
			if got := askRollups(t, st, r[0], r[1]); !reflect.DeepEqual(got, before[i]) {
				t.Fatalf("%s: range %v changed\n got %+v\nwant %+v", stage, r, got, before[i])
			}
		}
	}

	// Newest closed day first; the last day is still open three hours after midnight minus a second.
	now := time.Unix(end+3*3600-1, 0)
	if n, err := st.BuildDailyRollups(context.Background(), now, 1); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	check("one day built")
	if n := buildAllDays(t, st, now); n != 4 {
		t.Fatalf("expected 4 more closed days, got %d", n)
	}
	check("all closed days built")

	// The answers must really come from the daily tables: hourly rows of a built day are not needed.
	if _, err := st.db.Exec("DELETE FROM domain_hourly_stats WHERE hour_ts < ?", end-86400); err != nil {
		t.Fatal(err)
	}
	got, err := st.QueryTelemetrySummary(context.Background(), dailyTestBase, end, 10)
	if err != nil || !reflect.DeepEqual(got, before[1].Summary) {
		t.Fatalf("summary does not use daily rollups: err=%v", err)
	}
}

func TestLateHourlyRowsInvalidateABuiltDay(t *testing.T) {
	ctx := context.Background()
	st := seedDailyStore(t, 2)
	now := time.Unix(dailyTestBase+5*86400, 0)
	buildAllDays(t, st, now)
	before := askRollups(t, st, dailyTestBase, dailyTestBase+2*86400).Summary.TotalQueries

	late := []DomainHourlyStat{{HourTS: dailyTestBase + 3600, Domain: "late.example.id", TotalCount: 1000}}
	if err := st.UpsertHourlyRollups(ctx, late, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"invalidated", "rebuilt"} {
		s := askRollups(t, st, dailyTestBase, dailyTestBase+2*86400).Summary
		if s.TotalQueries != before+1000 || s.TopDomains[0].Domain != "late.example.id" {
			t.Fatalf("%s: total=%d want %d top=%+v", stage, s.TotalQueries, before+1000, s.TopDomains[0])
		}
		buildAllDays(t, st, now)
	}
}

func TestPruneRemovesExpiredDailyRollups(t *testing.T) {
	ctx := context.Background()
	st := seedDailyStore(t, 3)
	buildAllDays(t, st, time.Unix(dailyTestBase+9*86400, 0))
	if err := st.PruneTelemetryBefore(ctx, 0, 0, 0, dailyTestBase+2*86400); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"domain_daily_stats", "client_daily_stats", "telemetry_daily_days", "telemetry_hourly_totals"} {
		col := "day_ts"
		if tbl == "telemetry_hourly_totals" {
			col = "hour_ts"
		}
		var old, kept int
		if err := st.db.QueryRow("SELECT COUNT(*) FILTER (WHERE "+col+" < ?), COUNT(*) FILTER (WHERE "+col+" >= ?) FROM "+tbl, dailyTestBase+2*86400, dailyTestBase+2*86400).Scan(&old, &kept); err != nil {
			t.Fatal(err)
		}
		if old != 0 || kept == 0 {
			t.Fatalf("%s: old=%d kept=%d", tbl, old, kept)
		}
	}
}
