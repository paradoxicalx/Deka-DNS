package api

import (
	"testing"
	"time"
)

func TestClusterFetchBudgetScalesWithSequentialChunks(t *testing.T) {
	const pt = 800 * time.Millisecond

	// Up to maxTelemetryLimit rows are fetched with a single peer call: one timeout is enough.
	if got := clusterFetchBudget(pt, 500); got != pt {
		t.Fatalf("single-request fetch must keep the plain peer timeout, got %v", got)
	}
	if got := clusterFetchBudget(pt, maxTelemetryLimit); got != pt {
		t.Fatalf("fetchLimit == maxTelemetryLimit is still one request, got %v", got)
	}

	// 1250 rows are pulled in 500-row chunks, one after another: 3 round trips need 3 timeouts.
	if got := clusterFetchBudget(pt, 1250); got < 3*pt {
		t.Fatalf("1250 rows need at least 3 chunk timeouts (%v), got %v", 3*pt, got)
	}

	// Never beyond the export budget, so a stuck peer cannot hold a request forever.
	exportBudget := max(pt*10, 30*time.Second)
	if got := clusterFetchBudget(pt, maxClusterFetchLimit*100); got != exportBudget {
		t.Fatalf("budget must be capped at the export budget %v, got %v", exportBudget, got)
	}
}

func TestClusterTelemetryBudgetScalesForMultiDayRanges(t *testing.T) {
	const pt = 3 * time.Second
	const now = int64(1797943680)

	// 24h telemetry aggregations get at least 10s so busy SQLite nodes don't trip the 3s heartbeat timeout.
	if got := clusterTelemetryBudget(pt, 50, now-24*3600, now); got < 10*time.Second {
		t.Fatalf("24h telemetry range should have at least 10s budget, got %v", got)
	}

	// 30d range scales up so multi-day SQLite rollups across peers do not prematurely time out.
	if got := clusterTelemetryBudget(pt, 50, now-30*24*3600, now); got < 15*time.Second {
		t.Fatalf("30d range should scale budget to at least 15s, got %v", got)
	}
}
