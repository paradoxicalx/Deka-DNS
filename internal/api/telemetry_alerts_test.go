package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/alerts"
	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/deka-dns/deka-dns/internal/telemetry"
	"github.com/gorilla/websocket"
)

type mockEdgeStatsForAPI struct {
	stats edge.StatsResponse
}

func (m *mockEdgeStatsForAPI) Stats(_ context.Context) (edge.StatsResponse, error) {
	return m.stats, nil
}

type mockHostReaderForAPI struct {
	hm telemetry.HostMetrics
}

func (m *mockHostReaderForAPI) Read(_ context.Context, _ string) (telemetry.HostMetrics, error) {
	return m.hm, nil
}

type recordedWebhookCall struct {
	Target alerts.WebhookTarget
	Alert  store.AlertEvent
}

type mockAlertDispatcher struct {
	mu    sync.Mutex
	calls []recordedWebhookCall
	err   error
}

func (d *mockAlertDispatcher) Send(_ context.Context, target alerts.WebhookTarget, alert store.AlertEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return d.err
	}
	d.calls = append(d.calls, recordedWebhookCall{Target: target, Alert: alert})
	return nil
}

func (d *mockAlertDispatcher) snapshot() []recordedWebhookCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]recordedWebhookCall, len(d.calls))
	copy(out, d.calls)
	return out
}

type telemetryClusterEnv struct {
	ctx    context.Context
	dir    string
	st1    *store.Store
	st2    *store.Store
	srv1   *Server
	srv2   *Server
	addr1  string
	addr2  string
	hub1   *telemetry.StreamHub
	hub2   *telemetry.StreamHub
	col1   *telemetry.Collector
	disp1  *mockAlertDispatcher
	tm     *auth.TokenManager
	admin  *http.Client
	op     *http.Client
	viewer *http.Client
	jarAdm *cookiejar.Jar
}

func setupTelemetryClusterEnv(t *testing.T) *telemetryClusterEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")

	st1, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st1.Close() })
	_ = st1.SetMeta(ctx, "jwt_secret", string(jwtSecret))

	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki1"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tls1, err := pki.NewSNITLSConfig(b1, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ln1, err := tls.Listen("tcp", "127.0.0.1:0", tls1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln1.Close() })

	csr2, key2, err := pki.GenerateNodeCSR("n2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "n2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := &pki.Bundle{
		CACertPEM:   b1.CACertPEM,
		CAKeyPEM:    b1.CAKeyPEM,
		NodeCertPEM: leaf2,
		NodeKeyPEM:  key2,
		CASHA256:    b1.CASHA256,
	}
	st2, err := store.Open(filepath.Join(dir, "n2.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	_ = st2.SetMeta(ctx, "jwt_secret", string(jwtSecret))

	tls2, err := pki.NewSNITLSConfig(b2, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", tls2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln2.Close() })

	addr1, addr2 := ln1.Addr().String(), ln2.Addr().String()
	mgr1 := cluster.NewManager(st1, b1, "n1", "c1", "ns1", addr1, config.RoleRPZPuller, 800*time.Millisecond)
	mgr2 := cluster.NewManager(st2, b2, "n2", "c1", "ns2", addr2, config.RoleRPZMirror, 800*time.Millisecond)

	now := time.Now().Unix()
	peers := []store.Peer{
		{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: now, UpdatedLamport: 1, UpdatedBy: "n1"},
		{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: now, UpdatedLamport: 1, UpdatedBy: "n1"},
		{NodeID: "n3", Name: "ns3", AdvertiseAddr: "127.0.0.1:1", Role: "resolver", Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "n1"},
	}
	for _, p := range peers {
		if err := st1.UpsertPeer(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := st2.UpsertPeer(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, err := NewServer(st1, b1, tm, mgr1, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(st2, b2, tm, mgr2, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go func() { _ = hs1.Serve(ln1) }()
	go func() { _ = hs2.Serve(ln2) }()
	t.Cleanup(func() {
		_ = hs1.Close()
		_ = hs2.Close()
	})

	newClient := func() (*http.Client, *cookiejar.Jar) {
		jar, _ := cookiejar.New(nil)
		return &http.Client{
			Jar: jar,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}, jar
	}

	admClient, admJar := newClient()
	opClient, _ := newClient()
	viewClient, _ := newClient()

	// Create admin via first-run setup.
	// Setup is refused on a node that already has peers, so seed the admin like a seed node would.
	seedFirstAdmin(t, st1)

	loginUser := func(c *http.Client, username, password string) {
		r, err := c.Post("https://"+addr1+"/api/v1/auth/login", "application/json",
			strings.NewReader(`{"username":"`+username+`","password":"`+password+`"}`))
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: status=%v err=%v", username, r, err)
		}
		r.Body.Close()
	}
	loginUser(admClient, "admin", "strong-password-123")

	createUser := func(username, password, role string) {
		r, err := admClient.Post("https://"+addr1+"/api/v1/cluster/users", "application/json",
			strings.NewReader(`{"username":"`+username+`","password":"`+password+`","role":"`+role+`"}`))
		if err != nil || r.StatusCode != http.StatusCreated {
			t.Fatalf("create user %s failed: status=%v err=%v", username, r, err)
		}
		r.Body.Close()
	}
	createUser("operator1", "operator-pass-123", "operator")
	createUser("viewer1", "viewer-pass-123", "viewer")

	loginUser(opClient, "operator1", "operator-pass-123")
	loginUser(viewClient, "viewer1", "viewer-pass-123")

	return &telemetryClusterEnv{
		ctx:    ctx,
		dir:    dir,
		st1:    st1,
		st2:    st2,
		srv1:   srv1,
		srv2:   srv2,
		addr1:  addr1,
		addr2:  addr2,
		tm:     tm,
		admin:  admClient,
		op:     opClient,
		viewer: viewClient,
		jarAdm: admJar,
	}
}

func TestTelemetryNilServicesGracefulDegradeAnd503(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx

	hour := int64(1700000400)
	if err := env.st1.InsertNodeMetricsRaw(ctx, store.NodeMetricsRaw{
		TS:          hour + 10,
		QPS:         125.5,
		L1HitRatio:  0.75,
		CPUPct:      12.3,
		DiskUsedPct: 40.0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st1.UpsertNodeMetrics5m(ctx, store.NodeMetrics5m{
		BucketTS:     hour,
		QPSAvg:       110.2,
		QPSMax:       140.0,
		L1HitRatio:   0.8,
		AvgLatencyMs: 2.5,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st1.UpsertHourlyRollups(ctx,
		[]store.DomainHourlyStat{{HourTS: hour, Domain: "example.com", TotalCount: 10, CacheHitCount: 7, LatencySumUs: 25000}},
		[]store.ClientHourlyStat{{HourTS: hour, ClientIP: "10.0.0.10", SubnetGroup: "pppoe-a", TotalCount: 10}},
		[]store.SubnetHourlyStat{{HourTS: hour, SubnetGroup: "pppoe-a", TotalCount: 10}},
		[]store.QTypeHourlyStat{{HourTS: hour, QType: "A", Rcode: "NOERROR", TotalCount: 10}},
	); err != nil {
		t.Fatal(err)
	}

	// Store-backed endpoints work cleanly with TelemetryServices == nil.
	resp, err := env.viewer.Get("https://" + env.addr1 + "/api/v1/local/metrics")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/metrics with nil services: status=%v err=%v", resp, err)
	}
	var metricsResp LocalMetricsResponse
	if err := json.NewDecoder(resp.Body).Decode(&metricsResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(metricsResp.Raw) != 1 || metricsResp.Latest != nil {
		t.Fatalf("unexpected metrics response: %+v", metricsResp)
	}

	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/local/metrics?resolution=5m")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/metrics?resolution=5m: status=%v err=%v", resp, err)
	}
	var metrics5m LocalMetricsResponse
	if err := json.NewDecoder(resp.Body).Decode(&metrics5m); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if metrics5m.Resolution != "5m" || len(metrics5m.Rollup5m) != 1 || metrics5m.Rollup5m[0].QPSMax != 140.0 {
		t.Fatalf("unexpected 5m metrics response: %+v", metrics5m)
	}

	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/local/telemetry/summary")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/summary failed: status=%v err=%v", resp, err)
	}
	var sum store.TelemetrySummary
	if err := json.NewDecoder(resp.Body).Decode(&sum); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sum.TotalQueries != 10 {
		t.Fatalf("expected 10 total_queries, got %d", sum.TotalQueries)
	}

	// Service-dependent WS and test-webhook return 503 SERVICE_UNAVAILABLE when TelemetryServices == nil.
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/local/ws/queries")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on /local/ws/queries when TelemetryServices nil, got %d", resp.StatusCode)
	}

	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/test-webhook", "application/json",
		strings.NewReader(`{"type":"generic_json","url":"https://example.com/hook"}`))
	if err != nil {
		t.Fatal(err)
	}
	var apiErr apiError
	_ = json.NewDecoder(resp.Body).Decode(&apiErr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || apiErr.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("expected 503 SERVICE_UNAVAILABLE on test-webhook when nil, got %d %+v", resp.StatusCode, apiErr)
	}
}

func TestTelemetryExplorerMergeDrilldownCSVExportAndLiveWS(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx

	// Wire TelemetryServices on both n1 and n2.
	env.hub1 = telemetry.NewStreamHub(64)
	env.hub2 = telemetry.NewStreamHub(64)
	defer env.hub1.Close()
	defer env.hub2.Close()

	edgeStats := &mockEdgeStatsForAPI{
		stats: edge.StatsResponse{
			Counters: edge.EdgeCounters{
				TotalQueries:  1000,
				CacheHits:     750,
				CacheMisses:   250,
				DroppedEvents: 7,
			},
		},
	}
	env.col1 = telemetry.NewCollector(env.dir, env.st1, edgeStats, nil, &mockHostReaderForAPI{
		hm: telemetry.HostMetrics{CPUPct: 21.5, MemUsedMB: 512, MemTotalMB: 2048, DiskUsedPct: 33.2},
	}, 5*time.Second)
	if _, err := env.col1.CollectOnce(ctx, time.Unix(1700000500, 0)); err != nil {
		t.Fatal(err)
	}
	env.disp1 = &mockAlertDispatcher{}

	env.srv1.SetTelemetryServices(&TelemetryServices{
		Collector:  env.col1,
		StreamHub:  env.hub1,
		Dispatcher: env.disp1,
	})
	env.srv2.SetTelemetryServices(&TelemetryServices{
		StreamHub: env.hub2,
	})

	// Verify /local/metrics includes Collector Latest() + EdgeDroppedEvents.
	resp, err := env.viewer.Get("https://" + env.addr1 + "/api/v1/local/metrics")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/metrics: status=%v err=%v", resp, err)
	}
	var mResp LocalMetricsResponse
	if err := json.NewDecoder(resp.Body).Decode(&mResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if mResp.Latest == nil || !mResp.Latest.EdgeUp || mResp.EdgeDroppedEvents != 7 {
		t.Fatalf("expected latest collector snapshot with EdgeUp=true and dropped=7, got %+v", mResp)
	}

	// Seed telemetry data on n1 and n2 (including root "." and CSV formula injection payloads).
	hour := int64(1700000400)
	if err := env.st1.UpsertHourlyRollups(ctx,
		[]store.DomainHourlyStat{
			{HourTS: hour, Domain: "ads.evil.test", TotalCount: 40, BlockedCount: 40, LatencySumUs: 80000},
			{HourTS: hour, Domain: "good.example.com", TotalCount: 60, CacheHitCount: 50, LatencySumUs: 60000},
			{HourTS: hour, Domain: ".", TotalCount: 5, LatencySumUs: 10000},
		},
		[]store.ClientHourlyStat{
			{HourTS: hour, ClientIP: "10.10.0.5", SubnetGroup: "pppoe-south", TotalCount: 105, BlockedCount: 40},
		},
		[]store.SubnetHourlyStat{
			{HourTS: hour, SubnetGroup: "pppoe-south", TotalCount: 105, BlockedCount: 40},
		},
		[]store.QTypeHourlyStat{
			{HourTS: hour, QType: "A", Rcode: "NOERROR", TotalCount: 65},
			{HourTS: hour, QType: "A", Rcode: "NXDOMAIN", TotalCount: 40},
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.UpsertHourlyRollups(ctx,
		[]store.DomainHourlyStat{
			{HourTS: hour, Domain: "ads.evil.test", TotalCount: 25, BlockedCount: 25, LatencySumUs: 50000},
			{HourTS: hour, Domain: "media.example.net", TotalCount: 30, CacheHitCount: 20, LatencySumUs: 30000},
		},
		[]store.ClientHourlyStat{
			{HourTS: hour, ClientIP: "10.10.0.5", SubnetGroup: "pppoe-south", TotalCount: 20, BlockedCount: 10},
			{HourTS: hour, ClientIP: "10.20.0.8", SubnetGroup: "pppoe-north", TotalCount: 35, BlockedCount: 15},
		},
		[]store.SubnetHourlyStat{
			{HourTS: hour, SubnetGroup: "pppoe-south", TotalCount: 20, BlockedCount: 10},
			{HourTS: hour, SubnetGroup: "pppoe-north", TotalCount: 35, BlockedCount: 15},
		},
		[]store.QTypeHourlyStat{
			{HourTS: hour, QType: "A", Rcode: "NOERROR", TotalCount: 30},
			{HourTS: hour, QType: "AAAA", Rcode: "NOERROR", TotalCount: 25},
		},
	); err != nil {
		t.Fatal(err)
	}

	if err := env.st1.InsertQueryEventsBatch(ctx, []store.QueryEventRow{
		{TS: hour + 100, ClientIP: "10.10.0.5", SubnetGroup: "pppoe-south", Domain: "ads.evil.test", QType: "A", Rcode: "NOERROR", Action: "block_page_redirect", RuleSource: "komdigi_rpz", LatencyUs: 1200},
		{TS: hour + 90, ClientIP: "10.10.0.5", SubnetGroup: "pppoe-south", Domain: ".", QType: "NS", Rcode: "NOERROR", Action: "allow", RuleSource: "none", LatencyUs: 500},
		{TS: hour + 80, ClientIP: "10.10.0.5", SubnetGroup: "=cmd|'/C calc'!A0", Domain: "+123.evil.test", QType: "A", Rcode: "NXDOMAIN", Action: "nx_domain", RuleSource: "custom_blocklist", LatencyUs: 900},
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.InsertQueryEventsBatch(ctx, []store.QueryEventRow{
		{TS: hour + 110, ClientIP: "10.20.0.8", SubnetGroup: "-123", Domain: "@SUM(1+1).test", QType: "A", Rcode: "NOERROR", Action: "block_page_redirect", RuleSource: "komdigi_rpz", LatencyUs: 1500},
		{TS: hour + 70, ClientIP: "10.20.0.8", SubnetGroup: "\t=inject", Domain: "  =spaced.test", QType: "AAAA", Rcode: "NOERROR", Action: "allow", RuleSource: "none", LatencyUs: 400, CacheHit: true},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Cluster summary merges n1 + n2 and lists n3 as unreachable with 200 OK.
	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/summary")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/summary: status=%v err=%v", resp, err)
	}
	var clSum ClusterTelemetrySummaryResponse
	if err := json.NewDecoder(resp.Body).Decode(&clSum); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if clSum.TotalQueries != 160 || clSum.BlockedQueries != 65 {
		t.Fatalf("expected merged TotalQueries=160 BlockedQueries=65, got %+v", clSum)
	}
	if len(clSum.Unreachable) != 1 || clSum.Unreachable[0].NodeID != "n3" {
		t.Fatalf("expected unreachable=[n3], got %+v", clSum.Unreachable)
	}
	if len(clSum.TopDomains) == 0 || clSum.TopDomains[0].Domain != "ads.evil.test" || clSum.TopDomains[0].TotalCount != 65 {
		t.Fatalf("expected ads.evil.test merged to 65 at top, got %+v", clSum.TopDomains)
	}

	// 2. Cluster domains list & filtering.
	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/domains?only_blocked=true")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/domains: status=%v err=%v", resp, err)
	}
	var clDom ClusterDomainRollupsResponse
	if err := json.NewDecoder(resp.Body).Decode(&clDom); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(clDom.Domains) != 1 || clDom.Domains[0].Domain != "ads.evil.test" || clDom.Domains[0].BlockedCount != 65 {
		t.Fatalf("unexpected cluster blocked domains: %+v", clDom)
	}
	if len(clDom.Unreachable) != 1 || clDom.Unreachable[0].NodeID != "n3" {
		t.Fatalf("expected unreachable=[n3], got %+v", clDom.Unreachable)
	}

	// 3. Local domain drilldown (including root ".").
	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/local/telemetry/domains/ads.evil.test")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/domains/ads.evil.test: status=%v err=%v", resp, err)
	}
	var dd store.DomainDrilldown
	if err := json.NewDecoder(resp.Body).Decode(&dd); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if dd.Domain != "ads.evil.test" || dd.TotalCount != 40 || len(dd.RecentEvents) != 1 {
		t.Fatalf("unexpected drilldown for ads.evil.test: %+v", dd)
	}

	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/local/telemetry/domains/good.example.com.")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/domains/good.example.com.: status=%v err=%v", resp, err)
	}
	var ddTrailingDot store.DomainDrilldown
	if err := json.NewDecoder(resp.Body).Decode(&ddTrailingDot); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ddTrailingDot.Domain != "good.example.com" || ddTrailingDot.TotalCount != 60 {
		t.Fatalf("unexpected trailing-dot drilldown: %+v", ddTrailingDot)
	}

	// Root "." normalization in store & queries endpoint.
	ddRoot, err := env.st1.GetDomainDrilldown(ctx, ".", 0, 0, 10)
	if err != nil {
		t.Fatalf("GetDomainDrilldown root '.': %v", err)
	}
	if ddRoot.Domain != "." || ddRoot.TotalCount != 5 || len(ddRoot.RecentEvents) != 1 {
		t.Fatalf("unexpected root '.' drilldown: %+v", ddRoot)
	}
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/local/telemetry/queries?domain=.")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/queries?domain=.: status=%v err=%v", resp, err)
	}
	var rootQ LocalQueriesResponse
	_ = json.NewDecoder(resp.Body).Decode(&rootQ)
	resp.Body.Close()
	foundRoot := false
	for _, qRow := range rootQ.Queries {
		if qRow.Domain == "." {
			foundRoot = true
			break
		}
	}
	if rootQ.Total != 1 || len(rootQ.Queries) != 1 || !foundRoot {
		t.Fatalf("unexpected root '.' query filter result: %+v", rootQ)
	}

	// 4. Cluster queries merge annotated with node_id + unreachable.
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/queries?only_blocked=true")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/queries: status=%v err=%v", resp, err)
	}
	var clQ ClusterQueriesResponse
	if err := json.NewDecoder(resp.Body).Decode(&clQ); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if clQ.Total != 3 || len(clQ.Queries) != 3 || len(clQ.Unreachable) != 1 {
		t.Fatalf("unexpected cluster queries: %+v", clQ)
	}
	if clQ.Queries[0].NodeID != "n2" || clQ.Queries[1].NodeID != "n1" {
		t.Fatalf("expected TS DESC merged order (n2 ts+110 then n1 ts+100), got %+v", clQ.Queries)
	}

	// 5. Cluster CSV export escapes formula-injection cells & JSON export includes unreachable.
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/export?format=csv&scope=queries")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/export?format=csv: status=%v err=%v", resp, err)
	}
	ct := resp.Header.Get("Content-Type")
	cd := resp.Header.Get("Content-Disposition")
	csvBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(ct, "text/csv") || !strings.Contains(cd, ".csv") {
		t.Fatalf("unexpected CSV headers: Content-Type=%q Content-Disposition=%q", ct, cd)
	}
	records, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse exported CSV: %v\n%s", err, string(csvBytes))
	}
	if len(records) != 6 { // header + 5 rows
		t.Fatalf("expected 6 CSV records, got %d:\n%s", len(records), string(csvBytes))
	}
	csvJoined := string(csvBytes)
	for _, escaped := range []string{
		"'=cmd|'/C calc'!A0",
		"'+123.evil.test",
		"'-123",
		"'@SUM(1+1).test",
		"'\t=inject",
		"'  =spaced.test",
	} {
		if !strings.Contains(csvJoined, escaped) {
			t.Fatalf("expected formula-injection neutralization %q in CSV:\n%s", escaped, csvJoined)
		}
	}

	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/export?format=json&scope=queries&limit=2")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/export?format=json: status=%v err=%v", resp, err)
	}
	if ctJSON := resp.Header.Get("Content-Type"); !strings.HasPrefix(ctJSON, "application/json") {
		t.Fatalf("expected application/json, got %q", ctJSON)
	}
	var jsonExport ClusterExportQueriesResponse
	if err := json.NewDecoder(resp.Body).Decode(&jsonExport); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(jsonExport.Rows) != 2 || len(jsonExport.Unreachable) != 1 {
		t.Fatalf("unexpected JSON export response: %+v", jsonExport)
	}

	// Cluster domains CSV export.
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/export?scope=domains&format=csv")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/export?scope=domains&format=csv: status=%v err=%v", resp, err)
	}
	domCSVBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("expected text/csv for domain export, got %q", resp.Header.Get("Content-Type"))
	}
	domRecs, err := csv.NewReader(bytes.NewReader(domCSVBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse domains CSV: %v", err)
	}
	if len(domRecs) != 5 || domRecs[0][0] != "domain" { // header + 4 unique merged domains
		t.Fatalf("unexpected domain CSV rows: %+v", domRecs)
	}

	// 6. Live WebSocket stream: cross-origin rejected, invalid CIDR rejected, filtered streaming + pause/resume + proxy.
	wsDialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Jar:             env.jarAdm,
	}

	// Cross-origin 403.
	badHeaders := http.Header{"Origin": []string{"https://evil.example"}}
	_, badResp, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/local/ws/queries", badHeaders)
	if err == nil {
		t.Fatal("expected cross-origin WS dial to fail")
	}
	if badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin WS, got %+v", badResp)
	}
	if badResp != nil {
		badResp.Body.Close()
	}

	// Invalid filter 400 before upgrade.
	_, invResp, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/local/ws/queries?client_ip=not-a-cidr", nil)
	if err == nil {
		t.Fatal("expected invalid CIDR WS dial to fail")
	}
	if invResp == nil || invResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid CIDR WS filter, got %+v", invResp)
	}
	if invResp != nil {
		invResp.Body.Close()
	}

	// Local filtered WS stream + pause/resume preserving domain filter.
	wsConn, _, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/local/ws/queries?domain=*.evil.test", nil)
	if err != nil {
		t.Fatalf("dial local ws/queries: %v", err)
	}
	defer wsConn.Close()

	waitHubSubscribers(t, env.hub1, 1)
	env.hub1.Publish([]edge.QueryEvent{
		{Ts: time.Now().Unix(), ClientIP: "10.0.0.1", Domain: "safe.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{Ts: time.Now().Unix(), ClientIP: "10.0.0.1", Domain: "sub.evil.test", QType: "A", Rcode: "NOERROR", Action: "block_page_redirect"},
	})

	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg1 telemetry.StreamMessage
	if err := wsConn.ReadJSON(&msg1); err != nil {
		t.Fatalf("read WS frame 1: %v", err)
	}
	if msg1.Event.Domain != "sub.evil.test" {
		t.Fatalf("expected sub.evil.test, got %+v", msg1)
	}

	// Pause live stream via JSON control frame; published matching events must be dropped while paused.
	if err := wsConn.WriteJSON(map[string]any{"paused": true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	env.hub1.Publish([]edge.QueryEvent{
		{Ts: time.Now().Unix(), ClientIP: "10.0.0.1", Domain: "paused.evil.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	})
	time.Sleep(80 * time.Millisecond)

	// Resume without re-specifying domain: original *.evil.test filter must still apply,
	// and the next received frame must be resumed.evil.test (never paused.evil.test).
	if err := wsConn.WriteJSON(map[string]any{"paused": false}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	env.hub1.Publish([]edge.QueryEvent{
		{Ts: time.Now().Unix(), ClientIP: "10.0.0.1", Domain: "still-safe.example.com", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{Ts: time.Now().Unix(), ClientIP: "10.0.0.1", Domain: "resumed.evil.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	})
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg2 telemetry.StreamMessage
	if err := wsConn.ReadJSON(&msg2); err != nil {
		t.Fatalf("read WS frame 2 after resume: %v", err)
	}
	if msg2.Event.Domain != "resumed.evil.test" {
		t.Fatalf("expected resumed.evil.test (paused.evil.test must be dropped), got %+v", msg2)
	}

	// Proxied WS stream n1 -> n2 with valid same-origin Origin header.
	sameOrigin := http.Header{"Origin": []string{"https://" + env.addr1}}
	wsProxy, _, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/nodes/n2/ws/queries?only_blocked=true", sameOrigin)
	if err != nil {
		t.Fatalf("dial proxied ws/queries n2: %v", err)
	}
	defer wsProxy.Close()

	waitHubSubscribers(t, env.hub2, 1)
	env.hub2.Publish([]edge.QueryEvent{
		{Ts: time.Now().Unix(), ClientIP: "10.20.0.8", Domain: "ok.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
		{Ts: time.Now().Unix(), ClientIP: "10.20.0.8", Domain: "blocked-n2.test", QType: "A", Rcode: "NOERROR", Action: "block_page_redirect", RuleSource: "komdigi_rpz"},
	})
	_ = wsProxy.SetReadDeadline(time.Now().Add(2 * time.Second))
	var proxyMsg telemetry.StreamMessage
	if err := wsProxy.ReadJSON(&proxyMsg); err != nil {
		t.Fatalf("read proxied WS frame from n2: %v", err)
	}
	if proxyMsg.Event.Domain != "blocked-n2.test" {
		t.Fatalf("expected blocked-n2.test from proxied n2 WS, got %+v", proxyMsg)
	}
}

func TestTelemetryQuickActionAndAlertsAPI(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx

	disp := &mockAlertDispatcher{}
	env.srv1.SetTelemetryServices(&TelemetryServices{
		Dispatcher: disp,
	})

	// 1. RBAC: viewer gets 403 on quick-action, local ack, cluster ack, test-webhook.
	for _, tc := range []struct {
		url  string
		body string
	}{
		{"https://" + env.addr1 + "/api/v1/cluster/telemetry/quick-action", `{"domain":"bad.test","action":"block"}`},
		{"https://" + env.addr1 + "/api/v1/local/alerts/ack/al-1", `{}`},
		{"https://" + env.addr1 + "/api/v1/cluster/alerts/ack/al-1", `{}`},
		{"https://" + env.addr1 + "/api/v1/cluster/alerts/test-webhook", `{}`},
	} {
		resp, err := env.viewer.Post(tc.url, "application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer on %s, got %d", tc.url, resp.StatusCode)
		}
	}

	// 2. Quick-action validation + block + whitelist + Pending Sync invariant.
	resp, err := env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json",
		strings.NewReader(`{"domain":"*.wildcard.test","action":"block"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wildcard domain in quick-action, got %d", resp.StatusCode)
	}

	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json",
		strings.NewReader(`{"domain":"Ads.Tracker.Test.","action":"block"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("quick-action block failed: status=%v err=%v", resp, err)
	}
	var qaBlock QuickActionResponse
	if err := json.NewDecoder(resp.Body).Decode(&qaBlock); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !qaBlock.Added || qaBlock.Domain != "ads.tracker.test" || qaBlock.PolicyKey != syncer.KeyCustomBlocklist || qaBlock.TargetPolicyVersion != 1 {
		t.Fatalf("unexpected quick-action block response: %+v", qaBlock)
	}

	// Verify exact JSON format compatible with syncer.loadPolicyInput.
	polBlock, err := env.st1.GetClusterPolicy(ctx, syncer.KeyCustomBlocklist)
	if err != nil {
		t.Fatal(err)
	}
	var parsedBlock []edge.CustomBlockRuleSpec
	if err := json.Unmarshal([]byte(polBlock.PayloadJSON), &parsedBlock); err != nil {
		t.Fatalf("unmarshal custom_blocklist as []edge.CustomBlockRuleSpec: %v", err)
	}
	if len(parsedBlock) != 1 || parsedBlock[0].Domain != "ads.tracker.test" {
		t.Fatalf("unexpected custom_blocklist payload: %+v", parsedBlock)
	}

	// Whitelist quick-action.
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json",
		strings.NewReader(`{"domain":"Safe.Bank.ID","action":"whitelist"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("quick-action whitelist failed: status=%v err=%v", resp, err)
	}
	var qaWL QuickActionResponse
	if err := json.NewDecoder(resp.Body).Decode(&qaWL); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !qaWL.Added || qaWL.Domain != "safe.bank.id" || qaWL.PolicyKey != syncer.KeyWhitelist || qaWL.TargetPolicyVersion != 2 {
		t.Fatalf("unexpected quick-action whitelist response: %+v", qaWL)
	}

	polWL, err := env.st1.GetClusterPolicy(ctx, syncer.KeyWhitelist)
	if err != nil {
		t.Fatal(err)
	}
	var parsedWL []string
	if err := json.Unmarshal([]byte(polWL.PayloadJSON), &parsedWL); err != nil || len(parsedWL) != 1 || parsedWL[0] != "safe.bank.id" {
		t.Fatalf("unexpected whitelist payload: %s err=%v", polWL.PayloadJSON, err)
	}

	// Imperative sync preserved: local node remains pending_sync (applied_policy_version == 0, target == 2).
	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/local/info")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/info failed: status=%v err=%v", resp, err)
	}
	var info LocalInfo
	_ = json.NewDecoder(resp.Body).Decode(&info)
	resp.Body.Close()
	if info.TargetPolicyVersion != 2 || info.AppliedPolicyVersion != 0 || info.PolicySyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("expected pending_sync with target=2 applied=0, got %+v", info)
	}

	// Idempotent duplicate quick-action does not duplicate entry or fail.
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json",
		strings.NewReader(`{"domain":"safe.bank.id","action":"whitelist"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("duplicate quick-action whitelist failed: status=%v err=%v", resp, err)
	}
	var qaDup QuickActionResponse
	_ = json.NewDecoder(resp.Body).Decode(&qaDup)
	resp.Body.Close()
	if qaDup.Added || qaDup.TargetPolicyVersion != 2 {
		t.Fatalf("expected Added=false and version unchanged on duplicate, got %+v", qaDup)
	}

	// 3. Alerts listing across cluster, local ack, cluster ack fan-out, and webhook test.
	now := time.Now().Unix()
	if err := env.st1.UpsertAlertEvent(ctx, store.AlertEvent{
		ID: "al-n1", RuleID: "disk_high", RuleType: "disk_high", NodeID: "n1",
		Severity: "critical", Status: "firing", Message: "disk high on n1", TriggeredAt: now - 10,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.UpsertAlertEvent(ctx, store.AlertEvent{
		ID: "al-n2", RuleID: "edge_down", RuleType: "edge_down", NodeID: "n2",
		Severity: "critical", Status: "firing", Message: "edge down on n2", TriggeredAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/cluster/alerts?status=firing")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/alerts failed: status=%v err=%v", resp, err)
	}
	var clAlerts ClusterAlertsResponse
	if err := json.NewDecoder(resp.Body).Decode(&clAlerts); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(clAlerts.Alerts) != 2 || clAlerts.Alerts[0].ID != "al-n2" || clAlerts.Alerts[1].ID != "al-n1" {
		t.Fatalf("unexpected cluster alerts order/content: %+v", clAlerts.Alerts)
	}
	if len(clAlerts.Unreachable) != 1 || clAlerts.Unreachable[0].NodeID != "n3" {
		t.Fatalf("expected unreachable=[n3], got %+v", clAlerts.Unreachable)
	}

	// Local alerts listing on n1.
	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/local/alerts?status=firing")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/alerts failed: status=%v err=%v", resp, err)
	}
	var localAlerts LocalAlertsResponse
	if err := json.NewDecoder(resp.Body).Decode(&localAlerts); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if localAlerts.NodeID != "n1" || len(localAlerts.Alerts) != 1 || localAlerts.Alerts[0].ID != "al-n1" {
		t.Fatalf("unexpected local alerts response: %+v", localAlerts)
	}

	// Local ack on n1.
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/local/alerts/ack/al-n1", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /local/alerts/ack/al-n1 failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	gotN1, err := env.st1.GetActiveAlertByKey(ctx, "disk_high", "n1")
	if err != nil || gotN1.AckedBy != "operator1" || gotN1.AckedAt == 0 {
		t.Fatalf("expected al-n1 acked by operator1, got %+v err=%v", gotN1, err)
	}

	// Local ack missing ID -> 404.
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/local/alerts/ack/does-not-exist", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on missing local alert ack, got %d", resp.StatusCode)
	}

	// Cluster ack for al-n2 (residing on n2!).
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/ack/al-n2", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /cluster/alerts/ack/al-n2 failed: status=%v err=%v", resp, err)
	}
	var clAck ClusterAlertAckResponse
	if err := json.NewDecoder(resp.Body).Decode(&clAck); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(clAck.AckedNodes) != 1 || clAck.AckedNodes[0] != "n2" {
		t.Fatalf("expected acked_nodes=[n2], got %+v", clAck)
	}
	gotN2, err := env.st2.GetActiveAlertByKey(ctx, "edge_down", "n2")
	if err != nil || gotN2.AckedBy != "operator1" || gotN2.AckedAt == 0 {
		t.Fatalf("expected al-n2 acked by operator1, got %+v err=%v", gotN2, err)
	}

	// Cluster ack missing ID across cluster -> 404.
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/ack/missing-everywhere", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on missing cluster alert ack, got %d", resp.StatusCode)
	}

	// Test webhook against explicit target + stored policy target.
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/test-webhook", "application/json",
		strings.NewReader(`{"name":"Ops Slack","type":"slack","url":"https://hooks.example.test/slack"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /cluster/alerts/test-webhook explicit failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	calls := disp.snapshot()
	if len(calls) != 1 || calls[0].Target.Type != alerts.WebhookSlack || calls[0].Alert.RuleType != "test_webhook" {
		t.Fatalf("unexpected webhook dispatch call: %+v", calls)
	}

	// Also verify HTTPWebhookDispatcher round-trip using a real httptest server.
	var receivedBody map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&receivedBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	env.srv1.SetTelemetryServices(&TelemetryServices{
		Dispatcher: alerts.NewHTTPWebhookDispatcher(2*time.Second, true),
	})
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/test-webhook", "application/json",
		strings.NewReader(`{"name":"Test HTTP","type":"generic_json","url":"`+whSrv.URL+`"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /cluster/alerts/test-webhook real http failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	alertPayload, _ := receivedBody["alert"].(map[string]any)
	if receivedBody == nil || receivedBody["event"] != "alert.firing" || alertPayload == nil || alertPayload["rule_type"] != "test_webhook" {
		t.Fatalf("expected real webhook server to receive test_webhook payload, got %+v", receivedBody)
	}

	// Error dispatch returns 502.
	disp.err = errors.New("simulated network error")
	env.srv1.SetTelemetryServices(&TelemetryServices{Dispatcher: disp})
	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/test-webhook", "application/json",
		strings.NewReader(`{"name":"Fail","type":"generic_json","url":"https://hooks.example.test/fail"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when webhook dispatch fails, got %d", resp.StatusCode)
	}

	// Saved webhooks policy resolution: test specific target_id and all enabled targets.
	dispSaved := &mockAlertDispatcher{}
	env.srv1.SetTelemetryServices(&TelemetryServices{Dispatcher: dispSaved})
	savedWebhooks := `[
		{"id":"wh-1","name":"Primary","type":"generic_json","url":"https://hooks.example.test/1","enabled":true,"min_severity":"warning"},
		{"id":"wh-2","name":"Secondary","type":"discord","url":"https://hooks.example.test/2","enabled":true,"min_severity":"critical"},
		{"id":"wh-off","name":"Disabled","type":"slack","url":"https://hooks.example.test/off","enabled":false,"min_severity":"info"}
	]`
	if err := env.st1.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            alerts.PolicyKeyWebhooks,
		PayloadJSON:    savedWebhooks,
		Version:        10,
		UpdatedLamport: 10,
		UpdatedBy:      "n1",
	}); err != nil {
		t.Fatal(err)
	}

	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/test-webhook", "application/json",
		strings.NewReader(`{"target_id":"wh-1"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("test-webhook target_id=wh-1 failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	if got := dispSaved.snapshot(); len(got) != 1 || got[0].Target.ID != "wh-1" {
		t.Fatalf("expected only wh-1 dispatched, got %+v", got)
	}

	resp, err = env.op.Post("https://"+env.addr1+"/api/v1/cluster/alerts/test-webhook", "application/json", strings.NewReader(`{}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("test-webhook empty body failed: status=%v err=%v", resp, err)
	}
	var allTestResp WebhookTestResponse
	_ = json.NewDecoder(resp.Body).Decode(&allTestResp)
	resp.Body.Close()
	if !allTestResp.OK || len(allTestResp.Results) != 2 {
		t.Fatalf("expected 2 enabled webhook test results, got %+v", allTestResp)
	}
	if got := dispSaved.snapshot(); len(got) != 3 { // 1 + 2 enabled (wh-off skipped)
		t.Fatalf("expected 3 total dispatches (skipping disabled wh-off), got %d", len(got))
	}
}

func TestTelemetryClusterRemotePaginationOver1000(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx
	hour := int64(1700002000)

	const (
		n1Count = 50
		n2Count = 1200
		total   = n1Count + n2Count
	)

	n1Domains := make([]store.DomainHourlyStat, 0, n1Count)
	n1Queries := make([]store.QueryEventRow, 0, n1Count)
	for i := 0; i < n1Count; i++ {
		dom := fmt.Sprintf("n1-%04d.example.test", i)
		n1Domains = append(n1Domains, store.DomainHourlyStat{
			HourTS:     hour,
			Domain:     dom,
			TotalCount: int64(2000 - i),
		})
		n1Queries = append(n1Queries, store.QueryEventRow{
			TS:       hour + int64(2000-i),
			ClientIP: "10.1.0.1",
			Domain:   dom,
			QType:    "A",
			Rcode:    "NOERROR",
			Action:   "allow",
		})
	}
	if err := env.st1.UpsertHourlyRollups(ctx, n1Domains, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := env.st1.InsertQueryEventsBatch(ctx, n1Queries); err != nil {
		t.Fatal(err)
	}

	n2Domains := make([]store.DomainHourlyStat, 0, n2Count)
	n2Queries := make([]store.QueryEventRow, 0, n2Count)
	for i := 0; i < n2Count; i++ {
		dom := fmt.Sprintf("n2-%04d.example.test", i)
		n2Domains = append(n2Domains, store.DomainHourlyStat{
			HourTS:     hour,
			Domain:     dom,
			TotalCount: int64(1500 - i),
		})
		n2Queries = append(n2Queries, store.QueryEventRow{
			TS:       hour + int64(1500-i),
			ClientIP: "10.2.0.1",
			Domain:   dom,
			QType:    "A",
			Rcode:    "NOERROR",
			Action:   "allow",
		})
	}
	if err := env.st2.UpsertHourlyRollups(ctx, n2Domains, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.InsertQueryEventsBatch(ctx, n2Queries); err != nil {
		t.Fatal(err)
	}

	// 1. Export domains across cluster with limit=5000: must not truncate remote n2 at 1000!
	resp, err := env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/export?scope=domains&format=json&limit=5000")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/export?scope=domains: status=%v err=%v", resp, err)
	}
	var expDomains ClusterExportDomainsResponse
	if err := json.NewDecoder(resp.Body).Decode(&expDomains); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(expDomains.Rows) != total {
		t.Fatalf("expected %d merged exported domains (no 1000-row remote clamp), got %d", total, len(expDomains.Rows))
	}

	// 2. Paginated /cluster/telemetry/domains with offset=900&limit=350 (fetchLimit=1250 > 1000).
	resp, err = env.viewer.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/domains?offset=900&limit=350")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/domains?offset=900&limit=350: status=%v err=%v", resp, err)
	}
	var clDom ClusterDomainRollupsResponse
	if err := json.NewDecoder(resp.Body).Decode(&clDom); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if clDom.Total != total || len(clDom.Domains) != 350 {
		t.Fatalf("expected Total=%d and len(Domains)=350, got Total=%d len=%d", total, clDom.Total, len(clDom.Domains))
	}

	// 3. Paginated /cluster/telemetry/queries with offset=900&limit=350 (fetchLimit=1250 > 1000).
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/queries?offset=900&limit=350")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/queries?offset=900&limit=350: status=%v err=%v", resp, err)
	}
	var clQ ClusterQueriesResponse
	if err := json.NewDecoder(resp.Body).Decode(&clQ); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if clQ.Total != total || len(clQ.Queries) != 350 {
		t.Fatalf("expected Total=%d and len(Queries)=350, got Total=%d len=%d", total, clQ.Total, len(clQ.Queries))
	}

	// 4. Export queries across cluster with limit=5000: must return all 1250 rows.
	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/export?scope=queries&format=json&limit=5000")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/export?scope=queries: status=%v err=%v", resp, err)
	}
	var expQueries ClusterExportQueriesResponse
	if err := json.NewDecoder(resp.Body).Decode(&expQueries); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(expQueries.Rows) != total {
		t.Fatalf("expected %d merged exported queries, got %d", total, len(expQueries.Rows))
	}
}

func TestTelemetryLocalExportMultiChunk(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx

	const totalRows = exportChunkSize + 125
	rows := make([]store.QueryEventRow, 0, totalRows)
	baseTS := int64(1700001000)
	for i := 0; i < totalRows; i++ {
		rows = append(rows, store.QueryEventRow{
			TS:       baseTS + int64(i),
			ClientIP: "10.0.1.2",
			Domain:   "chunk.test",
			QType:    "A",
			Rcode:    "NOERROR",
			Action:   "allow",
		})
	}
	if err := env.st1.InsertQueryEventsBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}

	resp, err := env.op.Get("https://" + env.addr1 + "/api/v1/local/telemetry/export?format=csv&scope=queries&limit=1000")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/export csv: status=%v err=%v", resp, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	recs, err := csv.NewReader(bytes.NewReader(bodyBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse multi-chunk CSV: %v", err)
	}
	if len(recs) != totalRows+1 {
		t.Fatalf("expected %d CSV rows (header + %d events), got %d", totalRows+1, totalRows, len(recs))
	}

	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/local/telemetry/export?format=json&scope=queries&limit=1000")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/export json: status=%v err=%v", resp, err)
	}
	var jsonOut struct {
		NodeID string              `json:"node_id"`
		Scope  string              `json:"scope"`
		Rows   []NodeQueryEventRow `json:"rows"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jsonOut); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if jsonOut.NodeID != "n1" || jsonOut.Scope != "queries" || len(jsonOut.Rows) != totalRows {
		t.Fatalf("unexpected multi-chunk JSON export: node=%s scope=%s len=%d", jsonOut.NodeID, jsonOut.Scope, len(jsonOut.Rows))
	}
}

func TestTelemetryExportKeysetCursorAndBudget(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx

	// 1. Seed > exportChunkSize rows on n1 and verify streamLocalQueriesCSV uses keyset cursor
	// without duplicates/skips even when new rows are inserted mid-stream.
	const totalRows = exportChunkSize + 100
	baseTS := int64(1700001000)
	rows := make([]store.QueryEventRow, 0, totalRows)
	for i := 0; i < totalRows; i++ {
		// Include identical-timestamp batches to test (ts, id) tie-breaking.
		rows = append(rows, store.QueryEventRow{
			TS:       baseTS + int64(i/5),
			ClientIP: "10.0.1.2",
			Domain:   fmt.Sprintf("item-%04d.test", i),
			QType:    "A",
			Rcode:    "NOERROR",
			Action:   "allow",
		})
	}
	if err := env.st1.InsertQueryEventsBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}

	firstFilter := store.TelemetryQueryFilter{Limit: exportChunkSize}
	firstChunk, _, err := env.st1.QueryRawEvents(ctx, firstFilter)
	if err != nil || len(firstChunk) != exportChunkSize {
		t.Fatalf("QueryRawEvents firstChunk failed: len=%d err=%v", len(firstChunk), err)
	}

	// Insert 50 brand-new rows AFTER firstChunk was read, BEFORE streamLocalQueriesCSV pulls remaining chunks.
	newRows := make([]store.QueryEventRow, 0, 50)
	for i := 0; i < 50; i++ {
		newRows = append(newRows, store.QueryEventRow{
			TS:       baseTS + 10000 + int64(i),
			ClientIP: "10.0.1.9",
			Domain:   fmt.Sprintf("concurrent-%02d.test", i),
			QType:    "A",
			Rcode:    "NOERROR",
			Action:   "allow",
		})
	}
	if err := env.st1.InsertQueryEventsBatch(ctx, newRows); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	streamLocalQueriesCSV(ctx, rec, "n1", env.st1, store.TelemetryQueryFilter{Limit: totalRows + 50}, firstChunk)
	recs, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse streamed CSV: %v", err)
	}
	if len(recs) != totalRows+1 { // header + exact original totalRows (zero duplicates, zero skips)
		t.Fatalf("expected %d CSV rows, got %d", totalRows+1, len(recs))
	}
	seenIDs := make(map[string]bool, totalRows)
	for _, r := range recs[1:] {
		if seenIDs[r[1]] {
			t.Fatalf("duplicate row id %s in keyset-paginated CSV export", r[1])
		}
		seenIDs[r[1]] = true
	}

	// 2. Verify cluster export succeeds when remote peer takes longer than s.peerTimeout (using exportBudget).
	env.srv1.peerTimeoutNS.Store(int64(150 * time.Millisecond))
	env.srv1.evictPeerTransport("n2")
	// Recreate n2 with an artificial 250ms handler delay on /api/v1/local/telemetry/queries.
	slowSrv2Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/local/telemetry/queries" {
			time.Sleep(250 * time.Millisecond)
		}
		env.srv2.Handler().ServeHTTP(w, r)
	})
	slowTLS, err := pki.NewSNITLSConfig(env.srv2.bundle, "", "")
	if err != nil {
		t.Fatal(err)
	}
	slowLn, err := tls.Listen("tcp", "127.0.0.1:0", slowTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer slowLn.Close()
	slowHS := &http.Server{Handler: slowSrv2Handler}
	go func() { _ = slowHS.Serve(slowLn) }()
	defer slowHS.Close()

	if err := env.st1.UpsertPeer(ctx, store.Peer{
		NodeID:        "n2",
		Name:          "ns2",
		AdvertiseAddr: slowLn.Addr().String(),
		Role:          "rpz_mirror",
		Status:        "online",
		LastSeenAt:    time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.InsertQueryEventsBatch(ctx, []store.QueryEventRow{
		{TS: baseTS + 20000, ClientIP: "10.2.0.9", Domain: "slow-peer.test", QType: "A", Rcode: "NOERROR", Action: "allow"},
	}); err != nil {
		t.Fatal(err)
	}

	resp, err := env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/export?scope=queries&format=json&limit=50")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/export with slow peer failed: status=%v err=%v", resp, err)
	}
	var slowExport ClusterExportQueriesResponse
	if err := json.NewDecoder(resp.Body).Decode(&slowExport); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	foundSlow := false
	for _, r := range slowExport.Rows {
		if r.Domain == "slow-peer.test" {
			foundSlow = true
			break
		}
	}
	if !foundSlow || len(slowExport.Unreachable) != 1 || slowExport.Unreachable[0].NodeID != "n3" {
		t.Fatalf("expected slow-peer.test exported cleanly within exportBudget and only n3 unreachable, got rows=%d unreachable=%+v",
			len(slowExport.Rows), slowExport.Unreachable)
	}

	// 3. HTTP validation and keyset query params on /local/telemetry/queries.
	badCursorResp, err := env.op.Get("https://" + env.addr1 + "/api/v1/local/telemetry/queries?before_id=5")
	if err != nil {
		t.Fatal(err)
	}
	badCursorResp.Body.Close()
	if badCursorResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when before_id is passed without before_ts, got %d", badCursorResp.StatusCode)
	}

	cursorResp, err := env.op.Get(fmt.Sprintf("https://%s/api/v1/local/telemetry/queries?limit=2&before_ts=%d&before_id=%d",
		env.addr1, firstChunk[0].TS, firstChunk[0].ID))
	if err != nil || cursorResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/queries with cursor failed: status=%v err=%v", cursorResp, err)
	}
	var cursorOut LocalQueriesResponse
	if err := json.NewDecoder(cursorResp.Body).Decode(&cursorOut); err != nil {
		t.Fatal(err)
	}
	cursorResp.Body.Close()
	if len(cursorOut.Queries) != 2 || cursorOut.Queries[0].ID != firstChunk[1].ID || cursorOut.Queries[1].ID != firstChunk[2].ID {
		t.Fatalf("unexpected keyset HTTP cursor page: got %+v, want IDs %d,%d",
			cursorOut.Queries, firstChunk[1].ID, firstChunk[2].ID)
	}
}

func waitHubSubscribers(t *testing.T, hub *telemetry.StreamHub, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.SubscriberCount() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d StreamHub subscribers", want)
}

func TestTelemetryQuickActionConcurrentWithPolicyPut(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx

	const quickCount = 8
	const putCount = 6

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		versions = make(map[int64]bool, quickCount+putCount)
		errs     []error
	)

	// Concurrently add distinct domains via quick-action (whitelist) and update custom_blocklist via PUT.
	for i := range quickCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"domain":"qa-%d.example.test","action":"whitelist"}`, idx)
			resp, err := env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json", strings.NewReader(payload))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs = append(errs, fmt.Errorf("quick-action %d returned status %d", idx, resp.StatusCode))
				return
			}
			var out QuickActionResponse
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				errs = append(errs, err)
				return
			}
			if !out.Added {
				errs = append(errs, fmt.Errorf("quick-action %d expected added=true", idx))
				return
			}
			if versions[out.Policy.Version] {
				errs = append(errs, fmt.Errorf("duplicate policy version %d from quick-action %d", out.Policy.Version, idx))
				return
			}
			versions[out.Policy.Version] = true
		}(i)
	}

	for i := range putCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body := fmt.Sprintf(`[{"domain":"put-block-%d.example.test"}]`, idx)
			req, _ := http.NewRequest(http.MethodPut, "https://"+env.addr1+"/api/v1/cluster/policies/custom_blocklist", strings.NewReader(body))
			resp, err := env.admin.Do(req)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs = append(errs, fmt.Errorf("PUT custom_blocklist %d returned status %d", idx, resp.StatusCode))
				return
			}
			var pol store.ClusterPolicy
			if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
				errs = append(errs, err)
				return
			}
			if versions[pol.Version] {
				errs = append(errs, fmt.Errorf("duplicate policy version %d from PUT %d", pol.Version, idx))
				return
			}
			versions[pol.Version] = true
		}(i)
	}

	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("concurrent quick-action / PUT errors: %v", errs)
	}

	total := quickCount + putCount
	if len(versions) != total {
		t.Fatalf("expected %d distinct monotonic versions, got %d (%v)", total, len(versions), versions)
	}
	for v := int64(1); v <= int64(total); v++ {
		if !versions[v] {
			t.Fatalf("missing version %d in %v", v, versions)
		}
	}

	pol, err := env.st1.GetClusterPolicy(ctx, syncer.KeyWhitelist)
	if err != nil {
		t.Fatalf("GetClusterPolicy(whitelist): %v", err)
	}
	var wl []string
	if err := json.Unmarshal([]byte(pol.PayloadJSON), &wl); err != nil {
		t.Fatalf("unmarshal whitelist: %v", err)
	}
	seen := make(map[string]bool, len(wl))
	for _, d := range wl {
		seen[d] = true
	}
	if len(wl) != quickCount {
		t.Fatalf("expected all %d quick-action whitelist domains preserved, got %d (%v)", quickCount, len(wl), wl)
	}
	for i := range quickCount {
		want := fmt.Sprintf("qa-%d.example.test", i)
		if !seen[want] {
			t.Fatalf("lost quick-action domain %q from whitelist: %v", want, wl)
		}
	}

	// Duplicate quick-action must be a no-op with Added=false and unchanged TargetPolicyVersion.
	dupResp, err := env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json",
		strings.NewReader(`{"domain":"qa-0.example.test","action":"whitelist"}`))
	if err != nil || dupResp.StatusCode != http.StatusOK {
		t.Fatalf("duplicate quick-action failed: resp=%v err=%v", dupResp, err)
	}
	var dupOut QuickActionResponse
	if err := json.NewDecoder(dupResp.Body).Decode(&dupOut); err != nil {
		t.Fatal(err)
	}
	dupResp.Body.Close()
	if dupOut.Added || dupOut.TargetPolicyVersion != int64(total) || dupOut.SyncStatus != "pending_sync" {
		t.Fatalf("unexpected duplicate quick-action response: %+v", dupOut)
	}

	// Also verify concurrent quick-action + PUT targeting the SAME whitelist key produce strictly distinct versions.
	var (
		sameWG   sync.WaitGroup
		sameMu   sync.Mutex
		sameVers = make(map[int64]bool, 2)
		sameErrs []error
	)
	sameWG.Add(2)
	go func() {
		defer sameWG.Done()
		resp, err := env.op.Post("https://"+env.addr1+"/api/v1/cluster/telemetry/quick-action", "application/json",
			strings.NewReader(`{"domain":"qa-same-key.example.test","action":"whitelist"}`))
		sameMu.Lock()
		defer sameMu.Unlock()
		if err != nil {
			sameErrs = append(sameErrs, err)
			return
		}
		defer resp.Body.Close()
		var out QuickActionResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			sameErrs = append(sameErrs, err)
			return
		}
		sameVers[out.Policy.Version] = true
	}()
	go func() {
		defer sameWG.Done()
		req, _ := http.NewRequest(http.MethodPut, "https://"+env.addr1+"/api/v1/cluster/policies/whitelist",
			strings.NewReader(`["put-same-key.example.test"]`))
		resp, err := env.admin.Do(req)
		sameMu.Lock()
		defer sameMu.Unlock()
		if err != nil {
			sameErrs = append(sameErrs, err)
			return
		}
		defer resp.Body.Close()
		var p store.ClusterPolicy
		if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
			sameErrs = append(sameErrs, err)
			return
		}
		sameVers[p.Version] = true
	}()
	sameWG.Wait()
	if len(sameErrs) > 0 {
		t.Fatalf("same-key concurrent quick-action/PUT errors: %v", sameErrs)
	}
	if len(sameVers) != 2 || !sameVers[int64(total+1)] || !sameVers[int64(total+2)] {
		t.Fatalf("expected distinct monotonic versions {%d,%d}, got %v", total+1, total+2, sameVers)
	}
}

func TestClusterAndLocalRefusedClients(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	ctx := env.ctx
	now := time.Now().UTC().Unix()
	hour := (now / 3600) * 3600

	if err := env.st1.UpsertHourlyRollups(ctx, nil, []store.ClientHourlyStat{
		{HourTS: hour, ClientIP: "10.101.0.5", TotalCount: 10, ErrorCount: 10, RefusedCount: 10, LastSeenTS: now - 30},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := env.st1.InsertQueryEventsBatch(ctx, []store.QueryEventRow{
		{TS: now - 20, ClientIP: "10.101.0.5", Domain: "n1.example.com", QType: "A", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.UpsertHourlyRollups(ctx, nil, []store.ClientHourlyStat{
		{HourTS: hour, ClientIP: "10.101.0.5", TotalCount: 4, ErrorCount: 4, RefusedCount: 4, LastSeenTS: now - 10},
		{HourTS: hour, ClientIP: "10.101.0.8", SubnetGroup: "nat-b", TotalCount: 2, ErrorCount: 2, RefusedCount: 2, LastSeenTS: now - 15},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := env.st2.InsertQueryEventsBatch(ctx, []store.QueryEventRow{
		{TS: now - 10, ClientIP: "10.101.0.5", Domain: "n2.example.com", QType: "A", Rcode: "REFUSED", Action: "refuse", RuleSource: "policy"},
	}); err != nil {
		t.Fatal(err)
	}

	resp, err := env.op.Get("https://" + env.addr1 + "/api/v1/local/telemetry/refused-clients")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/telemetry/refused-clients: status=%v err=%v", resp, err)
	}
	var localRes LocalRefusedClientsResponse
	if err := json.NewDecoder(resp.Body).Decode(&localRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(localRes.Clients) != 1 || localRes.Clients[0].ClientIP != "10.101.0.5" || localRes.Clients[0].RefusedCount != 10 {
		t.Fatalf("unexpected local refused clients: %+v", localRes)
	}

	resp, err = env.op.Get("https://" + env.addr1 + "/api/v1/cluster/telemetry/refused-clients")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/telemetry/refused-clients: status=%v err=%v", resp, err)
	}
	var clusterRes ClusterRefusedClientsResponse
	if err := json.NewDecoder(resp.Body).Decode(&clusterRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(clusterRes.Clients) != 2 || len(clusterRes.Unreachable) != 1 {
		t.Fatalf("unexpected cluster refused clients: %+v", clusterRes)
	}
	if clusterRes.Clients[0].ClientIP != "10.101.0.5" || clusterRes.Clients[0].RefusedCount != 14 || clusterRes.Clients[0].SampleDomain != "n2.example.com" {
		t.Fatalf("unexpected merged refused client[0]: %+v", clusterRes.Clients[0])
	}
}
