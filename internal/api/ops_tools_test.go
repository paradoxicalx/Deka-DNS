package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/tls"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/telemetry"
	"github.com/klauspost/compress/zstd"
)

func seedUnitTelemetryRow(t *testing.T, st *store.Store) {
	t.Helper()
	err := st.InsertNodeMetricsRaw(context.Background(), store.NodeMetricsRaw{
		TS:              time.Now().UTC().Unix(),
		QPS:             412.5,
		L1HitRatio:      0.84,
		UnboundHitRatio: 0.72,
		AvgLatencyMs:    2.1,
		P50LatencyMs:    1.4,
		P95LatencyMs:    6.8,
		P99LatencyMs:    18.5,
		BlockedCount:    25,
		RRLDrops:        3,
		RRLSlips:        1,
		RefusedCount:    7,
		ServfailCount:   0,
		DroppedEvents:   0,
		CPUPct:          14.2,
		MemUsedMB:       320.5,
		MemTotalMB:      2048.0,
		DiskUsedPct:     22.0,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func startFakeEdgeSocket(t *testing.T, failStats bool) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "edge.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				_ = line
				if failStats {
					_, _ = c.Write([]byte(`{"ok":false,"error":"simulated ipc failure"}` + "\n"))
					return
				}
				_, _ = c.Write([]byte(`{"ok":true,"stats":{"snapshot_version":9,"komdigi_serial":20261217,"rpz_domain_count":1234,"cache_entries":42,"counters":{"total_queries":900,"cache_hits":700,"cache_misses":200,"blocked_komdigi":12,"blocked_custom":4,"refused_count":3,"servfail_count":0,"rrl_drops":1,"rrl_slips":0,"reverse_auth_hits":2,"dropped_events":0}}}` + "\n"))
			}(conn)
		}
	}()
	return sockPath
}

func writeTestRPZBundle(t *testing.T, syncer *rpz.Syncer, zone string, domains []string) {
	t.Helper()
	p := syncer.BundlePath(zone)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc, err := zstd.NewWriter(f)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(enc, "# deka-rpz v1 serial=1\n")
	for _, d := range domains {
		_, _ = fmt.Fprintf(enc, "%s\n", d)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackupExportAndRestore(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	seedUser(t, st, "u-op", "op", "operator")
	adminCookie := loginCookie(t, srv, "192.0.2.10:1", "admin", testAdminPassword)
	opCookie := loginCookie(t, srv, "192.0.2.11:1", "op", testAdminPassword)

	// Seed two known policies.
	rec := adminRequest(t, srv, adminCookie, http.MethodPut, "/api/v1/cluster/policies/whitelist", `["good.example.com"]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("seed whitelist: %d %s", rec.Code, rec.Body.String())
	}
	rec = adminRequest(t, srv, adminCookie, http.MethodPut, "/api/v1/cluster/policies/telemetry_config", `{"mode":"adaptive","raw_max_per_sec":300,"raw_retention_hours":24,"metrics_raw_hours":24,"rollup_retention_days":30,"max_db_bytes":2147483648}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("seed telemetry_config: %d %s", rec.Code, rec.Body.String())
	}

	// Operator must be forbidden (403) on backup export & restore.
	if opRec := adminRequest(t, srv, opCookie, http.MethodGet, "/api/v1/cluster/backup/export", ""); opRec.Code != http.StatusForbidden {
		t.Fatalf("operator export must return 403, got %d", opRec.Code)
	}
	if opRec := adminRequest(t, srv, opCookie, http.MethodPost, "/api/v1/cluster/backup/restore", `{"dry_run":true,"policies":{"whitelist":"[]"}}`); opRec.Code != http.StatusForbidden {
		t.Fatalf("operator restore must return 403, got %d", opRec.Code)
	}

	// Admin exports bundle.
	expRec := adminRequest(t, srv, adminCookie, http.MethodGet, "/api/v1/cluster/backup/export", "")
	if expRec.Code != http.StatusOK {
		t.Fatalf("export backup status=%d body=%s", expRec.Code, expRec.Body.String())
	}
	var bundle ClusterBackupBundle
	if err := json.Unmarshal(expRec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}
	if bundle.Format != clusterBackupFormat {
		t.Fatalf("unexpected format %q", bundle.Format)
	}
	if _, ok := bundle.Policies["whitelist"]; !ok {
		t.Fatalf("exported bundle missing whitelist policy: %+v", bundle.Policies)
	}

	// Modify whitelist after export.
	rec = adminRequest(t, srv, adminCookie, http.MethodPut, "/api/v1/cluster/policies/whitelist", `["changed.example.com"]`)
	if rec.Code != http.StatusOK {
		t.Fatalf("modify whitelist: %d", rec.Code)
	}

	// Dry-run restore must preview changes WITHOUT mutating stored policy.
	dryReq, _ := json.Marshal(ClusterBackupRestoreRequest{
		DryRun:   true,
		Policies: bundle.Policies,
	})
	dryRec := adminRequest(t, srv, adminCookie, http.MethodPost, "/api/v1/cluster/backup/restore", string(dryReq))
	if dryRec.Code != http.StatusOK {
		t.Fatalf("dry-run restore status=%d body=%s", dryRec.Code, dryRec.Body.String())
	}
	var dryResp ClusterBackupRestoreResponse
	if err := json.Unmarshal(dryRec.Body.Bytes(), &dryResp); err != nil {
		t.Fatal(err)
	}
	if !dryResp.DryRun {
		t.Fatalf("expected dry_run=true in response")
	}
	curWL, err := st.GetClusterPolicy(context.Background(), "whitelist")
	if err != nil || !strings.Contains(curWL.PayloadJSON, "changed.example.com") {
		t.Fatalf("dry-run must NOT mutate whitelist, got %+v err=%v", curWL, err)
	}

	// Invalid payload must return 400 without partial writes.
	badReq := `{"dry_run":false,"policies":{"telemetry_config":{"raw_retention_hours":999},"whitelist":["should-not-write.test"]}}`
	badRec := adminRequest(t, srv, adminCookie, http.MethodPost, "/api/v1/cluster/backup/restore", badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid restore payload must return 400, got %d %s", badRec.Code, badRec.Body.String())
	}
	curWL, _ = st.GetClusterPolicy(context.Background(), "whitelist")
	if strings.Contains(curWL.PayloadJSON, "should-not-write.test") {
		t.Fatalf("failed restore validation must not perform partial writes")
	}

	// Actual restore applies changes and leaves nodes pending sync (no silent apply).
	applyReq, _ := json.Marshal(ClusterBackupRestoreRequest{
		DryRun:   false,
		Policies: bundle.Policies,
	})
	applyRec := adminRequest(t, srv, adminCookie, http.MethodPost, "/api/v1/cluster/backup/restore", string(applyReq))
	if applyRec.Code != http.StatusOK {
		t.Fatalf("apply restore status=%d body=%s", applyRec.Code, applyRec.Body.String())
	}
	curWL, _ = st.GetClusterPolicy(context.Background(), "whitelist")
	if !strings.Contains(curWL.PayloadJSON, "good.example.com") {
		t.Fatalf("expected restored whitelist, got %s", curWL.PayloadJSON)
	}
}

func TestPolicySimulateEndpoint(t *testing.T) {
	srv, st := newUnitServer(t)
	ctx := context.Background()
	dataDir := t.TempDir()
	rpzSyncer := rpz.NewSyncer(dataDir, "n1", st)
	srv.SetDNSServices(&DNSServices{
		Edge:        edge.NewClient(startFakeEdgeSocket(t, false), time.Second),
		EdgeDNSAddr: "127.0.0.1:53",
		RPZ:         rpzSyncer,
	})

	seedPolicy := func(key, payload string) {
		t.Helper()
		if _, err := st.ApplyPolicyTransform(ctx, key, "n1", func(*store.ClusterPolicy) (string, error) {
			return payload, nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Seed reverse zone, client subnets, overrides, whitelist, custom blocklist, and RPZ bundle.
	seedPolicy("reverse_zones", `[{"zone":"180.103.in-addr.arpa","ttl":300,"soa":{"mname":"ns1.deka.net.id.","rname":"noc.deka.net.id.","serial":1,"refresh":3600,"retry":600,"expire":86400,"minimum":300},"ns_records":["ns1.deka.net.id."],"glue":[],"auto_ptr_template":null,"overrides":{"169.196.180.103.in-addr.arpa":"ns1.deka.net.id."}}]`)
	seedPolicy("subnet_policies", `[
		{"cidr":"10.10.0.0/16","group_name":"Customer-NAT","policy_profile":1,"allow_recursion":true,"filtering_enabled":true,"block_action":"block_page_redirect","whitelist_domains":["sub-safe.bad.test"]},
		{"cidr":"10.10.20.0/24","group_name":"Unfiltered-VIP","policy_profile":2,"allow_recursion":true,"filtering_enabled":false,"block_action":"nx_domain","whitelist_domains":[]}
	]`)
	seedPolicy("local_overrides", `[{"name":"portal.deka.internal","ttl":60,"a":["10.10.1.5"],"aaaa":[],"cname":null,"txt":[]}]`)
	seedPolicy("whitelist", `["safe.bad.test"]`)
	seedPolicy("custom_blocklist", `[{"domain":"bad.test","action":"nx_domain"}]`)
	seedPolicy("rpz_sources", `[{"id":"komdigi","name":"Trust+ Komdigi","zone":"trustpositifkominfo","enabled":true,"masters":["127.0.0.1:53"],"poll_interval_seconds":300,"mode":"direct_pull"}]`)
	writeTestRPZBundle(t, rpzSyncer, "trustpositifkominfo", []string{"judi-online.example"})

	seedUser(t, st, "u-view", "viewer", "viewer")
	cookie := loginCookie(t, srv, "192.0.2.20:1", "viewer", testAdminPassword)

	runSim := func(domain, clientIP string) PolicySimulateResponse {
		t.Helper()
		body, _ := json.Marshal(PolicySimulateRequest{Domain: domain, ClientIP: clientIP, QType: "A"})
		rec := adminRequest(t, srv, cookie, http.MethodPost, "/api/v1/local/policy/simulate", string(body))
		if rec.Code != http.StatusOK {
			t.Fatalf("simulate(%q, %q) status=%d body=%s", domain, clientIP, rec.Code, rec.Body.String())
		}
		var out PolicySimulateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	if res := runSim("google.com", "203.0.113.5"); res.Decision != "refuse" {
		t.Fatalf("unlisted IP expected refuse, got %+v", res)
	}
	if res := runSim("169.196.180.103.in-addr.arpa", "203.0.113.5"); res.Decision != "reverse_auth" {
		t.Fatalf("reverse PTR expected reverse_auth even from unlisted IP, got %+v", res)
	}
	if res := runSim("portal.deka.internal", "10.10.5.5"); res.Decision != "override" || res.MatchedSource != "local_override" {
		t.Fatalf("local override expected override, got %+v", res)
	}
	if res := runSim("safe.bad.test", "10.10.5.5"); res.Decision != "allow" || res.MatchedSource != "global_whitelist" {
		t.Fatalf("global whitelist expected allow, got %+v", res)
	}
	if res := runSim("sub-safe.bad.test", "10.10.5.5"); res.Decision != "allow" || res.MatchedSource != "subnet_whitelist" {
		t.Fatalf("subnet whitelist expected allow, got %+v", res)
	}
	if res := runSim("sub.bad.test", "10.10.5.5"); res.Decision != "block" || res.MatchedSource != "custom_blocklist" {
		t.Fatalf("custom blocklist suffix expected block, got %+v", res)
	}
	if res := runSim("www.judi-online.example", "10.10.5.5"); res.Decision != "block" || !strings.HasPrefix(res.MatchedSource, "rpz:") {
		t.Fatalf("RPZ bundle match expected block with rpz: source, got %+v", res)
	}
	if res := runSim("sub.bad.test", "10.10.20.9"); res.Decision != "allow" || res.MatchedSubnet != "10.10.20.0/24" {
		t.Fatalf("more-specific /24 with filtering_enabled=false expected allow, got %+v", res)
	}
	if res := runSim("wikipedia.org", "10.10.5.5"); res.Decision != "allow" || res.MatchedSource != "recursive" {
		t.Fatalf("clean domain expected recursive allow, got %+v", res)
	}
}

func TestPrometheusMetricsEndpoint(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUnitTelemetryRow(t, st)
	srv.SetDNSServices(&DNSServices{
		Edge: edge.NewClient(startFakeEdgeSocket(t, false), time.Second),
	})
	col := telemetry.NewCollector(t.TempDir(), st, nil, nil, nil, time.Second)
	_, _ = col.CollectOnce(context.Background(), time.Now())
	srv.SetTelemetryServices(&TelemetryServices{Collector: col})

	seedUser(t, st, "u-view", "viewer", "viewer")
	cookie := loginCookie(t, srv, "192.0.2.30:1", "viewer", testAdminPassword)

	rec := adminRequest(t, srv, cookie, http.MethodGet, "/api/v1/local/metrics/prometheus", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("prometheus status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("expected Prometheus text/plain content type, got %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"deka_dns_up",
		"deka_dns_qps",
		"deka_dns_latency_p95_ms",
		"deka_dns_rpz_domains",
		"deka_dns_policy_in_sync",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("prometheus output missing metric %q:\n%s", want, body)
		}
	}
}

func TestHealthzAnycastEndpoint(t *testing.T) {
	srv, _ := newUnitServer(t)
	srv.SetDNSServices(&DNSServices{
		Edge: edge.NewClient(startFakeEdgeSocket(t, false), time.Second),
	})

	// Unauthenticated /healthz must return 200 OK when edge IPC is healthy.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d %s", rec.Code, rec.Body.String())
	}
	var hz HealthzResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil || !hz.OK || !hz.EdgeUp {
		t.Fatalf("expected ok=true, edge_up=true, got %+v err=%v", hz, err)
	}

	// Bootstrap SNI guard must still block /healthz.
	bsReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	bsReq.TLS = &tls.ConnectionState{ServerName: pki.BootstrapSNI}
	bsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bsRec, bsReq)
	if bsRec.Code != http.StatusForbidden {
		t.Fatalf("bootstrap SNI /healthz must return 403, got %d", bsRec.Code)
	}

	srvBad, _ := newUnitServer(t)
	srvBad.SetDNSServices(&DNSServices{
		Edge: edge.NewClient(startFakeEdgeSocket(t, true), time.Second),
	})
	recBad := httptest.NewRecorder()
	srvBad.Handler().ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recBad.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 when edge IPC fails, got %d %s", recBad.Code, recBad.Body.String())
	}
}
