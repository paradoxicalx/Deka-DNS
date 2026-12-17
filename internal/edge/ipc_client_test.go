package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func startMockIPCServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "edge.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				handler(c)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return sockPath
}

func TestIPCClientAllCommands(t *testing.T) {
	var mu sync.Mutex
	var seen []map[string]any

	sockPath := startMockIPCServer(t, func(conn net.Conn) {
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			var req map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				_, _ = io.WriteString(conn, `{"ok":false,"error":"bad json"}`+"\n")
				continue
			}
			mu.Lock()
			seen = append(seen, req)
			mu.Unlock()

			cmd, _ := req["cmd"].(string)
			switch cmd {
			case "PING":
				_, _ = io.WriteString(conn, `{"ok":true,"version":"0.1.0","snapshot_version":17,"komdigi_serial":2026120601,"uptime_secs":99}`+"\n")
			case "STATS":
				_, _ = io.WriteString(conn, `{"ok":true,"stats":{"snapshot_version":17,"komdigi_serial":2026120601,"rpz_domain_count":3000123,"cache_entries":4200,"dot_listening":true,"dot_tls_loaded":true,"counters":{"total_queries":1000,"cache_hits":600,"cache_misses":400,"blocked_komdigi":55,"blocked_custom":12,"refused_count":9,"servfail_count":2,"rrl_drops":3,"rrl_slips":1,"reverse_auth_hits":18,"dropped_events":4}}}`+"\n")
			case "RELOAD_SNAPSHOT":
				_, _ = io.WriteString(conn, `{"ok":true,"snapshot_version":18,"komdigi_serial":2026120602,"rpz_domain_count":3000200,"reload_ms":145}`+"\n")
			case "RELOAD_TLS":
				_, _ = io.WriteString(conn, `{"ok":true}`+"\n")
			case "FLUSH_CACHE":
				_, _ = io.WriteString(conn, `{"ok":true}`+"\n")
			case "DRAIN_TELEMETRY":
				_, _ = io.WriteString(conn, `{"ok":true,"dropped_events":7,"events":[{"ts":1765000000,"client_ip":"103.180.196.10","subnet_group":"pppoe-a","domain":"judi.test","qtype":"A","rcode":"NOERROR","action":"block_page_redirect","rule_source":"komdigi_rpz","latency_us":85,"cache_hit":false}]}`+"\n")
			default:
				_, _ = io.WriteString(conn, `{"ok":false,"error":"unknown cmd"}`+"\n")
			}
		}
	})

	client := NewClient(sockPath, 2*time.Second)
	ctx := context.Background()

	pingResp, err := client.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if pingResp.Version != "0.1.0" || pingResp.SnapshotVersion != 17 || pingResp.KomdigiSerial != 2026120601 || pingResp.UptimeSecs != 99 {
		t.Fatalf("unexpected PingResponse: %+v", pingResp)
	}

	statsResp, err := client.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if statsResp.SnapshotVersion != 17 || statsResp.KomdigiSerial != 2026120601 || statsResp.RPZDomainCount != 3000123 || statsResp.CacheEntries != 4200 || !statsResp.DotListening || !statsResp.DotTLSLoaded {
		t.Fatalf("unexpected StatsResponse header: %+v", statsResp)
	}
	wantCounters := EdgeCounters{
		TotalQueries:    1000,
		CacheHits:       600,
		CacheMisses:     400,
		BlockedKomdigi:  55,
		BlockedCustom:   12,
		RefusedCount:    9,
		ServfailCount:   2,
		RrlDrops:        3,
		RrlSlips:        1,
		ReverseAuthHits: 18,
		DroppedEvents:   4,
	}
	if statsResp.Counters != wantCounters {
		t.Fatalf("unexpected Counters: got %+v, want %+v", statsResp.Counters, wantCounters)
	}

	reloadResp, err := client.ReloadSnapshot(ctx, "/var/lib/deka-dns/snapshots/active-edge.bin")
	if err != nil {
		t.Fatalf("ReloadSnapshot failed: %v", err)
	}
	if reloadResp.SnapshotVersion != 18 || reloadResp.KomdigiSerial != 2026120602 || reloadResp.RPZDomainCount != 3000200 || reloadResp.ReloadMs != 145 {
		t.Fatalf("unexpected ReloadResponse: %+v", reloadResp)
	}

	if err := client.FlushCache(ctx); err != nil {
		t.Fatalf("FlushCache failed: %v", err)
	}
	if err := client.ReloadTLS(ctx, "/var/lib/deka-dns/certs/tls-cert.pem", "/var/lib/deka-dns/certs/tls-key.pem"); err != nil {
		t.Fatalf("ReloadTLS failed: %v", err)
	}

	drainResp, err := client.DrainTelemetry(ctx, 50)
	if err != nil {
		t.Fatalf("DrainTelemetry failed: %v", err)
	}
	if drainResp.DroppedEvents != 7 || len(drainResp.Events) != 1 {
		t.Fatalf("unexpected DrainTelemetryResponse: %+v", drainResp)
	}
	ev := drainResp.Events[0]
	if ev.Ts != 1765000000 || ev.ClientIP != "103.180.196.10" || ev.SubnetGroup != "pppoe-a" || ev.Domain != "judi.test" || ev.QType != "A" || ev.Rcode != "NOERROR" || ev.Action != "block_page_redirect" || ev.RuleSource != "komdigi_rpz" || ev.LatencyUs != 85 || ev.CacheHit {
		t.Fatalf("unexpected QueryEvent: %+v", ev)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 6 {
		t.Fatalf("expected 6 requests, got %d", len(seen))
	}
	if seen[2]["path"] != "/var/lib/deka-dns/snapshots/active-edge.bin" {
		t.Fatalf("RELOAD_SNAPSHOT path mismatch: %+v", seen[2])
	}
	if seen[4]["cmd"] != "RELOAD_TLS" || seen[4]["cert_path"] != "/var/lib/deka-dns/certs/tls-cert.pem" {
		t.Fatalf("RELOAD_TLS payload mismatch: %+v", seen[4])
	}
	if maxVal, ok := seen[5]["max"].(float64); !ok || int(maxVal) != 50 {
		t.Fatalf("DRAIN_TELEMETRY max mismatch: %+v", seen[5])
	}
}

func TestIPCClientErrorPropagation(t *testing.T) {
	sockPath := startMockIPCServer(t, func(conn net.Conn) {
		scanner := bufio.NewScanner(conn)
		if scanner.Scan() {
			_, _ = io.WriteString(conn, `{"ok":false,"error":"invalid snapshot checksum"}`+"\n")
		}
	})

	client := NewClient(sockPath, time.Second)
	_, err := client.ReloadSnapshot(context.Background(), "/tmp/bad.bin")
	if err == nil {
		t.Fatal("expected error when ok=false, got nil")
	}
	var ipcErr *IPCError
	if !errors.As(err, &ipcErr) {
		t.Fatalf("expected *IPCError, got %T (%v)", err, err)
	}
	if ipcErr.Command != "RELOAD_SNAPSHOT" || ipcErr.Message != "invalid snapshot checksum" {
		t.Fatalf("unexpected IPCError: %+v", ipcErr)
	}
	if !strings.Contains(err.Error(), "invalid snapshot checksum") {
		t.Fatalf("error string missing server message: %v", err)
	}
}

func TestIPCClientContextTimeoutAndValidation(t *testing.T) {
	blockCh := make(chan struct{})

	sockPath := startMockIPCServer(t, func(conn net.Conn) {
		scanner := bufio.NewScanner(conn)
		if scanner.Scan() {
			<-blockCh
		}
	})
	t.Cleanup(func() { close(blockCh) })

	client := NewClient(sockPath, 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := client.Ping(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}

	if _, err := client.ReloadSnapshot(context.Background(), "   "); err == nil {
		t.Fatal("expected error for empty snapshot path")
	}
	if _, err := client.DrainTelemetry(context.Background(), -1); err == nil {
		t.Fatal("expected error for negative drain max")
	}

	defaultClient := NewClient(sockPath, 0)
	if defaultClient.timeout != defaultIPCTimeout {
		t.Fatalf("expected default timeout %v, got %v", defaultIPCTimeout, defaultClient.timeout)
	}
}

func TestIPCClientOversizedResponseRejected(t *testing.T) {
	sockPath := startMockIPCServer(t, func(conn net.Conn) {
		scanner := bufio.NewScanner(conn)
		if scanner.Scan() {
			_, _ = io.WriteString(conn, `{"ok":true,"version":"`)
			chunk := bytes.Repeat([]byte("a"), 64*1024)
			for written := 0; written <= maxIPCResponseBytes; written += len(chunk) {
				if _, err := conn.Write(chunk); err != nil {
					return
				}
			}
			_, _ = io.WriteString(conn, `"}`+"\n")
		}
	})

	client := NewClient(sockPath, 2*time.Second)
	_, err := client.Ping(context.Background())
	if !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("expected bufio.ErrTooLong for >16MiB response, got %v", err)
	}
}

func findDekaEdgeBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "edge", "target", "release", "deka-edge"),
		filepath.Join("..", "..", "edge", "target", "debug", "deka-edge"),
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			abs, absErr := filepath.Abs(p)
			if absErr != nil {
				return p
			}
			return abs
		}
	}
	return ""
}

func TestGoSnapshotLoadsIntoRealDekaEdge(t *testing.T) {
	binPath := findDekaEdgeBinary(t)
	if binPath == "" {
		t.Skip("deka-edge binary not built in edge/target/{release,debug}/deka-edge")
	}

	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "ipc", "edge.sock")
	initSnapPath := filepath.Join(tmpDir, "init-missing.bin")
	reloadSnapPath := filepath.Join(tmpDir, "policy.bin")

	cmd := exec.Command(
		binPath,
		"--listen-udp", "127.0.0.1:0",
		"--listen-tcp", "127.0.0.1:0",
		"--upstream", "127.0.0.1:5353",
		"--snapshot", initSnapPath,
		"--ipc-socket", sockPath,
	)
	var outBuf strings.Builder
	var outMu sync.Mutex
	cmd.Stdout = &lockedWriter{mu: &outMu, w: &outBuf}
	cmd.Stderr = &lockedWriter{mu: &outMu, w: &outBuf}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start deka-edge: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-waitDone
		}
	})

	client := NewClient(sockPath, 2*time.Second)

	// Poll until deka-edge binds the Unix IPC socket and answers PING.
	var pingResp PingResponse
	var pingErr error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		pingResp, pingErr = client.Ping(ctx)
		cancel()
		if pingErr == nil {
			break
		}
		select {
		case exitErr := <-waitDone:
			outMu.Lock()
			logs := outBuf.String()
			outMu.Unlock()
			t.Fatalf("deka-edge exited prematurely (%v):\n%s", exitErr, logs)
		case <-time.After(25 * time.Millisecond):
		}
	}
	if pingErr != nil {
		outMu.Lock()
		logs := outBuf.String()
		outMu.Unlock()
		t.Fatalf("timed out waiting for deka-edge PING: %v\nlogs:\n%s", pingErr, logs)
	}
	if pingResp.SnapshotVersion != 0 {
		t.Fatalf("expected initial empty snapshot version 0, got %d", pingResp.SnapshotVersion)
	}

	meta := SnapshotMeta{
		RRL: RrlConfig{
			Enabled:       true,
			PerIPQPS:      100,
			PerPrefixQPS:  1000,
			Burst:         50,
			SlipRatio:     2,
			IPv4PrefixLen: 24,
			IPv6PrefixLen: 56,
		},
		ReverseZones: []ReverseZoneSpec{
			{
				Zone: "196.180.103.in-addr.arpa.",
				TTL:  3600,
				SOA: SoaSpec{
					MName:   "ns1.deka.net.id.",
					RName:   "noc.deka.net.id.",
					Serial:  2026120601,
					Refresh: 3600,
					Retry:   600,
					Expire:  604800,
					Minimum: 300,
				},
				NSRecords: []string{"ns1.deka.net.id."},
				Glue: []GlueSpec{
					{
						Name: "ns1.deka.net.id.",
						IPv4: []string{"103.180.196.2"},
					},
				},
				AutoPTRTemplate: strPtr("host-{ip-dash}.deka.net.id."),
				Overrides: map[string]string{
					"103.180.196.1": "gw.deka.net.id.",
				},
			},
		},
		SubnetPolicies: []SubnetPolicySpec{
			{
				CIDR:             "103.180.196.0/24",
				GroupName:        "pppoe-jakarta",
				PolicyProfile:    1,
				AllowRecursion:   true,
				FilteringEnabled: true,
				BlockAction:      BlockAction{Kind: BlockActionRedirect},
				BlockIPv4:        strPtr("103.180.196.169"),
				WhitelistDomains: []string{"aman.co.id"},
			},
			{
				CIDR:             "10.10.0.0/16",
				GroupName:        "corp-cname",
				PolicyProfile:    2,
				AllowRecursion:   true,
				FilteringEnabled: true,
				BlockAction:      BlockAction{Kind: BlockActionCNAME, CNAME: "walled.deka.net.id."},
				BlockIPv4:        strPtr(""),
				BlockIPv6:        strPtr("   "),
			},
		},
		LocalOverrides: []LocalOverrideSpec{
			{
				Name:  "portal.deka.local.",
				TTL:   60,
				A:     []string{"10.0.0.10"},
				CNAME: strPtr(""),
			},
		},
		DefaultBlockIPv4: strPtr("103.180.196.169"),
		BlockTTL:         60,
	}

	rpzDomains := []string{"judi.test", "slot.test"}
	const wantVersion uint64 = 42
	const wantSerial uint32 = 2026120601

	if _, err := WriteSnapshotFile(
		reloadSnapPath,
		wantVersion,
		wantSerial,
		time.Now().Unix(),
		meta,
		rpzDomains,
		true,
	); err != nil {
		t.Fatalf("WriteSnapshotFile failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	reloadResp, err := client.ReloadSnapshot(ctx, reloadSnapPath)
	if err != nil {
		t.Fatalf("ReloadSnapshot failed: %v", err)
	}
	if reloadResp.SnapshotVersion != wantVersion {
		t.Fatalf("ReloadSnapshot SnapshotVersion = %d, want %d", reloadResp.SnapshotVersion, wantVersion)
	}
	if reloadResp.KomdigiSerial != wantSerial {
		t.Fatalf("ReloadSnapshot KomdigiSerial = %d, want %d", reloadResp.KomdigiSerial, wantSerial)
	}
	if reloadResp.RPZDomainCount != len(rpzDomains) {
		t.Fatalf("ReloadSnapshot RPZDomainCount = %d, want %d", reloadResp.RPZDomainCount, len(rpzDomains))
	}

	statsResp, err := client.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if statsResp.SnapshotVersion != wantVersion || statsResp.KomdigiSerial != wantSerial || statsResp.RPZDomainCount != len(rpzDomains) {
		t.Fatalf("Stats mismatch after reload: %+v", statsResp)
	}

	if err := client.FlushCache(ctx); err != nil {
		t.Fatalf("FlushCache failed: %v", err)
	}
	drainResp, err := client.DrainTelemetry(ctx, 100)
	if err != nil {
		t.Fatalf("DrainTelemetry failed: %v", err)
	}
	if len(drainResp.Events) != 0 {
		t.Fatalf("expected 0 telemetry events on idle edge, got %d", len(drainResp.Events))
	}

	// Verify real Rust->Go structured error propagation when reloading a missing file.
	_, err = client.ReloadSnapshot(ctx, filepath.Join(tmpDir, "does-not-exist.bin"))
	var ipcErr *IPCError
	if !errors.As(err, &ipcErr) {
		t.Fatalf("expected *IPCError for missing snapshot reload, got %T (%v)", err, err)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

func TestIPCClientReloadSnapshotExtendedTimeout(t *testing.T) {
	if defaultReloadIPCTimeout != 120*time.Second {
		t.Fatalf("defaultReloadIPCTimeout = %v, want 120s", defaultReloadIPCTimeout)
	}

	sockPath := startMockIPCServer(t, func(conn net.Conn) {
		scanner := bufio.NewScanner(conn)
		if scanner.Scan() {
			time.Sleep(250 * time.Millisecond)
			_, _ = io.WriteString(conn, `{"ok":true,"snapshot_version":11,"komdigi_serial":22,"rpz_domain_count":33,"reload_ms":250}`+"\n")
		}
	})

	// Client has a short default timeout (100ms), shorter than the 250ms server delay.
	client := NewClient(sockPath, 100*time.Millisecond)

	// Regular Ping must still honor client.timeout (100ms) and fail.
	if _, err := client.Ping(context.Background()); err == nil {
		t.Fatal("expected Ping to time out at client.timeout (100ms)")
	}

	// ReloadSnapshot without caller deadline must succeed using defaultReloadIPCTimeout.
	resp, err := client.ReloadSnapshot(context.Background(), "/var/lib/deka-dns/snapshots/active-edge.bin")
	if err != nil {
		t.Fatalf("ReloadSnapshot failed under short client timeout: %v", err)
	}
	if resp.SnapshotVersion != 11 || resp.RPZDomainCount != 33 {
		t.Fatalf("unexpected ReloadResponse: %+v", resp)
	}

	// Caller deadline shorter than 250ms must still cancel ReloadSnapshot promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := client.ReloadSnapshot(ctx, "/var/lib/deka-dns/snapshots/active-edge.bin"); err == nil {
		t.Fatal("expected ReloadSnapshot with 50ms context deadline to fail")
	}
}
