package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

type fakePowerController struct {
	mu          sync.Mutex
	services    []string
	failService string
	rebootErr   error
	rebootCalls atomic.Int32
}

func (f *fakePowerController) RestartService(_ context.Context, service string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.services = append(f.services, service)
	if f.failService != "" && f.failService == service {
		return errors.New("simulated service restart failure: " + service)
	}
	return nil
}

func (f *fakePowerController) RebootHost(_ context.Context) error {
	f.rebootCalls.Add(1)
	return f.rebootErr
}

func (f *fakePowerController) snapshotServices() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.services))
	copy(out, f.services)
	return out
}

func (f *fakePowerController) reset() {
	f.mu.Lock()
	f.services = nil
	f.failService = ""
	f.rebootErr = nil
	f.mu.Unlock()
	f.rebootCalls.Store(0)
}

func TestPowerRestartAndRebootRBACProxyAndValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")

	st1, _ := store.Open(filepath.Join(dir, "n1.db"))
	defer st1.Close()
	_ = st1.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki1"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tls1, _ := pki.NewSNITLSConfig(b1, "", "")
	ln1, _ := tls.Listen("tcp", "127.0.0.1:0", tls1)
	defer ln1.Close()

	csr2, key2, _ := pki.GenerateNodeCSR("n2", "127.0.0.1")
	leaf2, _ := pki.SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "n2")
	b2 := &pki.Bundle{CACertPEM: b1.CACertPEM, CAKeyPEM: b1.CAKeyPEM, NodeCertPEM: leaf2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}
	st2, _ := store.Open(filepath.Join(dir, "n2.db"))
	defer st2.Close()
	_ = st2.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	tls2, _ := pki.NewSNITLSConfig(b2, "", "")
	ln2, _ := tls.Listen("tcp", "127.0.0.1:0", tls2)
	defer ln2.Close()

	addr1, addr2 := ln1.Addr().String(), ln2.Addr().String()
	mgr1 := cluster.NewManager(st1, b1, "n1", "c1", "ns1", addr1, config.RoleRPZPuller, 800*time.Millisecond)
	mgr2 := cluster.NewManager(st2, b2, "n2", "c1", "ns2", addr2, config.RoleRPZMirror, 800*time.Millisecond)

	peers := []store.Peer{
		{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"},
		{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"},
	}
	for _, p := range peers {
		_ = st1.UpsertPeer(ctx, p)
		_ = st2.UpsertPeer(ctx, p)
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

	ctrl1 := &fakePowerController{}
	ctrl2 := &fakePowerController{}
	srv1.powerAsyncDelay = 10 * time.Millisecond
	srv2.powerAsyncDelay = 10 * time.Millisecond
	srv1.SetPowerController(ctrl1)
	srv2.SetPowerController(ctrl2)

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	seedFirstAdmin(t, st1)

	opHash, _ := auth.HashPassword("operator-pass-123")
	_ = st1.UpsertUser(ctx, store.User{
		ID:             "u-op",
		Username:       "op",
		PasswordHash:   opHash,
		Role:           string(auth.RoleOperator),
		UpdatedLamport: 1,
		UpdatedBy:      "n1",
	})
	viewerHash, _ := auth.HashPassword("viewer-pass-123")
	_ = st1.UpsertUser(ctx, store.User{
		ID:             "u-view",
		Username:       "viewer",
		PasswordHash:   viewerHash,
		Role:           string(auth.RoleViewer),
		UpdatedLamport: 1,
		UpdatedBy:      "n1",
	})

	newClient := func(user, pass string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{
			Jar:       jar,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		}
		resp, err := c.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"`+user+`","password":"`+pass+`"}`)))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: err=%v resp=%v", user, err, resp)
		}
		resp.Body.Close()
		return c
	}

	// 1. RBAC: viewer and operator must get 403 on service restart and host reboot.
	for _, tc := range []struct {
		user, pass string
	}{
		{"viewer", "viewer-pass-123"},
		{"op", "operator-pass-123"},
	} {
		c := newClient(tc.user, tc.pass)
		resp, _ := c.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"deka-edge"}`)))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s on service/restart, got %d", tc.user, resp.StatusCode)
		}
		resp.Body.Close()

		resp, _ = c.Post("https://"+addr1+"/api/v1/local/host/reboot", "application/json", bytes.NewReader([]byte(`{"confirm":true}`)))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s on host/reboot, got %d", tc.user, resp.StatusCode)
		}
		resp.Body.Close()
	}

	adminClient := newClient("admin", "strong-password-123")

	// 2. Input validation: invalid service names & missing reboot confirmation return 400.
	for _, badBody := range []string{`{}`, `{"service":""}`, `{"service":"sshd"}`, `{"service":"deka-edge; rm -rf /"}`} {
		resp, _ := adminClient.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(badBody)))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for body %s, got %d", badBody, resp.StatusCode)
		}
		resp.Body.Close()
	}
	for _, badReboot := range []string{`{}`, `{"confirm":false}`} {
		resp, _ := adminClient.Post("https://"+addr1+"/api/v1/local/host/reboot", "application/json", bytes.NewReader([]byte(badReboot)))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for reboot body %s, got %d", badReboot, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 3. Synchronous service restart: deka-edge and unbound return 200 OK + audit log.
	resp, err := adminClient.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"deka-edge"}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for deka-edge restart, got %v err=%v", resp, err)
	}
	var srResp ServiceRestartResponse
	_ = json.NewDecoder(resp.Body).Decode(&srResp)
	resp.Body.Close()
	if srResp.Async || !srResp.OK || len(srResp.Restarted) != 1 || srResp.Restarted[0] != "deka-edge" {
		t.Fatalf("unexpected sync response: %+v", srResp)
	}

	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"unbound"}`)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for unbound restart, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4. Async restart: deka-dns returns 202 Accepted and triggers asynchronously.
	ctrl1.reset()
	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"deka-dns"}`)))
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for deka-dns restart, got %d", resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&srResp)
	resp.Body.Close()
	if !srResp.Async {
		t.Fatalf("expected Async=true for deka-dns restart")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(ctrl1.snapshotServices()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := ctrl1.snapshotServices(); len(got) != 1 || got[0] != "deka-dns" {
		t.Fatalf("expected async deka-dns call, got %v", got)
	}

	// 5. "all" restarts unbound -> deka-edge synchronously, then deka-dns asynchronously.
	ctrl1.reset()
	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"all"}`)))
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for all restart, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(ctrl1.snapshotServices()) < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	gotAll := ctrl1.snapshotServices()
	if len(gotAll) != 3 || gotAll[0] != "unbound" || gotAll[1] != "deka-edge" || gotAll[2] != "deka-dns" {
		t.Fatalf("expected [unbound deka-edge deka-dns], got %v", gotAll)
	}

	// 6. Failure in deka-edge during "all" returns 502 and must NOT invoke deka-dns.
	ctrl1.reset()
	ctrl1.mu.Lock()
	ctrl1.failService = "deka-edge"
	ctrl1.mu.Unlock()
	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/local/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"all"}`)))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when deka-edge fails in all, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	time.Sleep(30 * time.Millisecond)
	gotFail := ctrl1.snapshotServices()
	if len(gotFail) != 2 || gotFail[0] != "unbound" || gotFail[1] != "deka-edge" {
		t.Fatalf("expected deka-dns not to run when deka-edge failed, got %v", gotFail)
	}

	// 7. 2-node mTLS proxy: proxy to n2 executes only on ctrl2 (never ctrl1).
	ctrl1.reset()
	ctrl2.reset()
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/nodes/n2/service/restart", "application/json", bytes.NewReader([]byte(`{"service":"deka-edge"}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on proxied n2 service restart, got %v err=%v", resp, err)
	}
	resp.Body.Close()
	if len(ctrl1.snapshotServices()) != 0 {
		t.Fatalf("expected n1 not to run proxied n2 command, got %v", ctrl1.snapshotServices())
	}
	if got := ctrl2.snapshotServices(); len(got) != 1 || got[0] != "deka-edge" {
		t.Fatalf("expected ctrl2 to receive deka-edge restart, got %v", got)
	}

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/nodes/n2/host/reboot", "application/json", bytes.NewReader([]byte(`{"confirm":true}`)))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on proxied n2 host reboot, got %v err=%v", resp, err)
	}
	resp.Body.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && ctrl2.rebootCalls.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if ctrl1.rebootCalls.Load() != 0 || ctrl2.rebootCalls.Load() != 1 {
		t.Fatalf("expected ctrl2 reboot=1, ctrl1 reboot=0; got ctrl1=%d ctrl2=%d", ctrl1.rebootCalls.Load(), ctrl2.rebootCalls.Load())
	}

	// Verify audit logs recorded on n1 and n2.
	logs1, err := st1.ListAuditLogs(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundServiceAudit := false
	for _, l := range logs1 {
		if l.Action == "node.service_restart" {
			foundServiceAudit = true
			break
		}
	}
	if !foundServiceAudit {
		t.Fatalf("expected node.service_restart audit log on n1")
	}

	logs2, err := st2.ListAuditLogs(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundRebootAudit := false
	for _, l := range logs2 {
		if l.Action == "node.host_reboot" {
			foundRebootAudit = true
			break
		}
	}
	if !foundRebootAudit {
		t.Fatalf("expected node.host_reboot audit log on n2")
	}
}
