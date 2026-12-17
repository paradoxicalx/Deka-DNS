package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/updater"
)

type testFakeRestarter struct {
	onEdge func()
	onCtrl func()
}

func (f *testFakeRestarter) RestartEdge(_ context.Context) error {
	if f.onEdge != nil {
		f.onEdge()
	}
	return nil
}

func (f *testFakeRestarter) RestartControlPlane(_ context.Context) error {
	if f.onCtrl != nil {
		f.onCtrl()
	}
	return nil
}

func makeSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestUpdateRBACAndClusterRollingUpdate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")

	newDNS := []byte("new-dns-v0.3.0")
	newEdge := []byte("new-edge-v0.3.0")
	sums := makeSHA(newDNS) + "  deka-dns-linux-amd64\n" + makeSHA(newEdge) + "  deka-edge-linux-amd64\n"

	var relHits atomic.Int32
	var ghSrv *httptest.Server
	ghSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/paradoxicalx/Deka-DNS/releases/latest", "/repos/paradoxicalx/Deka-DNS/releases/tags/v0.3.0":
			relHits.Add(1)
			rel := updater.ReleaseInfo{
				TagName:     "v0.3.0",
				Name:        "v0.3.0",
				Body:        "Rolling update release",
				PublishedAt: "2026-12-16T15:00:00Z",
				Assets: []updater.ReleaseAsset{
					{Name: "SHA256SUMS.txt", APIURL: ghSrv.URL + "/assets/SHA256SUMS.txt"},
					{Name: "deka-dns-linux-amd64", APIURL: ghSrv.URL + "/assets/deka-dns-linux-amd64"},
					{Name: "deka-edge-linux-amd64", APIURL: ghSrv.URL + "/assets/deka-edge-linux-amd64"},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/assets/SHA256SUMS.txt":
			_, _ = w.Write([]byte(sums))
		case "/assets/deka-dns-linux-amd64":
			_, _ = w.Write(newDNS)
		case "/assets/deka-edge-linux-amd64":
			_, _ = w.Write(newEdge)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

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
		{NodeID: "n3", Name: "ns3-offline", AdvertiseAddr: "127.0.0.1:1", Role: "resolver", Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "n1"},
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
	srv1.updatePollInterval = 20 * time.Millisecond
	srv1.updateNodeTimeout = 5 * time.Second
	srv1.SetAppVersion("0.2.0")
	srv1.SetDataDir(filepath.Join(dir, "d1"))
	srv2.SetAppVersion("0.2.0")
	srv2.SetDataDir(filepath.Join(dir, "d2"))

	install1 := filepath.Join(dir, "bin1")
	install2 := filepath.Join(dir, "bin2")
	_ = os.MkdirAll(install1, 0o755)
	_ = os.MkdirAll(install2, 0o755)
	_ = os.WriteFile(filepath.Join(install1, "deka-dns"), []byte("old-1"), 0o755)
	_ = os.WriteFile(filepath.Join(install1, "deka-edge"), []byte("old-e1"), 0o755)
	_ = os.WriteFile(filepath.Join(install2, "deka-dns"), []byte("old-2"), 0o755)
	_ = os.WriteFile(filepath.Join(install2, "deka-edge"), []byte("old-e2"), 0o755)

	var orderMu atomic.Int32
	var n2Seq, n1Seq atomic.Int32

	// Simulate n2 restarting cleanly onto v0.3.0 when its control-plane restart callback fires.
	upd2 := updater.NewService(updater.Config{
		CurrentVersion: "0.2.0",
		Repo:           "paradoxicalx/Deka-DNS",
		DataDir:        filepath.Join(dir, "d2"),
		InstallDir:     install2,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		RestartDelay:   10 * time.Millisecond,
		GitHub:         updater.NewGitHubClient(ghSrv.URL, "paradoxicalx/Deka-DNS", "", ghSrv.Client()),
		Restarter: &testFakeRestarter{
			onCtrl: func() {
				n2Seq.Store(orderMu.Add(1))
				// Swap srv2's updater to a freshly booted 0.3.0 instance to simulate systemd restart.
				srv2.SetAppVersion("0.3.0")
				srv2.SetUpdater(updater.NewService(updater.Config{
					CurrentVersion: "0.3.0",
					Repo:           "paradoxicalx/Deka-DNS",
					DataDir:        filepath.Join(dir, "d2"),
					InstallDir:     install2,
					Enabled:        true,
					Arch:           "amd64",
					OS:             "linux",
					GitHub:         updater.NewGitHubClient(ghSrv.URL, "paradoxicalx/Deka-DNS", "", ghSrv.Client()),
				}))
			},
		},
	})

	upd1 := updater.NewService(updater.Config{
		CurrentVersion: "0.2.0",
		Repo:           "paradoxicalx/Deka-DNS",
		DataDir:        filepath.Join(dir, "d1"),
		InstallDir:     install1,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		RestartDelay:   10 * time.Millisecond,
		GitHub:         updater.NewGitHubClient(ghSrv.URL, "paradoxicalx/Deka-DNS", "", ghSrv.Client()),
		Restarter: &testFakeRestarter{
			onCtrl: func() {
				n1Seq.Store(orderMu.Add(1))
			},
		},
	})

	srv1.SetUpdater(upd1)
	srv2.SetUpdater(upd2)

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	seedFirstAdmin(t, st1)

	// Add an operator user to verify RBAC refuses non-admin apply.
	opHash, _ := auth.HashPassword("operator-pass-123")
	_ = st1.UpsertUser(ctx, store.User{
		ID:             "u-op",
		Username:       "op",
		PasswordHash:   opHash,
		Role:           string(auth.RoleOperator),
		UpdatedLamport: 1,
		UpdatedBy:      "n1",
	})

	opJar, _ := cookiejar.New(nil)
	opClient := &http.Client{
		Jar: opJar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := opClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"op","password":"operator-pass-123"}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("operator login failed: %v", err)
	}
	resp.Body.Close()

	// Operator can GET update status, but gets 403 on POST apply.
	resp, _ = opClient.Get("https://" + addr1 + "/api/v1/cluster/updates/status")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET cluster updates status for operator, got %d", resp.StatusCode)
	}
	var statusResp ClusterUpdateStatusResponse
	_ = json.NewDecoder(resp.Body).Decode(&statusResp)
	resp.Body.Close()

	if relHits.Load() != 1 {
		t.Fatalf("expected coordinator to query GitHub only once during fan-out, got %d", relHits.Load())
	}
	if statusResp.OutdatedNodes != 2 || statusResp.OnlineNodes != 2 || statusResp.TotalNodes != 3 {
		t.Fatalf("unexpected cluster status counts: %+v", statusResp)
	}

	resp, _ = opClient.Post("https://"+addr1+"/api/v1/cluster/updates/apply", "application/json", bytes.NewReader([]byte(`{}`)))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator on POST cluster apply, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, _ = opClient.Post("https://"+addr1+"/api/v1/local/update/apply", "application/json", bytes.NewReader([]byte(`{}`)))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator on POST local apply, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Admin triggers rolling update.
	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{
		Jar: adminJar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"admin","password":"strong-password-123"}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: %v", err)
	}
	resp.Body.Close()

	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/updates/apply", "application/json", bytes.NewReader([]byte(`{"target_version":"v0.3.0","component":"all"}`)))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on cluster updates apply, got status=%v err=%v", resp, err)
	}
	var startJob ClusterUpdateJob
	_ = json.NewDecoder(resp.Body).Decode(&startJob)
	resp.Body.Close()

	if len(startJob.Nodes) != 3 {
		t.Fatalf("expected 3 node steps, got %+v", startJob.Nodes)
	}
	// Remote peers must be scheduled before self.
	if startJob.Nodes[0].IsSelf || !startJob.Nodes[2].IsSelf {
		t.Fatalf("expected remote peers before self in rolling order, got %+v", startJob.Nodes)
	}

	// Second concurrent cluster update trigger must return 409 Conflict while running.
	resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/updates/apply", "application/json", bytes.NewReader([]byte(`{"target_version":"v0.3.0"}`)))
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for concurrent cluster update, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if n1Seq.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n2Seq.Load() == 0 || n1Seq.Load() == 0 || n2Seq.Load() >= n1Seq.Load() {
		t.Fatalf("expected peer n2 to restart before self n1 (n2=%d, n1=%d)", n2Seq.Load(), n1Seq.Load())
	}

	// Simulate self restart completing onto v0.3.0 and check status reconciliation.
	srv1.SetAppVersion("0.3.0")
	srv1.SetUpdater(updater.NewService(updater.Config{
		CurrentVersion: "0.3.0",
		Repo:           "paradoxicalx/Deka-DNS",
		DataDir:        filepath.Join(dir, "d1"),
		InstallDir:     install1,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		GitHub:         updater.NewGitHubClient(ghSrv.URL, "paradoxicalx/Deka-DNS", "", ghSrv.Client()),
	}))
	srv1.SetDataDir(filepath.Join(dir, "d1"))
	resp, _ = adminClient.Get("https://" + addr1 + "/api/v1/cluster/updates/status")
	var finalStatus ClusterUpdateStatusResponse
	_ = json.NewDecoder(resp.Body).Decode(&finalStatus)
	resp.Body.Close()

	if finalStatus.ClusterJob == nil || finalStatus.ClusterJob.State != "completed" {
		t.Fatalf("expected reconciled cluster job completed, got %+v", finalStatus.ClusterJob)
	}
}

func TestLoadClusterUpdateJobRecoversInterruptedState(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	staleJob := ClusterUpdateJob{
		ID:            "cupd_stale1",
		TargetVersion: "v0.5.0",
		Component:     "all",
		State:         "running",
		StartedBy:     "admin",
		StartedAt:     1700000000,
		Nodes: []ClusterUpdateNodeStep{
			{
				NodeID:      "node-1",
				Name:        "ns1",
				IsSelf:      true,
				FromVersion: "v0.4.0",
				ToVersion:   "v0.5.0",
				State:       "updating",
				Message:     "Triggering update...",
				StartedAt:   1700000000,
			},
		},
	}
	raw, _ := json.Marshal(staleJob)
	if err := os.WriteFile(filepath.Join(dir, clusterUpdateStateFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := &Server{}
	srv.SetAppVersion("v0.4.0")
	srv.SetDataDir(dir)

	snap := srv.reconcileAndSnapshotClusterJob("v0.4.0")
	if snap == nil || snap.State == "running" {
		t.Fatalf("expected stale cluster job not to stay running after restart, got %+v", snap)
	}
	if snap.State != "failed" {
		t.Fatalf("expected stale cluster job state=failed, got %q (%+v)", snap.State, snap)
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].State != "failed" {
		t.Fatalf("expected interrupted node step state=failed, got %+v", snap.Nodes)
	}
}
