package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/gorilla/websocket"
)

func TestTwoNodeProxyWebSocketPartialFanoutAndLastAdminGuard(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")

	// Start node 1 (seed) + node 2 (peer) on ephemeral TLS listeners.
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

	// Register peers (plus a 3rd dead peer n3 for partial-failure fanout).
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n3", Name: "ns3", AdvertiseAddr: "127.0.0.1:1", Role: "resolver", Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n3", Name: "ns3", AdvertiseAddr: "127.0.0.1:1", Role: "resolver", Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "n1"})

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
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 1. First-run setup creates admin, second call returns 409.
	setupBody := []byte(`{"username":"admin","password":"strong-password-123"}`)
	// These fixtures register their peers up front, and first-run setup is refused on a node that
	// already has peers. Seed the admin the way a seed node has it before anyone joins.
	seedFirstAdmin(t, st1)
	var resp *http.Response

	resp, _ = client.Post("https://"+addr1+"/api/v1/auth/setup", "application/json", bytes.NewReader(setupBody))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on second setup, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Login and verify last-admin deletion is blocked with 409.
	resp, err = client.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %v", err)
	}
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
		}
	}
	resp.Body.Close()
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly+Secure+SameSite=Lax session cookie, got %+v", sessionCookie)
	}

	var users []store.User
	resp, _ = client.Get("https://" + addr1 + "/api/v1/cluster/users")
	_ = json.NewDecoder(resp.Body).Decode(&users)
	resp.Body.Close()
	if len(users) != 1 || users[0].PasswordHash != "" {
		t.Fatalf("expected 1 user with redacted password hash, got %+v", users)
	}
	delReq, _ := http.NewRequest(http.MethodDelete, "https://"+addr1+"/api/v1/cluster/users/"+users[0].ID, nil)
	resp, _ = client.Do(delReq)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when deleting last active admin, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. Transparent HTTP proxy n1 -> n2.
	resp, err = client.Get("https://" + addr1 + "/api/v1/nodes/n2/info")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied HTTP failed: status=%v err=%v", resp, err)
	}
	var info LocalInfo
	_ = json.NewDecoder(resp.Body).Decode(&info)
	resp.Body.Close()
	if info.NodeID != "n2" {
		t.Fatalf("expected proxied node n2, got %q", info.NodeID)
	}

	// 4. Transparent WebSocket proxy n1 -> n2 over mTLS.
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Jar:             jar,
	}
	wsConn, _, err := dialer.Dial("wss://"+addr1+"/api/v1/nodes/n2/ws/ping", nil)
	if err != nil {
		t.Fatalf("proxied WebSocket dial failed: %v", err)
	}
	defer wsConn.Close()
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("hello-n2")); err != nil {
		t.Fatal(err)
	}
	_, msg, err := wsConn.ReadMessage()
	if err != nil || !strings.Contains(string(msg), "n2:hello-n2") {
		t.Fatalf("unexpected proxied WS reply: %q err=%v", string(msg), err)
	}

	// 5. Partial-failure cluster overview fanout (n1+n2 online, n3 unreachable).
	resp, err = client.Get("https://" + addr1 + "/api/v1/cluster/overview")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("cluster overview failed: %v", err)
	}
	var ov ClusterOverview
	_ = json.NewDecoder(resp.Body).Decode(&ov)
	resp.Body.Close()
	if ov.TotalNodes != 3 || ov.OnlineNodes != 2 || len(ov.Unreachable) != 1 || ov.Unreachable[0].NodeID != "n3" {
		t.Fatalf("unexpected overview: %+v", ov)
	}
}

func TestRBACProxyAntiSpoofAndLastAdminDemote(t *testing.T) {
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

	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, err := NewServer(st1, b1, tm, mgr1, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(st2, b2, tm, mgr2, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	// Register an admin-protected local route on both localMuxes to verify RBAC across self-proxy and mTLS proxy.
	adminHandler := auth.RequireRole(auth.RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "admin"})
	}))
	srv1.localMux.Handle("GET /api/v1/local/admin-check", adminHandler)
	srv2.localMux.Handle("GET /api/v1/local/admin-check", adminHandler)

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: adminJar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	// Setup & login admin.
	// First-run setup is refused on a node that already has peers, so seed the admin as a seed node
	// would have it before anyone joined.
	createdAdmin := seedFirstAdmin(t, st1)
	var resp *http.Response

	resp, _ = adminClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"admin","password":"strong-password-123"}`)))
	resp.Body.Close()

	// Last-admin demote and disable must both fail with 409 Conflict.
	for _, body := range []string{`{"role":"viewer"}`, `{"disabled":true}`} {
		req, _ := http.NewRequest(http.MethodPatch, "https://"+addr1+"/api/v1/cluster/users/"+createdAdmin.ID, strings.NewReader(body))
		resp, err = adminClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 on last-admin patch %s, got status=%v err=%v", body, resp, err)
		}
		resp.Body.Close()
	}

	// Create viewer and operator users.
	for _, u := range []string{
		`{"username":"viewer1","password":"viewer-password-123","role":"viewer"}`,
		`{"username":"op1","password":"operator-password-123","role":"operator"}`,
	} {
		resp, err = adminClient.Post("https://"+addr1+"/api/v1/cluster/users", "application/json", strings.NewReader(u))
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("create user %s failed: status=%v err=%v", u, resp, err)
		}
		resp.Body.Close()
	}

	viewerJar, _ := cookiejar.New(nil)
	viewerClient := &http.Client{Jar: viewerJar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, _ = viewerClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"viewer1","password":"viewer-password-123"}`)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer login failed: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Spoofed X-Deka-Actor-Role: admin from browser without auth must be rejected (401).
	anonClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	spoofReq, _ := http.NewRequest(http.MethodGet, "https://"+addr1+"/api/v1/nodes/n2/admin-check", nil)
	spoofReq.Header.Set("X-Deka-Actor-Id", "fake")
	spoofReq.Header.Set("X-Deka-Actor-User", "admin")
	spoofReq.Header.Set("X-Deka-Actor-Role", "admin")
	resp, err = anonClient.Do(spoofReq)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthed spoofed actor headers, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Viewer with spoofed X-Deka-Actor-Role: admin must be stripped and blocked (403) across both self and peer mTLS proxy.
	for _, target := range []string{
		"https://" + addr1 + "/api/v1/nodes/n1/admin-check",
		"https://" + addr1 + "/api/v1/nodes/n2/admin-check",
		"https://" + addr1 + "/api/v1/cluster/users",
	} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("X-Deka-Actor-Role", "admin")
		resp, err = viewerClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer on %s, got status=%v err=%v", target, resp, err)
		}
		resp.Body.Close()
	}

	// Viewer can read /nodes/n1/info (self-proxy without network loopback) and /nodes/n2/info.
	for _, target := range []string{
		"https://" + addr1 + "/api/v1/nodes/n1/info",
		"https://" + addr1 + "/api/v1/nodes/n2/info",
	} {
		resp, err = viewerClient.Get(target)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for viewer on %s, got status=%v err=%v", target, resp, err)
		}
		resp.Body.Close()
	}

	// Admin succeeds on proxied admin route.
	resp, err = adminClient.Get("https://" + addr1 + "/api/v1/nodes/n2/admin-check")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for admin on proxied admin route, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Operator can PUT policy while viewer gets 403.
	opJar, _ := cookiejar.New(nil)
	opClient := &http.Client{Jar: opJar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, _ = opClient.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"op1","password":"operator-password-123"}`)))
	resp.Body.Close()

	putViewer, _ := http.NewRequest(http.MethodPut, "https://"+addr1+"/api/v1/cluster/policies/cluster_rpz", strings.NewReader(`{"domains":["bad.test"]}`))
	resp, _ = viewerClient.Do(putViewer)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer PUT policy, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	putOp, _ := http.NewRequest(http.MethodPut, "https://"+addr1+"/api/v1/cluster/policies/cluster_rpz", strings.NewReader(`{"domains":["bad.test"]}`))
	resp, err = opClient.Do(putOp)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for operator PUT policy, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()
}

func TestBootstrapIsolationPolicyVersionAndSPA(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	jwtSecret := []byte("0123456789abcdef0123456789abcdef")

	st, _ := store.Open(filepath.Join(dir, "n1.db"))
	defer st.Close()
	_ = st.SetMeta(ctx, "jwt_secret", string(jwtSecret))
	_ = st.SetMeta(ctx, "applied_policy_version", "0")

	bundle, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, _ := pki.NewSNITLSConfig(bundle, "", "")
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	defer ln.Close()

	addr := ln.Addr().String()
	mgr := cluster.NewManager(st, bundle, "n1", "c1", "ns1", addr, config.RoleRPZPuller, 800*time.Millisecond)
	_ = st.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv, err := NewServer(st, bundle, tm, mgr, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(ln)
	defer hs.Close()

	// 1. bootstrap.deka.internal SNI must reject everything except POST /api/v1/cluster/join.
	bsClient := &http.Client{Transport: pki.NewBootstrapTransport(bundle.CASHA256, 2*time.Second)}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/auth/status"},
		{http.MethodPost, "/api/v1/auth/setup"},
		{http.MethodPost, "/api/v1/internal/gossip"},
		{http.MethodGet, "/"},
		{http.MethodGet, "/api/v1/cluster/join"},
	} {
		req, _ := http.NewRequest(tc.method, "https://"+addr+tc.path, nil)
		resp, err := bsClient.Do(req)
		if err != nil {
			t.Fatalf("bootstrap request %s %s failed: %v", tc.method, tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on bootstrap SNI %s %s, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Non-bootstrap SNI must reject POST /api/v1/cluster/join with 403.
	uiClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := uiClient.Post("https://"+addr+"/api/v1/cluster/join", "application/json", strings.NewReader(`{}`))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on non-bootstrap SNI join, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Non-mTLS request to /api/v1/internal/gossip must be rejected with 401/403.
	resp, err = uiClient.Post("https://"+addr+"/api/v1/internal/gossip", "application/json", strings.NewReader(`{}`))
	if err != nil || (resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401/403 on non-mTLS gossip, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. web.DistFS() serves GET / and unknown SPA routes with HTML, while unknown /api/ returns 404 JSON.
	resp, err = uiClient.Get("https://" + addr + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: status=%v err=%v", resp, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(bodyBytes), "Deka-DNS") {
		t.Fatalf("expected embedded index.html on GET /, got %q", string(bodyBytes))
	}

	resp, err = uiClient.Get("https://" + addr + "/cluster/nodes")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("SPA fallback GET /cluster/nodes failed: status=%v err=%v", resp, err)
	}
	spaBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(spaBytes), "Deka-DNS") {
		t.Fatalf("expected embedded index.html on SPA route, got %q", string(spaBytes))
	}

	// 3. Setup, login, verify PUT /api/v1/cluster/policies/{key} bumps target_policy_version but leaves applied_policy_version untouched.
	jar, _ := cookiejar.New(nil)
	authedClient := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	resp, _ = authedClient.Get("https://" + addr + "/api/v1/auth/status")
	var statusResp struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&statusResp)
	resp.Body.Close()
	if !statusResp.NeedsSetup {
		t.Fatalf("expected needs_setup=true before setup")
	}

	resp, _ = authedClient.Post("https://"+addr+"/api/v1/auth/setup", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	resp.Body.Close()
	resp, _ = authedClient.Post("https://"+addr+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	resp.Body.Close()

	// Unknown /api/ route returns 404 JSON.
	resp, _ = authedClient.Get("https://" + addr + "/api/v1/does-not-exist")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown API route, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Invalid JSON on PUT policy returns 400.
	badPut, _ := http.NewRequest(http.MethodPut, "https://"+addr+"/api/v1/cluster/policies/cluster_rpz", strings.NewReader(`{invalid`))
	resp, _ = authedClient.Do(badPut)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid JSON policy, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Valid PUT policy increments target_policy_version and leaves applied_policy_version untouched (pending_sync).
	goodPut, _ := http.NewRequest(http.MethodPut, "https://"+addr+"/api/v1/cluster/policies/cluster_rpz", strings.NewReader(`{"domains":["phish.test"]}`))
	resp, err = authedClient.Do(goodPut)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT policy failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, _ = authedClient.Get("https://" + addr + "/api/v1/local/info")
	var local LocalInfo
	_ = json.NewDecoder(resp.Body).Decode(&local)
	resp.Body.Close()
	if local.TargetPolicyVersion != 1 || local.AppliedPolicyVersion != 0 || local.PolicySyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("expected target=1 applied=0 pending_sync, got %+v", local)
	}
}

func TestTokensJoinGossipPeersAuditAndUnreachableProxy(t *testing.T) {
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

	addr1 := ln1.Addr().String()
	mgr1 := cluster.NewManager(st1, b1, "n1", "c1", "ns1", addr1, config.RoleRPZPuller, 500*time.Millisecond)
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "dead1", Name: "dead", AdvertiseAddr: "127.0.0.1:1", Role: "resolver", Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "n1"})

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, err := NewServer(st1, b1, tm, mgr1, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	hs1 := &http.Server{Handler: srv1.Handler()}
	go hs1.Serve(ln1)
	defer hs1.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	seedFirstAdmin(t, st1) // setup is refused on a node that already has peers
	var resp *http.Response
	resp, _ = client.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	resp.Body.Close()

	// Auth me & local health.
	resp, err = client.Get("https://" + addr1 + "/api/v1/auth/me")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/me failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = client.Get("https://" + addr1 + "/api/v1/local/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/health failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Create join token with empty body (uses defaults 3600s, max_uses=1), list, and join a real node via bootstrap SNI.
	resp, err = client.Post("https://"+addr1+"/api/v1/cluster/join-tokens", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create join-token failed: status=%v err=%v", resp, err)
	}
	var tokResp struct {
		Token string          `json:"token"`
		Meta  store.JoinToken `json:"meta"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokResp)
	resp.Body.Close()
	if tokResp.Token == "" || tokResp.Meta.MaxUses != 1 {
		t.Fatalf("unexpected join token response: %+v", tokResp)
	}

	// Also create a second token and revoke it.
	resp, _ = client.Post("https://"+addr1+"/api/v1/cluster/join-tokens", "application/json", strings.NewReader(`{"ttl_seconds":60,"max_uses":2}`))
	var tok2 struct {
		Meta store.JoinToken `json:"meta"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok2)
	resp.Body.Close()

	delTokReq, _ := http.NewRequest(http.MethodDelete, "https://"+addr1+"/api/v1/cluster/join-tokens/"+tok2.Meta.ID, nil)
	resp, _ = client.Do(delTokReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke join-token failed: %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, _ = client.Get("https://" + addr1 + "/api/v1/cluster/join-tokens")
	var tokens []store.JoinToken
	_ = json.NewDecoder(resp.Body).Decode(&tokens)
	resp.Body.Close()
	if len(tokens) != 2 {
		t.Fatalf("expected 2 join tokens, got %d", len(tokens))
	}

	// Real JoinCluster over bootstrap.deka.internal SNI.
	n2Dir := filepath.Join(dir, "n2data")
	n2ID, err := cluster.JoinCluster(ctx, tokResp.Token, n2Dir, "ns2", "127.0.0.1:19999", config.RoleRPZMirror)
	if err != nil {
		t.Fatalf("JoinCluster failed: %v", err)
	}

	// Real mTLS gossip from joined node n2 -> n1.
	b2, err := pki.LoadBundle(filepath.Join(n2Dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	peerTr, err := pki.NewPeerTransport(b2, "n1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer peerTr.CloseIdleConnections()
	peerClient := &http.Client{Transport: peerTr}

	// SenderNodeID empty or mismatch must both be rejected with 403.
	emptyGossip, _ := json.Marshal(cluster.GossipPayload{SenderNodeID: "", SenderLamport: 5})
	resp, err = peerClient.Post("https://"+addr1+"/api/v1/internal/gossip", "application/json", bytes.NewReader(emptyGossip))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on empty gossip sender_node_id, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	badGossip, _ := json.Marshal(cluster.GossipPayload{SenderNodeID: "spoofed-node", SenderLamport: 5})
	resp, err = peerClient.Post("https://"+addr1+"/api/v1/internal/gossip", "application/json", bytes.NewReader(badGossip))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on gossip sender mismatch, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	goodGossip, _ := json.Marshal(cluster.GossipPayload{SenderNodeID: n2ID, SenderLamport: 5})
	resp, err = peerClient.Post("https://"+addr1+"/api/v1/internal/gossip", "application/json", bytes.NewReader(goodGossip))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid mTLS gossip, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Proxy to unreachable peer dead1 returns 502 PEER_UNREACHABLE.
	resp, err = client.Get("https://" + addr1 + "/api/v1/nodes/dead1/info")
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on unreachable peer proxy, got status=%v err=%v", resp, err)
	}
	var errPayload map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&errPayload)
	resp.Body.Close()
	if errPayload["code"] != "PEER_UNREACHABLE" || errPayload["node_id"] != "dead1" {
		t.Fatalf("unexpected 502 body: %+v", errPayload)
	}

	// Peers list, delete self rejected (409), delete dead1 succeeds (200) -> subsequent proxy returns 404.
	resp, _ = client.Get("https://" + addr1 + "/api/v1/cluster/peers")
	var peers []store.Peer
	_ = json.NewDecoder(resp.Body).Decode(&peers)
	resp.Body.Close()
	if len(peers) != 3 {
		t.Fatalf("expected 3 active peers, got %d", len(peers))
	}

	delSelf, _ := http.NewRequest(http.MethodDelete, "https://"+addr1+"/api/v1/cluster/peers/n1", nil)
	resp, _ = client.Do(delSelf)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 deleting self peer, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	delDead, _ := http.NewRequest(http.MethodDelete, "https://"+addr1+"/api/v1/cluster/peers/dead1", nil)
	resp, _ = client.Do(delDead)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting dead1 peer, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, _ = client.Get("https://" + addr1 + "/api/v1/nodes/dead1/info")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 proxying deleted peer, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Audit logs & policies list.
	resp, _ = client.Get("https://" + addr1 + "/api/v1/cluster/audit-logs?limit=20")
	var logs []store.AuditLog
	_ = json.NewDecoder(resp.Body).Decode(&logs)
	resp.Body.Close()
	if len(logs) == 0 {
		t.Fatalf("expected non-empty audit logs")
	}

	resp, _ = client.Get("https://" + addr1 + "/api/v1/cluster/policies")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cluster/policies failed: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Logout clears session cookie and subsequent authed call returns 401.
	resp, _ = client.Post("https://"+addr1+"/api/v1/auth/logout", "application/json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/logout failed: %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, _ = client.Get("https://" + addr1 + "/api/v1/auth/me")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestCrossOriginWSRejectionAcrossProxyAndConcurrentPolicyPut(t *testing.T) {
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

	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})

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
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	// These fixtures register their peers up front, and first-run setup is refused on a node that
	// already has peers. Seed the admin the way a seed node has it before anyone joins.
	seedFirstAdmin(t, st1)
	var resp *http.Response
	resp, err = client.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 1. Cross-origin WebSocket upgrades must be rejected (403) on local, self-proxy, and remote-proxy routes.
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		Jar:             jar,
	}
	evilHdr := http.Header{"Origin": []string{"https://evil.example"}}
	for _, wsPath := range []string{
		"/api/v1/local/ws/ping",
		"/api/v1/nodes/n1/ws/ping",
		"/api/v1/nodes/n2/ws/ping",
	} {
		conn, wsResp, dialErr := dialer.Dial("wss://"+addr1+wsPath, evilHdr)
		if conn != nil {
			conn.Close()
		}
		if dialErr == nil {
			t.Fatalf("expected cross-origin WS dial to %s to fail", wsPath)
		}
		if wsResp == nil || wsResp.StatusCode != http.StatusForbidden {
			status := 0
			if wsResp != nil {
				status = wsResp.StatusCode
			}
			t.Fatalf("expected 403 on cross-origin WS dial to %s, got %d (err=%v)", wsPath, status, dialErr)
		}
	}

	// Same-origin WebSocket upgrade through the remote proxy succeeds.
	goodHdr := http.Header{"Origin": []string{"https://" + addr1}}
	conn, _, err := dialer.Dial("wss://"+addr1+"/api/v1/nodes/n2/ws/ping", goodHdr)
	if err != nil {
		t.Fatalf("expected same-origin WS dial through remote proxy to succeed: %v", err)
	}
	conn.Close()

	// 2. Concurrent PUT /api/v1/cluster/policies/{key} calls produce strictly distinct monotonic versions.
	const workers = 12
	var wg sync.WaitGroup
	versions := make([]int64, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("policy_%d", idx%3)
			req, _ := http.NewRequest(http.MethodPut, "https://"+addr1+"/api/v1/cluster/policies/"+key, strings.NewReader(fmt.Sprintf(`{"seq":%d}`, idx)))
			r, err := client.Do(req)
			if err != nil {
				errs[idx] = err
				return
			}
			defer r.Body.Close()
			if r.StatusCode != http.StatusOK {
				errs[idx] = fmt.Errorf("unexpected status %d", r.StatusCode)
				return
			}
			var pol store.ClusterPolicy
			if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
				errs[idx] = err
				return
			}
			versions[idx] = pol.Version
		}(i)
	}
	wg.Wait()

	seen := make(map[int64]bool, workers)
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent policy put %d failed: %v", i, errs[i])
		}
		if versions[i] < 1 || versions[i] > workers {
			t.Fatalf("unexpected policy version %d (expected 1..%d)", versions[i], workers)
		}
		if seen[versions[i]] {
			t.Fatalf("duplicate policy version %d observed under concurrent PUTs: %v", versions[i], versions)
		}
		seen[versions[i]] = true
	}
}

func TestMTLSActorValidationJoinTokenUserTombstoneAndTransportEviction(t *testing.T) {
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

	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})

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
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	// These fixtures register their peers up front, and first-run setup is refused on a node that
	// already has peers. Seed the admin the way a seed node has it before anyone joins.
	seedFirstAdmin(t, st1)
	var resp *http.Response
	resp, err = client.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"strong-password-123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 1. mTLS requests carrying invalid HMAC or >30s-skewed X-Deka-Actor-* headers must be rejected with 401.
	peerTr, err := pki.NewPeerTransport(b2, "n1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer peerTr.CloseIdleConnections()
	peerClient := &http.Client{Transport: peerTr}
	claims := auth.Claims{UserID: "u1", Username: "admin", Role: auth.RoleAdmin}

	// Valid control request.
	validReq, _ := http.NewRequest(http.MethodGet, "https://"+addr1+"/api/v1/local/info", nil)
	auth.SignActorHeaders(validReq.Header, jwtSecret, claims, time.Now())
	resp, err = peerClient.Do(validReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid mTLS actor headers, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Invalid HMAC signature.
	badHMACReq, _ := http.NewRequest(http.MethodGet, "https://"+addr1+"/api/v1/local/info", nil)
	auth.SignActorHeaders(badHMACReq.Header, jwtSecret, claims, time.Now())
	badHMACReq.Header.Set("X-Deka-Actor-Sig", "tampered-invalid-sig")
	resp, err = peerClient.Do(badHMACReq)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid actor HMAC, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// >30s skewed timestamp.
	skewReq, _ := http.NewRequest(http.MethodGet, "https://"+addr1+"/api/v1/local/info", nil)
	auth.SignActorHeaders(skewReq.Header, jwtSecret, claims, time.Now().Add(-35*time.Second))
	resp, err = peerClient.Do(skewReq)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for >30s skewed actor timestamp, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. handleCreateJoinToken rejects negative ttl_seconds/max_uses and trailing JSON with 400.
	for _, body := range []string{
		`{"ttl_seconds":-10,"max_uses":1}`,
		`{"ttl_seconds":60,"max_uses":-1}`,
		`{"ttl_seconds":60}{"extra":1}`,
		`{}garbage`,
	} {
		resp, err = client.Post("https://"+addr1+"/api/v1/cluster/join-tokens", "application/json", strings.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on create join-token %s, got status=%v err=%v", body, resp, err)
		}
		resp.Body.Close()
	}

	// 3. handlePatchUser trims whitespace around role, and handleCreateUser bumps tombstone lamport on recreation.
	resp, err = client.Post("https://"+addr1+"/api/v1/cluster/users", "application/json", strings.NewReader(`{"username":"recreated","password":"pw-12345678907890","role":"viewer"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: status=%v err=%v", resp, err)
	}
	var uOrig store.User
	_ = json.NewDecoder(resp.Body).Decode(&uOrig)
	resp.Body.Close()

	patchReq, _ := http.NewRequest(http.MethodPatch, "https://"+addr1+"/api/v1/cluster/users/"+uOrig.ID, strings.NewReader(`{"role":" operator "}`))
	resp, err = client.Do(patchReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on trimmed role patch, got status=%v err=%v", resp, err)
	}
	var uPatched store.User
	_ = json.NewDecoder(resp.Body).Decode(&uPatched)
	resp.Body.Close()
	if uPatched.Role != "operator" {
		t.Fatalf("expected trimmed role 'operator', got %q", uPatched.Role)
	}

	delUserReq, _ := http.NewRequest(http.MethodDelete, "https://"+addr1+"/api/v1/cluster/users/"+uOrig.ID, nil)
	resp, err = client.Do(delUserReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("delete user failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	deletedUser, err := st1.GetUserByID(ctx, uOrig.ID)
	if err != nil || !deletedUser.Deleted {
		t.Fatalf("expected deleted user tombstone, got %+v err=%v", deletedUser, err)
	}

	resp, err = client.Post("https://"+addr1+"/api/v1/cluster/users", "application/json", strings.NewReader(`{"username":"recreated","password":"pw-new-123456","role":"admin"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("recreate deleted username failed: status=%v err=%v", resp, err)
	}
	var uNew store.User
	_ = json.NewDecoder(resp.Body).Decode(&uNew)
	resp.Body.Close()

	tombstone, err := st1.GetUserByID(ctx, uOrig.ID)
	if err != nil {
		t.Fatal(err)
	}
	expectedTombName := "recreated__deleted_" + uOrig.ID
	if tombstone.Username != expectedTombName || !tombstone.Deleted || tombstone.UpdatedLamport <= deletedUser.UpdatedLamport || tombstone.UpdatedBy != "n1" {
		t.Fatalf("expected bumped tombstone rename %q with lamport > %d, got %+v", expectedTombName, deletedUser.UpdatedLamport, tombstone)
	}
	if uNew.UpdatedLamport <= tombstone.UpdatedLamport {
		t.Fatalf("expected recreated user lamport (%d) > tombstone lamport (%d)", uNew.UpdatedLamport, tombstone.UpdatedLamport)
	}

	// 4. handleDeletePeer evicts cached transport from srv1.transports.
	resp, err = client.Get("https://" + addr1 + "/api/v1/nodes/n2/info")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy to n2 failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	srv1.trMu.RLock()
	_, hasTrBefore := srv1.transports["n2"]
	srv1.trMu.RUnlock()
	if !hasTrBefore {
		t.Fatal("expected cached transport for n2 after proxy")
	}

	delPeerReq, _ := http.NewRequest(http.MethodDelete, "https://"+addr1+"/api/v1/cluster/peers/n2", nil)
	resp, err = client.Do(delPeerReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("delete peer n2 failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	srv1.trMu.RLock()
	_, hasTrAfter := srv1.transports["n2"]
	srv1.trMu.RUnlock()
	if hasTrAfter {
		t.Fatal("expected cached transport for n2 to be evicted on DELETE peer")
	}
}

func TestUpdateNodeConfigEndpointAndProxy(t *testing.T) {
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
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n2"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st2.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n2"})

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
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	seedFirstAdmin(t, st1)
	adminHash, _ := auth.HashPassword("op-password-123456")
	_ = st1.UpsertUser(ctx, store.User{ID: "u-op", Username: "op1", PasswordHash: adminHash, Role: "operator", UpdatedLamport: 2, UpdatedBy: "n1"})

	loginAs := func(username, pass string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err := c.Post("https://"+addr1+"/api/v1/auth/login", "application/json", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, username, pass)))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: %v %v", username, resp, err)
		}
		resp.Body.Close()
		return c
	}

	opClient := loginAs("op1", "op-password-123456")
	adminClient := loginAs("admin", "strong-password-123")

	// Operator must get 403 Forbidden.
	reqOp, _ := http.NewRequest(http.MethodPatch, "https://"+addr1+"/api/v1/local/config", strings.NewReader(`{"name":"denied"}`))
	respOp, err := opClient.Do(reqOp)
	if err != nil || respOp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator PATCH /local/config, got %v err=%v", respOp, err)
	}
	respOp.Body.Close()

	// Admin updates local node name via /local/config.
	reqLocal, _ := http.NewRequest(http.MethodPatch, "https://"+addr1+"/api/v1/local/config", strings.NewReader(`{"name":"dns-core-01"}`))
	respLocal, err := adminClient.Do(reqLocal)
	if err != nil || respLocal.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /local/config failed: %v err=%v", respLocal, err)
	}
	var info1 LocalInfo
	_ = json.NewDecoder(respLocal.Body).Decode(&info1)
	respLocal.Body.Close()
	if info1.Name != "dns-core-01" || mgr1.NodeName() != "dns-core-01" {
		t.Fatalf("unexpected updated local info: %+v", info1)
	}

	// Admin updates remote peer n2 via /nodes/n2/config proxy.
	reqRemote, _ := http.NewRequest(http.MethodPatch, "https://"+addr1+"/api/v1/nodes/n2/config", strings.NewReader(`{"name":"dns-edge-02","role":"resolver"}`))
	respRemote, err := adminClient.Do(reqRemote)
	if err != nil || respRemote.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /nodes/n2/config failed: %v err=%v", respRemote, err)
	}
	var info2 LocalInfo
	_ = json.NewDecoder(respRemote.Body).Decode(&info2)
	respRemote.Body.Close()
	if info2.Name != "dns-edge-02" || info2.Role != "resolver" || mgr2.NodeName() != "dns-edge-02" {
		t.Fatalf("unexpected updated remote info: %+v", info2)
	}
}
