package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/terminal"
	"github.com/gorilla/websocket"
)

type fakeTermSpawner struct {
	mu      sync.Mutex
	spawns  int
	resizes [][2]uint16
	block   chan struct{}
}

func (f *fakeTermSpawner) Spawn(_ context.Context, cols, rows uint16) (terminal.Session, error) {
	f.mu.Lock()
	f.spawns++
	f.resizes = append(f.resizes, [2]uint16{cols, rows})
	block := f.block
	f.mu.Unlock()

	prOut, pwOut := io.Pipe()
	prIn, pwIn := io.Pipe()
	sess := &fakeTermSession{
		prOut:   prOut,
		pwOut:   pwOut,
		prIn:    prIn,
		pwIn:    pwIn,
		done:    make(chan struct{}),
		spawner: f,
	}
	go func() {
		defer close(sess.done)
		defer pwOut.Close()
		_, _ = pwOut.Write([]byte("welcome-pty\r\n"))
		if block != nil {
			<-block
			return
		}
		buf := make([]byte, 4096)
		for {
			n, err := prIn.Read(buf)
			if n > 0 {
				chunk := string(buf[:n])
				_, _ = pwOut.Write([]byte("echo:" + chunk))
				if strings.Contains(chunk, "exit") {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return sess, nil
}

type fakeTermSession struct {
	prOut   *io.PipeReader
	pwOut   *io.PipeWriter
	prIn    *io.PipeReader
	pwIn    *io.PipeWriter
	done    chan struct{}
	spawner *fakeTermSpawner
	once    sync.Once
}

func (s *fakeTermSession) Read(p []byte) (int, error)  { return s.prOut.Read(p) }
func (s *fakeTermSession) Write(p []byte) (int, error) { return s.pwIn.Write(p) }
func (s *fakeTermSession) Shell() string               { return "/bin/sh" }
func (s *fakeTermSession) Resize(cols, rows uint16) error {
	s.spawner.mu.Lock()
	s.spawner.resizes = append(s.spawner.resizes, [2]uint16{cols, rows})
	s.spawner.mu.Unlock()
	return nil
}
func (s *fakeTermSession) Wait() error {
	<-s.done
	return nil
}
func (s *fakeTermSession) Close() error {
	s.once.Do(func() {
		_ = s.pwIn.Close()
		_ = s.prIn.Close()
		_ = s.pwOut.Close()
		_ = s.prOut.Close()
	})
	return nil
}

func TestTerminalRBACOriginProxyCapAndAudit(t *testing.T) {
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

	for _, p := range []store.Peer{
		{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"},
		{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"},
	} {
		_ = st1.UpsertPeer(ctx, p)
		_ = st2.UpsertPeer(ctx, p)
	}

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, _ := NewServer(st1, b1, tm, mgr1, 800*time.Millisecond)
	srv2, _ := NewServer(st2, b2, tm, mgr2, 800*time.Millisecond)

	sp1 := &fakeTermSpawner{}
	sp2 := &fakeTermSpawner{}
	srv1.termMaxSessions = 2
	srv2.termMaxSessions = 2
	srv1.SetTerminalSpawner(sp1)
	srv2.SetTerminalSpawner(sp2)

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	seedFirstAdmin(t, st1)
	opHash, _ := auth.HashPassword("operator-pass-123")
	_ = st1.UpsertUser(ctx, store.User{ID: "u-op", Username: "op", PasswordHash: opHash, Role: string(auth.RoleOperator), UpdatedLamport: 1, UpdatedBy: "n1"})
	vHash, _ := auth.HashPassword("viewer-pass-123")
	_ = st1.UpsertUser(ctx, store.User{ID: "u-view", Username: "viewer", PasswordHash: vHash, Role: string(auth.RoleViewer), UpdatedLamport: 1, UpdatedBy: "n1"})

	loginDialer := func(user, pass string) websocket.Dialer {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err := c.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"`+user+`","password":"`+pass+`"}`)))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: err=%v resp=%v", user, err, resp)
		}
		resp.Body.Close()
		return websocket.Dialer{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Jar:             jar,
		}
	}

	// 1. Viewer and operator must get 403 Forbidden.
	for _, tc := range []struct{ user, pass string }{
		{"viewer", "viewer-pass-123"},
		{"op", "operator-pass-123"},
	} {
		d := loginDialer(tc.user, tc.pass)
		conn, resp, dialErr := d.Dial("wss://"+addr1+"/api/v1/local/ws/terminal", http.Header{"Origin": {"https://" + addr1}})
		if conn != nil {
			conn.Close()
		}
		if dialErr == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s on ws/terminal, got resp=%v err=%v", tc.user, resp, dialErr)
		}
	}

	adminDialer := loginDialer("admin", "strong-password-123")

	// 2. Cross-origin WS upgrade must be rejected (403).
	_, resp, err := adminDialer.Dial("wss://"+addr1+"/api/v1/local/ws/terminal", http.Header{"Origin": {"https://evil.example"}})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin ws/terminal, got resp=%v err=%v", resp, err)
	}

	// 3. Proxied mTLS terminal session to n2 (validates ready frame, input, resize, output, exit).
	wsConn, _, err := adminDialer.Dial("wss://"+addr1+"/api/v1/nodes/n2/ws/terminal?cols=90&rows=28", http.Header{"Origin": {"https://" + addr1}})
	if err != nil {
		t.Fatalf("dial n2 terminal failed: %v", err)
	}
	defer wsConn.Close()

	_, readyBytes, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("read ready frame failed: %v", err)
	}
	var readyMsg map[string]any
	if err := json.Unmarshal(readyBytes, &readyMsg); err != nil {
		t.Fatalf("unmarshal ready frame: %v", err)
	}
	if readyMsg["type"] != "ready" || readyMsg["node_id"] != "n2" {
		t.Fatalf("unexpected ready frame: %+v", readyMsg)
	}

	if err := wsConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":110,"rows":32}`)); err != nil {
		t.Fatal(err)
	}
	if err := wsConn.WriteMessage(websocket.BinaryMessage, []byte("uname\n")); err != nil {
		t.Fatal(err)
	}

	var received strings.Builder
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = wsConn.SetReadDeadline(time.Now().Add(time.Second))
		mType, payload, rErr := wsConn.ReadMessage()
		if rErr != nil {
			break
		}
		if mType == websocket.BinaryMessage {
			received.Write(payload)
			if strings.Contains(received.String(), "echo:uname") {
				break
			}
		}
	}
	if !strings.Contains(received.String(), "welcome-pty") || !strings.Contains(received.String(), "echo:uname") {
		t.Fatalf("expected PTY welcome + echo output, got %q", received.String())
	}

	// Tell fake shell to exit and verify exit frame arrives.
	_ = wsConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"input","data":"exit\n"}`))
	sawExit := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = wsConn.SetReadDeadline(time.Now().Add(time.Second))
		mType, payload, rErr := wsConn.ReadMessage()
		if rErr != nil {
			break
		}
		if mType == websocket.TextMessage && strings.Contains(string(payload), `"type":"exit"`) {
			sawExit = true
			break
		}
	}
	if !sawExit {
		t.Fatalf("expected exit control frame on shell termination")
	}
	wsConn.Close()

	sp1.mu.Lock()
	n1Spawns := sp1.spawns
	sp1.mu.Unlock()
	sp2.mu.Lock()
	n2Spawns := sp2.spawns
	n2Resizes := append([][2]uint16(nil), sp2.resizes...)
	sp2.mu.Unlock()
	if n1Spawns != 0 || n2Spawns != 1 {
		t.Fatalf("expected proxied terminal only on n2 (n1=%d, n2=%d)", n1Spawns, n2Spawns)
	}
	if len(n2Resizes) < 2 || n2Resizes[0] != [2]uint16{90, 28} || n2Resizes[1] != [2]uint16{110, 32} {
		t.Fatalf("expected initial 90x28 and resized 110x32 on n2, got %v", n2Resizes)
	}

	// 4. Verify terminal open & close audit logs recorded on n2.
	deadline = time.Now().Add(2 * time.Second)
	var hasOpen, hasClose bool
	for time.Now().Before(deadline) {
		logs2, _ := st2.ListAuditLogs(ctx, 20)
		for _, l := range logs2 {
			if l.Action == "node.terminal_open" {
				hasOpen = true
			}
			if l.Action == "node.terminal_close" {
				hasClose = true
			}
		}
		if hasOpen && hasClose {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !hasOpen || !hasClose {
		t.Fatalf("expected node.terminal_open (%v) and node.terminal_close (%v) audit logs on n2", hasOpen, hasClose)
	}

	// 5. Session cap enforcement (termMaxSessions = 2 -> 3rd returns 429).
	sp1.mu.Lock()
	sp1.block = make(chan struct{})
	sp1.mu.Unlock()
	c1, _, err := adminDialer.Dial("wss://"+addr1+"/api/v1/local/ws/terminal", http.Header{"Origin": {"https://" + addr1}})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, _, err := adminDialer.Dial("wss://"+addr1+"/api/v1/local/ws/terminal", http.Header{"Origin": {"https://" + addr1}})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, resp3, err3 := adminDialer.Dial("wss://"+addr1+"/api/v1/local/ws/terminal", http.Header{"Origin": {"https://" + addr1}})
	if err3 == nil || resp3 == nil || resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd concurrent terminal session, got resp=%v err=%v", resp3, err3)
	}
	close(sp1.block)
	_ = errors.New("")
	var _ atomic.Int32
}

func TestTerminalCapabilityDiagnosticsAndRepair(t *testing.T) {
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

	for _, p := range []store.Peer{
		{NodeID: "n1", Name: "ns1", AdvertiseAddr: addr1, Role: "rpz_puller", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"},
		{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"},
	} {
		_ = st1.UpsertPeer(ctx, p)
		_ = st2.UpsertPeer(ctx, p)
	}

	tm := auth.NewTokenManager(jwtSecret, time.Hour)
	srv1, _ := NewServer(st1, b1, tm, mgr1, 800*time.Millisecond)
	srv2, _ := NewServer(st2, b2, tm, mgr2, 800*time.Millisecond)
	srv1.powerAsyncDelay = 20 * time.Millisecond
	srv2.powerAsyncDelay = 20 * time.Millisecond

	pc1 := &fakePowerController{}
	pc2 := &fakePowerController{}
	srv1.SetPowerController(pc1)
	srv2.SetPowerController(pc2)

	var n1Diag atomic.Value
	n1Diag.Store(terminal.CapabilityDiagnostics{
		CapabilitiesRestricted: false,
		HasCapNetRaw:           true,
		CapBnd:                 "000001ffffffffff",
		CapEff:                 "000001ffffffffff",
		UnitPath:               terminal.DefaultControlUnitPath,
		UnitExists:             true,
	})
	srv1.SetTerminalCapabilityHooks(
		func(context.Context) terminal.CapabilityDiagnostics {
			return n1Diag.Load().(terminal.CapabilityDiagnostics)
		},
		func(context.Context) (terminal.CapabilityRepairResult, error) {
			return terminal.CapabilityRepairResult{UnitPath: terminal.DefaultControlUnitPath, Changed: false}, nil
		},
	)

	var n2Mu sync.Mutex
	n2Restricted := true
	n2CanAutoRepair := false
	n2RepairCalls := 0
	srv2.SetTerminalCapabilityHooks(
		func(context.Context) terminal.CapabilityDiagnostics {
			n2Mu.Lock()
			defer n2Mu.Unlock()
			if !n2Restricted {
				return terminal.CapabilityDiagnostics{
					CapabilitiesRestricted: false,
					HasCapNetRaw:           true,
					CapBnd:                 "000001ffffffffff",
					UnitPath:               terminal.DefaultControlUnitPath,
					UnitExists:             true,
				}
			}
			return terminal.CapabilityDiagnostics{
				CapabilitiesRestricted: true,
				HasCapNetRaw:           false,
				CapBnd:                 "0000000000000400",
				CapEff:                 "0000000000000400",
				UnitPath:               terminal.DefaultControlUnitPath,
				UnitExists:             true,
				UnitRestrictsCapNetRaw: true,
				CanAutoRepair:          n2CanAutoRepair,
				Reason:                 "restricted",
				ManualCommand:          terminal.ManualRepairCommand,
			}
		},
		func(context.Context) (terminal.CapabilityRepairResult, error) {
			n2Mu.Lock()
			defer n2Mu.Unlock()
			n2RepairCalls++
			n2Restricted = false
			return terminal.CapabilityRepairResult{UnitPath: terminal.DefaultControlUnitPath, Changed: true}, nil
		},
	)

	hs1 := &http.Server{Handler: srv1.Handler()}
	hs2 := &http.Server{Handler: srv2.Handler()}
	go hs1.Serve(ln1)
	go hs2.Serve(ln2)
	defer hs1.Close()
	defer hs2.Close()

	seedFirstAdmin(t, st1)
	opHash, _ := auth.HashPassword("operator-pass-123")
	_ = st1.UpsertUser(ctx, store.User{ID: "u-op", Username: "op", PasswordHash: opHash, Role: string(auth.RoleOperator), UpdatedLamport: 1, UpdatedBy: "n1"})
	vHash, _ := auth.HashPassword("viewer-pass-123")
	_ = st1.UpsertUser(ctx, store.User{ID: "u-view", Username: "viewer", PasswordHash: vHash, Role: string(auth.RoleViewer), UpdatedLamport: 1, UpdatedBy: "n1"})

	loginClient := func(user, pass string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err := c.Post("https://"+addr1+"/api/v1/auth/login", "application/json", bytes.NewReader([]byte(`{"username":"`+user+`","password":"`+pass+`"}`)))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: err=%v resp=%v", user, err, resp)
		}
		resp.Body.Close()
		return c
	}

	// 1. Viewer and operator must get 403 Forbidden on diagnostics and repair.
	for _, tc := range []struct{ user, pass string }{
		{"viewer", "viewer-pass-123"},
		{"op", "operator-pass-123"},
	} {
		c := loginClient(tc.user, tc.pass)
		r1, err := c.Get("https://" + addr1 + "/api/v1/nodes/n1/terminal/diagnostics")
		if err != nil {
			t.Fatal(err)
		}
		r1.Body.Close()
		if r1.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s on diagnostics, got %d", tc.user, r1.StatusCode)
		}
		r2, err := c.Post("https://"+addr1+"/api/v1/nodes/n1/terminal/repair-capabilities", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		if r2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s on repair, got %d", tc.user, r2.StatusCode)
		}
	}

	adminClient := loginClient("admin", "strong-password-123")

	// 2. Local healthy node diagnostics & idempotent repair (200 OK, changed=false, async=false).
	diagResp1, err := adminClient.Get("https://" + addr1 + "/api/v1/nodes/n1/terminal/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	var gotDiag1 TerminalDiagnosticsResponse
	_ = json.NewDecoder(diagResp1.Body).Decode(&gotDiag1)
	diagResp1.Body.Close()
	if diagResp1.StatusCode != http.StatusOK || gotDiag1.NodeID != "n1" || gotDiag1.CapabilitiesRestricted {
		t.Fatalf("unexpected n1 diagnostics status=%d body=%+v", diagResp1.StatusCode, gotDiag1)
	}

	repResp1, err := adminClient.Post("https://"+addr1+"/api/v1/nodes/n1/terminal/repair-capabilities", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var gotRep1 TerminalRepairCapabilitiesResponse
	_ = json.NewDecoder(repResp1.Body).Decode(&gotRep1)
	repResp1.Body.Close()
	if repResp1.StatusCode != http.StatusOK || gotRep1.Changed || gotRep1.Async {
		t.Fatalf("expected healthy no-op 200 response, got status=%d body=%+v", repResp1.StatusCode, gotRep1)
	}

	// 3. Peer n2 diagnostics (restricted) & non-repairable -> 409 Conflict.
	diagResp2, err := adminClient.Get("https://" + addr1 + "/api/v1/nodes/n2/terminal/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	var gotDiag2 TerminalDiagnosticsResponse
	_ = json.NewDecoder(diagResp2.Body).Decode(&gotDiag2)
	diagResp2.Body.Close()
	if diagResp2.StatusCode != http.StatusOK || gotDiag2.NodeID != "n2" || !gotDiag2.CapabilitiesRestricted || gotDiag2.CanAutoRepair {
		t.Fatalf("unexpected n2 diagnostics status=%d body=%+v", diagResp2.StatusCode, gotDiag2)
	}

	conflictResp, err := adminClient.Post("https://"+addr1+"/api/v1/nodes/n2/terminal/repair-capabilities", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	conflictResp.Body.Close()
	if conflictResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when CanAutoRepair=false, got %d", conflictResp.StatusCode)
	}

	// 4. Enable auto-repair on n2 -> 202 Accepted, repair hook runs, async deka-dns restart & audit logged.
	n2Mu.Lock()
	n2CanAutoRepair = true
	n2Mu.Unlock()

	okResp, err := adminClient.Post("https://"+addr1+"/api/v1/nodes/n2/terminal/repair-capabilities", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var gotRep2 TerminalRepairCapabilitiesResponse
	_ = json.NewDecoder(okResp.Body).Decode(&gotRep2)
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusAccepted || !gotRep2.OK || !gotRep2.Changed || !gotRep2.Async || gotRep2.NodeID != "n2" {
		t.Fatalf("expected 202 async repair response, got status=%d body=%+v", okResp.StatusCode, gotRep2)
	}

	n2Mu.Lock()
	calls := n2RepairCalls
	n2Mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected 1 repair call on n2, got %d", calls)
	}

	deadline := time.Now().Add(2 * time.Second)
	var restarted bool
	for time.Now().Before(deadline) {
		svcs := pc2.snapshotServices()
		if len(svcs) == 1 && svcs[0] == "deka-dns" {
			restarted = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !restarted {
		t.Fatalf("expected async RestartService('deka-dns') on n2, got %v", pc2.snapshotServices())
	}

	logs2, _ := st2.ListAuditLogs(ctx, 20)
	foundAudit := false
	for _, l := range logs2 {
		if l.Action == "node.terminal_capabilities_repair" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected node.terminal_capabilities_repair audit log on n2")
	}
}
