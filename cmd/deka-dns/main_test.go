package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/api"
	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/miekg/dns"
)

func TestCLIVersionAndResetAdmin(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "deka-dns") {
		t.Fatalf("unexpected version output: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	dir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"reset-admin", "--data-dir", dir, "--username", "admin", "--password", "NewPass123!"}, &out, &errBuf); code != 0 {
		t.Fatalf("reset-admin failed: code=%d err=%q", code, errBuf.String())
	}

	// Verify the user was persisted as an active admin with valid Argon2id password hash,
	// and can be reset a second time (updating password & re-enabling if disabled).
	st, err := store.Open(filepath.Join(dir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open db after reset-admin: %v", err)
	}
	u, err := st.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		_ = st.Close()
		t.Fatalf("lookup reset admin user: %v", err)
	}
	if u.Role != string(auth.RoleAdmin) || u.Disabled || u.Deleted {
		_ = st.Close()
		t.Fatalf("expected active admin user, got %+v", u)
	}
	ok, err := auth.VerifyPassword("NewPass123!", u.PasswordHash)
	if err != nil || !ok {
		_ = st.Close()
		t.Fatalf("password verification failed: ok=%v err=%v", ok, err)
	}
	u.Disabled = true
	_ = st.UpsertUser(context.Background(), u)
	_ = st.Close()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"reset-admin", "--data-dir", dir, "--username", "admin", "--password", "RotatedPass456!"}, &out, &errBuf); code != 0 {
		t.Fatalf("second reset-admin failed: code=%d err=%q", code, errBuf.String())
	}

	st2, err := store.Open(filepath.Join(dir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer st2.Close()
	u2, err := st2.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatalf("lookup updated admin user: %v", err)
	}
	if u2.ID != u.ID || u2.Disabled || u2.Deleted || u2.UpdatedLamport <= u.UpdatedLamport {
		t.Fatalf("expected re-enabled admin with bumped lamport, got %+v (prev %+v)", u2, u)
	}
	ok, err = auth.VerifyPassword("RotatedPass456!", u2.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("rotated password verification failed: ok=%v err=%v", ok, err)
	}
}

func TestFourNodeClusterJoinGossipAndSurvivesThreeNodesOffline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	baseDir := t.TempDir()
	// Start node 1 (bootstraps new cluster on ephemeral port).
	n1, err := startNode(ctx, config.Config{
		DataDir: filepath.Join(baseDir, "n1"), ListenAddr: "127.0.0.1:0",
		NodeName: "ns1", NodeRole: config.RoleRPZPuller,
		HeartbeatInterval: 100 * time.Millisecond, PeerTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start n1: %v", err)
	}
	defer n1.Shutdown()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	// Setup & login on n1.
	creds := []byte(`{"username":"admin","password":"admin-password-123"}`)
	resp, err := client.Post("https://"+n1.Addr+"/api/v1/auth/setup", "application/json", bytes.NewReader(creds))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %v", err)
	}
	resp.Body.Close()
	resp, _ = client.Post("https://"+n1.Addr+"/api/v1/auth/login", "application/json", bytes.NewReader(creds))
	resp.Body.Close()

	// Join n2, n3, n4 via real Join Tokens + bootstrap.deka.internal TLS.
	nodes := []*runningNode{n1}
	for i, name := range []string{"ns2", "ns3", "ns4"} {
		resp, err := client.Post("https://"+n1.Addr+"/api/v1/cluster/join-tokens", "application/json", bytes.NewReader([]byte(`{"ttl_seconds":3600,"max_uses":1}`)))
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("create join token %d failed: %v", i, err)
		}
		var tokResp struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&tokResp)
		resp.Body.Close()

		ndir := filepath.Join(baseDir, name)
		// Reserve port by starting after JoinCluster with actual listener address.
		ln, err := listenEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		advAddr := ln.Addr().String()
		ln.Close()

		if _, err := cluster.JoinCluster(ctx, tokResp.Token, ndir, name, advAddr, config.RoleRPZMirror); err != nil {
			t.Fatalf("JoinCluster %s failed: %v", name, err)
		}
		rn, err := startNode(ctx, config.Config{
			DataDir: ndir, ListenAddr: advAddr, AdvertiseAddr: advAddr,
			NodeName: name, NodeRole: config.RoleRPZMirror,
			HeartbeatInterval: 100 * time.Millisecond, PeerTimeout: 500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		defer rn.Shutdown()
		nodes = append(nodes, rn)
	}

	// Wait for heartbeat gossip convergence across all 4 nodes before taking 3 offline.
	deadline := time.Now().Add(3 * time.Second)
	var preOv api.ClusterOverview
	for time.Now().Before(deadline) {
		r, err := client.Get("https://" + n1.Addr + "/api/v1/cluster/overview")
		if err == nil && r.StatusCode == http.StatusOK {
			_ = json.NewDecoder(r.Body).Decode(&preOv)
			r.Body.Close()
			if preOv.TotalNodes == 4 && preOv.OnlineNodes == 4 {
				break
			}
		} else if r != nil {
			r.Body.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if preOv.TotalNodes != 4 || preOv.OnlineNodes != 4 {
		t.Fatalf("expected 4 total / 4 online nodes before shutdown, got %+v", preOv)
	}

	// Kill 3 of 4 nodes (ns2, ns3, ns4).
	for _, rn := range nodes[1:] {
		rn.Shutdown()
	}

	// Surviving ns1 must still serve overview (200 OK, 1 online, 3 unreachable) and accept policy writes without quorum lockout.
	resp, err = client.Get("https://" + n1.Addr + "/api/v1/cluster/overview")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("overview under 3/4 failure failed: %v", err)
	}
	var ov api.ClusterOverview
	_ = json.NewDecoder(resp.Body).Decode(&ov)
	resp.Body.Close()
	if ov.TotalNodes != 4 || ov.OnlineNodes != 1 || len(ov.Unreachable) != 3 {
		t.Fatalf("expected 4 total / 1 online / 3 unreachable, got %+v", ov)
	}

	putReq, _ := http.NewRequest(http.MethodPut, "https://"+n1.Addr+"/api/v1/cluster/policies/cluster_rpz", bytes.NewReader([]byte(`{"domains":["malware.test"]}`)))
	resp, err = client.Do(putReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("local policy write under 3/4 failure must succeed without quorum lockout, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()
}

func TestOfflineNodePendingSyncOnPolicyUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	baseDir := t.TempDir()
	n1, err := startNode(ctx, config.Config{
		DataDir: filepath.Join(baseDir, "n1"), ListenAddr: "127.0.0.1:0",
		NodeName: "ns1", NodeRole: config.RoleRPZPuller,
		HeartbeatInterval: 80 * time.Millisecond, PeerTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start n1: %v", err)
	}
	defer n1.Shutdown()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	creds := []byte(`{"username":"admin","password":"admin-password-123"}`)
	resp, err := client.Post("https://"+n1.Addr+"/api/v1/auth/setup", "application/json", bytes.NewReader(creds))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %v", err)
	}
	resp.Body.Close()
	resp, _ = client.Post("https://"+n1.Addr+"/api/v1/auth/login", "application/json", bytes.NewReader(creds))
	resp.Body.Close()

	resp, err = client.Post("https://"+n1.Addr+"/api/v1/cluster/join-tokens", "application/json", bytes.NewReader([]byte(`{"ttl_seconds":3600,"max_uses":1}`)))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create join token failed: %v", err)
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokResp)
	resp.Body.Close()

	ln, err := listenEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	n2Addr := ln.Addr().String()
	ln.Close()

	n2Dir := filepath.Join(baseDir, "n2")
	var out, errBuf bytes.Buffer
	if code := run([]string{
		"join",
		"--token", tokResp.Token,
		"--data-dir", n2Dir,
		"--name", "ns2",
		"--advertise", n2Addr,
		"--role", "rpz_mirror",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("cli join failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	n2Cfg := config.Config{
		DataDir: n2Dir, ListenAddr: n2Addr, AdvertiseAddr: n2Addr,
		NodeName: "ns2", NodeRole: config.RoleRPZMirror,
		HeartbeatInterval: 80 * time.Millisecond, PeerTimeout: 500 * time.Millisecond,
	}
	n2, err := startNode(ctx, n2Cfg)
	if err != nil {
		t.Fatalf("start n2: %v", err)
	}

	// Wait for initial gossip convergence, then take n2 offline.
	time.Sleep(250 * time.Millisecond)
	n2.Shutdown()

	// Update policy while n2 is offline.
	putReq, _ := http.NewRequest(http.MethodPut, "https://"+n1.Addr+"/api/v1/cluster/policies/cluster_rpz", bytes.NewReader([]byte(`{"domains":["phishing.test"]}`)))
	resp, err = client.Do(putReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("policy update failed: %v", err)
	}
	resp.Body.Close()

	// Bring n2 back online and wait for gossip sync.
	n2Restarted, err := startNode(ctx, n2Cfg)
	if err != nil {
		t.Fatalf("restart n2: %v", err)
	}
	defer n2Restarted.Shutdown()

	var n2Info api.LocalInfo
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r, err := client.Get("https://" + n1.Addr + "/api/v1/nodes/" + n2Restarted.NodeID + "/info")
		if err == nil && r.StatusCode == http.StatusOK {
			_ = json.NewDecoder(r.Body).Decode(&n2Info)
			r.Body.Close()
			if n2Info.TargetPolicyVersion == 1 {
				break
			}
		} else if r != nil {
			r.Body.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}

	if n2Info.TargetPolicyVersion != 1 {
		t.Fatalf("expected n2 to learn target_policy_version=1 via gossip, got %+v", n2Info)
	}
	if n2Info.AppliedPolicyVersion != 0 || n2Info.PolicySyncStatus != cluster.PolicyPendingSync {
		t.Fatalf("offline node returning online must remain pending_sync (applied=0), got %+v", n2Info)
	}
}

func TestCLIValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{name: "no args", args: nil},
		{name: "unknown subcommand", args: []string{"unknown-cmd"}},
		{name: "join missing token", args: []string{"join", "--data-dir", t.TempDir(), "--advertise", "127.0.0.1:8443"}},
		{name: "join missing advertise", args: []string{"join", "--token", "deka_join_abc", "--data-dir", t.TempDir()}},
		{name: "join invalid role", args: []string{"join", "--token", "deka_join_abc", "--data-dir", t.TempDir(), "--advertise", "127.0.0.1:8443", "--role", "invalid"}},
		{name: "reset-admin missing password", args: []string{"reset-admin", "--data-dir", t.TempDir(), "--username", "admin"}},
		{name: "reset-admin empty username", args: []string{"reset-admin", "--data-dir", t.TempDir(), "--username", "", "--password", "secret"}},
		{name: "serve invalid role", args: []string{"serve", "--data-dir", t.TempDir(), "--role", "bogus"}},
		{name: "serve missing config file", args: []string{"serve", "--config", filepath.Join(t.TempDir(), "does-not-exist.yaml")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(tc.args, &out, &errBuf)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %v, got 0 (out=%q)", tc.args, out.String())
			}
			if strings.TrimSpace(errBuf.String()) == "" {
				t.Fatalf("expected error message on stderr for %v", tc.args)
			}
		})
	}
}

func TestServeConfigWithoutNodeRolePreservesPersistedRole(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	baseDir := t.TempDir()
	n1, err := startNode(ctx, config.Config{
		DataDir: filepath.Join(baseDir, "n1"), ListenAddr: "127.0.0.1:0",
		NodeName: "ns1", NodeRole: config.RoleRPZPuller,
		HeartbeatInterval: 100 * time.Millisecond, PeerTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start n1: %v", err)
	}
	defer n1.Shutdown()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	creds := []byte(`{"username":"admin","password":"admin-password-123"}`)
	resp, err := client.Post("https://"+n1.Addr+"/api/v1/auth/setup", "application/json", bytes.NewReader(creds))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %v", err)
	}
	resp.Body.Close()
	resp, _ = client.Post("https://"+n1.Addr+"/api/v1/auth/login", "application/json", bytes.NewReader(creds))
	resp.Body.Close()

	resp, err = client.Post("https://"+n1.Addr+"/api/v1/cluster/join-tokens", "application/json", bytes.NewReader([]byte(`{"ttl_seconds":3600,"max_uses":1}`)))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create join token failed: %v", err)
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokResp)
	resp.Body.Close()

	ln, err := listenEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	n2Addr := ln.Addr().String()
	ln.Close()

	n2Dir := filepath.Join(baseDir, "n2")
	n2ID, err := cluster.JoinCluster(ctx, tokResp.Token, n2Dir, "ns2", n2Addr, config.RoleRPZMirror)
	if err != nil {
		t.Fatalf("JoinCluster failed: %v", err)
	}

	// Write a YAML config omitting node_role (simulates restarting a joined node with --config).
	n2ConfigPath := filepath.Join(baseDir, "n2.yaml")
	yamlContent := "data_dir: " + n2Dir + "\nlisten_addr: " + n2Addr + "\nadvertise_addr: " + n2Addr + "\nnode_name: ns2\n"
	if err := os.WriteFile(n2ConfigPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	var errBuf bytes.Buffer
	cfg, code := parseServeConfig([]string{"--config", n2ConfigPath}, &errBuf)
	if code != 0 {
		t.Fatalf("parseServeConfig failed: code=%d err=%s", code, errBuf.String())
	}
	if cfg.NodeRole != "" {
		t.Fatalf("expected cfg.NodeRole to be cleared when omitted from --config YAML, got %q", cfg.NodeRole)
	}

	n2, err := startNode(ctx, cfg)
	if err != nil {
		t.Fatalf("startNode n2 failed: %v", err)
	}
	defer n2.Shutdown()

	storedRole, ok, err := n2.store.GetMeta(ctx, "node_role")
	if err != nil || !ok || storedRole != string(config.RoleRPZMirror) {
		t.Fatalf("expected persisted node_role %q, got %q ok=%v err=%v", config.RoleRPZMirror, storedRole, ok, err)
	}
	peer, err := n2.store.GetPeer(ctx, n2ID)
	if err != nil || peer.Role != string(config.RoleRPZMirror) {
		t.Fatalf("expected self peer role %q, got %+v err=%v", config.RoleRPZMirror, peer, err)
	}

	// Verify brand-new node with --config omitting node_role still initializes as default resolver.
	freshDir := filepath.Join(baseDir, "fresh")
	freshYAML := filepath.Join(baseDir, "fresh.yaml")
	if err := os.WriteFile(freshYAML, []byte("data_dir: "+freshDir+"\nlisten_addr: 127.0.0.1:0\nnode_name: fresh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	freshCfg, code := parseServeConfig([]string{"--config", freshYAML}, &errBuf)
	if code != 0 {
		t.Fatalf("parseServeConfig fresh failed: code=%d err=%s", code, errBuf.String())
	}
	freshNode, err := startNode(ctx, freshCfg)
	if err != nil {
		t.Fatalf("startNode fresh failed: %v", err)
	}
	defer freshNode.Shutdown()
	freshRole, ok, err := freshNode.store.GetMeta(ctx, "node_role")
	if err != nil || !ok || freshRole != string(config.RoleResolver) {
		t.Fatalf("expected brand-new node fallback role %q, got %q ok=%v err=%v", config.RoleResolver, freshRole, ok, err)
	}
}

func TestDNSServicesWiringBlockPagePreflightAndKomdigiPoll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	baseDir := t.TempDir()

	// 1. Verify parseServeConfig accepts Milestone 3 flags and YAML fields.
	yamlPath := filepath.Join(baseDir, "m3.yaml")
	yamlBody := "data_dir: " + filepath.Join(baseDir, "yaml-node") + "\n" +
		"edge_socket_path: /tmp/custom-edge.sock\n" +
		"edge_dns_addr: 127.0.0.1:5300\n" +
		"unbound_addr: 127.0.0.1:5354\n" +
		"unbound_control_addr: 127.0.0.1:8954\n" +
		"unbound_conf_path: /tmp/ub.conf\n" +
		"block_page_enabled: true\n" +
		"block_page_http_addr: 127.0.0.1:18080\n" +
		"block_page_https_addr: 127.0.0.1:18443\n"
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var errBuf bytes.Buffer
	parsedCfg, code := parseServeConfig([]string{"--config", yamlPath, "--edge-dns", "127.0.0.1:5355"}, &errBuf)
	if code != 0 {
		t.Fatalf("parseServeConfig failed: code=%d err=%s", code, errBuf.String())
	}
	if parsedCfg.EdgeSocketPath != "/tmp/custom-edge.sock" ||
		parsedCfg.EdgeDNSAddr != "127.0.0.1:5355" ||
		parsedCfg.UnboundAddr != "127.0.0.1:5354" ||
		parsedCfg.UnboundControlAddr != "127.0.0.1:8954" ||
		parsedCfg.UnboundConfPath != "/tmp/ub.conf" ||
		!parsedCfg.BlockPageEnabled ||
		parsedCfg.BlockPageHTTPAddr != "127.0.0.1:18080" ||
		parsedCfg.BlockPageHTTPSAddr != "127.0.0.1:18443" {
		t.Fatalf("unexpected parsed Milestone 3 config: %+v", parsedCfg)
	}

	// 2. Port conflict on BlockPageHTTPAddr logs/records error cleanly without crashing :8443.
	conflictLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conflictLn.Close()

	conflictNode, err := startNode(ctx, config.Config{
		DataDir:            filepath.Join(baseDir, "conflict"),
		ListenAddr:         "127.0.0.1:0",
		NodeName:           "conflict",
		NodeRole:           config.RoleResolver,
		HeartbeatInterval:  200 * time.Millisecond,
		PeerTimeout:        500 * time.Millisecond,
		BlockPageEnabled:   true,
		BlockPageHTTPAddr:  conflictLn.Addr().String(),
		BlockPageHTTPSAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("startNode should survive blockpage port conflict: %v", err)
	}
	defer conflictNode.Shutdown()
	if conflictNode.BlockPageError() == nil {
		t.Fatal("expected BlockPageError() to report preflight port conflict")
	}

	// 3. Healthy BlockPageEnabled on ephemeral ports + wired DNSServices + background Komdigi poll.
	komdigiAddr := startMockKomdigiPollServer(t, rpz.DefaultKomdigiZone, 2026120609, []string{"blocked-poll.test"})

	nodeDir := filepath.Join(baseDir, "healthy")
	rn, err := startNode(ctx, config.Config{
		DataDir:            nodeDir,
		ListenAddr:         "127.0.0.1:0",
		NodeName:           "ns1",
		NodeRole:           config.RoleRPZPuller,
		HeartbeatInterval:  200 * time.Millisecond,
		PeerTimeout:        500 * time.Millisecond,
		BlockPageEnabled:   true,
		BlockPageHTTPAddr:  "127.0.0.1:0",
		BlockPageHTTPSAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("startNode healthy failed: %v", err)
	}
	defer rn.Shutdown()

	// Wait briefly for block page HTTP listener to bind.
	var bpHTTPAddr string
	bpDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(bpDeadline) {
		if a := rn.BlockPage.HTTPAddr(); a != "" {
			bpHTTPAddr = a
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if bpHTTPAddr == "" {
		t.Fatalf("expected block page HTTP listener to bind, err=%v", rn.BlockPageError())
	}

	bpResp, err := http.Get("http://" + bpHTTPAddr + "/")
	if err != nil || bpResp.StatusCode != http.StatusOK {
		t.Fatalf("blockpage HTTP GET failed: status=%v err=%v", bpResp, err)
	}
	bpBody, _ := io.ReadAll(bpResp.Body)
	bpResp.Body.Close()
	if !strings.Contains(string(bpBody), "Deka Net") {
		t.Fatalf("unexpected block page HTML: %s", string(bpBody))
	}

	// Verify wired API route (/api/v1/local/policy-diff) works on startNode without 503.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar:       jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	creds := []byte(`{"username":"admin","password":"admin-password-123"}`)
	resp, err := client.Post("https://"+rn.Addr+"/api/v1/auth/setup", "application/json", bytes.NewReader(creds))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: %v", err)
	}
	resp.Body.Close()
	resp, _ = client.Post("https://"+rn.Addr+"/api/v1/auth/login", "application/json", bytes.NewReader(creds))
	resp.Body.Close()

	resp, err = client.Get("https://" + rn.Addr + "/api/v1/local/policy-diff")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected wired policy-diff to return 200, got status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Enable komdigi_config via API and verify background polling loop pulls from mock Komdigi server.
	kPayload, _ := json.Marshal(rpz.KomdigiConfig{
		Enabled:             true,
		Zone:                rpz.DefaultKomdigiZone,
		PrimaryServers:      []string{komdigiAddr},
		PollIntervalSeconds: 60,
		Mode:                rpz.ModeDirectPull,
	})
	putReq, _ := http.NewRequest(http.MethodPut, "https://"+rn.Addr+"/api/v1/cluster/policies/"+syncer.KeyKomdigiConfig, bytes.NewReader(kPayload))
	resp, err = client.Do(putReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("put komdigi_config failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	pollDeadline := time.Now().Add(4 * time.Second)
	var kStatus store.KomdigiSyncState
	for time.Now().Before(pollDeadline) {
		r, err := client.Get("https://" + rn.Addr + "/api/v1/local/komdigi/status")
		if err == nil && r.StatusCode == http.StatusOK {
			_ = json.NewDecoder(r.Body).Decode(&kStatus)
			r.Body.Close()
			if kStatus.SOASerial == 2026120609 && kStatus.DomainCount == 1 {
				break
			}
		} else if r != nil {
			r.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if kStatus.SOASerial != 2026120609 || kStatus.DomainCount != 1 {
		t.Fatalf("expected background komdigi poll to sync serial 2026120609, got %+v", kStatus)
	}
}

func startMockKomdigiPollServer(t *testing.T, zone string, serial uint32, domains []string) string {
	t.Helper()
	zoneFQDN := dns.Fqdn(zone)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	soa := &dns.SOA{
		Hdr:    dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:     "ns1.komdigi.test.",
		Mbox:   "hostmaster.komdigi.test.",
		Serial: serial,
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}
		switch r.Question[0].Qtype {
		case dns.TypeSOA:
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{soa}
			_ = w.WriteMsg(m)
		case dns.TypeAXFR:
			rrs := make([]dns.RR, 0, len(domains)+2)
			rrs = append(rrs, soa)
			for _, dom := range domains {
				rrs = append(rrs, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: dns.Fqdn(dom + "." + zone), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: ".",
				})
			}
			rrs = append(rrs, soa)
			ch := make(chan *dns.Envelope, 1)
			ch <- &dns.Envelope{RR: rrs}
			close(ch)
			_ = (&dns.Transfer{}).Out(w, r, ch)
		}
	})
	udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: handler}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return addr
}
