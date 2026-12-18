package provisioner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type recordedUpload struct {
	Path string
	Data []byte
	Mode os.FileMode
}

type mockRemoteSession struct {
	mu           sync.Mutex
	files        map[string][]byte
	modes        map[string]os.FileMode
	commands     []string
	uploads      []recordedUpload
	osRelease    string
	arch         string
	ssOutput     string
	bind9Active  bool
	bindSvcName  string
	namedConf    string
	unboundFound    bool
	unboundConfDir  string
	unboundHintsOut string
	ufwFound        bool
	failCmdMatch    string
	failCmdErr      error
}

func newMockRemoteSession() *mockRemoteSession {
	return &mockRemoteSession{
		files: make(map[string][]byte),
		modes: make(map[string]os.FileMode),
	}
}

func (m *mockRemoteSession) Run(_ context.Context, cmd string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.commands = append(m.commands, cmd)
	if m.failCmdMatch != "" && strings.Contains(cmd, m.failCmdMatch) {
		return "", "injected command failure", m.failCmdErr
	}

	switch {
	case strings.Contains(cmd, "cat /etc/os-release"):
		return m.osRelease, "", nil
	case strings.Contains(cmd, "uname -m"):
		return m.arch + "\n", "", nil
	case strings.Contains(cmd, "command -v apt-get"):
		if strings.Contains(m.osRelease, "ubuntu") || strings.Contains(m.osRelease, "debian") {
			return "apt\n", "", nil
		}
		return "dnf\n", "", nil
	case strings.Contains(cmd, "systemctl is-active") && strings.Contains(cmd, "bind9"):
		if m.bind9Active {
			svc := m.bindSvcName
			if svc == "" {
				svc = "bind9"
			}
			return fmt.Sprintf("SVC:%s\nCONF:/etc/bind/named.conf\n", svc), "", nil
		}
		return "", "", nil
	case strings.Contains(cmd, "named-checkconf -p"):
		if m.namedConf != "" {
			return m.namedConf, "", nil
		}
		return "", "named-checkconf: not found", errors.New("exit status 127")
	case strings.Contains(cmd, "find /etc/bind"):
		var out []string
		for p := range m.files {
			if strings.Contains(p, "in-addr.arpa") || strings.Contains(p, "ip6.arpa") {
				out = append(out, p)
			}
		}
		return strings.Join(out, "\n"), "", nil
	case strings.Contains(cmd, "ss -tuln"):
		return m.ssOutput, "", nil
	case strings.Contains(cmd, "/etc/unbound/unbound.conf.d") && strings.Contains(cmd, "grep"):
		if m.unboundConfDir != "" {
			return m.unboundConfDir + "/deka-dns.conf\n", "", nil
		}
		return "", "", nil
	case strings.Contains(cmd, "HINTS:$p"):
		return m.unboundHintsOut, "", nil
	case strings.Contains(cmd, "command -v unbound"):
		if m.unboundFound {
			return "/usr/sbin/unbound\n", "", nil
		}
		return "", "", errors.New("not found")
	case strings.Contains(cmd, "nproc"):
		return "4\n", "", nil
	case strings.Contains(cmd, "/proc/meminfo"):
		return "MemTotal:        4096000 kB\n", "", nil
	case strings.Contains(cmd, "tar -czf"):
		// Simulate creating non-empty backup tarball at the quoted path.
		for _, field := range strings.Fields(cmd) {
			trimmed := strings.Trim(field, "'\"")
			if strings.HasPrefix(trimmed, "/var/lib/deka-dns/backups/pre-migration-bind9-") {
				m.files[trimmed] = []byte("fake-tar-gz-backup")
			}
		}
		return "", "", nil
	case strings.Contains(cmd, "test -s "):
		return "", "", nil
	case strings.Contains(cmd, "if command -v ufw"):
		if m.ufwFound {
			return "ufw configured\n", "", nil
		}
		return "", "", nil
	case strings.Contains(cmd, "command -v ufw"):
		if m.ufwFound {
			return "/usr/sbin/ufw\n", "", nil
		}
		return "", "", errors.New("not found")
	default:
		return "", "", nil
	}
}

func (m *mockRemoteSession) UploadBytes(_ context.Context, remotePath string, data []byte, mode os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cp := append([]byte(nil), data...)
	m.files[remotePath] = cp
	m.modes[remotePath] = mode
	m.uploads = append(m.uploads, recordedUpload{
		Path: remotePath,
		Data: cp,
		Mode: mode,
	})
	return nil
}

func (m *mockRemoteSession) UploadFile(ctx context.Context, localPath, remotePath string, mode os.FileMode) error {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	return m.UploadBytes(ctx, remotePath, data, mode)
}

func (m *mockRemoteSession) DownloadFile(_ context.Context, remotePath string, maxBytes int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, ok := m.files[remotePath]
	if !ok {
		return nil, os.ErrNotExist
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds max bytes %d", remotePath, maxBytes)
	}
	return append([]byte(nil), data...), nil
}

func (m *mockRemoteSession) Close() error { return nil }

func createFakeArtifacts(t *testing.T, dir, arch string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "deka-edge-"+arch), []byte("edge-binary-"+arch), 0o755); err != nil {
		t.Fatalf("write fake edge artifact: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "deka-dns-"+arch), []byte("dns-binary-"+arch), 0o755); err != nil {
		t.Fatalf("write fake control artifact: %v", err)
	}
}

func TestProvisionNode_BlankUbuntuAMD64(t *testing.T) {
	t.Parallel()

	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")

	sess := newMockRemoteSession()
	sess.osRelease = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
	sess.arch = "x86_64"
	sess.unboundFound = false
	sess.ufwFound = true

	spec := TargetSpec{
		Host:              "10.10.0.15",
		Port:              22,
		Username:          "root",
		Password:          "super-secret-ssh-pass",
		PrivateKeyPEM:     "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYDATA\n-----END OPENSSH PRIVATE KEY-----",
		Passphrase:        "key-passphrase-99",
		TrustHostKey:      true,
		NodeName:          "ns5-blank",
		AdvertiseAddr:     "10.10.0.15:8443",
		NodeRole:          config.RoleResolver,
		JoinToken:         "deka_join_tok_SUPERSECRET_12345",
		EnableFirewall:    true,
		RollbackOnFailure: true,
	}

	var logs []string
	logFn := func(msg string) {
		logs = append(logs, msg)
	}

	var verified bool
	verifyFn := func(_ context.Context, _ RemoteSession, got TargetSpec) error {
		verified = true
		if got.NodeName != "ns5-blank" {
			t.Errorf("verifyFn got node name %q, want ns5-blank", got.NodeName)
		}
		return nil
	}

	cfg := EngineConfig{
		ArtifactDir:   artDir,
		VerifyTimeout: 5 * time.Second,
	}

	res, err := ProvisionNode(context.Background(), cfg, sess, spec, nil, verifyFn, logFn)
	if err != nil {
		t.Fatalf("ProvisionNode failed: %v", err)
	}
	if !verified {
		t.Fatal("expected verifyFn to be called")
	}
	if res.Arch != "amd64" {
		t.Fatalf("got arch %q, want amd64", res.Arch)
	}
	if res.RollbackPerformed {
		t.Fatal("did not expect rollback on clean provision")
	}
	if res.Status != "provisioned" {
		t.Fatalf("got status %q, want provisioned", res.Status)
	}
	if len(res.ImportedReverseZones) != 0 {
		t.Fatalf("expected 0 imported reverse zones, got %d", len(res.ImportedReverseZones))
	}

	// Verify upload paths, permissions, and ordering (deka-edge before deka-dns).
	uploadIdx := make(map[string]int)
	for i, u := range sess.uploads {
		uploadIdx[u.Path] = i
	}
	for _, required := range []string{
		"/etc/unbound/unbound.conf.d/deka-dns.conf",
		"/usr/local/bin/deka-edge",
		"/usr/local/bin/deka-dns",
		"/etc/systemd/system/deka-edge.service",
		"/etc/systemd/system/deka-dns.service",
		"/etc/deka-dns/config.yaml",
	} {
		if _, ok := uploadIdx[required]; !ok {
			t.Fatalf("missing uploaded file %s", required)
		}
	}
	if uploadIdx["/etc/systemd/system/deka-edge.service"] >= uploadIdx["/etc/systemd/system/deka-dns.service"] {
		t.Fatalf("expected deka-edge.service uploaded before deka-dns.service")
	}
	if sess.modes["/usr/local/bin/deka-edge"] != 0o755 {
		t.Fatalf("expected /usr/local/bin/deka-edge mode 0755, got %v", sess.modes["/usr/local/bin/deka-edge"])
	}
	if sess.modes["/etc/deka-dns/config.yaml"] != 0o600 {
		t.Fatalf("expected /etc/deka-dns/config.yaml mode 0600, got %v", sess.modes["/etc/deka-dns/config.yaml"])
	}

	// Verify command order: deka-dns join, deka-edge enabled/started before deka-dns, firewall configured.
	joinFound := false
	firewallFound := false
	edgeStartIdx := -1
	dnsStartIdx := -1
	for i, c := range sess.commands {
		if strings.Contains(c, "ufw allow 53/udp && ufw allow 53/tcp && ufw allow 8443/tcp") {
			firewallFound = true
		}
		if strings.Contains(c, "/usr/local/bin/deka-dns join") {
			joinFound = true
			if !strings.Contains(c, "--token 'deka_join_tok_SUPERSECRET_12345'") {
				t.Fatalf("join command did not shell-quote token: %s", c)
			}
			if !strings.Contains(c, "--name 'ns5-blank'") {
				t.Fatalf("join command did not shell-quote name: %s", c)
			}
			if !strings.Contains(c, "--advertise '10.10.0.15:8443'") {
				t.Fatalf("join command did not shell-quote advertise: %s", c)
			}
			if !strings.Contains(c, "--role 'resolver'") {
				t.Fatalf("join command did not shell-quote role: %s", c)
			}
		}
		if strings.Contains(c, "systemctl restart deka-edge") {
			edgeStartIdx = i
		}
		if strings.Contains(c, "systemctl restart deka-dns") {
			dnsStartIdx = i
		}
	}
	if !joinFound {
		t.Fatal("expected deka-dns join command to be executed")
	}
	if !firewallFound {
		t.Fatal("expected firewall rules command to be executed")
	}
	if edgeStartIdx < 0 || dnsStartIdx < 0 || edgeStartIdx >= dnsStartIdx {
		t.Fatalf("expected deka-edge started before deka-dns (edge=%d, dns=%d)", edgeStartIdx, dnsStartIdx)
	}

	// Ensure logs never leak secrets.
	joinedLogs := strings.Join(logs, "\n")
	for _, secret := range []string{
		"super-secret-ssh-pass",
		"SECRETKEYDATA",
		"key-passphrase-99",
		"deka_join_tok_SUPERSECRET_12345",
	} {
		if strings.Contains(joinedLogs, secret) {
			t.Fatalf("secret %q leaked into logs: %s", secret, joinedLogs)
		}
	}

	// Verify ClearSecrets() zeroes sensitive fields.
	spec.ClearSecrets()
	if spec.Password != "" || spec.PrivateKeyPEM != "" || spec.Passphrase != "" || spec.JoinToken != "" {
		t.Fatalf("ClearSecrets did not clear all sensitive fields")
	}
}

func TestProvisionNode_LegacyBIND9_ARM64_ImportAndBackup(t *testing.T) {
	t.Parallel()

	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "arm64")

	sess := newMockRemoteSession()
	sess.osRelease = "ID=debian\nVERSION_ID=\"12\"\n"
	sess.arch = "aarch64"
	sess.bind9Active = true
	sess.bindSvcName = "bind9"
	sess.ssOutput = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:53 0.0.0.0:*\n"
	sess.namedConf = `
options {
	directory "/var/cache/bind";
};
zone "196.180.103.in-addr.arpa" {
	type master;
	file "/etc/bind/db.196.180.103.in-addr.arpa";
};
`
	sess.files["/etc/bind/db.196.180.103.in-addr.arpa"] = []byte(`$TTL 3600
@ IN SOA ns.deka.net.id. root.ns.deka.net.id. (
    2026120501 ; Serial
    3600       ; Refresh
    900        ; Retry
    604800     ; Expire
    300 )      ; Minimum
@ IN NS ns.deka.net.id.
1 IN PTR 103-180-196-1.as149369.deka.net.id.
2 IN PTR 103-180-196-2.as149369.deka.net.id.
`)

	spec := TargetSpec{
		Host:              "10.10.0.21",
		Port:              22,
		Username:          "root",
		Password:          "pw",
		TrustHostKey:      true,
		NodeName:          "ns2-arm",
		AdvertiseAddr:     "10.10.0.21:8443",
		NodeRole:          config.RoleRPZMirror,
		JoinToken:         "deka_join_arm_tok",
		RollbackOnFailure: true,
	}

	fixedTime := time.Date(2026, 12, 6, 15, 4, 5, 0, time.UTC)
	cfg := EngineConfig{
		ArtifactDir:   artDir,
		VerifyTimeout: 5 * time.Second,
		Now:           func() time.Time { return fixedTime },
	}

	res, err := ProvisionNode(context.Background(), cfg, sess, spec, nil, func(_ context.Context, _ RemoteSession, _ TargetSpec) error {
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("ProvisionNode failed: %v", err)
	}
	if res.Arch != "arm64" {
		t.Fatalf("got arch %q, want arm64", res.Arch)
	}
	if !strings.HasPrefix(res.Bind9BackupPath, "/var/lib/deka-dns/backups/pre-migration-bind9-") || !strings.HasSuffix(res.Bind9BackupPath, ".tar.gz") {
		t.Fatalf("unexpected backup path: %q", res.Bind9BackupPath)
	}
	if len(res.ImportedReverseZones) != 1 {
		t.Fatalf("expected 1 imported reverse zone, got %d", len(res.ImportedReverseZones))
	}
	if res.ImportedReverseZones[0].Zone.Zone != "196.180.103.in-addr.arpa." {
		t.Fatalf("unexpected imported zone %q", res.ImportedReverseZones[0].Zone.Zone)
	}
	if res.ImportedReverseZones[0].ImportedPTRCount != 2 {
		t.Fatalf("expected 2 imported PTR records, got %d", res.ImportedReverseZones[0].ImportedPTRCount)
	}

	// Verify backup occurred BEFORE stopping bind9.
	backupIdx := -1
	stopBindIdx := -1
	for i, c := range sess.commands {
		if strings.Contains(c, "tar -czf") && strings.Contains(c, "pre-migration-bind9-") {
			backupIdx = i
		}
		if strings.Contains(c, "systemctl stop 'bind9'") {
			stopBindIdx = i
		}
	}
	if backupIdx < 0 || stopBindIdx < 0 || backupIdx >= stopBindIdx {
		t.Fatalf("expected BIND9 backup before stop (backup=%d, stop=%d)", backupIdx, stopBindIdx)
	}
}

func TestProvisionNode_RollbackOnFailedVerification(t *testing.T) {
	t.Parallel()

	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")

	sess := newMockRemoteSession()
	sess.osRelease = "ID=ubuntu\n"
	sess.arch = "x86_64"
	sess.bind9Active = true
	sess.bindSvcName = "bind9"
	sess.namedConf = `
zone "196.180.103.in-addr.arpa" {
	type master;
	file "/etc/bind/db.196.180.103.in-addr.arpa";
};
`
	sess.files["/etc/bind/db.196.180.103.in-addr.arpa"] = []byte(`$TTL 3600
@ IN SOA ns.deka.net.id. root.ns.deka.net.id. 2026120501 3600 900 604800 300
@ IN NS ns.deka.net.id.
1 IN PTR 103-180-196-1.as149369.deka.net.id.
`)

	spec := TargetSpec{
		Host:              "10.10.0.30",
		Port:              22,
		Username:          "root",
		Password:          "pw",
		TrustHostKey:      true,
		NodeName:          "ns3-fail",
		AdvertiseAddr:     "10.10.0.30:8443",
		NodeRole:          config.RoleResolver,
		JoinToken:         "deka_join_fail_tok",
		RollbackOnFailure: true,
	}

	cfg := EngineConfig{
		ArtifactDir:   artDir,
		VerifyTimeout: 5 * time.Second,
	}

	verifyErr := errors.New("local DNS query :53 timed out")
	res, err := ProvisionNode(context.Background(), cfg, sess, spec, nil, func(_ context.Context, _ RemoteSession, _ TargetSpec) error {
		return verifyErr
	}, nil)
	if err == nil {
		t.Fatal("expected ProvisionNode to fail when verification fails")
	}
	if !strings.Contains(err.Error(), "local DNS query :53 timed out") {
		t.Fatalf("expected verification error wrapped in returned error, got: %v", err)
	}
	if !res.RollbackPerformed {
		t.Fatal("expected RollbackPerformed == true")
	}
	if res.Status != "rolled_back" {
		t.Fatalf("expected status rolled_back, got %q", res.Status)
	}

	// Verify rollback commands: stop/disable deka services, untar backup to /, re-enable & start bind9.
	var sawStopDeka, sawUntar, sawStartBind bool
	for _, c := range sess.commands {
		if strings.Contains(c, "systemctl stop deka-dns deka-edge") {
			sawStopDeka = true
		}
		if strings.Contains(c, "tar -xzf") && strings.Contains(c, "-C /") {
			sawUntar = true
		}
		if strings.Contains(c, "systemctl enable 'bind9' && systemctl start 'bind9'") {
			sawStartBind = true
		}
	}
	if !sawStopDeka || !sawUntar || !sawStartBind {
		t.Fatalf("incomplete rollback sequence: stopDeka=%v untar=%v startBind=%v", sawStopDeka, sawUntar, sawStartBind)
	}
}

func TestShellQuote_And_Redaction(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{"simple", "'simple'"},
		{"", "''"},
		{`"; rm -rf /`, `'"; rm -rf /'`},
		{"it's $(id) `uname`", `'it'\''s $(id) ` + "`uname`" + `'`},
		{"bad\x00null", "'badnull'"},
	}
	for _, tc := range cases {
		if got := ShellQuote(tc.in); got != tc.want {
			t.Errorf("ShellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	spec := TargetSpec{
		Host:          "10.0.0.10",
		Port:          22,
		Username:      "root",
		Password:      "top-secret-password",
		PrivateKeyPEM: "PRIVATE-KEY-MATERIAL",
		Passphrase:    "secret-passphrase",
		NodeName:      "ns1",
		AdvertiseAddr: "10.0.0.10:8443",
		NodeRole:      config.RoleRPZPuller,
		JoinToken:     "deka_join_TOPSECRET",
	}

	rawJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("json.Marshal(spec): %v", err)
	}
	summary := spec.RedactedSummary()
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("json.Marshal(summary): %v", err)
	}

	combined := string(rawJSON) + "\n" + string(summaryJSON) + "\n" + spec.String() + "\n" + summary.String()
	for _, secret := range []string{
		"top-secret-password",
		"PRIVATE-KEY-MATERIAL",
		"secret-passphrase",
		"deka_join_TOPSECRET",
	} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in JSON/RedactedSummary: %s", secret, combined)
		}
	}
	if !summary.HasPassword || !summary.HasPrivateKey || !summary.HasPassphrase || !summary.HasJoinToken {
		t.Fatalf("expected Has* flags to be true in RedactedSummary: %+v", summary)
	}
}

func startTestSSHServer(t *testing.T) (addr string, hostSigner ssh.Signer, cleanup func()) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err = ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("signer from host key: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "valid-pass" {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("invalid password")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh test server: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.UnknownChannelType, "not implemented")
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), hostSigner, func() {
		_ = ln.Close()
		<-done
	}
}

func TestHostKeyVerification_CallbackAndDial(t *testing.T) {
	t.Parallel()

	addr, hostSigner, cleanup := startTestSSHServer(t)
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	actualFP := ssh.FingerprintSHA256(hostSigner.PublicKey())

	remoteAddr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}

	// 1. Missing fingerprint + TrustHostKey=false -> MUST REJECT.
	cb, _ := buildHostKeyCallback(TargetSpec{Host: host, Port: port, TrustHostKey: false})
	if err := cb(addr, remoteAddr, hostSigner.PublicKey()); err == nil {
		t.Fatal("expected callback to reject missing host key fingerprint when TrustHostKey=false")
	}

	// 2. Mismatched fingerprint even when TrustHostKey=true -> MUST REJECT.
	cbMismatch, _ := buildHostKeyCallback(TargetSpec{
		Host:               host,
		Port:               port,
		HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		TrustHostKey:       true,
	})
	if err := cbMismatch(addr, remoteAddr, hostSigner.PublicKey()); err == nil {
		t.Fatal("expected callback to reject mismatched host key fingerprint even with TrustHostKey=true")
	}

	// 3. Matching fingerprint (with and without SHA256: prefix) -> MUST ACCEPT.
	cbMatch, observed := buildHostKeyCallback(TargetSpec{
		Host:               host,
		Port:               port,
		HostKeyFingerprint: actualFP,
	})
	if err := cbMatch(addr, remoteAddr, hostSigner.PublicKey()); err != nil {
		t.Fatalf("expected matching fingerprint to succeed: %v", err)
	}
	if *observed != actualFP {
		t.Fatalf("observed fingerprint = %q, want %q", *observed, actualFP)
	}

	bareFP := strings.TrimPrefix(actualFP, "SHA256:")
	cbBare, _ := buildHostKeyCallback(TargetSpec{
		Host:               host,
		Port:               port,
		HostKeyFingerprint: bareFP,
	})
	if err := cbBare(addr, remoteAddr, hostSigner.PublicKey()); err != nil {
		t.Fatalf("expected bare SHA-256 fingerprint to succeed: %v", err)
	}

	// 4. Real SSH dialer rejects missing fingerprint when TrustHostKey=false.
	dialer := SSHDialer{DialTimeout: 2 * time.Second}
	_, err := dialer.Dial(context.Background(), TargetSpec{
		Host:         host,
		Port:         port,
		Username:     "root",
		Password:     "valid-pass",
		TrustHostKey: false,
	})
	if err == nil {
		t.Fatal("expected SSHDialer.Dial to reject host without pinned fingerprint and TrustHostKey=false")
	}

	// 5. Real SSH dialer rejects mismatched fingerprint against live server.
	_, err = dialer.Dial(context.Background(), TargetSpec{
		Host:               host,
		Port:               port,
		Username:           "root",
		Password:           "valid-pass",
		HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		TrustHostKey:       true,
	})
	if err == nil {
		t.Fatal("expected SSHDialer.Dial to reject mismatched host key fingerprint")
	}
}

func TestSystemdUnitFiles_MatchEmbeddedTemplates(t *testing.T) {
	t.Parallel()

	edgeUnit, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "deka-edge.service"))
	if err != nil {
		t.Fatalf("read deploy/systemd/deka-edge.service: %v", err)
	}
	dnsUnit, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "deka-dns.service"))
	if err != nil {
		t.Fatalf("read deploy/systemd/deka-dns.service: %v", err)
	}

	if !bytes.Equal(bytes.TrimSpace(edgeUnit), bytes.TrimSpace([]byte(DefaultEdgeServiceUnit))) {
		t.Fatalf("deploy/systemd/deka-edge.service does not match DefaultEdgeServiceUnit")
	}
	if !bytes.Equal(bytes.TrimSpace(dnsUnit), bytes.TrimSpace([]byte(DefaultControlServiceUnit))) {
		t.Fatalf("deploy/systemd/deka-dns.service does not match DefaultControlServiceUnit")
	}

	edgeStr := string(edgeUnit)
	if strings.Contains(edgeStr, "PartOf=deka-dns") || strings.Contains(edgeStr, "BindsTo=deka-dns") {
		t.Fatal("deka-edge.service must remain independent from deka-dns.service")
	}
	if !strings.Contains(edgeStr, "RuntimeDirectory=deka-dns") || !strings.Contains(edgeStr, "RuntimeDirectoryMode=0700") {
		t.Fatal("deka-edge.service must configure RuntimeDirectory=deka-dns and RuntimeDirectoryMode=0700")
	}
	if !strings.Contains(edgeStr, "/usr/local/bin/deka-edge") {
		t.Fatal("deka-edge.service must run /usr/local/bin/deka-edge")
	}
	if !strings.Contains(string(dnsUnit), "/usr/local/bin/deka-dns serve --config /etc/deka-dns/config.yaml") {
		t.Fatal("deka-dns.service must run /usr/local/bin/deka-dns serve --config /etc/deka-dns/config.yaml")
	}
}

func TestTargetSpec_UnmarshalDefaultsAndExtractReverseZones(t *testing.T) {
	t.Parallel()

	var spec TargetSpec
	raw := `{"host":"10.0.0.5","node_name":"ns5","advertise_addr":"10.0.0.5:8443","password":"ignored"}`
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if spec.Port != 22 || spec.Username != "root" || !spec.RollbackOnFailure {
		t.Fatalf("unexpected defaults: port=%d user=%q rollback=%v", spec.Port, spec.Username, spec.RollbackOnFailure)
	}
	if spec.Password != "" {
		t.Fatalf("Password should not be populated from JSON")
	}

	conf := `
options {
	directory "/var/named";
};
zone "example.com" IN {
	type master;
	file "example.com.zone";
};
zone "196.180.103.in-addr.arpa." {
	type master;
	file "db.196.180.103";
};
zone "8.b.d.0.1.0.0.2.ip6.arpa" {
	type master;
	file "/etc/bind/db.2001.db8";
};
`
	paths := extractReverseZonePathsFromNamedConf(conf)
	if len(paths) != 2 {
		t.Fatalf("expected 2 reverse zone paths, got %v", paths)
	}
	if paths[0] != "/var/named/db.196.180.103" || paths[1] != "/etc/bind/db.2001.db8" {
		t.Fatalf("unexpected reverse zone paths: %v", paths)
	}
}

func TestExtractReverseZonePathsFromNamedConf_NestedBracesAndComments(t *testing.T) {
	t.Parallel()

	conf := `
// C++ style comment with fake zone "fake.in-addr.arpa" { file "/bad"; };
# Shell style comment
options {
	directory "/var/named";
	allow-recursion { 127.0.0.1; 10.0.0.0/8; };
};

view "external" {
	match-clients { any; };
	zone "196.180.103.in-addr.arpa" IN {
		type slave;
		allow-transfer { 10.0.0.2; 10.0.0.3; };
		masters { 10.0.0.4; };
		/* file "/etc/bind/commented-out"; */
		file "/etc/bind/db.103.180.196";
	};
	zone "relative.10.in-addr.arpa" {
		type master;
		also-notify { 192.168.1.2; };
		file "db.10.relative";
	};
	zone "forward.example.com" {
		type master;
		file "db.forward";
	};
};
`
	paths := extractReverseZonePathsFromNamedConf(conf)
	if len(paths) != 2 {
		t.Fatalf("expected 2 reverse zone paths, got %v", paths)
	}
	if paths[0] != "/etc/bind/db.103.180.196" {
		t.Fatalf("paths[0] = %q, want /etc/bind/db.103.180.196", paths[0])
	}
	if paths[1] != "/var/named/db.10.relative" {
		t.Fatalf("paths[1] = %q, want /var/named/db.10.relative", paths[1])
	}
}

func TestExtractReverseZonePathsFromNamedConf_UnclosedBraces(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		conf string
		want []string
	}{
		{
			name: "trailing unclosed options brace",
			conf: `options {`,
			want: nil,
		},
		{
			name: "trailing unclosed zone brace",
			conf: `zone "196.180.103.in-addr.arpa" {`,
			want: nil,
		},
		{
			name: "unclosed options with directory then valid reverse zone",
			conf: "options {\n\tdirectory \"/var/named\";\n",
			want: nil,
		},
		{
			name: "unclosed reverse zone with file at EOF",
			conf: `zone "196.180.103.in-addr.arpa" { file "/etc/bind/db.103"`,
			want: []string{"/etc/bind/db.103"},
		},
		{
			name: "valid reverse zone followed by trailing unclosed zone",
			conf: "zone \"196.180.103.in-addr.arpa\" {\n\tfile \"/etc/bind/db.103\";\n};\nzone \"197.180.103.in-addr.arpa\" {",
			want: []string{"/etc/bind/db.103"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := extractReverseZonePathsFromNamedConf(tc.conf)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("got[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestProvisionNode_DNFUnboundConfDAndRootHints(t *testing.T) {
	t.Parallel()

	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")

	sess := newMockRemoteSession()
	sess.osRelease = "ID=rocky\nVERSION_ID=\"9.4\"\nID_LIKE=\"rhel centos fedora\"\n"
	sess.arch = "x86_64"
	sess.unboundFound = false
	sess.unboundConfDir = "/etc/unbound/conf.d"
	sess.unboundHintsOut = "" // no root.hints or root.key on target

	spec := TargetSpec{
		Host:              "10.10.0.40",
		Port:              22,
		Username:          "root",
		Password:          "pw",
		TrustHostKey:      true,
		NodeName:          "ns4-rocky",
		AdvertiseAddr:     "10.10.0.40:8443",
		NodeRole:          config.RoleResolver,
		JoinToken:         "deka_join_rocky_tok",
		RollbackOnFailure: true,
	}

	cfg := EngineConfig{
		ArtifactDir:   artDir,
		VerifyTimeout: 5 * time.Second,
	}

	res, err := ProvisionNode(context.Background(), cfg, sess, spec, nil, func(_ context.Context, _ RemoteSession, _ TargetSpec) error {
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("ProvisionNode failed: %v", err)
	}
	if res.Status != "provisioned" {
		t.Fatalf("got status %q, want provisioned", res.Status)
	}

	if _, ok := sess.files["/etc/unbound/conf.d/deka-dns.conf"]; !ok {
		t.Fatal("expected Unbound config uploaded to /etc/unbound/conf.d/deka-dns.conf on dnf distro")
	}
	if _, ok := sess.files["/etc/unbound/unbound.conf.d/deka-dns.conf"]; ok {
		t.Fatal("did not expect Debian path /etc/unbound/unbound.conf.d/deka-dns.conf on dnf distro")
	}
	ubText := string(sess.files["/etc/unbound/conf.d/deka-dns.conf"])
	if strings.Contains(ubText, "root-hints:") {
		t.Fatalf("expected root-hints omitted when absent on target, got:\n%s", ubText)
	}
	if strings.Contains(ubText, "auto-trust-anchor-file:") {
		t.Fatalf("expected auto-trust-anchor-file omitted when absent on target, got:\n%s", ubText)
	}
	cfgText := string(sess.files["/etc/deka-dns/config.yaml"])
	if !strings.Contains(cfgText, "unbound_conf_path: /etc/unbound/conf.d/deka-dns.conf") {
		t.Fatalf("expected config.yaml unbound_conf_path set to /etc/unbound/conf.d/deka-dns.conf, got:\n%s", cfgText)
	}
}

type scriptMockSession struct {
	mu      sync.Mutex
	handler func(cmd string) (string, string, error)
}

func (s *scriptMockSession) Run(_ context.Context, cmd string) (string, string, error) {
	s.mu.Lock()
	h := s.handler
	s.mu.Unlock()
	return h(cmd)
}

func (s *scriptMockSession) UploadBytes(context.Context, string, []byte, os.FileMode) error {
	return nil
}
func (s *scriptMockSession) UploadFile(context.Context, string, string, os.FileMode) error {
	return nil
}
func (s *scriptMockSession) DownloadFile(context.Context, string, int64) ([]byte, error) {
	return nil, nil
}
func (s *scriptMockSession) Close() error { return nil }

func TestDefaultVerifyFunc_Port53BoundaryAndValidationEdgeCases(t *testing.T) {
	t.Parallel()

	// Empty Host rejected.
	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")
	_, err := ProvisionNode(context.Background(), EngineConfig{ArtifactDir: artDir}, newMockRemoteSession(), TargetSpec{
		Host:          "   ",
		NodeName:      "ns1",
		AdvertiseAddr: "10.0.0.1:8443",
		JoinToken:     "tok",
	}, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "host is required") {
		t.Fatalf("expected host required error, got: %v", err)
	}

	// Empty BIND9 backup directories error.
	err = createBind9Backup(context.Background(), &scriptMockSession{
		handler: func(cmd string) (string, string, error) {
			if strings.Contains(cmd, "no BIND9 configuration directories found") {
				return "", "no BIND9 configuration directories found to back up", errors.New("exit status 1")
			}
			return "", "", nil
		},
	}, "/var/lib/deka-dns/backups/pre-migration-bind9-test.tar.gz", func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "no BIND9 configuration directories found") {
		t.Fatalf("expected descriptive error on empty BIND9 backup paths, got: %v", err)
	}

	// DefaultVerifyFunc retries transient failure and checks word-boundary regex for :53.
	var attempts int
	var sawBoundaryRegex bool
	err = DefaultVerifyFunc(context.Background(), &scriptMockSession{
		handler: func(cmd string) (string, string, error) {
			if strings.Contains(cmd, "systemctl is-active --quiet deka-edge") {
				attempts++
				if attempts == 1 {
					return "", "", errors.New("activating")
				}
				return "", "", nil
			}
			if strings.Contains(cmd, `(:|\])53([^0-9]|$)`) {
				sawBoundaryRegex = true
			}
			return "", "", nil
		},
	}, TargetSpec{})
	if err != nil {
		t.Fatalf("expected DefaultVerifyFunc to succeed on retry: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("expected 2 verification attempts, got %d", attempts)
	}
	if !sawBoundaryRegex {
		t.Fatal("expected DefaultVerifyFunc to use word-boundary regex for port 53")
	}
}

func startFullTestSSHServer(t *testing.T) (addr string, hostSigner ssh.Signer, cleanup func()) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err = ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("signer from host key: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "valid-pass" {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("invalid password")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh test server: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)

				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unknown channel type")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go handleTestSSHSessionChannel(ch, chReqs)
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), hostSigner, func() {
		_ = ln.Close()
		<-done
	}
}

func handleTestSSHSessionChannel(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

			switch payload.Command {
			case "echo hello":
				_, _ = io.WriteString(ch, "hello\n")
				_, _ = io.WriteString(ch.Stderr(), "warn\n")
				var status [4]byte
				binary.BigEndian.PutUint32(status[:], 0)
				_, _ = ch.SendRequest("exit-status", false, status[:])
				return
			case "stream-and-cancel":
				// Continuously stream output to stdout/stderr while context cancels to stress -race.
				for i := 0; i < 200; i++ {
					if _, err := fmt.Fprintf(ch, "chunk-%d\n", i); err != nil {
						return
					}
					if _, err := fmt.Fprintf(ch.Stderr(), "err-%d\n", i); err != nil {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				var status [4]byte
				_, _ = ch.SendRequest("exit-status", false, status[:])
				return
			default:
				var status [4]byte
				binary.BigEndian.PutUint32(status[:], 1)
				_, _ = ch.SendRequest("exit-status", false, status[:])
				return
			}

		case "subsystem":
			var sub struct {
				Name string
			}
			if err := ssh.Unmarshal(req.Payload, &sub); err != nil || sub.Name != "sftp" {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			srv, err := sftp.NewServer(ch)
			if err != nil {
				return
			}
			_ = srv.Serve()
			return

		case "signal":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func TestSSHSessionExecSFTPAndCancelRace(t *testing.T) {
	t.Parallel()

	addr, hostSigner, cleanup := startFullTestSSHServer(t)
	defer cleanup()

	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	fp := ssh.FingerprintSHA256(hostSigner.PublicKey())

	dialer := SSHDialer{DialTimeout: 5 * time.Second}
	sess, err := dialer.Dial(context.Background(), TargetSpec{
		Host:               host,
		Port:               port,
		Username:           "root",
		Password:           "valid-pass",
		HostKeyFingerprint: fp,
	})
	if err != nil {
		t.Fatalf("SSHDialer.Dial failed: %v", err)
	}
	defer sess.Close()

	// 1. Exec success capturing stdout and stderr.
	stdout, stderr, err := sess.Run(context.Background(), "echo hello")
	if err != nil {
		t.Fatalf("Run echo hello failed: %v", err)
	}
	if stdout != "hello\n" || stderr != "warn\n" {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout, stderr)
	}

	// 2. Context cancellation mid-output must not trigger -race on stdout/stderr buffers.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, _, runErr := sess.Run(cancelCtx, "stream-and-cancel")
	if !errors.Is(runErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", runErr)
	}

	// 3. SFTP UploadBytes (0600), UploadFile (0755), DownloadFile, and maxBytes enforcement.
	tmpRoot := t.TempDir()
	remoteBytesPath := filepath.Join(tmpRoot, "nested", "config.yaml")
	if err := sess.UploadBytes(context.Background(), remoteBytesPath, []byte("node_name: ns1\n"), 0o600); err != nil {
		t.Fatalf("UploadBytes failed: %v", err)
	}
	info, err := os.Stat(remoteBytesPath)
	if err != nil {
		t.Fatalf("stat uploaded bytes file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected uploaded mode 0600, got %v", info.Mode().Perm())
	}

	localBin := filepath.Join(tmpRoot, "local-bin")
	if err := os.WriteFile(localBin, []byte("ELF-PAYLOAD"), 0o755); err != nil {
		t.Fatalf("write local bin: %v", err)
	}
	remoteBinPath := filepath.Join(tmpRoot, "bin", "deka-edge")
	if err := sess.UploadFile(context.Background(), localBin, remoteBinPath, 0o755); err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}
	binInfo, err := os.Stat(remoteBinPath)
	if err != nil {
		t.Fatalf("stat uploaded bin: %v", err)
	}
	if binInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected uploaded bin mode 0755, got %v", binInfo.Mode().Perm())
	}

	got, err := sess.DownloadFile(context.Background(), remoteBytesPath, 1024)
	if err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	if string(got) != "node_name: ns1\n" {
		t.Fatalf("DownloadFile content = %q", string(got))
	}

	if _, err := sess.DownloadFile(context.Background(), remoteBytesPath, 5); err == nil {
		t.Fatal("expected DownloadFile to fail when exceeding maxBytes")
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}

func TestProvisionNode_Ubuntu24UnboundSetupAndResolvedStub(t *testing.T) {
	t.Parallel()

	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")

	sess := newMockRemoteSession()
	sess.osRelease = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
	sess.arch = "x86_64"
	sess.unboundFound = false
	sess.unboundHintsOut = "HINTS:/usr/share/dns/root.hints\nKEY:/var/lib/unbound/root.key\nTRUST_IN_DROPIN:1\n"

	spec := TargetSpec{
		Host:              "103.180.196.170",
		Port:              22,
		Username:          "root",
		Password:          "secret-pass",
		TrustHostKey:      true,
		NodeName:          "ns2",
		AdvertiseAddr:     "103.180.196.170:8443",
		NodeRole:          config.RoleResolver,
		JoinToken:         "deka_join_tok_test_999",
		RollbackOnFailure: true,
	}

	verifyFn := func(_ context.Context, _ RemoteSession, _ TargetSpec) error {
		return nil
	}

	cfg := EngineConfig{
		ArtifactDir:   artDir,
		VerifyTimeout: 5 * time.Second,
	}

	if _, err := ProvisionNode(context.Background(), cfg, sess, spec, nil, verifyFn, nil); err != nil {
		t.Fatalf("ProvisionNode failed: %v", err)
	}

	var aptInstallDNSRootData bool
	var setupIdx, checkConfIdx, resolvconfDisableIdx, resolvedNoStubIdx, edgeRestartIdx int = -1, -1, -1, -1, -1
	for i, cmd := range sess.commands {
		if strings.Contains(cmd, "apt-get install") && strings.Contains(cmd, "dns-root-data") {
			aptInstallDNSRootData = true
		}
		if strings.Contains(cmd, "unbound-control-setup") && setupIdx < 0 {
			setupIdx = i
		}
		if strings.Contains(cmd, "unbound-checkconf") && checkConfIdx < 0 {
			checkConfIdx = i
		}
		if strings.Contains(cmd, "unbound-resolvconf.service") && resolvconfDisableIdx < 0 {
			resolvconfDisableIdx = i
		}
		if strings.Contains(cmd, "DNSStubListener=no") && resolvedNoStubIdx < 0 {
			resolvedNoStubIdx = i
		}
		if strings.Contains(cmd, "systemctl restart deka-edge") && edgeRestartIdx < 0 {
			edgeRestartIdx = i
		}
	}

	if !aptInstallDNSRootData {
		t.Fatalf("expected apt-get install to include dns-root-data; commands=%v", sess.commands)
	}
	if setupIdx < 0 || checkConfIdx < 0 || setupIdx >= checkConfIdx {
		t.Fatalf("expected unbound-control-setup before unbound-checkconf (setup=%d, checkconf=%d)", setupIdx, checkConfIdx)
	}
	if resolvconfDisableIdx < 0 {
		t.Fatalf("expected unbound-resolvconf.service to be disabled")
	}
	if resolvedNoStubIdx < 0 || edgeRestartIdx < 0 || resolvedNoStubIdx >= edgeRestartIdx {
		t.Fatalf("expected DNSStubListener=no before systemctl restart deka-edge (resolved=%d, edge=%d)", resolvedNoStubIdx, edgeRestartIdx)
	}

	confBytes, ok := sess.files["/etc/unbound/unbound.conf.d/deka-dns.conf"]
	if !ok {
		t.Fatalf("missing /etc/unbound/unbound.conf.d/deka-dns.conf")
	}
	if strings.Contains(string(confBytes), "auto-trust-anchor-file:") {
		t.Fatalf("expected auto-trust-anchor-file omitted when TRUST_IN_DROPIN:1 is present, got:\n%s", string(confBytes))
	}
}
