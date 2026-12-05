# Deka-DNS Milestone 1: Core Cluster, PKI/mTLS, Storage & Auth/RBAC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the single-binary Go control-plane core of Deka-DNS (`deka-dns`) with pure-Go SQLite (`WAL`) storage, ECDSA P-256 Cluster PKI with single-port `:8443` SNI TLS separation, Argon2id/JWT RBAC authentication, Join Token onboarding, quorum-free Lamport/LWW peer gossip with `Pending Sync` drift tracking, transparent mTLS HTTP+WebSocket reverse proxy, and partial-failure-tolerant cluster fan-out.

**Architecture:** Every DNS server runs the identical `deka-dns` binary backed by a local SQLite database (`modernc.org/sqlite`, `WAL` mode). A single HTTPS listener on `:8443` uses `tls.Config.GetConfigForClient` SNI routing to enforce strict mTLS for peer traffic (`*.deka.internal`), CA-pinned bootstrap TLS for initial joins (`bootstrap.deka.internal`), and prompt-free TLS (`NoClientCert`, supporting custom UI certs) for browsers. Lightweight cluster state (peers, users, policy metadata, audit summaries) converges via 10-second Lamport+LWW gossip without quorum lockout, while per-node APIs proxy transparently over mTLS with HMAC-signed actor headers and cluster APIs fan out in parallel.

**Tech Stack:** Go `1.26+` (`CGO_ENABLED=0`), `modernc.org/sqlite`, `golang.org/x/crypto/argon2`, `github.com/gorilla/websocket`, `gopkg.in/yaml.v3`, standard library `net/http`, `net/http/httputil`, `crypto/tls`, `embed`.

**Spec:** [docs/superpowers/specs/2026-12-05-deka-dns-design.md](../specs/2026-12-05-deka-dns-design.md)

### Milestone Roadmap (5 Independent Plans)
1. **Plan 1 (this document):** Core Cluster, PKI/mTLS, Storage & Auth/RBAC (`2026-12-05-01-core-cluster.md`)
2. **Plan 2:** Rust Data Plane (`deka-edge`) (`2026-12-05-02-rust-dns-edge.md`)
3. **Plan 3:** Komdigi RPZ Sync, Unbound Manager, Block Page & Policy Distribution (`2026-12-05-03-komdigi-unbound-blockpage.md`)
4. **Plan 4:** ISP-Scale Telemetry Engine, Accessed Domains Explorer & Alerting (`2026-12-05-04-telemetry-domains-alerts.md`)
5. **Plan 5:** Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI (`2026-12-05-05-provisioner-lab-webui.md`)

## Global Constraints

- **Workspace & Toolchain:** Project root `/home/dhedhy/Project/Deka-DNS`; Go `1.26+` (`/home/dhedhy/Apps/go-sdk/go/bin/go`); `CGO_ENABLED=0` static binary (`deka-dns`) targeting `linux/amd64` and `linux/arm64`.
- **Single-Binary Packaging:** Pure-Go SQLite (`modernc.org/sqlite`) in `WAL` mode and embedded UI assets via `//go:embed`; zero external runtime dependencies.
- **Single Port `:8443`:** Default cluster & web port `8443/tcp`; SNI split via `GetConfigForClient` so browsers NEVER get a client-certificate pop-up (`NoClientCert`) while peer traffic requires `RequireAndVerifyClientCert` against Cluster Root CA.
- **No SPOF & No Quorum Lockout:** Every node runs the same binary and retains full local autonomy when 2/4 or 3/4 peers are offline.
- **Strictly Imperative Policy Sync:** Gossip syncs `cluster_policies` metadata (`target_policy_version`) only; it NEVER automatically pushes snapshots to `deka-edge` or reloads `unbound` on a reconnecting node. Nodes with `applied_policy_version < target_policy_version` report `pending_sync`.
- **Security Defaults:** ECDSA P-256 PKI keys stored with `0600` permissions in `<DataDir>/pki/`; passwords hashed with Argon2id; session cookies `HttpOnly`, `Secure`, `SameSite=Lax`; RBAC roles strictly `admin`, `operator`, `viewer`.
- **CLI Subcommands:** `deka-dns serve`, `deka-dns join`, `deka-dns reset-admin`, `deka-dns version`.

## Review Focus

1. **Custom browser UI cert vs Join Token CA pinning:** When a node serves a custom/Let's Encrypt cert for browser HTTPS, a joining node pinning `ca_sha256` must still receive the Cluster CA-signed leaf cert over SNI `bootstrap.deka.internal`, while browsers receive the custom cert with `NoClientCert`. *(Pinned in Task 3)*
2. **Actor-header spoofing & replay on proxied endpoints:** An unauthenticated or `viewer` browser client injecting `X-Deka-Actor-Role: admin` headers directly must be rejected/stripped, and even over mTLS an actor header with an invalid HMAC or timestamp skew > 30s must return `401`. *(Pinned in Task 4 & Task 7)*
3. **Concurrent single-use Join Token race & last-admin lockout:** Concurrent `/api/v1/cluster/join` requests using the same single-use token must admit at most one node (atomic SQLite conditional update), and deleting or demoting the last active `admin` user must fail with `409 Conflict`. *(Pinned in Task 5 & Task 7)*
4. **Equal-Lamport tie-breaking & tombstone resurrection after partition:** Partitioned nodes modifying the same record at identical Lamport clocks must deterministically converge (`UpdatedBy` lexicographic tie-break), and deleted records (`deleted=1`) must never be resurrected by stale gossip. *(Pinned in Task 6)*
5. **Even-node partition (3 of 4 nodes offline) & WebSocket upgrade over mTLS:** With 3 of 4 peers dead, `/api/v1/cluster/overview` must still return `200 OK` within the 3s per-peer timeout with partial results, local writes must succeed without blocking, and `/api/v1/nodes/{peer}/ws/ping` must upgrade (`101 Switching Protocols`) over mTLS without HTTP/2 ALPN interference. *(Pinned in Task 7 & Task 8)*

---

## File Map

- Create: `go.mod`, `Makefile`, `.gitignore` — Go module, static build/cross-compile targets, git hygiene.
- Create: `web/embed.go`, `web/dist/index.html` — `//go:embed` placeholder UI replaced in Plan 5.
- Create: `internal/config/config.go`, `internal/config/config_test.go` — Config struct, defaults, YAML loader, validation.
- Create: `internal/store/migrations/001_init.sql`, `internal/store/db.go`, `internal/store/models.go`, `internal/store/db_test.go` — SQLite WAL connection, embedded migration runner, repositories.
- Create: `internal/pki/pki.go`, `internal/pki/sni.go`, `internal/pki/pki_test.go` — Cluster Root CA, CSR/leaf issuance, file persistence (`0600`), SNI `GetConfigForClient`, mTLS & bootstrap transports.
- Create: `internal/auth/password.go`, `internal/auth/jwt.go`, `internal/auth/middleware.go`, `internal/auth/auth_test.go` — Argon2id, HMAC-SHA256 JWT + cookies, RBAC hierarchy, signed `X-Deka-Actor-*` headers.
- Create: `internal/cluster/token.go`, `internal/cluster/join.go`, `internal/cluster/gossip.go`, `internal/cluster/cluster_test.go` — Join Token encode/decode/consume, bootstrap join client/handler, Lamport+LWW gossip merge, heartbeat loop, policy drift status.
- Create: `internal/api/server.go`, `internal/api/auth_handlers.go`, `internal/api/cluster_handlers.go`, `internal/api/proxy.go`, `internal/api/fanout.go`, `internal/api/api_test.go` — HTTP mux, auth/user/token/policy/audit handlers, transparent HTTP+WS mTLS reverse proxy, parallel cluster fan-out.
- Create: `cmd/deka-dns/main.go`, `cmd/deka-dns/main_test.go` — CLI (`serve`, `join`, `reset-admin`, `version`) and 4-node in-process E2E verification.

---

### Task 1: Project Bootstrap, Config Loader & Embedded UI Placeholder

**Files:**
- Create: `go.mod`
- Create: `.gitignore`
- Create: `Makefile`
- Create: `web/embed.go`
- Create: `web/dist/index.html`
- Create: `internal/config/config.go`
- Test: `internal/config/config_test.go`

**Interfaces:**
- Consumes: none (first task)
- Produces:
  - `package config`:
    - `type NodeRole string` with constants `RoleRPZPuller = "rpz_puller"`, `RoleRPZMirror = "rpz_mirror"`, `RoleResolver = "resolver"`
    - `type Config struct { DataDir, ListenAddr, AdvertiseAddr, NodeName string; NodeRole NodeRole; CustomTLSCert, CustomTLSKey string; HeartbeatInterval, PeerTimeout time.Duration }`
    - `func Default() Config`
    - `func Load(path string) (Config, error)`
    - `func (c Config) Validate() error`
  - `package web`:
    - `func DistFS() (fs.FS, error)` (returns `fs.Sub` rooted at `dist`)

- [ ] **Step 1: Initialize repository scaffolding (`go.mod`, `.gitignore`, `Makefile`, `web/`)**

Initialize git in `/home/dhedhy/Project/Deka-DNS` if `.git` does not exist, then create:
- `go.mod` with module `github.com/deka-dns/deka-dns` and `go 1.26`.
- `.gitignore` ignoring `/bin/`, `*.db`, `*.db-wal`, `*.db-shm`, `coverage.out`, `.DS_Store`.
- `Makefile` with targets:
  - `build`: `CGO_ENABLED=0 go build -ldflags "-s -w -X main.Version=$(VERSION)" -o bin/deka-dns ./cmd/deka-dns`
  - `build-linux-arm64`: `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "-s -w -X main.Version=$(VERSION)" -o bin/deka-dns-linux-arm64 ./cmd/deka-dns`
  - `test`: `go test -race ./...`
  - `vet`: `go vet ./...`
- `web/dist/index.html` containing a minimal valid HTML5 page (`<title>Deka-DNS</title>`) and `web/embed.go` using `//go:embed all:dist` exposing `DistFS() (fs.FS, error)`.

Fetch dependencies:
```bash
go get modernc.org/sqlite golang.org/x/crypto/argon2 github.com/gorilla/websocket gopkg.in/yaml.v3
```

- [ ] **Step 2: Write the failing tests in `internal/config/config_test.go`**

```go
package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigValues(t *testing.T) {
	cfg := Default()
	if cfg.DataDir != "/var/lib/deka-dns" {
		t.Fatalf("expected DataDir /var/lib/deka-dns, got %q", cfg.DataDir)
	}
	if cfg.ListenAddr != ":8443" {
		t.Fatalf("expected ListenAddr :8443, got %q", cfg.ListenAddr)
	}
	if cfg.HeartbeatInterval != 10*time.Second {
		t.Fatalf("expected HeartbeatInterval 10s, got %v", cfg.HeartbeatInterval)
	}
	if cfg.PeerTimeout != 3*time.Second {
		t.Fatalf("expected PeerTimeout 3s, got %v", cfg.PeerTimeout)
	}
	if cfg.NodeRole != RoleResolver {
		t.Fatalf("expected default role resolver, got %q", cfg.NodeRole)
	}
}

func TestLoadFromYAMLAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw := "data_dir: " + dir + "\nlisten_addr: 0.0.0.0:9443\nadvertise_addr: 10.0.0.1:9443\nnode_name: ns1\nnode_role: rpz_puller\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.NodeName != "ns1" || cfg.NodeRole != RoleRPZPuller || cfg.ListenAddr != "0.0.0.0:9443" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	bad := cfg
	bad.NodeRole = "master"
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for invalid node_role")
	}

	partialTLS := cfg
	partialTLS.CustomTLSCert = "/tmp/ui.crt"
	partialTLS.CustomTLSKey = ""
	if err := partialTLS.Validate(); err == nil {
		t.Fatal("expected error when only one of custom_tls_cert/custom_tls_key is set")
	}
}
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `go test -v ./internal/config/...`
Expected: FAIL with undefined `Default`, `Load`, `RoleResolver`, etc.

- [ ] **Step 4: Implement `internal/config/config.go`**

Implement `NodeRole`, `Config` (with `yaml` struct tags matching the test), `Default()`, `Load(path string) (Config, error)` (starting from `Default()` and overlaying YAML when `path != ""`), and `(c Config) Validate() error` (non-empty `DataDir`, `ListenAddr`, valid `NodeRole`, `HeartbeatInterval > 0`, `PeerTimeout > 0`, and `CustomTLSCert`/`CustomTLSKey` either both set or both empty).

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test -race -v ./internal/config/... ./web/...`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add go.mod go.sum .gitignore Makefile web/ internal/config/
git commit -m "chore: bootstrap Go module, config loader, and embedded UI placeholder"
```

---

### Task 2: SQLite WAL Store & Embedded Schema Migrations

**Files:**
- Create: `internal/store/migrations/001_init.sql`
- Create: `internal/store/models.go`
- Create: `internal/store/db.go`
- Test: `internal/store/db_test.go`

**Interfaces:**
- Consumes: `modernc.org/sqlite`
- Produces:
  - `package store`:
    - `type Store struct`
    - `func Open(dbPath string) (*Store, error)`
    - `func (s *Store) Close() error`
    - `func (s *Store) GetMeta(ctx context.Context, key string) (string, bool, error)`
    - `func (s *Store) SetMeta(ctx context.Context, key, value string) error`
    - `func (s *Store) NextLamport(ctx context.Context) (int64, error)`
    - `func (s *Store) AdvanceLamport(ctx context.Context, remote int64) (int64, error)`
    - Models: `Peer`, `User`, `JoinToken`, `ClusterPolicy`, `AuditLog`, `GossipState`
    - Peer methods: `UpsertPeer`, `ListPeers(ctx, includeDeleted bool)`, `GetPeer(ctx, nodeID)`, `UpdatePeerHeartbeat(ctx, nodeID, status, edgeVersion string, appliedPolicyVer, seenAt int64)`
    - User methods: `UpsertUser`, `GetUserByUsername`, `GetUserByID`, `ListUsers(ctx, includeDeleted bool)`, `CountActiveUsers`, `CountActiveAdmins`
    - Join token methods: `CreateJoinToken`, `ListJoinTokens`, `RevokeJoinToken`, `ConsumeJoinToken(ctx, tokenID, secretHash string, nowUnix int64) (*JoinToken, error)` (atomic single-use check + increment in one SQL `UPDATE ... WHERE` transaction)
    - Policy methods: `UpsertClusterPolicy`, `GetClusterPolicy`, `ListClusterPolicies`, `MaxTargetPolicyVersion`
    - Audit methods: `InsertAuditLog` (idempotent `INSERT OR IGNORE`), `ListAuditLogs(ctx, limit int)`
    - Snapshot method: `ExportGossipState(ctx context.Context, auditLimit int) (GossipState, error)`

- [ ] **Step 1: Write `internal/store/migrations/001_init.sql`**

Create the initial schema with exact tables and constraints:
```sql
CREATE TABLE IF NOT EXISTS node_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peers (
    node_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    advertise_addr TEXT NOT NULL,
    role TEXT NOT NULL,
    edge_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'offline',
    last_seen_at INTEGER NOT NULL DEFAULT 0,
    applied_policy_version INTEGER NOT NULL DEFAULT 0,
    target_policy_version INTEGER NOT NULL DEFAULT 0,
    updated_lamport INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT '',
    deleted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer')),
    disabled INTEGER NOT NULL DEFAULT 0,
    updated_lamport INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT '',
    deleted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS join_tokens (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cluster_policies (
    key TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_lamport INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    node_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    origin_node_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts DESC);
```

- [ ] **Step 2: Write the failing tests in `internal/store/db_test.go`**

```go
package store

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestOpenWALAndIdempotentMigrations(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "deka-dns.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	var mode string
	if err := st.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", mode)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open must be idempotent.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer st2.Close()
}

func TestLamportClockAndRepositories(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	c1, err := st.NextLamport(ctx)
	if err != nil || c1 != 1 {
		t.Fatalf("expected lamport 1, got %d, err=%v", c1, err)
	}
	c2, err := st.AdvanceLamport(ctx, 10)
	if err != nil || c2 != 11 {
		t.Fatalf("expected lamport 11 after remote 10, got %d, err=%v", c2, err)
	}

	u := User{ID: "u1", Username: "admin", PasswordHash: "$argon2id$stub", Role: "admin", UpdatedLamport: c2, UpdatedBy: "n1"}
	if err := st.UpsertUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	nAdmins, err := st.CountActiveAdmins(ctx)
	if err != nil || nAdmins != 1 {
		t.Fatalf("expected 1 active admin, got %d, err=%v", nAdmins, err)
	}
}

func TestConsumeJoinTokenAtomicSingleUse(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	tok := JoinToken{
		ID:         "tok-1",
		SecretHash: "sha256-abc",
		CreatedBy:  "admin",
		CreatedAt:  1000,
		ExpiresAt:  2000,
		MaxUses:    1,
	}
	if err := st.CreateJoinToken(ctx, tok); err != nil {
		t.Fatal(err)
	}

	var succeeded atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.ConsumeJoinToken(ctx, "tok-1", "sha256-abc", 1500); err == nil {
				succeeded.Add(1)
			}
		}()
	}
	wg.Wait()
	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent consumer to succeed, got %d", succeeded.Load())
	}
}
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `go test -v ./internal/store/...`
Expected: FAIL with undefined `Open`, `User`, `JoinToken`, etc.

- [ ] **Step 4: Implement `internal/store/models.go` and `internal/store/db.go`**

- Register pure-Go driver `_ "modernc.org/sqlite"`.
- In `Open(dbPath string)`: create parent dir (`0700`), open SQLite, set `db.SetMaxOpenConns(1)` (eliminates `SQLITE_BUSY` across goroutines while preserving WAL), apply pragmas (`journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=NORMAL`), create `schema_migrations`, embed `migrations/*.sql` via `//go:embed migrations/*.sql`, and apply unapplied migrations in lexicographic version order inside a transaction.
- Implement `ConsumeJoinToken` using a single conditional SQL `UPDATE join_tokens SET used_count = used_count + 1 WHERE id = ? AND secret_hash = ? AND revoked = 0 AND expires_at > ? AND used_count < max_uses` and verify `RowsAffected() == 1` (returning sentinel `ErrInvalidJoinToken` otherwise).
- Implement all remaining repository methods declared in `Interfaces`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test -race -v ./internal/store/...`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add internal/store/
git commit -m "feat(store): add pure-Go SQLite WAL store, migrations, and repositories"
```

---

### Task 3: Cluster PKI (ECDSA P-256) & Single-Port `:8443` SNI TLS Split

**Files:**
- Create: `internal/pki/pki.go`
- Create: `internal/pki/sni.go`
- Test: `internal/pki/pki_test.go`

**Interfaces:**
- Consumes: standard library `crypto/ecdsa`, `crypto/elliptic`, `crypto/x509`, `crypto/tls`
- Produces:
  - `package pki`:
    - Constants: `InternalDomainSuffix = ".deka.internal"`, `BootstrapSNI = "bootstrap.deka.internal"`
    - `func PeerSNI(nodeID string) string` (returns `<nodeID>.deka.internal`)
    - `type Bundle struct { CACertPEM, CAKeyPEM, NodeCertPEM, NodeKeyPEM []byte; CASHA256 string }`
    - `func InitClusterCA(dir, clusterID, nodeID, advertiseHost string) (*Bundle, error)`
    - `func LoadBundle(dir string) (*Bundle, error)`
    - `func SaveBundle(dir string, b *Bundle) error` (creates dir `0700`, writes `*.key` as `0600` and `*.crt` as `0644`)
    - `func GenerateNodeCSR(nodeID, advertiseHost string) (csrPEM, keyPEM []byte, err error)`
    - `func SignNodeCSR(caCertPEM, caKeyPEM, csrPEM []byte, expectedNodeID string) (leafCertPEM []byte, err error)`
    - `func FingerprintSHA256(certPEM []byte) (string, error)`
    - `func NewSNITLSConfig(bundle *Bundle, customUICertPath, customUIKeyPath string) (*tls.Config, error)`
    - `func NewPeerTransport(bundle *Bundle, targetNodeID string, dialTimeout time.Duration) (*http.Transport, error)`
    - `func NewBootstrapTransport(expectedCASHA256 string, dialTimeout time.Duration) *http.Transport`
    - `func ExtractPeerNodeID(state *tls.ConnectionState) (string, bool)`

- [ ] **Step 1: Write the failing tests in `internal/pki/pki_test.go`**

Pin all 3 SNI paths including **Review Focus #1** (custom browser UI cert alongside CA-pinned `bootstrap.deka.internal` and strict mTLS `<nodeId>.deka.internal`):

```go
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSelfSignedUICert(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "ui.crt")
	keyPath := filepath.Join(dir, "ui.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

func TestInitCAFilePermissionsAndCSRSigning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	b, err := InitClusterCA(dir, "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatalf("InitClusterCA failed: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected ca.key mode 0600, got %o", perm)
	}
	csr, _, err := GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignNodeCSR(b.CACertPEM, b.CAKeyPEM, csr, "node-WRONG"); err == nil {
		t.Fatal("expected error when CSR SAN does not match expectedNodeID")
	}
	leaf, err := SignNodeCSR(b.CACertPEM, b.CAKeyPEM, csr, "node-2")
	if err != nil {
		t.Fatalf("SignNodeCSR failed: %v", err)
	}
	if len(leaf) == 0 {
		t.Fatal("expected non-empty signed leaf cert")
	}
}

func TestSNISplitCustomUICertBootstrapAndPeerMTLS(t *testing.T) {
	dir := t.TempDir()
	b1, err := InitClusterCA(filepath.Join(dir, "n1"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	csr2, key2, err := GenerateNodeCSR("n2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "n2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := &Bundle{CACertPEM: b1.CACertPEM, CAKeyPEM: b1.CAKeyPEM, NodeCertPEM: leaf2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}

	uiCert, uiKey := writeSelfSignedUICert(t, dir, "dns.deka.net.id")
	tlsCfg, err := NewSNITLSConfig(b1, uiCert, uiKey)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := ExtractPeerNodeID(r.TLS); ok {
			w.Header().Set("X-Peer-ID", id)
		}
		w.WriteHeader(http.StatusOK)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	addr := ln.Addr().String()

	// 1. Browser SNI -> custom UI cert, NoClientCert, no peer identity.
	browserClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "dns.deka.net.id", InsecureSkipVerify: true},
	}}
	resp, err := browserClient.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("browser TLS failed: %v", err)
	}
	if resp.TLS.PeerCertificates[0].Subject.CommonName != "dns.deka.net.id" {
		t.Fatalf("expected custom UI cert, got CN=%s", resp.TLS.PeerCertificates[0].Subject.CommonName)
	}
	resp.Body.Close()

	// 2. Bootstrap SNI -> Cluster CA chain verified by CA SHA-256 even though custom UI cert is configured.
	bootClient := &http.Client{Transport: NewBootstrapTransport(b1.CASHA256, 2*time.Second)}
	resp, err = bootClient.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("bootstrap TLS failed: %v", err)
	}
	resp.Body.Close()

	// 2b. Wrong CA fingerprint must fail.
	badBoot := &http.Client{Transport: NewBootstrapTransport("0000", 2*time.Second)}
	if _, err := badBoot.Get("https://" + addr + "/"); err == nil {
		t.Fatal("expected bootstrap TLS to reject mismatched CA fingerprint")
	}

	// 3. Peer SNI without client cert must fail handshake.
	noCertPeer := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: PeerSNI("n1"), InsecureSkipVerify: true},
	}}
	if _, err := noCertPeer.Get("https://" + addr + "/"); err == nil {
		t.Fatal("expected peer SNI without client cert to fail mTLS handshake")
	}

	// 4. Peer SNI with valid n2 leaf cert must succeed and identify n2.
	peerTr, err := NewPeerTransport(b2, "n1", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = (&http.Client{Transport: peerTr}).Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("peer mTLS failed: %v", err)
	}
	if got := resp.Header.Get("X-Peer-ID"); got != "n2" {
		t.Fatalf("expected X-Peer-ID n2, got %q", got)
	}
	resp.Body.Close()
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -v ./internal/pki/...`
Expected: FAIL with undefined package symbols.

- [ ] **Step 3: Implement `internal/pki/pki.go` and `internal/pki/sni.go`**

Key implementation details:
- ECDSA P-256 (`elliptic.P256()`) for Cluster Root CA (10-year validity, `IsCA: true`, `KeyUsageCertSign | KeyUsageCRLSign`) and node leaf certs (5-year validity, `ExtKeyUsageServerAuth | ExtKeyUsageClientAuth`).
- Leaf cert DNS SANs: `[]string{PeerSNI(nodeID), BootstrapSNI, "localhost"}` plus `advertiseHost` (if IP, add to `IPAddresses`; else add to `DNSNames`) plus `127.0.0.1` and `::1`.
- In `NewSNITLSConfig`: append `CACertPEM` to `nodeCert` chain so bootstrap clients always see the Cluster Root CA certificate in `rawCerts` and can verify both leaf signature AND Root CA SHA-256 fingerprint.
- `GetConfigForClient(chi *tls.ClientHelloInfo)`:
  - `chi.ServerName == BootstrapSNI` → `MinVersion: tls.VersionTLS13`, `Certificates: [nodeCertWithCA]`, `ClientAuth: tls.NoClientCert`, `NextProtos: []string{"http/1.1"}`.
  - `strings.HasSuffix(chi.ServerName, InternalDomainSuffix)` → `MinVersion: tls.VersionTLS13`, `Certificates: [nodeCertWithCA]`, `ClientCAs: caPool`, `ClientAuth: tls.RequireAndVerifyClientCert`, `NextProtos: []string{"http/1.1"}` (disabling `h2` on internal peer connections ensures `httputil.ReverseProxy` WebSocket `101` upgrades work seamlessly).
  - Otherwise (IP or custom browser hostname) → `MinVersion: tls.VersionTLS12`, `Certificates: [uiCert]`, `ClientAuth: tls.NoClientCert`.
- `NewPeerTransport`: sets `ServerName: PeerSNI(targetNodeID)`, `RootCAs: caPool`, `Certificates: [nodeCert]`, `ForceAttemptHTTP2: false`, `TLSNextProto: make(map[string]func(string, *tls.Conn) http.RoundTripper)`.
- `NewBootstrapTransport`: sets `ServerName: BootstrapSNI`, `InsecureSkipVerify: true` combined with strict `VerifyPeerCertificate` that verifies the presented leaf cert chains to a root cert whose SHA-256 equals `expectedCASHA256` and matches `BootstrapSNI`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race -v ./internal/pki/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/pki/
git commit -m "feat(pki): implement ECDSA P-256 cluster CA and single-port SNI TLS split"
```

---

### Task 4: Authentication (Argon2id + JWT Cookie), RBAC & Signed Proxy Actor Headers

**Files:**
- Create: `internal/auth/password.go`
- Create: `internal/auth/jwt.go`
- Create: `internal/auth/middleware.go`
- Test: `internal/auth/auth_test.go`

**Interfaces:**
- Consumes: `internal/pki.ExtractPeerNodeID`, `golang.org/x/crypto/argon2`
- Produces:
  - `package auth`:
    - `type Role string` with `RoleAdmin = "admin"`, `RoleOperator = "operator"`, `RoleViewer = "viewer"`
    - `func (r Role) Allows(required Role) bool` (`admin` >= `operator` >= `viewer`)
    - `const SessionCookieName = "deka_session"`
    - `func HashPassword(plain string) (string, error)` (Argon2id `t=3, m=65536, p=2, keyLen=32`, PHC string)
    - `func VerifyPassword(plain, encoded string) (bool, error)` (constant-time)
    - `type Claims struct { UserID, Username string; Role Role; Exp int64 }`
    - `type TokenManager struct` with `NewTokenManager(secret []byte, ttl time.Duration) *TokenManager`, `Issue(userID, username string, role Role) (string, error)`, `Verify(token string) (Claims, error)`, `SetSessionCookie(w, token)`, `ClearSessionCookie(w)`
    - `func StripActorHeaders(h http.Header)`
    - `func SignActorHeaders(h http.Header, secret []byte, c Claims, now time.Time)` (sets `X-Deka-Actor-Id`, `X-Deka-Actor-User`, `X-Deka-Actor-Role`, `X-Deka-Actor-Ts`, `X-Deka-Actor-Sig`)
    - `func VerifyActorHeaders(h http.Header, secret []byte, now time.Time) (Claims, error)` (enforces `±30s` skew and HMAC-SHA256)
    - `func Authenticate(tm *TokenManager, isPeerMTLS func(*http.Request) bool) func(http.Handler) http.Handler`
    - `func RequireRole(min Role) func(http.Handler) http.Handler`
    - `func ClaimsFromContext(ctx context.Context) (Claims, bool)`

- [ ] **Step 1: Write the failing tests in `internal/auth/auth_test.go`**

Includes **Review Focus #2** (actor-header spoofing and replay rejection):

```go
package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	h, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected PHC format: %s", h)
	}
	ok, err := VerifyPassword("s3cr3t-pass!", h)
	if err != nil || !ok {
		t.Fatalf("expected valid password verify, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong", h)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail")
	}
}

func TestJWTSessionAndRBACAndActorHeaderSpoofing(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tm := NewTokenManager(secret, time.Hour)

	viewerTok, err := tm.Issue("u2", "viewer1", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	adminOnly := Authenticate(tm, func(r *http.Request) bool { return r.Header.Get("X-Test-MTLS") == "1" })(
		RequireRole(RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})),
	)

	// 1. Browser viewer attempting to spoof X-Deka-Actor-Role: admin must get 403.
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: viewerTok})
	SignActorHeaders(req.Header, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, time.Now())
	rec := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-mTLS request spoofs signed actor headers, got %d", rec.Code)
	}

	// 2. Peer mTLS with valid fresh signed admin headers must get 200.
	req2 := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req2.Header.Set("X-Test-MTLS", "1")
	SignActorHeaders(req2.Header, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, time.Now())
	rec2 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid mTLS signed actor headers, got %d", rec2.Code)
	}

	// 3. Peer mTLS with stale (>30s) actor headers must get 401.
	req3 := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req3.Header.Set("X-Test-MTLS", "1")
	SignActorHeaders(req3.Header, secret, Claims{UserID: "u1", Username: "admin", Role: RoleAdmin}, time.Now().Add(-60*time.Second))
	rec3 := httptest.NewRecorder()
	adminOnly.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale actor headers, got %d", rec3.Code)
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -v ./internal/auth/...`
Expected: FAIL with undefined symbols.

- [ ] **Step 3: Implement `internal/auth/password.go`, `internal/auth/jwt.go`, and `internal/auth/middleware.go`**

- `jwt.go`: Standard HS256 JWT (`base64url(header).base64url(payload).base64url(hmac)`) with `hmac.Equal` and `Exp` validation. `SetSessionCookie` sets `HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, Path: "/"`.
- `middleware.go`: `Authenticate` checks `isPeerMTLS(r)` first; if true and `X-Deka-Actor-Sig` is present, validates via `VerifyActorHeaders` (rejecting with `401` on bad sig/skew). Otherwise strips any `X-Deka-Actor-*` headers and authenticates via `deka_session` cookie or `Authorization: Bearer <token>`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race -v ./internal/auth/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/auth/
git commit -m "feat(auth): add Argon2id hashing, HS256 session cookies, RBAC, and signed proxy actor headers"
```

---

### Task 5: Join Token Lifecycle & Bootstrap Join Protocol

**Files:**
- Create: `internal/cluster/token.go`
- Create: `internal/cluster/join.go`
- Test: `internal/cluster/join_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, `internal/pki.*`, `internal/config.NodeRole`
- Produces:
  - `package cluster`:
    - `type JoinTokenPayload struct { ClusterID, SeedAddr, CASHA256, TokenID, BootstrapSecret string; ExpiresAt int64 }`
    - `func EncodeJoinToken(p JoinTokenPayload) (string, error)` (prefixed `deka_join_`)
    - `func DecodeJoinToken(raw string) (JoinTokenPayload, error)`
    - `type JoinRequest struct { TokenID, BootstrapSecret, NodeID, NodeName, AdvertiseAddr, Role, CSRPEM string }`
    - `type JoinResponse struct { ClusterID, CACertPEM, CAKeyPEM, LeafCertPEM, JWTSecret string; InitialState store.GossipState }`
    - `type Manager struct` with `NewManager(st *store.Store, bundle *pki.Bundle, selfID, clusterID, nodeName, advertiseAddr string, role config.NodeRole, peerTimeout time.Duration) *Manager`
    - `func (m *Manager) CreateJoinToken(ctx context.Context, actor string, ttl time.Duration, maxUses int) (tokenString string, meta store.JoinToken, err error)`
    - `func (m *Manager) HandleJoin(ctx context.Context, req JoinRequest) (JoinResponse, error)`
    - `func JoinCluster(ctx context.Context, rawToken, dataDir, nodeName, advertiseAddr string, role config.NodeRole) (nodeID string, err error)`

- [ ] **Step 1: Write the failing tests in `internal/cluster/join_test.go`**

```go
package cluster

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

func TestJoinTokenRoundTrip(t *testing.T) {
	in := JoinTokenPayload{
		ClusterID: "c-1", SeedAddr: "10.0.0.1:8443", CASHA256: "deadbeef",
		TokenID: "t-1", BootstrapSecret: "sec-1", ExpiresAt: 9999999999,
	}
	enc, err := EncodeJoinToken(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeJoinToken(enc)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("mismatch: %+v vs %+v", out, in)
	}
}

func TestHandleJoinSingleUseAndStateTransfer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.SetMeta(ctx, "jwt_secret", "super-secret-jwt-key-32-bytes-!!")
	b1, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b1, "node-1", "cluster-1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 3*time.Second)

	rawTok, _, err := mgr.CreateJoinToken(ctx, "admin", time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DecodeJoinToken(rawTok)
	if err != nil {
		t.Fatal(err)
	}
	csr, _, err := pki.GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	resp, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
		NodeID: "node-2", NodeName: "ns2", AdvertiseAddr: "127.0.0.1:8444",
		Role: string(config.RoleRPZMirror), CSRPEM: string(csr),
	})
	if err != nil {
		t.Fatalf("first HandleJoin failed: %v", err)
	}
	if resp.ClusterID != "cluster-1" || resp.JWTSecret == "" || resp.LeafCertPEM == "" {
		t.Fatalf("incomplete JoinResponse: %+v", resp)
	}

	// Second join with same single-use token must fail.
	if _, err := mgr.HandleJoin(ctx, JoinRequest{
		TokenID: parsed.TokenID, BootstrapSecret: parsed.BootstrapSecret,
		NodeID: "node-3", NodeName: "ns3", AdvertiseAddr: "127.0.0.1:8445",
		Role: string(config.RoleRPZMirror), CSRPEM: string(csr),
	}); err == nil {
		t.Fatal("expected second use of single-use join token to fail")
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -v ./internal/cluster/...`
Expected: FAIL with undefined symbols.

- [ ] **Step 3: Implement `internal/cluster/token.go` and `internal/cluster/join.go`**

- Hash `BootstrapSecret` with SHA-256 hex before storing/verifying in `store.ConsumeJoinToken`.
- `HandleJoin` consumes the token atomically, validates & signs `CSRPEM` with `pki.SignNodeCSR`, registers the joining peer in `peers` with bumped Lamport clock, records an audit log entry (`cluster.node_join`), and returns `JoinResponse` with `ExportGossipState(ctx, 500)`.
- `JoinCluster` decodes the token, generates a new UUID `nodeID`, generates CSR+key, POSTs to `https://<seed_addr>/api/v1/cluster/join` using `pki.NewBootstrapTransport(payload.CASHA256, 10*time.Second)`, saves PKI bundle (`0600` keys) to `<dataDir>/pki`, opens `<dataDir>/deka-dns.db`, stores `node_meta` (`node_id`, `cluster_id`, `jwt_secret`, `node_name`, `advertise_addr`, `node_role`, `applied_policy_version=0`), and imports `InitialState`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race -v ./internal/cluster/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/cluster/token.go internal/cluster/join.go internal/cluster/join_test.go
git commit -m "feat(cluster): implement Join Token lifecycle and bootstrap join protocol"
```

---

### Task 6: Lamport Clock + LWW Gossip Engine, Heartbeat & Pending Sync Drift

**Files:**
- Create: `internal/cluster/gossip.go`
- Test: `internal/cluster/gossip_test.go`

**Interfaces:**
- Consumes: `internal/cluster.Manager`, `internal/store.*`, `internal/pki.NewPeerTransport`
- Produces:
  - `package cluster`:
    - `const PeerOfflineThreshold = 30 * time.Second`
    - `type PolicySyncStatus string` with `PolicyInSync = "in_sync"`, `PolicyPendingSync = "pending_sync"`
    - `type GossipPayload struct { SenderNodeID string; SenderLamport int64; SenderEdgeVersion string; SenderAppliedPolicyVersion int64; State store.GossipState }`
    - `type GossipResponse struct { ReceiverNodeID string; ReceiverLamport int64; ReceiverEdgeVersion string; ReceiverAppliedPolicyVersion int64; State store.GossipState }`
    - `func ComputePolicySyncStatus(applied, target int64) PolicySyncStatus`
    - `func (m *Manager) MergeGossip(ctx context.Context, remote GossipPayload, now time.Time) (GossipResponse, error)`
    - `func (m *Manager) ComputePeerStatus(p store.Peer, now time.Time) string` (`"online"` for self or `now - last_seen_at <= 30s`, else `"offline"`)
    - `func (m *Manager) RunHeartbeatOnce(ctx context.Context, now time.Time)`
    - `func (m *Manager) StartHeartbeat(ctx context.Context, interval time.Duration)`

- [ ] **Step 1: Write the failing tests in `internal/cluster/gossip_test.go`**

Pin **Review Focus #4** (equal-Lamport deterministic tie-break, tombstone non-resurrection, AND `Pending Sync` policy drift without auto-applying):

```go
package cluster

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

func TestGossipTieBreakTombstoneAndPendingSync(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "node-a", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(st, b, "node-a", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)

	// Local user at lamport=5 updated by node-a; remote user at same lamport=5 updated by node-z -> node-z wins lexicographically.
	_ = st.UpsertUser(ctx, store.User{ID: "u1", Username: "ops", PasswordHash: "hA", Role: "viewer", UpdatedLamport: 5, UpdatedBy: "node-a"})
	// Local tombstone at lamport=8; remote stale non-deleted row at lamport=6 must NOT resurrect it.
	_ = st.UpsertUser(ctx, store.User{ID: "u2", Username: "old", PasswordHash: "hOld", Role: "viewer", Deleted: true, UpdatedLamport: 8, UpdatedBy: "node-a"})
	// Local applied_policy_version = 1.
	_ = st.SetMeta(ctx, "applied_policy_version", "1")

	_, err = mgr.MergeGossip(ctx, GossipPayload{
		SenderNodeID:  "node-z",
		SenderLamport: 9,
		State: store.GossipState{
			Users: []store.User{
				{ID: "u1", Username: "ops", PasswordHash: "hZ", Role: "operator", UpdatedLamport: 5, UpdatedBy: "node-z"},
				{ID: "u2", Username: "old", PasswordHash: "hOld", Role: "viewer", Deleted: false, UpdatedLamport: 6, UpdatedBy: "node-z"},
			},
			Policies: []store.ClusterPolicy{
				{Key: "cluster_rpz", PayloadJSON: `{"domains":["bad.test"]}`, Version: 3, UpdatedLamport: 9, UpdatedBy: "node-z"},
			},
		},
	}, time.Unix(2000, 0))
	if err != nil {
		t.Fatalf("MergeGossip failed: %v", err)
	}

	u1, err := st.GetUserByID(ctx, "u1")
	if err != nil || u1.Role != "operator" {
		t.Fatalf("expected node-z tie-break winner (operator), got %+v err=%v", u1, err)
	}
	u2, err := st.GetUserByID(ctx, "u2")
	if err != nil || !u2.Deleted {
		t.Fatalf("expected tombstone u2 to stay deleted, got %+v err=%v", u2, err)
	}

	// Verify applied_policy_version stayed 1 while target_policy_version advanced to 3 -> pending_sync.
	appliedStr, _, _ := st.GetMeta(ctx, "applied_policy_version")
	targetVer, _ := st.MaxTargetPolicyVersion(ctx)
	if appliedStr != "1" || targetVer != 3 {
		t.Fatalf("expected applied=1 target=3, got applied=%s target=%d", appliedStr, targetVer)
	}
	if ComputePolicySyncStatus(1, targetVer) != PolicyPendingSync {
		t.Fatal("expected PolicyPendingSync")
	}
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -v ./internal/cluster/...`
Expected: FAIL with undefined `MergeGossip`, `ComputePolicySyncStatus`, etc.

- [ ] **Step 3: Implement `internal/cluster/gossip.go`**

Deterministic LWW predicate used across `peers`, `users`, and `cluster_policies`:
```go
func lwwWins(inLamport int64, inBy string, curLamport int64, curBy string) bool {
	return inLamport > curLamport || (inLamport == curLamport && inBy > curBy)
}
```
- `MergeGossip`: advances local Lamport clock via `AdvanceLamport(ctx, remote.SenderLamport)`, merges `Peers`, `Users`, `Policies` via `lwwWins`, inserts `AuditLogs` via `InsertAuditLog`, updates sender peer's local `last_seen_at`, `edge_version`, and `applied_policy_version` (never clobbering local `last_seen_at` with remote wall clocks), and NEVER alters this node's own `applied_policy_version`.
- `RunHeartbeatOnce`: fans out `POST https://<peer.AdvertiseAddr>/api/v1/internal/gossip` over `pki.NewPeerTransport` in parallel with `m.peerTimeout`, merges each `GossipResponse`, and silently marks unreachable peers as offline without blocking or failing local operations.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race -v ./internal/cluster/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/cluster/gossip.go internal/cluster/gossip_test.go
git commit -m "feat(cluster): implement Lamport/LWW gossip merge, heartbeat loop, and Pending Sync drift"
```

---

### Task 7: API Router, Transparent mTLS HTTP+WebSocket Reverse Proxy & Cluster Fan-Out

**Files:**
- Create: `internal/api/server.go`
- Create: `internal/api/auth_handlers.go`
- Create: `internal/api/cluster_handlers.go`
- Create: `internal/api/proxy.go`
- Create: `internal/api/fanout.go`
- Test: `internal/api/api_test.go`

**Interfaces:**
- Consumes: `internal/store.Store`, `internal/pki.*`, `internal/auth.*`, `internal/cluster.Manager`, `web.DistFS`, `github.com/gorilla/websocket`
- Produces:
  - `package api`:
    - `type Server struct`
    - `type LocalInfo struct { NodeID, ClusterID, Name, Role, AdvertiseAddr, EdgeVersion, Status string; AppliedPolicyVersion, TargetPolicyVersion int64; PolicySyncStatus cluster.PolicySyncStatus }`
    - `type ClusterOverview struct { ClusterID string; TotalNodes, OnlineNodes int; Nodes []LocalInfo; Unreachable []UnreachablePeer }`
    - `func NewServer(st *store.Store, bundle *pki.Bundle, tm *auth.TokenManager, mgr *cluster.Manager, peerTimeout time.Duration) (*Server, error)`
    - `func (s *Server) Handler() http.Handler`
    - REST & WS endpoints wired in `NewServer`:
      - Public: `GET /api/v1/auth/status`, `POST /api/v1/auth/setup`, `POST /api/v1/auth/login`
      - Bootstrap SNI only (`bootstrap.deka.internal`): `POST /api/v1/cluster/join`
      - Peer mTLS only (`*.deka.internal`): `POST /api/v1/internal/gossip`
      - Authed (`viewer+`): `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `GET /api/v1/local/info`, `GET /api/v1/local/health`, `GET /api/v1/local/ws/ping` (WebSocket echo/ping verifying WS proxy upgrades), `GET /api/v1/cluster/overview`, `GET /api/v1/cluster/peers`, `GET /api/v1/cluster/audit-logs`, `GET /api/v1/cluster/policies`
      - Authed (`operator+`): `PUT /api/v1/cluster/policies/{key}`
      - Authed (`admin`): `POST /api/v1/cluster/join-tokens`, `GET /api/v1/cluster/join-tokens`, `DELETE /api/v1/cluster/join-tokens/{id}`, `GET /api/v1/cluster/users`, `POST /api/v1/cluster/users`, `PATCH /api/v1/cluster/users/{id}`, `DELETE /api/v1/cluster/users/{id}`, `DELETE /api/v1/cluster/peers/{nodeId}`
      - Transparent Proxy (`viewer+` outer auth; target enforces exact route RBAC via signed `X-Deka-Actor-*`): `/api/v1/nodes/{nodeId}/{rest...}`
      - Static SPA fallback: serves `web.DistFS()` for non-`/api/` paths.

- [ ] **Step 1: Write the failing tests in `internal/api/api_test.go`**

Tests must pin:
1. First-run setup (`POST /api/v1/auth/setup` succeeds once, returns `409` on second call), login cookie (`HttpOnly` + `SameSite=Lax`), and last-admin delete/demote protection (**Review Focus #3**, returns `409`).
2. Transparent HTTP proxy `/api/v1/nodes/{peerID}/info` and transparent WebSocket proxy `/api/v1/nodes/{peerID}/ws/ping` over real mTLS (**Review Focus #5**), plus RBAC enforcement across proxy (`viewer` blocked on admin route, spoofed headers stripped — **Review Focus #2**).
3. Parallel fan-out `/api/v1/cluster/overview` returning `200 OK` with partial results when 1 of 2 peers is offline (**Review Focus #5**).

```go
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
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
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n2", Name: "ns2", AdvertiseAddr: addr2, Role: "rpz_mirror", Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 1, UpdatedBy: "n1"})
	_ = st1.UpsertPeer(ctx, store.Peer{NodeID: "n3", Name: "ns3", AdvertiseAddr: "127.0.0.1:1", Role: "resolver", Status: "offline", LastSeenAt: 0, UpdatedLamport: 1, UpdatedBy: "n1"})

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
	resp, err := client.Post("https://"+addr1+"/api/v1/auth/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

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
	resp.Body.Close()

	var users []store.User
	resp, _ = client.Get("https://"+addr1+"/api/v1/cluster/users")
	_ = json.NewDecoder(resp.Body).Decode(&users)
	resp.Body.Close()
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -v ./internal/api/...`
Expected: FAIL with undefined package `api`.

- [ ] **Step 3: Implement `internal/api/server.go`, `auth_handlers.go`, `cluster_handlers.go`, `proxy.go`, and `fanout.go`**

Key implementation details:
- `proxy.go`: For `/api/v1/nodes/{nodeId}/{rest...}`:
  - If `nodeId == s.mgr.SelfID()`: rewrite `r.URL.Path` to `/api/v1/local/{rest...}` and dispatch directly to `s.localMux` (avoiding self-network loopback).
  - Otherwise look up peer `AdvertiseAddr`, create/cache `pki.NewPeerTransport(s.bundle, nodeId, s.peerTimeout)`, construct `httputil.ReverseProxy` whose `Director` sets `Scheme = "https"`, `Host = peer.AdvertiseAddr`, `Path = "/api/v1/local/" + rest`, calls `auth.StripActorHeaders(req.Header)`, removes browser `Cookie`/`Authorization`, and calls `auth.SignActorHeaders(req.Header, s.tm.Secret(), claims, time.Now())`.
  - `ErrorHandler` returns `502 Bad Gateway` with JSON `{ "code": "PEER_UNREACHABLE", "node_id": nodeId, "error": err.Error() }`.
- `fanout.go`: Parallel goroutines over all non-deleted peers using `context.WithTimeout(r.Context(), s.peerTimeout)`; local node answered in-process; peers queried at `/api/v1/local/info` over `pki.NewPeerTransport` with signed actor headers; failures append to `Unreachable` without aborting `200 OK`.
- `/api/v1/cluster/join`: verify `r.TLS != nil && r.TLS.ServerName == pki.BootstrapSNI` before delegating to `s.mgr.HandleJoin`.
- `/api/v1/internal/gossip`: verify `pki.ExtractPeerNodeID(r.TLS)` succeeds before delegating to `s.mgr.MergeGossip`.
- `DELETE /api/v1/cluster/users/{id}` and `PATCH /api/v1/cluster/users/{id}`: check `CountActiveAdmins(ctx) <= 1` when deleting/disabling/demoting an active admin and return `409 Conflict`.
- `PUT /api/v1/cluster/policies/{key}`: validates JSON, increments policy version + Lamport clock, saves to `cluster_policies`, records audit log, and leaves `applied_policy_version` untouched (so nodes cleanly surface `pending_sync`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -race -v ./internal/api/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/api/
git commit -m "feat(api): add REST/WS router, mTLS reverse proxy, and partial-failure cluster fanout"
```

---

### Task 8: `deka-dns` CLI (`serve`, `join`, `reset-admin`, `version`) & 4-Node E2E Cluster Verification

**Files:**
- Create: `cmd/deka-dns/main.go`
- Test: `cmd/deka-dns/main_test.go`

**Interfaces:**
- Consumes: `internal/config`, `internal/store`, `internal/pki`, `internal/auth`, `internal/cluster`, `internal/api`
- Produces:
  - Executable `cmd/deka-dns` supporting:
    - `deka-dns serve [--config path] [--data-dir dir] [--listen :8443] [--advertise ip:port] [--name ns1] [--role rpz_puller]`
    - `deka-dns join --token <deka_join_...> [--data-dir dir] [--name ns2] [--advertise ip:port] [--role rpz_mirror]`
    - `deka-dns reset-admin --data-dir dir --username admin --password <pass>`
    - `deka-dns version`
  - Exported helper `func run(args []string, stdout, stderr io.Writer) int` for clean CLI unit tests.

- [ ] **Step 1: Write the failing 4-node E2E & CLI tests in `cmd/deka-dns/main_test.go`**

Pins **Review Focus #5** (4-node cluster formed via real Join Tokens, gossip convergence, policy update → `pending_sync` on offline node, and killing 3 of 4 nodes proving zero quorum lockout):

```go
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/api"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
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
		var tokResp struct{ Token string `json:"token"` }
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

	// Wait briefly for heartbeat gossip across all 4 nodes.
	time.Sleep(400 * time.Millisecond)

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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -v ./cmd/deka-dns/...`
Expected: FAIL with missing `cmd/deka-dns/main.go`.

- [ ] **Step 3: Implement `cmd/deka-dns/main.go`**

- Parse subcommands (`serve`, `join`, `reset-admin`, `version`) with `flag.FlagSet`.
- Implement `startNode(ctx context.Context, cfg config.Config) (*runningNode, error)`:
  - Opens `<DataDir>/deka-dns.db`.
  - If `<DataDir>/pki/ca.crt` does not exist, initializes a fresh single-node cluster (`clusterID` UUID, `nodeID` UUID, 32-byte random `jwt_secret`, `pki.InitClusterCA`, registers self in `peers`).
  - Loads PKI bundle, creates `auth.TokenManager`, `cluster.Manager`, `api.Server`, starts `mgr.StartHeartbeat(ctx, cfg.HeartbeatInterval)`, opens TLS listener with `pki.NewSNITLSConfig`, and serves until `ctx` cancellation / `SIGINT` / `SIGTERM`.
- `reset-admin`: opens `<DataDir>/deka-dns.db`, hashes password with `auth.HashPassword`, upserts/updates the admin user with bumped Lamport clock.

- [ ] **Step 4: Run full workspace verification gates**

Run:
```bash
go test -race -v ./...
go vet ./...
CGO_ENABLED=0 go build -o bin/deka-dns ./cmd/deka-dns
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/deka-dns-linux-arm64 ./cmd/deka-dns
./bin/deka-dns version
```
Expected: All unit & 4-node E2E tests PASS with `-race`, `go vet` exits 0, both `linux/amd64` and `linux/arm64` static binaries compile cleanly, and `./bin/deka-dns version` prints the version string.

- [ ] **Step 5: Commit**

```bash
git add cmd/deka-dns/
git commit -m "feat(cli): implement deka-dns CLI subcommands and 4-node E2E cluster tests"
```
