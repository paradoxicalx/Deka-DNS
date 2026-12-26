package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/provisioner"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/terminal"
	"github.com/deka-dns/deka-dns/internal/tlsmanager"
	"github.com/deka-dns/deka-dns/internal/updater"
	"github.com/deka-dns/deka-dns/web"
)

const (
	defaultPeerTimeout = 3 * time.Second
	maxJSONBodyBytes   = 1 << 20
	// maxCustomPolicies bounds free-form policy keys (anything outside the keys Sync compiles),
	// which replicate to every node through gossip.
	maxCustomPolicies  = 64
	maxJoinBodyBytes   = 4 << 20
	maxGossipBodyBytes = 32 << 20
)

// Server exposes the Deka-DNS HTTP/WebSocket control-plane API, mTLS reverse proxy,
// cluster fan-out endpoints, and embedded SPA assets.
type Server struct {
	store  *store.Store
	bundle *pki.Bundle
	tm     *auth.TokenManager
	mgr    *cluster.Manager

	// peerTimeoutNS is the live peer timeout; defaultPeerTimeout is the config.yaml value it falls back to.
	peerTimeoutNS      atomic.Int64
	defaultPeerTimeout time.Duration
	peerTimeoutMu      sync.Mutex

	localMux *http.ServeMux
	handler  http.Handler

	distFS    fs.FS
	indexHTML []byte

	trMu       sync.RWMutex
	transports map[string]*http.Transport

	setupMu sync.Mutex
	userMu  sync.Mutex

	ipLimiter   *loginLimiter
	userLimiter *loginLimiter
	loginSlots  chan struct{}

	dnsSvc       atomic.Pointer[DNSServices]
	telemetrySvc atomic.Pointer[TelemetryServices]
	provJM       atomic.Pointer[provisioner.JobManager]
	tlsMgr       atomic.Pointer[tlsmanager.Manager]

	appVersion         string
	dataDir            string
	updaterSvc         atomic.Pointer[updater.Service]
	clusterUpdMu       sync.Mutex
	clusterUpdJob      *ClusterUpdateJob
	updatePollInterval time.Duration
	updateNodeTimeout  time.Duration

	powerMu         sync.RWMutex
	powerCtrl       NodePowerController
	powerAsyncDelay time.Duration

	termMu          sync.RWMutex
	termSpawner     terminal.Spawner
	termActive      atomic.Int32
	termMaxSessions int
	termDiagFn      func(context.Context) terminal.CapabilityDiagnostics
	termRepairFn    func(context.Context) (terminal.CapabilityRepairResult, error)

	healthzMu      sync.Mutex
	healthzCache   *HealthzResponse
	healthzCacheAt time.Time

	logsReader func(ctx context.Context, unit string, lines int) ([]string, error)
}

// NewServer constructs an API Server wired with authentication, RBAC, mTLS proxy,
// cluster fan-out, and embedded static SPA fallback.
func NewServer(
	st *store.Store,
	bundle *pki.Bundle,
	tm *auth.TokenManager,
	mgr *cluster.Manager,
	peerTimeout time.Duration,
) (*Server, error) {
	if st == nil {
		return nil, errors.New("store must not be nil")
	}
	if bundle == nil {
		return nil, errors.New("pki bundle must not be nil")
	}
	if tm == nil {
		return nil, errors.New("token manager must not be nil")
	}
	if mgr == nil {
		return nil, errors.New("cluster manager must not be nil")
	}
	if peerTimeout <= 0 {
		peerTimeout = defaultPeerTimeout
	}

	distFS, err := web.DistFS()
	if err != nil {
		return nil, fmt.Errorf("load embedded web dist: %w", err)
	}
	indexHTML, err := fs.ReadFile(distFS, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}

	s := &Server{
		store:              st,
		bundle:             bundle,
		tm:                 tm,
		mgr:                mgr,
		defaultPeerTimeout: peerTimeout,
		localMux:           http.NewServeMux(),
		distFS:             distFS,
		indexHTML:          indexHTML,
		transports:         make(map[string]*http.Transport),
		ipLimiter: newLoginLimiter(loginLimiterConfig{
			Window: loginIPWindow, MaxFailures: loginIPMaxFailures, Block: loginIPBlock,
		}),
		userLimiter: newLoginLimiter(loginLimiterConfig{
			Window: loginUserWindow, MaxFailures: loginUserMaxFailures, Block: loginUserBlock,
		}),
		loginSlots:         make(chan struct{}, loginHashSlots),
		updatePollInterval: 2 * time.Second,
		updateNodeTimeout:  180 * time.Second,
		powerAsyncDelay:    500 * time.Millisecond,
		termMaxSessions:    defaultMaxTerminalSessions,
	}

	s.peerTimeoutNS.Store(int64(peerTimeout))
	if err := s.loadPeerTimeout(context.Background()); err != nil {
		return nil, err
	}

	// A session secret adopted through gossip (or rotated locally) takes effect immediately.
	mgr.SetSecretRotationHandler(func(secret []byte) { tm.SetSecret(secret) })

	s.registerRoutes()
	return s, nil
}

// Handler returns the root HTTP handler for the control-plane TLS listener.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) registerRoutes() {
	requireViewer := auth.RequireRole(auth.RoleViewer)
	requireOperator := auth.RequireRole(auth.RoleOperator)
	requireAdmin := auth.RequireRole(auth.RoleAdmin)

	// Node-local endpoints (reached directly or via /api/v1/nodes/{nodeId}/{rest...}).
	s.localMux.Handle("GET /api/v1/local/info", requireViewer(http.HandlerFunc(s.handleLocalInfo)))
	s.localMux.Handle("PATCH /api/v1/local/config", requireAdmin(http.HandlerFunc(s.handleLocalUpdateConfig)))
	s.localMux.Handle("GET /api/v1/local/settings/peer-timeout", requireViewer(http.HandlerFunc(s.handleLocalPeerTimeoutGet)))
	s.localMux.Handle("PUT /api/v1/local/settings/peer-timeout", requireAdmin(http.HandlerFunc(s.handleLocalPeerTimeoutPut)))
	s.localMux.Handle("GET /api/v1/local/update/status", requireViewer(http.HandlerFunc(s.handleLocalUpdateStatus)))
	s.localMux.Handle("POST /api/v1/local/update/apply", requireAdmin(http.HandlerFunc(s.handleLocalUpdateApply)))
	s.localMux.Handle("POST /api/v1/local/service/restart", requireAdmin(http.HandlerFunc(s.handleLocalServiceRestart)))
	s.localMux.Handle("POST /api/v1/local/host/reboot", requireAdmin(http.HandlerFunc(s.handleLocalHostReboot)))
	s.localMux.Handle("GET /api/v1/local/logs", requireOperator(http.HandlerFunc(s.handleLocalLogs)))
	s.localMux.Handle("GET /api/v1/local/health", requireViewer(http.HandlerFunc(s.handleLocalHealth)))
	s.localMux.Handle("GET /api/v1/local/ws/ping", requireViewer(http.HandlerFunc(s.handleLocalWSPing)))
	s.localMux.Handle("GET /api/v1/local/ws/terminal", requireAdmin(http.HandlerFunc(s.handleLocalWSTerminal)))
	s.localMux.Handle("GET /api/v1/local/terminal/diagnostics", requireAdmin(http.HandlerFunc(s.handleLocalTerminalDiagnostics)))
	s.localMux.Handle("POST /api/v1/local/terminal/repair-capabilities", requireAdmin(http.HandlerFunc(s.handleLocalTerminalRepairCapabilities)))
	s.localMux.Handle("GET /api/v1/local/edge/stats", requireViewer(http.HandlerFunc(s.handleLocalEdgeStats)))
	s.localMux.Handle("GET /api/v1/local/komdigi/status", requireViewer(http.HandlerFunc(s.handleLocalKomdigiStatus)))
	s.localMux.Handle("GET /api/v1/local/rpz/sources", requireViewer(http.HandlerFunc(s.handleLocalRPZSources)))
	s.localMux.Handle("GET /api/v1/local/policy-diff", requireViewer(http.HandlerFunc(s.handleLocalPolicyDiff)))
	s.localMux.Handle("GET /api/v1/local/unbound/snapshots", requireViewer(http.HandlerFunc(s.handleLocalUnboundSnapshots)))
	s.localMux.Handle("POST /api/v1/local/policy/simulate", requireViewer(http.HandlerFunc(s.handleLocalPolicySimulate)))
	s.localMux.Handle("GET /api/v1/local/metrics/prometheus", requireViewer(http.HandlerFunc(s.handleLocalMetricsPrometheus)))
	s.localMux.Handle("GET /api/v1/local/tls/status", requireViewer(http.HandlerFunc(s.handleLocalTLSStatus)))
	s.localMux.Handle("PUT /api/v1/local/tls/config", requireAdmin(http.HandlerFunc(s.handleLocalTLSUpdateConfig)))
	s.localMux.Handle("POST /api/v1/local/tls/letsencrypt/issue", requireAdmin(http.HandlerFunc(s.handleLocalTLSIssueLetsEncrypt)))
	s.localMux.Handle("POST /api/v1/local/tls/custom", requireAdmin(http.HandlerFunc(s.handleLocalTLSUploadCustom)))
	s.localMux.Handle("DELETE /api/v1/local/tls/custom", requireAdmin(http.HandlerFunc(s.handleLocalTLSResetSelfSigned)))
	s.localMux.Handle("GET /api/v1/local/dig", requireViewer(http.HandlerFunc(s.handleNotFoundJSON)))
	s.localMux.Handle("POST /api/v1/local/dig", requireViewer(http.HandlerFunc(s.handleLocalDig)))

	s.localMux.Handle("POST /api/v1/local/sync-now", requireOperator(http.HandlerFunc(s.handleLocalSyncNow)))
	s.localMux.Handle("POST /api/v1/local/rpz/sync", requireOperator(http.HandlerFunc(s.handleLocalRPZSync)))
	s.localMux.Handle("POST /api/v1/local/komdigi/sync", requireOperator(http.HandlerFunc(s.handleLocalKomdigiSync)))
	s.localMux.Handle("POST /api/v1/local/edge/flush-cache", requireOperator(http.HandlerFunc(s.handleLocalEdgeFlushCache)))
	s.localMux.Handle("POST /api/v1/local/unbound/apply", requireOperator(http.HandlerFunc(s.handleLocalUnboundApply)))
	s.localMux.Handle("POST /api/v1/local/unbound/rollback/{id}", requireOperator(http.HandlerFunc(s.handleLocalUnboundRollback)))
	s.localMux.Handle("POST /api/v1/local/unbound/flush", requireOperator(http.HandlerFunc(s.handleLocalUnboundFlush)))

	// Telemetry, Explorer, Live WebSocket, and Alerting local endpoints. Per-query rows, their export
	// and the live stream expose subscriber IPs, so they need the operator role; aggregates do not.
	s.localMux.Handle("GET /api/v1/local/metrics", requireViewer(http.HandlerFunc(s.handleLocalMetrics)))
	s.localMux.Handle("GET /api/v1/local/telemetry/summary", requireViewer(http.HandlerFunc(s.handleLocalTelemetrySummary)))
	s.localMux.Handle("GET /api/v1/local/telemetry/domains", requireViewer(http.HandlerFunc(s.handleLocalTelemetryDomains)))
	s.localMux.Handle("GET /api/v1/local/telemetry/domains/{domain}", requireViewer(http.HandlerFunc(s.handleLocalTelemetryDomainDetail)))
	s.localMux.Handle("GET /api/v1/local/telemetry/queries", requireOperator(http.HandlerFunc(s.handleLocalTelemetryQueries)))
	s.localMux.Handle("GET /api/v1/local/telemetry/refused-clients", requireOperator(http.HandlerFunc(s.handleLocalTelemetryRefusedClients)))
	s.localMux.Handle("GET /api/v1/local/telemetry/export", requireViewer(http.HandlerFunc(s.handleLocalTelemetryExport)))
	s.localMux.Handle("GET /api/v1/local/ws/queries", requireOperator(http.HandlerFunc(s.handleLocalWSQueries)))
	s.localMux.Handle("GET /api/v1/local/alerts", requireViewer(http.HandlerFunc(s.handleLocalAlerts)))
	s.localMux.Handle("POST /api/v1/local/alerts/ack/{id}", requireOperator(http.HandlerFunc(s.handleLocalAlertAck)))

	s.localMux.HandleFunc("/", s.handleNotFoundJSON)

	// Authenticated API router wrapped by auth.Authenticate.
	authedMux := http.NewServeMux()

	authedMux.Handle("POST /api/v1/auth/logout", requireViewer(http.HandlerFunc(s.handleLogout)))
	authedMux.Handle("GET /api/v1/auth/me", requireViewer(http.HandlerFunc(s.handleMe)))
	authedMux.Handle("POST /api/v1/auth/change-password", requireViewer(http.HandlerFunc(s.handleChangePassword)))
	authedMux.Handle("POST /api/v1/auth/totp/setup", requireViewer(http.HandlerFunc(s.handleTOTPSetup)))
	authedMux.Handle("POST /api/v1/auth/totp/enable", requireViewer(http.HandlerFunc(s.handleTOTPEnable)))
	authedMux.Handle("POST /api/v1/auth/totp/disable", requireViewer(http.HandlerFunc(s.handleTOTPDisable)))

	authedMux.Handle("/api/v1/local/", s.localMux)

	authedMux.Handle("GET /api/v1/cluster/overview", requireViewer(http.HandlerFunc(s.handleClusterOverview)))
	authedMux.Handle("GET /api/v1/cluster/peers", requireViewer(http.HandlerFunc(s.handleListPeers)))
	authedMux.Handle("GET /api/v1/cluster/audit-logs", requireViewer(http.HandlerFunc(s.handleListAuditLogs)))
	authedMux.Handle("GET /api/v1/cluster/policies", requireViewer(http.HandlerFunc(s.handleListPolicies)))
	authedMux.Handle("POST /api/v1/cluster/dig", requireViewer(http.HandlerFunc(s.handleClusterDig)))

	authedMux.Handle("PUT /api/v1/cluster/policies/{key}", requireOperator(http.HandlerFunc(s.handlePutPolicy)))
	authedMux.Handle("POST /api/v1/cluster/sync-all-pending", requireOperator(http.HandlerFunc(s.handleClusterSyncAllPending)))
	authedMux.Handle("POST /api/v1/cluster/rpz/import-preview", requireOperator(http.HandlerFunc(s.handleClusterRPZImportPreview)))
	authedMux.Handle("POST /api/v1/cluster/rpz/override-import-preview", requireOperator(http.HandlerFunc(s.handleClusterRPZOverrideImportPreview)))
	authedMux.Handle("POST /api/v1/cluster/reverse/import-bind", requireOperator(http.HandlerFunc(s.handleClusterReverseImportBind)))
	authedMux.Handle("POST /api/v1/cluster/blockpage/preview", requireOperator(http.HandlerFunc(s.handleClusterBlockPagePreview)))

	// Telemetry Explorer & Alerting cluster endpoints.
	authedMux.Handle("GET /api/v1/cluster/telemetry/summary", requireViewer(http.HandlerFunc(s.handleClusterTelemetrySummary)))
	authedMux.Handle("GET /api/v1/cluster/telemetry/domains", requireViewer(http.HandlerFunc(s.handleClusterTelemetryDomains)))
	authedMux.Handle("GET /api/v1/cluster/telemetry/queries", requireOperator(http.HandlerFunc(s.handleClusterTelemetryQueries)))
	authedMux.Handle("GET /api/v1/cluster/telemetry/refused-clients", requireOperator(http.HandlerFunc(s.handleClusterTelemetryRefusedClients)))
	authedMux.Handle("GET /api/v1/cluster/telemetry/export", requireViewer(http.HandlerFunc(s.handleClusterTelemetryExport)))
	authedMux.Handle("GET /api/v1/cluster/alerts", requireViewer(http.HandlerFunc(s.handleClusterAlerts)))

	authedMux.Handle("POST /api/v1/cluster/telemetry/quick-action", requireOperator(http.HandlerFunc(s.handleClusterTelemetryQuickAction)))
	authedMux.Handle("POST /api/v1/cluster/alerts/ack/{id}", requireOperator(http.HandlerFunc(s.handleClusterAlertAck)))
	authedMux.Handle("POST /api/v1/cluster/alerts/test-webhook", requireOperator(http.HandlerFunc(s.handleClusterAlertTestWebhook)))

	authedMux.Handle("POST /api/v1/cluster/join-tokens", requireAdmin(http.HandlerFunc(s.handleCreateJoinToken)))
	authedMux.Handle("GET /api/v1/cluster/join-tokens", requireAdmin(http.HandlerFunc(s.handleListJoinTokens)))
	authedMux.Handle("DELETE /api/v1/cluster/join-tokens/{id}", requireAdmin(http.HandlerFunc(s.handleRevokeJoinToken)))
	authedMux.Handle("GET /api/v1/cluster/api-tokens", requireAdmin(http.HandlerFunc(s.handleListAPITokens)))
	authedMux.Handle("POST /api/v1/cluster/api-tokens", requireAdmin(http.HandlerFunc(s.handleCreateAPIToken)))
	authedMux.Handle("DELETE /api/v1/cluster/api-tokens/{id}", requireAdmin(http.HandlerFunc(s.handleRevokeAPIToken)))

	authedMux.Handle("POST /api/v1/cluster/provision/preflight", requireAdmin(http.HandlerFunc(s.handleProvisionPreflight)))
	authedMux.Handle("POST /api/v1/cluster/provision/start", requireAdmin(http.HandlerFunc(s.handleProvisionStart)))
	authedMux.Handle("GET /api/v1/cluster/provision/jobs", requireAdmin(http.HandlerFunc(s.handleListProvisionJobs)))
	authedMux.Handle("GET /api/v1/cluster/provision/jobs/{id}", requireAdmin(http.HandlerFunc(s.handleGetProvisionJob)))
	authedMux.Handle("GET /api/v1/cluster/provision/jobs/{id}/ws", requireAdmin(http.HandlerFunc(s.handleProvisionJobWS)))

	authedMux.Handle("GET /api/v1/cluster/users", requireAdmin(http.HandlerFunc(s.handleListUsers)))
	authedMux.Handle("POST /api/v1/cluster/users", requireAdmin(http.HandlerFunc(s.handleCreateUser)))
	authedMux.Handle("PATCH /api/v1/cluster/users/{id}", requireAdmin(http.HandlerFunc(s.handlePatchUser)))
	authedMux.Handle("DELETE /api/v1/cluster/users/{id}", requireAdmin(http.HandlerFunc(s.handleDeleteUser)))
	authedMux.Handle("DELETE /api/v1/cluster/peers/{nodeId}", requireAdmin(http.HandlerFunc(s.handleDeletePeer)))

	authedMux.Handle("GET /api/v1/cluster/updates/status", requireViewer(http.HandlerFunc(s.handleClusterUpdatesStatus)))
	authedMux.Handle("POST /api/v1/cluster/updates/apply", requireAdmin(http.HandlerFunc(s.handleClusterUpdatesApply)))
	authedMux.Handle("GET /api/v1/cluster/backup/export", requireAdmin(http.HandlerFunc(s.handleClusterBackupExport)))
	authedMux.Handle("POST /api/v1/cluster/backup/restore", requireAdmin(http.HandlerFunc(s.handleClusterBackupRestore)))

	authedMux.Handle("/api/v1/nodes/{nodeId}/{rest...}", requireViewer(http.HandlerFunc(s.handleNodeProxy)))
	authedMux.Handle("/api/v1/nodes/{nodeId}", requireViewer(http.HandlerFunc(s.handleNodeProxy)))

	authedMux.HandleFunc("/", s.handleNotFoundJSON)

	// Top-level router separating public/bootstrap/peer-mTLS routes from authenticated API and SPA fallback.
	topMux := http.NewServeMux()
	topMux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	topMux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	topMux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)

	topMux.HandleFunc("POST /api/v1/cluster/join", s.handleClusterJoin)
	topMux.HandleFunc("POST /api/v1/internal/gossip", s.handleInternalGossip)
	topMux.HandleFunc("GET /api/v1/internal/rpz/bundle", s.handleInternalRPZBundle)

	topMux.HandleFunc("GET /healthz", s.handleHealthz)

	authedHandler := auth.AuthenticateWithLookups(s.tm, s.isActivePeerMTLS, s.lookupSessionUser, s.lookupAPIToken)(authedMux)
	topMux.Handle("/api/", authedHandler)
	topMux.Handle("/api", authedHandler)
	topMux.HandleFunc("/", s.handleSPA)

	s.handler = s.securityMiddleware(s.bootstrapSNIGuard(topMux))
}

// lookupSessionUser resolves the live account state used to validate session cookies.
func (s *Server) lookupSessionUser(ctx context.Context, userID string) (auth.UserState, bool, error) {
	u, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return auth.UserState{}, false, nil
		}
		return auth.UserState{}, false, err
	}
	return auth.UserState{
		Role:                auth.Role(u.Role),
		PasswordFingerprint: auth.SessionFingerprint(u.PasswordHash, u.TokenEpoch),
		Active:              !u.Deleted && !u.Disabled,
	}, true, nil
}

func (s *Server) bootstrapSNIGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isBootstrapSNI(r) && !(r.Method == http.MethodPost && r.URL.Path == "/api/v1/cluster/join") {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "bootstrap SNI only permits cluster join")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}

	rel := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if rel != "" && rel != "index.html" {
		if f, err := s.distFS.Open(rel); err == nil {
			info, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !info.IsDir() {
				http.FileServerFS(s.distFS).ServeHTTP(w, r)
				return
			}
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(s.indexHTML)
	}
}

func (s *Server) handleNotFoundJSON(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "NOT_FOUND", "endpoint not found")
}

func isBootstrapSNI(r *http.Request) bool {
	if r == nil || r.TLS == nil {
		return false
	}
	sni := strings.TrimSuffix(strings.ToLower(r.TLS.ServerName), ".")
	return sni == pki.BootstrapSNI
}

// activePeerID returns the node ID of a verified peer mTLS client, but only while that node is an
// active member of this node's cluster view. A certificate alone is not membership: a removed or
// never-registered node can still hold a certificate signed by the cluster CA.
func (s *Server) activePeerID(r *http.Request) (string, bool) {
	if r == nil || r.TLS == nil {
		return "", false
	}
	id, ok := pki.ExtractPeerNodeID(r.TLS)
	if !ok {
		return "", false
	}
	peer, err := s.store.GetPeer(r.Context(), id)
	if err != nil || peer.Deleted {
		return "", false
	}
	if !s.peerCertMatchesPin(r, id) {
		return "", false
	}
	return id, true
}

// peerCertMatchesPin pins the leaf certificate a node presents on first contact and rejects any
// different certificate later claiming the same node ID. Without it, whoever holds the cluster CA
// key (every node, including a removed one) could mint a fresh valid certificate for an existing
// node and impersonate it.
func (s *Server) peerCertMatchesPin(r *http.Request, nodeID string) bool {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return false
	}
	sum := sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
	fingerprint := hex.EncodeToString(sum[:])
	pinned, err := s.store.PinPeerCert(r.Context(), nodeID, fingerprint)
	return err == nil && pinned == fingerprint
}

func (s *Server) isActivePeerMTLS(r *http.Request) bool {
	_, ok := s.activePeerID(r)
	return ok
}

func isPeerMTLS(r *http.Request) bool {
	if r == nil || r.TLS == nil {
		return false
	}
	_, ok := pki.ExtractPeerNodeID(r.TLS)
	return ok
}

type apiError struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// internalErrorMessage is what clients see for a 500. The real cause is logged on the node.
const internalErrorMessage = "internal error; see the node log for details"

// writeError sends a JSON error. A 500 usually carries a raw database or OS error (driver text,
// table names, file paths), so its detail goes to the log and the client gets the stable code plus
// a generic message. Client mistakes (4xx) and deliberate operator diagnostics (502, 503) keep
// their message.
func writeError(w http.ResponseWriter, status int, code, msg string) {
	if status == http.StatusInternalServerError {
		log.Printf("api: %s: %s", code, msg)
		msg = internalErrorMessage
	}
	writeJSON(w, status, apiError{Code: code, Error: msg})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data in JSON body")
	}
	return nil
}

// auditWriteTimeout bounds one audit insert once it is detached from the request.
const auditWriteTimeout = 5 * time.Second

func (s *Server) recordAudit(ctx context.Context, claims auth.Claims, nodeID, action, target string, detail any) {
	id, err := newUUIDv4()
	if err != nil {
		log.Printf("audit: %s not recorded: %v", action, err)
		return
	}
	detailBytes, err := json.Marshal(detail)
	if err != nil || string(detailBytes) == "null" {
		detailBytes = []byte("{}")
	}
	// Add who made the request when the detail is a JSON object (it always is in this package).
	if ip, _ := ctx.Value(sourceIPKey{}).(string); ip != "" {
		var obj map[string]any
		if json.Unmarshal(detailBytes, &obj) == nil && obj != nil {
			obj["source_ip"] = ip
			if merged, mErr := json.Marshal(obj); mErr == nil {
				detailBytes = merged
			}
		}
	}
	actor := claims.Username
	if actor == "" {
		actor = "system"
	}
	role := string(claims.Role)
	if role == "" {
		role = string(auth.RoleAdmin)
	}
	// The change being audited has already happened, so a client that disconnects (cancelling the
	// request context) must not make the record disappear.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := s.store.InsertAuditLog(writeCtx, store.AuditLog{
		ID:           id,
		TS:           time.Now().UTC().Unix(),
		Actor:        actor,
		ActorRole:    role,
		NodeID:       nodeID,
		Action:       action,
		Target:       target,
		DetailJSON:   string(detailBytes),
		OriginNodeID: s.mgr.SelfID(),
	}); err != nil {
		log.Printf("audit: %s by %s not recorded: %v", action, actor, err)
	}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// securityMiddleware adds baseline response headers and refuses cross-origin browser writes.
//
// Content-Security-Policy and HSTS are deliberately not set here: the bundled UI has not been
// verified against a strict CSP, and HSTS would turn the self-signed certificates used on fresh
// nodes into a hard browser failure that operators cannot click through.
func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		if isStateChangingMethod(r.Method) && !isPeerMTLS(r) && !sameOriginOrAbsent(r) {
			writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "cross-origin write requests are not allowed")
			return
		}
		if ip := sourceIPFromRemoteAddr(r.RemoteAddr); ip != "" {
			r = r.WithContext(context.WithValue(r.Context(), sourceIPKey{}, ip))
		}
		next.ServeHTTP(w, r)
	})
}

type sourceIPKey struct{}

// sourceIPFromRemoteAddr returns the host part of a connection's remote address. Forwarding
// headers are deliberately ignored: the server has no trusted-proxy setting, so they are forgeable.
// For requests relayed by another node this is that node's address, not the end user's.
func sourceIPFromRemoteAddr(remote string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remote))
	if err != nil {
		return strings.TrimSpace(remote)
	}
	return host
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// sameOriginOrAbsent reports whether a request either carries no Origin header (CLI tools, curl,
// node-to-node calls) or one that names this host. Browsers always attach Origin to cross-site
// writes, so a mismatching or opaque ("null") Origin is a cross-site request.
func sameOriginOrAbsent(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}
