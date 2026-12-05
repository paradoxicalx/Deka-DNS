package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/web"
)

const (
	defaultPeerTimeout = 3 * time.Second
	maxJSONBodyBytes   = 1 << 20
	maxJoinBodyBytes   = 4 << 20
	maxGossipBodyBytes = 32 << 20
)

// Server exposes the Deka-DNS HTTP/WebSocket control-plane API, mTLS reverse proxy,
// cluster fan-out endpoints, and embedded SPA assets.
type Server struct {
	store       *store.Store
	bundle      *pki.Bundle
	tm          *auth.TokenManager
	mgr         *cluster.Manager
	peerTimeout time.Duration

	localMux *http.ServeMux
	handler  http.Handler

	distFS    fs.FS
	indexHTML []byte

	trMu       sync.RWMutex
	transports map[string]*http.Transport

	setupMu  sync.Mutex
	userMu   sync.Mutex
	policyMu sync.Mutex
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
		store:       st,
		bundle:      bundle,
		tm:          tm,
		mgr:         mgr,
		peerTimeout: peerTimeout,
		localMux:    http.NewServeMux(),
		distFS:      distFS,
		indexHTML:   indexHTML,
		transports:  make(map[string]*http.Transport),
	}

	s.registerRoutes()
	return s, nil
}

// Handler returns the root HTTP handler for the control-plane TLS listener.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) registerRoutes() {
	// Node-local endpoints (reached directly or via /api/v1/nodes/{nodeId}/{rest...}).
	s.localMux.Handle("GET /api/v1/local/info", auth.RequireRole(auth.RoleViewer)(http.HandlerFunc(s.handleLocalInfo)))
	s.localMux.Handle("GET /api/v1/local/health", auth.RequireRole(auth.RoleViewer)(http.HandlerFunc(s.handleLocalHealth)))
	s.localMux.Handle("GET /api/v1/local/ws/ping", auth.RequireRole(auth.RoleViewer)(http.HandlerFunc(s.handleLocalWSPing)))
	s.localMux.HandleFunc("/", s.handleNotFoundJSON)

	// Authenticated API router wrapped by auth.Authenticate.
	authedMux := http.NewServeMux()
	requireViewer := auth.RequireRole(auth.RoleViewer)
	requireOperator := auth.RequireRole(auth.RoleOperator)
	requireAdmin := auth.RequireRole(auth.RoleAdmin)

	authedMux.Handle("POST /api/v1/auth/logout", requireViewer(http.HandlerFunc(s.handleLogout)))
	authedMux.Handle("GET /api/v1/auth/me", requireViewer(http.HandlerFunc(s.handleMe)))

	authedMux.Handle("/api/v1/local/", s.localMux)

	authedMux.Handle("GET /api/v1/cluster/overview", requireViewer(http.HandlerFunc(s.handleClusterOverview)))
	authedMux.Handle("GET /api/v1/cluster/peers", requireViewer(http.HandlerFunc(s.handleListPeers)))
	authedMux.Handle("GET /api/v1/cluster/audit-logs", requireViewer(http.HandlerFunc(s.handleListAuditLogs)))
	authedMux.Handle("GET /api/v1/cluster/policies", requireViewer(http.HandlerFunc(s.handleListPolicies)))

	authedMux.Handle("PUT /api/v1/cluster/policies/{key}", requireOperator(http.HandlerFunc(s.handlePutPolicy)))

	authedMux.Handle("POST /api/v1/cluster/join-tokens", requireAdmin(http.HandlerFunc(s.handleCreateJoinToken)))
	authedMux.Handle("GET /api/v1/cluster/join-tokens", requireAdmin(http.HandlerFunc(s.handleListJoinTokens)))
	authedMux.Handle("DELETE /api/v1/cluster/join-tokens/{id}", requireAdmin(http.HandlerFunc(s.handleRevokeJoinToken)))

	authedMux.Handle("GET /api/v1/cluster/users", requireAdmin(http.HandlerFunc(s.handleListUsers)))
	authedMux.Handle("POST /api/v1/cluster/users", requireAdmin(http.HandlerFunc(s.handleCreateUser)))
	authedMux.Handle("PATCH /api/v1/cluster/users/{id}", requireAdmin(http.HandlerFunc(s.handlePatchUser)))
	authedMux.Handle("DELETE /api/v1/cluster/users/{id}", requireAdmin(http.HandlerFunc(s.handleDeleteUser)))
	authedMux.Handle("DELETE /api/v1/cluster/peers/{nodeId}", requireAdmin(http.HandlerFunc(s.handleDeletePeer)))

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

	authedHandler := auth.Authenticate(s.tm, isPeerMTLS)(authedMux)
	topMux.Handle("/api/", authedHandler)
	topMux.Handle("/api", authedHandler)
	topMux.HandleFunc("/", s.handleSPA)

	s.handler = s.bootstrapSNIGuard(topMux)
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

func writeError(w http.ResponseWriter, status int, code, msg string) {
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

func (s *Server) recordAudit(ctx context.Context, claims auth.Claims, nodeID, action, target string, detail any) {
	id, err := newUUIDv4()
	if err != nil {
		return
	}
	detailBytes, err := json.Marshal(detail)
	if err != nil || string(detailBytes) == "null" {
		detailBytes = []byte("{}")
	}
	actor := claims.Username
	if actor == "" {
		actor = "system"
	}
	role := string(claims.Role)
	if role == "" {
		role = string(auth.RoleAdmin)
	}
	_ = s.store.InsertAuditLog(ctx, store.AuditLog{
		ID:           id,
		TS:           time.Now().UTC().Unix(),
		Actor:        actor,
		ActorRole:    role,
		NodeID:       nodeID,
		Action:       action,
		Target:       target,
		DetailJSON:   string(detailBytes),
		OriginNodeID: s.mgr.SelfID(),
	})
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
