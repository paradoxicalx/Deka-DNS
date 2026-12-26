package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
)

const (
	peerTimeoutMetaKey = "peer_timeout_ms"
	minPeerTimeoutMS   = 1_000
	maxPeerTimeoutMS   = 30_000
)

// PeerTimeoutSettings describes how long this node waits for other cluster nodes.
type PeerTimeoutSettings struct {
	NodeID    string `json:"node_id"`
	TimeoutMS int64  `json:"timeout_ms"`
	DefaultMS int64  `json:"default_ms"`
	MinMS     int64  `json:"min_ms"`
	MaxMS     int64  `json:"max_ms"`
}

type updatePeerTimeoutRequest struct {
	TimeoutMS int64 `json:"timeout_ms"`
}

func (s *Server) peerTimeout() time.Duration {
	return time.Duration(s.peerTimeoutNS.Load())
}

func validPeerTimeoutMS(ms int64) bool {
	return ms >= minPeerTimeoutMS && ms <= maxPeerTimeoutMS
}

// loadPeerTimeout applies the timeout saved from the Web UI, which overrides config.yaml.
func (s *Server) loadPeerTimeout(ctx context.Context) error {
	raw, ok, err := s.store.GetMeta(ctx, peerTimeoutMetaKey)
	if err != nil {
		return fmt.Errorf("load peer timeout: %w", err)
	}
	if !ok {
		return nil
	}
	ms, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || !validPeerTimeoutMS(ms) {
		log.Printf("api: ignoring invalid saved %s %q", peerTimeoutMetaKey, raw)
		return nil
	}
	s.applyPeerTimeout(time.Duration(ms) * time.Millisecond)
	return nil
}

func (s *Server) applyPeerTimeout(d time.Duration) {
	s.peerTimeoutNS.Store(int64(d))
	s.mgr.SetPeerTimeout(d)

	// Cached transports keep the dial and TLS handshake timeouts they were created with.
	s.trMu.Lock()
	old := s.transports
	s.transports = make(map[string]*http.Transport)
	s.trMu.Unlock()
	for _, tr := range old {
		tr.CloseIdleConnections()
	}
}

func (s *Server) peerTimeoutSettings() PeerTimeoutSettings {
	return PeerTimeoutSettings{
		NodeID:    s.mgr.SelfID(),
		TimeoutMS: s.peerTimeout().Milliseconds(),
		DefaultMS: s.defaultPeerTimeout.Milliseconds(),
		MinMS:     minPeerTimeoutMS,
		MaxMS:     maxPeerTimeoutMS,
	}
}

func (s *Server) handleLocalPeerTimeoutGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.peerTimeoutSettings())
}

func (s *Server) handleLocalPeerTimeoutPut(w http.ResponseWriter, r *http.Request) {
	var req updatePeerTimeoutRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if !validPeerTimeoutMS(req.TimeoutMS) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT",
			fmt.Sprintf("timeout_ms must be between %d and %d", minPeerTimeoutMS, maxPeerTimeoutMS))
		return
	}

	// Serialize writers so the saved and the live value cannot end up different.
	s.peerTimeoutMu.Lock()
	oldMS := s.peerTimeout().Milliseconds()
	err := s.store.SetMeta(r.Context(), peerTimeoutMetaKey, strconv.FormatInt(req.TimeoutMS, 10))
	if err == nil {
		s.applyPeerTimeout(time.Duration(req.TimeoutMS) * time.Millisecond)
	}
	s.peerTimeoutMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	if claims, ok := auth.ClaimsFromContext(r.Context()); ok {
		s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "node.peer_timeout_update", s.mgr.SelfID(), map[string]any{
			"old_timeout_ms": oldMS,
			"new_timeout_ms": req.TimeoutMS,
		})
	}
	writeJSON(w, http.StatusOK, s.peerTimeoutSettings())
}
