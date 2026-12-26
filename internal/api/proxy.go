package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"path"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/gorilla/websocket"
)

func (s *Server) peerTransport(nodeID string) (*http.Transport, error) {
	s.trMu.RLock()
	tr, ok := s.transports[nodeID]
	s.trMu.RUnlock()
	if ok {
		return tr, nil
	}

	newTr, err := pki.NewPeerTransport(s.bundle, nodeID, s.peerTimeout())
	if err != nil {
		return nil, err
	}

	s.trMu.Lock()
	defer s.trMu.Unlock()
	if existing, ok := s.transports[nodeID]; ok {
		newTr.CloseIdleConnections()
		return existing, nil
	}
	s.transports[nodeID] = newTr
	return newTr, nil
}

func (s *Server) evictPeerTransport(nodeID string) {
	s.trMu.Lock()
	tr, ok := s.transports[nodeID]
	if ok {
		delete(s.transports, nodeID)
	}
	s.trMu.Unlock()
	if ok && tr != nil {
		tr.CloseIdleConnections()
	}
}

func cleanPeerHost(addr string) string {
	host := strings.TrimSpace(addr)
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimSuffix(host, "/")
	return host
}

func (s *Server) handleNodeProxy(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "nodeId is required")
		return
	}
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authentication claims")
		return
	}
	if (websocket.IsWebSocketUpgrade(r) || strings.EqualFold(r.Header.Get("Upgrade"), "websocket")) && !checkWebSocketOrigin(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "cross-origin WebSocket upgrade rejected")
		return
	}

	cleanRest := strings.TrimPrefix(path.Clean("/"+r.PathValue("rest")), "/")
	targetPath := "/api/v1/local/"
	if cleanRest != "" {
		targetPath += cleanRest
	}

	// Self requests bypass network loopback and dispatch directly into localMux.
	if nodeID == s.mgr.SelfID() {
		r2 := r.Clone(r.Context())
		r2.URL.Path = targetPath
		r2.URL.RawPath = ""
		auth.StripActorHeaders(r2.Header)
		r2.Header.Del("Cookie")
		r2.Header.Del("Authorization")
		auth.SignActorHeaders(r2.Header, s.tm.Secret(), claims, time.Now())
		s.localMux.ServeHTTP(w, r2)
		return
	}

	peer, err := s.store.GetPeer(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "PEER_NOT_FOUND", "peer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	targetHost := cleanPeerHost(peer.AdvertiseAddr)
	if peer.Deleted || targetHost == "" {
		writeError(w, http.StatusNotFound, "PEER_NOT_FOUND", "peer not found")
		return
	}

	tr, err := s.peerTransport(nodeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "PEER_UNREACHABLE", err.Error())
		return
	}

	proxy := &httputil.ReverseProxy{
		Transport: tr,
		Director: func(req *http.Request) {
			req.URL.Scheme = "https"
			req.URL.Host = targetHost
			req.URL.Path = targetPath
			req.URL.RawPath = ""
			req.Host = targetHost

			auth.StripActorHeaders(req.Header)
			req.Header.Del("Cookie")
			req.Header.Del("Authorization")
			auth.SignActorHeaders(req.Header, s.tm.Secret(), claims, time.Now())
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(rw).Encode(map[string]string{
				"code":    "PEER_UNREACHABLE",
				"node_id": nodeID,
				"error":   proxyErr.Error(),
			})
		},
	}
	proxy.ServeHTTP(w, r)
}
