package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/tlsmanager"
)

const (
	maxTLSBodyBytes          = 512 * 1024
	defaultLetsEncryptTimeout = 75 * time.Second
)

// NodeTLSStatusResponse extends tlsmanager.Status with live deka-edge DoT (:853) runtime state.
type NodeTLSStatusResponse struct {
	tlsmanager.Status
	DotListening bool `json:"dot_listening"`
	DotTLSLoaded bool `json:"dot_tls_loaded"`
}

type updateTLSConfigRequest struct {
	Domain      string `json:"domain"`
	ACMEEmail   string `json:"acme_email"`
	ACMEStaging bool   `json:"acme_staging"`
	AutoRenew   bool   `json:"auto_renew"`
	DoTEnabled  bool   `json:"dot_enabled"`
}

type issueLetsEncryptRequest struct {
	Domain  string `json:"domain"`
	Email   string `json:"email"`
	Staging bool   `json:"staging"`
}

type uploadCustomTLSRequest struct {
	Domain  string `json:"domain"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// SetTLSManager attaches the node-local TLS certificate manager to the API server.
func (s *Server) SetTLSManager(m *tlsmanager.Manager) {
	s.tlsMgr.Store(m)
}

func (s *Server) getTLSManager() *tlsmanager.Manager {
	return s.tlsMgr.Load()
}

func (s *Server) enrichedTLSStatus(ctx context.Context, mgr *tlsmanager.Manager) NodeTLSStatusResponse {
	resp := NodeTLSStatusResponse{Status: mgr.Status()}
	if dnsSvc := s.getDNSServices(); dnsSvc != nil && dnsSvc.Edge != nil {
		pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		st, err := dnsSvc.Edge.Stats(pCtx)
		cancel()
		if err == nil {
			resp.DotListening = st.DotListening
			resp.DotTLSLoaded = st.DotTLSLoaded
		}
	}
	return resp
}

func (s *Server) handleLocalTLSStatus(w http.ResponseWriter, r *http.Request) {
	mgr := s.getTLSManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "TLS_MANAGER_UNAVAILABLE", "TLS manager is not configured on this node")
		return
	}
	writeJSON(w, http.StatusOK, s.enrichedTLSStatus(r.Context(), mgr))
}

func (s *Server) handleLocalTLSUpdateConfig(w http.ResponseWriter, r *http.Request) {
	mgr := s.getTLSManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "TLS_MANAGER_UNAVAILABLE", "TLS manager is not configured on this node")
		return
	}

	var req updateTLSConfigRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	st, err := mgr.UpdateConfig(req.Domain, req.ACMEEmail, req.ACMEStaging, req.AutoRenew, req.DoTEnabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_TLS_CONFIG", err.Error())
		return
	}

	if claims, ok := auth.ClaimsFromContext(r.Context()); ok {
		s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "node.tls_config_update", st.Domain, map[string]any{
			"domain":       st.Domain,
			"acme_staging": st.ACMEStaging,
			"auto_renew":   st.AutoRenew,
			"dot_enabled":  st.DoTEnabled,
		})
	}
	writeJSON(w, http.StatusOK, s.enrichedTLSStatus(r.Context(), mgr))
}

func (s *Server) handleLocalTLSIssueLetsEncrypt(w http.ResponseWriter, r *http.Request) {
	mgr := s.getTLSManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "TLS_MANAGER_UNAVAILABLE", "TLS manager is not configured on this node")
		return
	}

	var req issueLetsEncryptRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	cur := mgr.Status()
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		domain = cur.Domain
	}
	email := strings.TrimSpace(req.Email)
	if email == "" {
		email = cur.ACMEEmail
	}

	issueCtx, cancel := context.WithTimeout(r.Context(), defaultLetsEncryptTimeout)
	defer cancel()

	st, err := mgr.IssueLetsEncrypt(issueCtx, domain, email, req.Staging)
	if err != nil {
		if strings.Contains(err.Error(), "domain") && !strings.Contains(err.Error(), "ACME") {
			writeError(w, http.StatusBadRequest, "INVALID_DOMAIN", err.Error())
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "ACME_TIMEOUT", err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, "ACME_ISSUE_FAILED", err.Error())
		return
	}

	if claims, ok := auth.ClaimsFromContext(r.Context()); ok {
		s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "node.tls_letsencrypt_issue", st.Domain, map[string]any{
			"domain":       st.Domain,
			"staging":      st.ACMEStaging,
			"days_valid":   st.DaysRemaining,
			"issuer":       st.Issuer,
			"dot_enabled":  st.DoTEnabled,
		})
	}
	writeJSON(w, http.StatusOK, s.enrichedTLSStatus(r.Context(), mgr))
}

func (s *Server) handleLocalTLSUploadCustom(w http.ResponseWriter, r *http.Request) {
	mgr := s.getTLSManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "TLS_MANAGER_UNAVAILABLE", "TLS manager is not configured on this node")
		return
	}

	var req uploadCustomTLSRequest
	if err := decodeJSONBody(w, r, maxTLSBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	st, err := mgr.UploadCustomCert(req.Domain, []byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_TLS_CERT", err.Error())
		return
	}

	if claims, ok := auth.ClaimsFromContext(r.Context()); ok {
		s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "node.tls_custom_upload", st.Domain, map[string]any{
			"domain":     st.Domain,
			"issuer":     st.Issuer,
			"days_valid": st.DaysRemaining,
		})
	}
	writeJSON(w, http.StatusOK, s.enrichedTLSStatus(r.Context(), mgr))
}

func (s *Server) handleLocalTLSResetSelfSigned(w http.ResponseWriter, r *http.Request) {
	mgr := s.getTLSManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "TLS_MANAGER_UNAVAILABLE", "TLS manager is not configured on this node")
		return
	}

	st, err := mgr.ResetToSelfSigned()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TLS_RESET_FAILED", err.Error())
		return
	}

	if claims, ok := auth.ClaimsFromContext(r.Context()); ok {
		s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "node.tls_reset_self_signed", st.Domain, json.RawMessage(`{}`))
	}
	writeJSON(w, http.StatusOK, s.enrichedTLSStatus(r.Context(), mgr))
}
