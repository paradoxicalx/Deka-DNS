package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/provisioner"
	"github.com/gorilla/websocket"
)

// SetProvisioner attaches (or clears when nil) the Milestone 5 VPS provisioner job manager.
func (s *Server) SetProvisioner(jm *provisioner.JobManager) {
	s.provJM.Store(jm)
}

func (s *Server) getProvisioner() *provisioner.JobManager {
	return s.provJM.Load()
}

type provisionRequest struct {
	Host               string          `json:"host"`
	Port               int             `json:"port"`
	Username           string          `json:"username"`
	Password           string          `json:"password"`
	PrivateKeyPEM      string          `json:"private_key_pem"`
	Passphrase         string          `json:"passphrase"`
	HostKeyFingerprint string          `json:"host_key_fingerprint"`
	TrustHostKey       bool            `json:"trust_host_key"`
	NodeName           string          `json:"node_name"`
	AdvertiseAddr      string          `json:"advertise_addr"`
	NodeRole           config.NodeRole `json:"node_role"`
	JoinToken          string          `json:"join_token"`
	BinaryArch         string          `json:"binary_arch"`
	EnableFirewall     bool            `json:"enable_firewall"`
	RollbackOnFailure  *bool           `json:"rollback_on_failure"`
}

func clearProvisionRequestSecrets(req *provisionRequest) {
	if req == nil {
		return
	}
	req.Password = ""
	req.PrivateKeyPEM = ""
	req.Passphrase = ""
	req.JoinToken = ""
}

func validateProvisionRequestPort(port int) error {
	if port < 0 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	return nil
}

func mapProvisionRequestToSpec(req provisionRequest) provisioner.TargetSpec {
	port := req.Port
	if port == 0 {
		port = 22
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = "root"
	}
	rollback := true
	if req.RollbackOnFailure != nil {
		rollback = *req.RollbackOnFailure
	}
	return provisioner.TargetSpec{
		Host:               strings.TrimSpace(req.Host),
		Port:               port,
		Username:           username,
		Password:           req.Password,
		PrivateKeyPEM:      req.PrivateKeyPEM,
		Passphrase:         req.Passphrase,
		HostKeyFingerprint: strings.TrimSpace(req.HostKeyFingerprint),
		TrustHostKey:       req.TrustHostKey,
		NodeName:           strings.TrimSpace(req.NodeName),
		AdvertiseAddr:      strings.TrimSpace(req.AdvertiseAddr),
		NodeRole:           req.NodeRole,
		JoinToken:          strings.TrimSpace(req.JoinToken),
		BinaryArch:         strings.TrimSpace(req.BinaryArch),
		EnableFirewall:     req.EnableFirewall,
		RollbackOnFailure:  rollback,
	}
}

func (s *Server) handleProvisionPreflight(w http.ResponseWriter, r *http.Request) {
	jm := s.getProvisioner()
	if jm == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "provisioner job manager is not configured")
		return
	}

	var req provisionRequest
	defer clearProvisionRequestSecrets(&req)
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if err := validateProvisionRequestPort(req.Port); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	spec := mapProvisionRequestToSpec(req)
	defer spec.ClearSecrets()

	if spec.Host == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "host is required")
		return
	}

	claims, _ := auth.ClaimsFromContext(r.Context())
	job, err := jm.StartPreflight(r.Context(), spec, claims)
	if err != nil {
		if errors.Is(err, provisioner.ErrJobManagerClosed) {
			writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleProvisionStart(w http.ResponseWriter, r *http.Request) {
	jm := s.getProvisioner()
	if jm == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "provisioner job manager is not configured")
		return
	}

	var req provisionRequest
	defer clearProvisionRequestSecrets(&req)
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if err := validateProvisionRequestPort(req.Port); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	spec := mapProvisionRequestToSpec(req)
	defer spec.ClearSecrets()

	if spec.Host == "" || spec.NodeName == "" || spec.AdvertiseAddr == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "host, node_name, and advertise_addr are required")
		return
	}
	if spec.NodeRole == "" {
		spec.NodeRole = config.RoleResolver
	}
	switch spec.NodeRole {
	case config.RoleRPZPuller, config.RoleRPZMirror, config.RoleResolver:
	default:
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "node_role must be rpz_puller, rpz_mirror, or resolver")
		return
	}

	claims, _ := auth.ClaimsFromContext(r.Context())
	job, err := jm.StartProvision(r.Context(), spec, claims)
	if err != nil {
		if errors.Is(err, provisioner.ErrJobManagerClosed) {
			writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleListProvisionJobs(w http.ResponseWriter, r *http.Request) {
	jm := s.getProvisioner()
	if jm == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "provisioner job manager is not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs": jm.ListJobs(),
	})
}

func (s *Server) handleGetProvisionJob(w http.ResponseWriter, r *http.Request) {
	jm := s.getProvisioner()
	if jm == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "provisioner job manager is not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "job id is required")
		return
	}
	job, ok := jm.GetJob(id)
	if !ok {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "provision job not found")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

var wsProvisionUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		if isPeerMTLS(r) {
			return true
		}
		return checkWebSocketOrigin(r)
	},
}

type provisionWSMessage struct {
	Type   string                    `json:"type"`
	Line   string                    `json:"line,omitempty"`
	Status string                    `json:"status,omitempty"`
	Job    *provisioner.ProvisionJob `json:"job,omitempty"`
}

func (s *Server) handleProvisionJobWS(w http.ResponseWriter, r *http.Request) {
	if !isPeerMTLS(r) && !checkWebSocketOrigin(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "cross-origin WebSocket upgrade rejected")
		return
	}

	jm := s.getProvisioner()
	if jm == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "provisioner job manager is not configured")
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "job id is required")
		return
	}

	backlog, ch, cancelSub, ok := jm.SubscribeLogs(id)
	if !ok {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "provision job not found")
		return
	}

	conn, err := wsProvisionUpgrader.Upgrade(w, r, nil)
	if err != nil {
		cancelSub()
		return
	}
	conn.SetReadLimit(maxWSControlMessageBytes)

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			if _, _, readErr := conn.ReadMessage(); readErr != nil {
				return
			}
		}
	}()

	defer func() {
		_ = conn.Close()
		<-readDone
		cancelSub()
	}()

	for _, line := range backlog {
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		if err := conn.WriteJSON(provisionWSMessage{Type: "log", Line: line}); err != nil {
			return
		}
	}

	pingTicker := time.NewTicker(wsPingInterval)
	defer pingTicker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-readDone:
			return
		case line, open := <-ch:
			if !open {
				job, exists := jm.GetJob(id)
				msg := provisionWSMessage{Type: "status"}
				if exists {
					msg.Status = job.Status
					msg.Job = &job
				}
				_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				_ = conn.WriteJSON(msg)
				_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := conn.WriteJSON(provisionWSMessage{Type: "log", Line: line}); err != nil {
				return
			}
		case <-pingTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
