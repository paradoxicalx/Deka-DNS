package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/terminal"
	"github.com/gorilla/websocket"
)

const (
	defaultMaxTerminalSessions = 8
	terminalIdleTimeout        = 30 * time.Minute
	terminalReadBufBytes       = 32 * 1024
)

var wsTerminalUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		if isPeerMTLS(r) {
			return true
		}
		return checkWebSocketOrigin(r)
	},
}

// SetTerminalSpawner attaches a PTY spawner for interactive Web Terminal sessions.
func (s *Server) SetTerminalSpawner(sp terminal.Spawner) {
	s.termMu.Lock()
	s.termSpawner = sp
	s.termMu.Unlock()
}

func (s *Server) getTerminalSpawner() terminal.Spawner {
	s.termMu.RLock()
	defer s.termMu.RUnlock()
	return s.termSpawner
}

type wsTerminalControlOut struct {
	Type   string `json:"type"`
	NodeID string `json:"node_id,omitempty"`
	Shell  string `json:"shell,omitempty"`
	Cols   uint16 `json:"cols,omitempty"`
	Rows   uint16 `json:"rows,omitempty"`
	Code   int    `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

type wsTerminalClientMsg struct {
	Type string `json:"type"`
	Data string `json:"data"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

func (s *Server) handleLocalWSTerminal(w http.ResponseWriter, r *http.Request) {
	if !isPeerMTLS(r) && !checkWebSocketOrigin(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "cross-origin WebSocket upgrade rejected")
		return
	}

	sp := s.getTerminalSpawner()
	if sp == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "terminal service is not configured")
		return
	}

	maxSess := s.termMaxSessions
	if maxSess <= 0 {
		maxSess = defaultMaxTerminalSessions
	}
	for {
		cur := s.termActive.Load()
		if int(cur) >= maxSess {
			writeError(w, http.StatusTooManyRequests, "TOO_MANY_SESSIONS", "too many concurrent terminal sessions on this node")
			return
		}
		if s.termActive.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	defer s.termActive.Add(-1)

	initCols, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("cols")))
	initRows, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("rows")))
	cols, rows := terminal.ClampSize(initCols, initRows)

	conn, err := wsTerminalUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(maxWSControlMessageBytes)
	_ = conn.SetReadDeadline(time.Now().Add(terminalIdleTimeout))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(terminalIdleTimeout))
	})

	var writeMu sync.Mutex
	writeTextJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		return conn.WriteJSON(v)
	}
	writeBinary := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		return conn.WriteMessage(websocket.BinaryMessage, b)
	}
	writePing := func() error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		return conn.WriteMessage(websocket.PingMessage, nil)
	}
	writeClose := func() {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	}

	sess, err := sp.Spawn(r.Context(), cols, rows)
	if err != nil {
		_ = writeTextJSON(wsTerminalControlOut{Type: "error", Error: err.Error()})
		return
	}
	defer sess.Close()

	startedAt := time.Now().UTC()
	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "node.terminal_open", s.mgr.SelfID(), map[string]any{
		"shell": sess.Shell(),
		"cols":  cols,
		"rows":  rows,
	})
	defer func() {
		durSec := int64(time.Since(startedAt).Seconds())
		s.recordAudit(context.Background(), claims, s.mgr.SelfID(), "node.terminal_close", s.mgr.SelfID(), map[string]any{
			"duration_sec": durSec,
		})
	}()

	if err := writeTextJSON(wsTerminalControlOut{
		Type:   "ready",
		NodeID: s.mgr.SelfID(),
		Shell:  sess.Shell(),
		Cols:   cols,
		Rows:   rows,
	}); err != nil {
		return
	}

	ptyDone := make(chan struct{})
	go func() {
		defer close(ptyDone)
		buf := make([]byte, terminalReadBufBytes)
		for {
			n, rErr := sess.Read(buf)
			if n > 0 {
				if wErr := writeBinary(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- sess.Wait()
		close(waitDone)
	}()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(terminalIdleTimeout))
			mType, payload, rErr := conn.ReadMessage()
			if rErr != nil {
				return
			}
			switch mType {
			case websocket.BinaryMessage:
				if len(payload) > 0 {
					if _, wErr := sess.Write(payload); wErr != nil {
						return
					}
				}
			case websocket.TextMessage:
				var msg wsTerminalClientMsg
				if json.Unmarshal(payload, &msg) != nil {
					continue
				}
				switch msg.Type {
				case "input":
					if msg.Data != "" {
						if _, wErr := io.WriteString(sess, msg.Data); wErr != nil {
							return
						}
					}
				case "resize":
					nc, nr := terminal.ClampSize(msg.Cols, msg.Rows)
					_ = sess.Resize(nc, nr)
				}
			}
		}
	}()

	pingTicker := time.NewTicker(wsPingInterval)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-clientDone:
			return
		case waitErr, ok := <-waitDone:
			// Give the PTY stdout reader a short moment to flush trailing bytes before sending exit.
			select {
			case <-ptyDone:
			case <-time.After(150 * time.Millisecond):
			}
			code := 0
			reason := "shell exited"
			if ok && waitErr != nil {
				var exitErr *exec.ExitError
				if errors.As(waitErr, &exitErr) {
					code = exitErr.ExitCode()
				} else {
					code = 1
				}
				reason = waitErr.Error()
			}
			_ = writeTextJSON(wsTerminalControlOut{Type: "exit", Code: code, Reason: reason})
			writeClose()
			return
		case <-pingTicker.C:
			if err := writePing(); err != nil {
				return
			}
		}
	}
}

// TerminalDiagnosticsResponse reports Linux capability diagnostics for a node's Web Terminal.
type TerminalDiagnosticsResponse struct {
	NodeID string `json:"node_id"`
	terminal.CapabilityDiagnostics
}

// TerminalRepairCapabilitiesResponse summarizes the outcome of a terminal capability repair request.
type TerminalRepairCapabilitiesResponse struct {
	OK      bool   `json:"ok"`
	NodeID  string `json:"node_id"`
	Changed bool   `json:"changed"`
	Async   bool   `json:"async"`
	Message string `json:"message"`
}

// SetTerminalCapabilityHooks overrides capability inspection and repair for unit tests.
func (s *Server) SetTerminalCapabilityHooks(
	diagFn func(context.Context) terminal.CapabilityDiagnostics,
	repairFn func(context.Context) (terminal.CapabilityRepairResult, error),
) {
	s.termMu.Lock()
	s.termDiagFn = diagFn
	s.termRepairFn = repairFn
	s.termMu.Unlock()
}

func (s *Server) inspectTerminalCapabilities(ctx context.Context) terminal.CapabilityDiagnostics {
	s.termMu.RLock()
	fn := s.termDiagFn
	s.termMu.RUnlock()
	if fn != nil {
		return fn(ctx)
	}
	return terminal.InspectHostCapabilities()
}

func (s *Server) repairTerminalCapabilities(ctx context.Context) (terminal.CapabilityRepairResult, error) {
	s.termMu.RLock()
	fn := s.termRepairFn
	s.termMu.RUnlock()
	if fn != nil {
		return fn(ctx)
	}
	return terminal.RepairHostSystemdUnitCapabilities(ctx)
}

func (s *Server) handleLocalTerminalDiagnostics(w http.ResponseWriter, r *http.Request) {
	diag := s.inspectTerminalCapabilities(r.Context())
	writeJSON(w, http.StatusOK, TerminalDiagnosticsResponse{
		NodeID:                s.mgr.SelfID(),
		CapabilityDiagnostics: diag,
	})
}

func (s *Server) handleLocalTerminalRepairCapabilities(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	diag := s.inspectTerminalCapabilities(ctx)
	if !diag.CapabilitiesRestricted {
		writeJSON(w, http.StatusOK, TerminalRepairCapabilitiesResponse{
			OK:      true,
			NodeID:  s.mgr.SelfID(),
			Changed: false,
			Async:   false,
			Message: "Terminal capabilities are already healthy",
		})
		return
	}
	if !diag.CanAutoRepair {
		msg := strings.TrimSpace(diag.Reason)
		if msg == "" {
			msg = "automatic capability repair is unavailable on this node"
		}
		if diag.ManualCommand != "" {
			msg += "; manual command: " + diag.ManualCommand
		}
		writeError(w, http.StatusConflict, "REPAIR_UNAVAILABLE", msg)
		return
	}

	ctrl := s.getPowerController()
	if ctrl == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "node power controller is not configured")
		return
	}

	res, err := s.repairTerminalCapabilities(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, "REPAIR_FAILED", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "node.terminal_capabilities_repair", s.mgr.SelfID(), map[string]any{
		"unit_path":          res.UnitPath,
		"changed":            res.Changed,
		"cap_bnd_before":     diag.CapBnd,
		"needs_restart_only": diag.NeedsRestartOnly,
	})

	msg := "Scheduled deka-dns restart after systemd reload to apply CAP_NET_RAW"
	if res.Changed {
		msg = "Removed restrictive capability bounds from deka-dns.service and scheduled control-plane restart"
	}

	writeJSON(w, http.StatusAccepted, TerminalRepairCapabilitiesResponse{
		OK:      true,
		NodeID:  s.mgr.SelfID(),
		Changed: res.Changed,
		Async:   true,
		Message: msg,
	})

	delay := s.powerAsyncDelay
	if delay <= 0 {
		delay = 500 * time.Millisecond
	}
	go func() {
		time.Sleep(delay)
		bgCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := ctrl.RestartService(bgCtx, "deka-dns"); err != nil {
			log.Printf("terminal: async restart deka-dns after capability repair failed: %v", err)
		}
	}()
}
