package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
)

// NodePowerController abstracts service restarts and VPS host reboots for a node.
type NodePowerController interface {
	RestartService(ctx context.Context, service string) error
	RebootHost(ctx context.Context) error
}

// SystemdPowerController executes systemd service restarts and host reboots without shell invocation.
type SystemdPowerController struct {
	onSelfRestart func()
}

// NewSystemdPowerController constructs a production NodePowerController backed by systemd.
func NewSystemdPowerController(onSelfRestart func()) *SystemdPowerController {
	return &SystemdPowerController{onSelfRestart: onSelfRestart}
}

func (c *SystemdPowerController) RestartService(ctx context.Context, service string) error {
	switch service {
	case "deka-edge", "unbound":
		unit := service + ".service"
		if _, err := exec.LookPath("systemctl"); err != nil {
			return fmt.Errorf("systemctl not found: %w", err)
		}
		cmdCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(cmdCtx, "systemctl", "restart", unit).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
		}
		if err := exec.CommandContext(cmdCtx, "systemctl", "is-active", "--quiet", unit).Run(); err != nil {
			return fmt.Errorf("%s failed health check after restart: %w", unit, err)
		}
		return nil

	case "deka-dns":
		if _, err := exec.LookPath("systemctl"); err == nil {
			cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := exec.CommandContext(cmdCtx, "systemctl", "is-active", "--quiet", "deka-dns.service").Run(); err == nil {
				if out, err := exec.CommandContext(cmdCtx, "systemctl", "restart", "--no-block", "deka-dns.service").CombinedOutput(); err == nil {
					return nil
				} else if c.onSelfRestart == nil {
					return fmt.Errorf("systemctl restart deka-dns.service: %w: %s", err, strings.TrimSpace(string(out)))
				}
			}
		}
		if c.onSelfRestart != nil {
			c.onSelfRestart()
			return nil
		}
		return errors.New("deka-dns systemd unit inactive and no self-restart callback configured")

	default:
		return fmt.Errorf("unsupported service %q", service)
	}
}

func (c *SystemdPowerController) RebootHost(ctx context.Context) error {
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if _, err := exec.LookPath("systemctl"); err == nil {
		if out, err := exec.CommandContext(cmdCtx, "systemctl", "reboot", "--no-block").CombinedOutput(); err == nil {
			return nil
		} else {
			log.Printf("power: systemctl reboot failed (%v: %s), trying shutdown fallback", err, strings.TrimSpace(string(out)))
		}
	}
	if _, err := exec.LookPath("shutdown"); err == nil {
		if out, err := exec.CommandContext(cmdCtx, "shutdown", "-r", "now").CombinedOutput(); err == nil {
			return nil
		} else {
			return fmt.Errorf("shutdown -r now: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if _, err := exec.LookPath("reboot"); err == nil {
		if out, err := exec.CommandContext(cmdCtx, "reboot").CombinedOutput(); err == nil {
			return nil
		} else {
			return fmt.Errorf("reboot: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return errors.New("no reboot command (systemctl, shutdown, or reboot) available on host")
}

// SetPowerController attaches a NodePowerController for service restarts and host reboots.
func (s *Server) SetPowerController(ctrl NodePowerController) {
	s.powerMu.Lock()
	s.powerCtrl = ctrl
	s.powerMu.Unlock()
}

func (s *Server) getPowerController() NodePowerController {
	s.powerMu.RLock()
	defer s.powerMu.RUnlock()
	return s.powerCtrl
}

// ServiceRestartRequest identifies which allowlisted service(s) on the node should restart.
type ServiceRestartRequest struct {
	Service string `json:"service"`
}

// ServiceRestartResponse reports the service(s) restarted or scheduled for restart.
type ServiceRestartResponse struct {
	OK        bool     `json:"ok"`
	NodeID    string   `json:"node_id"`
	Service   string   `json:"service"`
	Restarted []string `json:"restarted"`
	Async     bool     `json:"async"`
	Message   string   `json:"message"`
}

// HostRebootRequest requires explicit confirmation before rebooting the host OS.
type HostRebootRequest struct {
	Confirm bool `json:"confirm"`
}

// HostRebootResponse acknowledges a scheduled host reboot.
type HostRebootResponse struct {
	OK      bool   `json:"ok"`
	NodeID  string `json:"node_id"`
	Async   bool   `json:"async"`
	Message string `json:"message"`
}

func (s *Server) handleLocalServiceRestart(w http.ResponseWriter, r *http.Request) {
	ctrl := s.getPowerController()
	if ctrl == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "node power controller is not configured")
		return
	}

	var req ServiceRestartRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	svc := strings.ToLower(strings.TrimSpace(req.Service))
	switch svc {
	case "deka-edge", "unbound", "deka-dns", "all":
	default:
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "service must be deka-edge, unbound, deka-dns, or all")
		return
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	restarted := make([]string, 0, 3)

	if svc == "unbound" || svc == "all" {
		if err := ctrl.RestartService(ctx, "unbound"); err != nil {
			writeError(w, http.StatusBadGateway, "SERVICE_RESTART_FAILED", err.Error())
			return
		}
		restarted = append(restarted, "unbound")
	}

	if svc == "deka-edge" || svc == "all" {
		if err := ctrl.RestartService(ctx, "deka-edge"); err != nil {
			writeError(w, http.StatusBadGateway, "SERVICE_RESTART_FAILED", err.Error())
			return
		}
		restarted = append(restarted, "deka-edge")
	}

	includesCtrl := svc == "deka-dns" || svc == "all"
	if includesCtrl {
		restarted = append(restarted, "deka-dns")
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "node.service_restart", s.mgr.SelfID(), map[string]any{
		"service":   svc,
		"restarted": restarted,
	})

	if !includesCtrl {
		writeJSON(w, http.StatusOK, ServiceRestartResponse{
			OK:        true,
			NodeID:    s.mgr.SelfID(),
			Service:   svc,
			Restarted: restarted,
			Async:     false,
			Message:   fmt.Sprintf("Restarted %s cleanly", strings.Join(restarted, ", ")),
		})
		return
	}

	writeJSON(w, http.StatusAccepted, ServiceRestartResponse{
		OK:        true,
		NodeID:    s.mgr.SelfID(),
		Service:   svc,
		Restarted: restarted,
		Async:     true,
		Message:   fmt.Sprintf("Scheduled restart of %s", strings.Join(restarted, ", ")),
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
			log.Printf("power: async restart deka-dns failed: %v", err)
		}
	}()
}

func (s *Server) handleLocalHostReboot(w http.ResponseWriter, r *http.Request) {
	ctrl := s.getPowerController()
	if ctrl == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "node power controller is not configured")
		return
	}

	var req HostRebootRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "confirm=true is required to reboot the VPS host")
		return
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "node.host_reboot", s.mgr.SelfID(), map[string]any{
		"node_name": s.mgr.NodeName(),
	})

	writeJSON(w, http.StatusAccepted, HostRebootResponse{
		OK:      true,
		NodeID:  s.mgr.SelfID(),
		Async:   true,
		Message: fmt.Sprintf("Scheduled VPS reboot on %s", s.mgr.NodeName()),
	})

	delay := s.powerAsyncDelay
	if delay <= 0 {
		delay = 500 * time.Millisecond
	}
	go func() {
		time.Sleep(delay)
		bgCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := ctrl.RebootHost(bgCtx); err != nil {
			log.Printf("power: async host reboot failed: %v", err)
		}
	}()
}
