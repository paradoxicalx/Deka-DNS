package api

import (
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ServiceLogsResponse returns bounded, read-only journalctl lines for an allowlisted Deka-DNS systemd unit.
type ServiceLogsResponse struct {
	NodeID    string   `json:"node_id"`
	NodeName  string   `json:"node_name"`
	Unit      string   `json:"unit"`
	Lines     []string `json:"lines"`
	FetchedAt int64    `json:"fetched_at"`
}

func (s *Server) handleLocalLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	unit := strings.ToLower(strings.TrimSpace(q.Get("unit")))
	if unit == "" {
		unit = "deka-dns"
	}
	switch unit {
	case "deka-dns", "deka-edge", "unbound":
	default:
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "unit must be deka-dns, deka-edge, or unbound")
		return
	}

	lines := 200
	if raw := strings.TrimSpace(q.Get("lines")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 10 || parsed > 1000 {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "lines must be between 10 and 1000")
			return
		}
		lines = parsed
	}
	grepFilter := strings.ToLower(strings.TrimSpace(q.Get("grep")))

	reader := s.logsReader
	if reader == nil {
		reader = readSystemdJournal
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	outLines, err := reader(ctx, unit, lines)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "LOGS_ERROR", err.Error())
		return
	}
	if grepFilter != "" {
		filtered := make([]string, 0, len(outLines))
		for _, ln := range outLines {
			if strings.Contains(strings.ToLower(ln), grepFilter) {
				filtered = append(filtered, ln)
			}
		}
		outLines = filtered
	}

	writeJSON(w, http.StatusOK, ServiceLogsResponse{
		NodeID:    s.mgr.SelfID(),
		NodeName:  s.mgr.NodeName(),
		Unit:      unit,
		Lines:     outLines,
		FetchedAt: time.Now().UTC().Unix(),
	})
}

func readSystemdJournal(ctx context.Context, unit string, lines int) ([]string, error) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return nil, fmt.Errorf("journalctl not available on this host")
	}
	cmd := exec.CommandContext(ctx, "journalctl", "-u", unit+".service", "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("journalctl -u %s.service: %w (%s)", unit, err, strings.TrimSpace(string(out)))
	}
	rawLines := strings.Split(strings.TrimRight(string(out), "\r\n"), "\n")
	if len(rawLines) == 1 && strings.TrimSpace(rawLines[0]) == "" {
		return []string{}, nil
	}
	return rawLines, nil
}
