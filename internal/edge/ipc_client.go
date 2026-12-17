package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	defaultIPCTimeout       = 5 * time.Second
	defaultReloadIPCTimeout = 120 * time.Second
	maxIPCResponseBytes     = 16 << 20 // 16 MiB cap for large DRAIN_TELEMETRY payloads.
	ipcInitialScanBuffer    = 64 * 1024
)

// IPCError represents an application-level error returned by deka-edge over the Unix IPC socket.
type IPCError struct {
	Command string
	Message string
}

func (e *IPCError) Error() string {
	return fmt.Sprintf("edge ipc %s: %s", e.Command, e.Message)
}

// PingResponse mirrors deka-edge's PING IPC response.
type PingResponse struct {
	Version         string `json:"version"`
	SnapshotVersion uint64 `json:"snapshot_version"`
	KomdigiSerial   uint32 `json:"komdigi_serial"`
	UptimeSecs      uint64 `json:"uptime_secs"`
}

// EdgeCounters mirrors deka-edge's cumulative atomic statistics counters.
type EdgeCounters struct {
	TotalQueries    uint64 `json:"total_queries"`
	CacheHits       uint64 `json:"cache_hits"`
	CacheMisses     uint64 `json:"cache_misses"`
	BlockedKomdigi  uint64 `json:"blocked_komdigi"`
	BlockedCustom   uint64 `json:"blocked_custom"`
	RefusedCount    uint64 `json:"refused_count"`
	ServfailCount   uint64 `json:"servfail_count"`
	RrlDrops        uint64 `json:"rrl_drops"`
	RrlSlips        uint64 `json:"rrl_slips"`
	ReverseAuthHits uint64 `json:"reverse_auth_hits"`
	DroppedEvents   uint64 `json:"dropped_events"`
}

// StatsResponse mirrors the stats payload returned by deka-edge's STATS command.
type StatsResponse struct {
	SnapshotVersion uint64       `json:"snapshot_version"`
	KomdigiSerial   uint32       `json:"komdigi_serial"`
	RPZDomainCount  int          `json:"rpz_domain_count"`
	CacheEntries    int          `json:"cache_entries"`
	DotListening    bool         `json:"dot_listening"`
	DotTLSLoaded    bool         `json:"dot_tls_loaded"`
	Counters        EdgeCounters `json:"counters"`
}

// ReloadResponse mirrors deka-edge's RELOAD_SNAPSHOT IPC response.
type ReloadResponse struct {
	SnapshotVersion uint64 `json:"snapshot_version"`
	KomdigiSerial   uint32 `json:"komdigi_serial"`
	RPZDomainCount  int    `json:"rpz_domain_count"`
	ReloadMs        uint64 `json:"reload_ms"`
}

// QueryEvent mirrors a single DNS query telemetry event drained from deka-edge.
type QueryEvent struct {
	Ts          int64  `json:"ts"`
	ClientIP    string `json:"client_ip"`
	SubnetGroup string `json:"subnet_group"`
	Domain      string `json:"domain"`
	QType       string `json:"qtype"`
	Rcode       string `json:"rcode"`
	Action      string `json:"action"`
	RuleSource  string `json:"rule_source"`
	LatencyUs   uint64 `json:"latency_us"`
	CacheHit    bool   `json:"cache_hit"`
}

// DrainTelemetryResponse mirrors deka-edge's DRAIN_TELEMETRY IPC response.
type DrainTelemetryResponse struct {
	DroppedEvents uint64       `json:"dropped_events"`
	Events        []QueryEvent `json:"events"`
}

// Client communicates with deka-edge over its NDJSON Unix domain socket.
type Client struct {
	socketPath string
	timeout    time.Duration
}

// NewClient constructs a deka-edge Unix socket IPC client.
// If timeout <= 0, a default 5s timeout is used per request.
func NewClient(socketPath string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = defaultIPCTimeout
	}
	return &Client{
		socketPath: socketPath,
		timeout:    timeout,
	}
}

// Ping queries deka-edge health, binary version, active snapshot metadata, and uptime.
func (c *Client) Ping(ctx context.Context) (PingResponse, error) {
	var resp PingResponse
	err := c.doRequest(ctx, "PING", struct {
		Cmd string `json:"cmd"`
	}{Cmd: "PING"}, &resp)
	return resp, err
}

// Stats queries deka-edge snapshot status, cache size, and cumulative telemetry counters.
func (c *Client) Stats(ctx context.Context) (StatsResponse, error) {
	var wrap struct {
		Stats StatsResponse `json:"stats"`
	}
	err := c.doRequest(ctx, "STATS", struct {
		Cmd string `json:"cmd"`
	}{Cmd: "STATS"}, &wrap)
	return wrap.Stats, err
}

// ReloadSnapshot instructs deka-edge to validate and hot-swap the DEKASNAP snapshot at path.
// Snapshot loads with large RPZ feeds (e.g. 10M+ domains) rebuild an in-memory trie, so it uses
// at least defaultReloadIPCTimeout unless the caller context imposes a shorter deadline.
func (c *Client) ReloadSnapshot(ctx context.Context, path string) (ReloadResponse, error) {
	if strings.TrimSpace(path) == "" {
		return ReloadResponse{}, errors.New("edge ipc RELOAD_SNAPSHOT: snapshot path cannot be empty")
	}
	var resp ReloadResponse
	timeout := defaultReloadIPCTimeout
	if c != nil && c.timeout > timeout {
		timeout = c.timeout
	}
	err := c.doRequestWithTimeout(ctx, "RELOAD_SNAPSHOT", struct {
		Cmd  string `json:"cmd"`
		Path string `json:"path"`
	}{
		Cmd:  "RELOAD_SNAPSHOT",
		Path: path,
	}, &resp, timeout)
	return resp, err
}

// FlushCache clears deka-edge's L1 hot cache.
func (c *Client) FlushCache(ctx context.Context) error {
	return c.doRequest(ctx, "FLUSH_CACHE", struct {
		Cmd string `json:"cmd"`
	}{Cmd: "FLUSH_CACHE"}, nil)
}

// ReloadTLS instructs deka-edge to validate and atomically hot-swap its DNS-over-TLS (:853) certificate.
func (c *Client) ReloadTLS(ctx context.Context, certPath, keyPath string) error {
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return errors.New("edge ipc RELOAD_TLS: cert_path and key_path cannot be empty")
	}
	return c.doRequest(ctx, "RELOAD_TLS", struct {
		Cmd      string `json:"cmd"`
		CertPath string `json:"cert_path"`
		KeyPath  string `json:"key_path"`
	}{
		Cmd:      "RELOAD_TLS",
		CertPath: certPath,
		KeyPath:  keyPath,
	}, nil)
}

// DrainTelemetry drains up to max queued QueryEvent records from deka-edge's ring buffer.
func (c *Client) DrainTelemetry(ctx context.Context, max int) (DrainTelemetryResponse, error) {
	if max < 0 {
		return DrainTelemetryResponse{}, fmt.Errorf("edge ipc DRAIN_TELEMETRY: max cannot be negative (%d)", max)
	}
	var resp DrainTelemetryResponse
	err := c.doRequest(ctx, "DRAIN_TELEMETRY", struct {
		Cmd string `json:"cmd"`
		Max int    `json:"max"`
	}{
		Cmd: "DRAIN_TELEMETRY",
		Max: max,
	}, &resp)
	return resp, err
}

func (c *Client) doRequest(ctx context.Context, cmd string, reqPayload any, out any) error {
	return c.doRequestWithTimeout(ctx, cmd, reqPayload, out, 0)
}

func (c *Client) doRequestWithTimeout(ctx context.Context, cmd string, reqPayload any, out any, overrideTimeout time.Duration) error {
	if c == nil || strings.TrimSpace(c.socketPath) == "" {
		return fmt.Errorf("edge ipc %s: socket path is empty", cmd)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := c.timeout
	if overrideTimeout > 0 {
		timeout = overrideTimeout
	}
	if timeout <= 0 {
		timeout = defaultIPCTimeout
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(dialCtx, "unix", c.socketPath)
	if err != nil {
		return fmt.Errorf("edge ipc %s: dial %q: %w", cmd, c.socketPath, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("edge ipc %s: set deadline: %w", cmd, err)
	}

	// Ensure context cancellation immediately unblocks any pending socket I/O.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	reqBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return fmt.Errorf("edge ipc %s: marshal request: %w", cmd, err)
	}
	reqBytes = append(reqBytes, '\n')

	if err := writeAll(conn, reqBytes); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("edge ipc %s: write request: %w", cmd, ctxErr)
		}
		return fmt.Errorf("edge ipc %s: write request: %w", cmd, err)
	}

	line, err := readLineBounded(conn, maxIPCResponseBytes)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("edge ipc %s: read response: %w", cmd, ctxErr)
		}
		return fmt.Errorf("edge ipc %s: read response: %w", cmd, err)
	}

	var env struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		return fmt.Errorf("edge ipc %s: decode response envelope: %w", cmd, err)
	}
	if !env.OK {
		msg := strings.TrimSpace(env.Error)
		if msg == "" {
			msg = "unknown error"
		}
		return &IPCError{Command: cmd, Message: msg}
	}

	if out != nil {
		if err := json.Unmarshal(line, out); err != nil {
			return fmt.Errorf("edge ipc %s: decode response payload: %w", cmd, err)
		}
	}
	return nil
}

func readLineBounded(r io.Reader, maxBytes int) ([]byte, error) {
	scanner := bufio.NewScanner(io.LimitReader(r, int64(maxBytes)+1))
	scanner.Buffer(make([]byte, 0, ipcInitialScanBuffer), maxBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		cp := make([]byte, len(line))
		copy(cp, line)
		return cp, nil
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, io.ErrUnexpectedEOF
}
