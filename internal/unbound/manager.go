package unbound

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/miekg/dns"
)

const (
	defaultSnapshotRetention = 50
	defaultProbeTimeout      = 2 * time.Second
)

// CommandRunner abstracts OS command execution for unbound-checkconf and unbound-control.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// DNSProber checks whether the local Unbound listener is healthy after reload.
type DNSProber func(ctx context.Context, addr string) error

type osCommandRunner struct{}

func (osCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func defaultDNSProber(ctx context.Context, addr string) error {
	target := normalizeHostPort(addr)
	client := &dns.Client{
		Net:     "udp",
		Timeout: defaultProbeTimeout,
	}
	msg := new(dns.Msg)
	msg.SetQuestion("localhost.", dns.TypeA)
	msg.RecursionDesired = true

	resp, _, err := client.ExchangeContext(ctx, msg, target)
	if err != nil {
		return fmt.Errorf("unbound probe query to %s failed: %w", target, err)
	}
	if resp == nil {
		return fmt.Errorf("unbound probe query to %s returned empty response", target)
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return fmt.Errorf("unbound probe query to %s returned unexpected rcode %s", target, dns.RcodeToString[resp.Rcode])
	}
	return nil
}

// Manager manages Unbound configuration staging, validation, atomic rollout,
// 50-version SQLite snapshot retention, auto-rollback, and cache/stats control.
type Manager struct {
	mu             sync.Mutex
	confPath       string
	controlAddr    string
	listenHostPort string
	store          *store.Store
	runner         CommandRunner
	prober         DNSProber
}

// NewManager constructs an Unbound Manager. If runner or prober are nil,
// real OS command execution and UDP DNS probing against listenHostPort are used.
func NewManager(confPath, controlAddr, listenHostPort string, st *store.Store, runner CommandRunner, prober DNSProber) *Manager {
	if runner == nil {
		runner = osCommandRunner{}
	}
	if prober == nil {
		prober = defaultDNSProber
	}

	ctrl := defaultControlAddr
	if strings.TrimSpace(controlAddr) != "" {
		if h, p, err := parseLoopbackAddr(controlAddr, defaultControlPort); err == nil {
			ctrl = fmt.Sprintf("%s@%d", h, p)
		} else {
			ctrl = strings.TrimSpace(controlAddr)
		}
	}

	return &Manager{
		confPath:       strings.TrimSpace(confPath),
		controlAddr:    ctrl,
		listenHostPort: normalizeHostPort(listenHostPort),
		store:          st,
		runner:         runner,
		prober:         prober,
	}
}

// Apply renders cfg, validates it via unbound-checkconf on a staging file, atomically
// swaps it into confPath, reloads Unbound, probes health, and persists a snapshot (max 50).
// If reload or the post-reload probe fails, Apply automatically restores the previous state.
func (m *Manager) Apply(ctx context.Context, cfg Config, actor, note string) (store.UnboundSnapshot, error) {
	rendered, err := RenderConfig(cfg)
	if err != nil {
		return store.UnboundSnapshot{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	return m.applyRenderedLocked(ctx, rendered, actor, note)
}

// Rollback restores a stored Unbound snapshot by ID, validating and probing it
// with the same staging and auto-rollback safeguards as Apply.
func (m *Manager) Rollback(ctx context.Context, snapshotID, actor string) (store.UnboundSnapshot, error) {
	id := strings.TrimSpace(snapshotID)
	if id == "" {
		return store.UnboundSnapshot{}, errors.New("unbound: snapshot ID is required")
	}
	if m.store == nil {
		return store.UnboundSnapshot{}, errors.New("unbound: store is not configured")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	target, err := m.store.GetUnboundSnapshot(ctx, id)
	if err != nil {
		return store.UnboundSnapshot{}, err
	}

	return m.applyRenderedLocked(ctx, target.ConfigText, actor, fmt.Sprintf("rollback to %s", id))
}

func (m *Manager) applyRenderedLocked(ctx context.Context, configText, actor, note string) (store.UnboundSnapshot, error) {
	if m.confPath == "" {
		return store.UnboundSnapshot{}, errors.New("unbound: config path is required")
	}

	confDir := filepath.Dir(m.confPath)
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		return store.UnboundSnapshot{}, fmt.Errorf("unbound: create config dir %q: %w", confDir, err)
	}

	configText = withoutDuplicateTrustAnchor(configText, confDir, m.confPath)

	prevBytes, readErr := os.ReadFile(m.confPath)
	hadPrev := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return store.UnboundSnapshot{}, fmt.Errorf("unbound: read existing config %q: %w", m.confPath, readErr)
	}

	stagingPath, err := writeTempConfig(confDir, configText)
	if err != nil {
		return store.UnboundSnapshot{}, err
	}
	stagingCleaned := false
	defer func() {
		if !stagingCleaned {
			_ = os.Remove(stagingPath)
		}
	}()

	if out, err := m.runner.Run(ctx, "unbound-checkconf", stagingPath); err != nil {
		return store.UnboundSnapshot{}, fmt.Errorf("unbound-checkconf failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	if err := os.Rename(stagingPath, m.confPath); err != nil {
		return store.UnboundSnapshot{}, fmt.Errorf("unbound: atomic replace %q: %w", m.confPath, err)
	}
	stagingCleaned = true

	if out, err := m.runControl(ctx, "reload"); err != nil {
		rbErr := m.rollbackDiskAndReload(ctx, hadPrev, prevBytes)
		if rbErr != nil {
			return store.UnboundSnapshot{}, fmt.Errorf("unbound-control reload failed: %w (%s); rollback also failed: %v", err, strings.TrimSpace(string(out)), rbErr)
		}
		return store.UnboundSnapshot{}, fmt.Errorf("unbound-control reload failed (rolled back cleanly): %w (%s)", err, strings.TrimSpace(string(out)))
	}

	if err := m.prober(ctx, m.listenHostPort); err != nil {
		rbErr := m.rollbackDiskAndReload(ctx, hadPrev, prevBytes)
		if rbErr != nil {
			return store.UnboundSnapshot{}, fmt.Errorf("unbound post-reload probe failed: %w; rollback also failed: %v", err, rbErr)
		}
		return store.UnboundSnapshot{}, fmt.Errorf("unbound post-reload probe failed (rolled back cleanly): %w", err)
	}

	actorName := strings.TrimSpace(actor)
	if actorName == "" {
		actorName = "system"
	}
	snap := store.UnboundSnapshot{
		ID:         newSnapshotID(),
		CreatedAt:  time.Now().Unix(),
		CreatedBy:  actorName,
		ConfigText: configText,
		Note:       note,
	}
	if m.store != nil {
		if err := m.store.InsertUnboundSnapshot(ctx, snap, defaultSnapshotRetention); err != nil {
			return store.UnboundSnapshot{}, fmt.Errorf("unbound: persist snapshot: %w", err)
		}
	}

	return snap, nil
}

func (m *Manager) rollbackDiskAndReload(ctx context.Context, hadPrev bool, prevBytes []byte) error {
	if hadPrev {
		tmpPath, err := writeTempConfig(filepath.Dir(m.confPath), string(prevBytes))
		if err != nil {
			return fmt.Errorf("stage prior config for rollback: %w", err)
		}
		if err := os.Rename(tmpPath, m.confPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("restore prior config: %w", err)
		}
	} else {
		if err := os.Remove(m.confPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove broken config: %w", err)
		}
	}

	if out, err := m.runControl(ctx, "reload"); err != nil {
		return fmt.Errorf("unbound-control reload during rollback: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// FlushZone clears cached records at or below zone via unbound-control flush_zone.
func (m *Manager) FlushZone(ctx context.Context, zone string) error {
	z := strings.TrimSpace(zone)
	if z == "" {
		return errors.New("unbound: zone is required")
	}
	if strings.HasPrefix(z, "-") || strings.ContainsAny(z, " \t\r\n\x00") {
		return fmt.Errorf("unbound: invalid zone %q", zone)
	}
	if out, err := m.runControl(ctx, "flush_zone", z); err != nil {
		return fmt.Errorf("unbound-control flush_zone %q failed: %w (%s)", z, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// FlushAll flushes the entire Unbound cache via unbound-control flush_zone .
func (m *Manager) FlushAll(ctx context.Context) error {
	if out, err := m.runControl(ctx, "flush_zone", "."); err != nil {
		return fmt.Errorf("unbound-control flush_zone . failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Stats queries unbound-control stats_noreset and returns key=value counter pairs.
func (m *Manager) Stats(ctx context.Context) (map[string]string, error) {
	out, err := m.runControl(ctx, "stats_noreset")
	if err != nil {
		return nil, fmt.Errorf("unbound-control stats_noreset failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	stats := make(map[string]string)
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key != "" {
			stats[key] = strings.TrimSpace(v)
		}
	}
	return stats, nil
}

func (m *Manager) runControl(ctx context.Context, subcmd ...string) ([]byte, error) {
	args := make([]string, 0, len(subcmd)+2)
	if m.controlAddr != "" {
		args = append(args, "-s", m.controlAddr)
	}
	args = append(args, subcmd...)
	return m.runner.Run(ctx, "unbound-control", args...)
}

func writeTempConfig(dir, content string) (string, error) {
	f, err := os.CreateTemp(dir, ".deka-unbound-*.conf.tmp")
	if err != nil {
		return "", fmt.Errorf("unbound: create staging file: %w", err)
	}
	tmpPath := f.Name()

	cleanup := func(cause error) (string, error) {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", cause
	}

	if _, err := f.WriteString(content); err != nil {
		return cleanup(fmt.Errorf("unbound: write staging file: %w", err))
	}
	if err := f.Chmod(0o644); err != nil {
		return cleanup(fmt.Errorf("unbound: chmod staging file: %w", err))
	}
	if err := f.Sync(); err != nil {
		return cleanup(fmt.Errorf("unbound: sync staging file: %w", err))
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("unbound: close staging file: %w", err)
	}
	return tmpPath, nil
}

func normalizeHostPort(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return "127.0.0.1:5353"
	}
	if h, p, err := parseLoopbackAddr(s, defaultListenPort); err == nil {
		return net.JoinHostPort(h, strconv.Itoa(p))
	}
	if strings.ContainsRune(s, '@') {
		idx := strings.LastIndexByte(s, '@')
		h := strings.Trim(s[:idx], "[]")
		p := s[idx+1:]
		return net.JoinHostPort(h, p)
	}
	return s
}

func newSnapshotID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ub-%020d-%s", time.Now().UnixNano(), hex.EncodeToString(b[:]))
}

const maxSiblingConfBytes = 1 << 20

// withoutDuplicateTrustAnchor drops our auto-trust-anchor-file line when another *.conf drop-in in
// the same directory already declares the same file. The unbound package on Debian and Ubuntu ships
// such a drop-in; with both loaded, Unbound reports "trust anchor presented twice" as soon as it
// has rewritten root.key, and then refuses to start again. unbound-checkconf on the staged file
// alone cannot see the other drop-in, so the duplicate has to be avoided here. Without another
// declaration the line stays, because DNSSEC validation needs the anchor.
func withoutDuplicateTrustAnchor(configText, confDir, ownPath string) string {
	declared := siblingTrustAnchors(confDir, ownPath)
	if len(declared) == 0 {
		return configText
	}
	lines := strings.Split(configText, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if path, ok := trustAnchorDirective(line); ok {
			if _, dup := declared[path]; dup {
				continue
			}
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// siblingTrustAnchors returns the auto-trust-anchor-file paths declared by the other *.conf files
// in dir. Unreadable or oversized files are skipped: this only avoids a duplicate, it never blocks.
func siblingTrustAnchors(dir, ownPath string) map[string]struct{} {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	own := filepath.Clean(ownPath)
	out := make(map[string]struct{})
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if filepath.Clean(full) == own {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() > maxSiblingConfBytes {
			continue
		}
		b, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if path, ok := trustAnchorDirective(line); ok {
				out[path] = struct{}{}
			}
		}
	}
	return out
}

// trustAnchorDirective parses an uncommented `auto-trust-anchor-file: "<path>"` line.
func trustAnchorDirective(line string) (string, bool) {
	t := strings.TrimSpace(line)
	const key = "auto-trust-anchor-file:"
	if !strings.HasPrefix(t, key) {
		return "", false
	}
	v := strings.TrimSpace(strings.TrimPrefix(t, key))
	if i := strings.Index(v, "#"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.Trim(v, `"'`)
	if v == "" {
		return "", false
	}
	return filepath.Clean(v), true
}
