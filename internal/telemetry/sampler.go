package telemetry

import (
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
)

// SamplingMode controls how raw query events are persisted to SQLite.
type SamplingMode string

const (
	// ModeAdaptive persists 100% of blocked/error priority events and caps normal allowed events per second.
	ModeAdaptive SamplingMode = "adaptive"
	// ModeFull persists 100% of query events to SQLite.
	ModeFull SamplingMode = "full"
	// ModeRollupsOnly skips raw query_events persistence (relying on hourly rollups and live WebSocket stream).
	ModeRollupsOnly SamplingMode = "rollups_only"
)

const (
	defaultRawMaxPerSec        = 250
	defaultRawRetentionHours   = 24
	maxRawRetentionHours       = 168
	defaultMetricsRawHours     = 24
	defaultRollupRetentionDays = 90
	defaultMaxDBBytes          = int64(2 << 30) // 2 GiB
)

// Config configures adaptive raw query sampling, retention windows, and SQLite disk cap.
type Config struct {
	Mode                SamplingMode `json:"mode"`
	RawMaxPerSec        int          `json:"raw_max_per_sec"`
	RawRetentionHours   int          `json:"raw_retention_hours"`
	MetricsRawHours     int          `json:"metrics_raw_hours"`
	RollupRetentionDays int          `json:"rollup_retention_days"`
	MaxDBBytes          int64        `json:"max_db_bytes"`
}

// DefaultConfig returns the default telemetry sampling and retention configuration.
func DefaultConfig() Config {
	return Config{
		Mode:                ModeAdaptive,
		RawMaxPerSec:        defaultRawMaxPerSec,
		RawRetentionHours:   defaultRawRetentionHours,
		MetricsRawHours:     defaultMetricsRawHours,
		RollupRetentionDays: defaultRollupRetentionDays,
		MaxDBBytes:          defaultMaxDBBytes,
	}
}

func normalizeConfig(cfg Config) Config {
	mode := SamplingMode(strings.ToLower(strings.TrimSpace(string(cfg.Mode))))
	switch mode {
	case ModeAdaptive, ModeFull, ModeRollupsOnly:
	default:
		mode = ModeAdaptive
	}
	cfg.Mode = mode

	if cfg.RawMaxPerSec <= 0 {
		cfg.RawMaxPerSec = defaultRawMaxPerSec
	}
	if cfg.RawRetentionHours <= 0 {
		cfg.RawRetentionHours = defaultRawRetentionHours
	} else if cfg.RawRetentionHours > maxRawRetentionHours {
		cfg.RawRetentionHours = maxRawRetentionHours
	}
	if cfg.MetricsRawHours <= 0 {
		cfg.MetricsRawHours = defaultMetricsRawHours
	}
	if cfg.RollupRetentionDays <= 0 {
		cfg.RollupRetentionDays = defaultRollupRetentionDays
	}
	if cfg.MaxDBBytes <= 0 {
		cfg.MaxDBBytes = defaultMaxDBBytes
	}
	return cfg
}

// IsPriorityEvent reports whether ev is a blocked query or SERVFAIL/REFUSED error
// that must bypass the normal per-second raw sampling budget in ModeAdaptive.
func IsPriorityEvent(ev edge.QueryEvent) bool {
	if isBlockedEvent(ev.Action, ev.RuleSource) {
		return true
	}
	rcode := normalizeToken(ev.Rcode)
	return rcode == "SERVFAIL" || rcode == "REFUSED"
}

// Sampler enforces raw query persistence sampling modes and per-second rate limits.
type Sampler struct {
	mu          sync.Mutex
	cfg         Config
	windowInit  bool
	windowSec   int64
	windowCount int
}

// NewSampler constructs a Sampler with normalized cfg defaults.
func NewSampler(cfg Config) *Sampler {
	return &Sampler{
		cfg: normalizeConfig(cfg),
	}
}

// Config returns a copy of the current normalized sampler configuration.
func (s *Sampler) Config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// UpdateConfig atomically replaces the sampler configuration after normalization.
func (s *Sampler) UpdateConfig(cfg Config) {
	norm := normalizeConfig(cfg)
	s.mu.Lock()
	s.cfg = norm
	s.mu.Unlock()
}

// ShouldStoreRaw determines whether ev should be written to the raw query_events table at now.
// In ModeAdaptive, priority (blocked and SERVFAIL/REFUSED) events are checked before the normal
// RawMaxPerSec budget so they are always persisted without consuming normal allowance.
func (s *Sampler) ShouldStoreRaw(ev edge.QueryEvent, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch s.cfg.Mode {
	case ModeRollupsOnly:
		return false
	case ModeFull:
		return true
	default:
		if IsPriorityEvent(ev) {
			return true
		}
		sec := now.Unix()
		if !s.windowInit || sec > s.windowSec {
			s.windowInit = true
			s.windowSec = sec
			s.windowCount = 0
		}
		if s.windowCount < s.cfg.RawMaxPerSec {
			s.windowCount++
			return true
		}
		return false
	}
}
