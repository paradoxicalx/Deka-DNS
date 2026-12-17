package alerts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// Canonical cluster_policies keys for alerting rules and webhook targets.
const (
	PolicyKeyAlertRules = "alert_rules"
	PolicyKeyWebhooks   = "webhooks"
)

// Supported built-in alert rule types.
const (
	RulePeerOffline     = "peer_offline"
	RuleEdgeDown        = "edge_down"
	RuleUnboundDown     = "unbound_down"
	RuleKomdigiFailed   = "komdigi_sync_failed"
	RuleKomdigiStale    = "komdigi_stale"
	RuleServfailSpike   = "servfail_spike"
	RuleRRLSpike        = "rrl_drop_spike"
	RuleDiskHigh        = "disk_high"
	RuleTLSCertExpiring = "tls_cert_expiring"
)

// Alert severity levels ordered from lowest to highest.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// WebhookType identifies a supported webhook payload format.
type WebhookType string

const (
	WebhookGenericJSON WebhookType = "generic_json"
	WebhookDiscord     WebhookType = "discord"
	WebhookTelegram    WebhookType = "telegram"
	WebhookSlack       WebhookType = "slack"
)

const (
	defaultPeerOfflineSeconds     int64   = 30
	defaultKomdigiStaleSeconds    int64   = 86400
	defaultServfailSpikeThreshold int64   = 50
	defaultRRLSpikeThreshold      int64   = 100
	defaultDiskHighPct            float64 = 85
	defaultCooldownSeconds        int64   = 300
)

// RulesConfig defines cluster-wide alert evaluation thresholds and notification behavior.
type RulesConfig struct {
	Enabled                bool    `json:"enabled"`
	PeerOfflineSeconds     int64   `json:"peer_offline_seconds"`
	KomdigiStaleSeconds    int64   `json:"komdigi_stale_seconds"`
	ServfailSpikeThreshold int64   `json:"servfail_spike_threshold"`
	RRLSpikeThreshold      int64   `json:"rrl_drop_spike_threshold"`
	DiskHighPct            float64 `json:"disk_high_pct"`
	CooldownSeconds        int64   `json:"cooldown_seconds"`
	NotifyOnResolved       bool    `json:"notify_on_resolved"`
}

// DefaultRulesConfig returns the default alert rules configuration.
func DefaultRulesConfig() RulesConfig {
	return RulesConfig{
		Enabled:                true,
		PeerOfflineSeconds:     defaultPeerOfflineSeconds,
		KomdigiStaleSeconds:    defaultKomdigiStaleSeconds,
		ServfailSpikeThreshold: defaultServfailSpikeThreshold,
		RRLSpikeThreshold:      defaultRRLSpikeThreshold,
		DiskHighPct:            defaultDiskHighPct,
		CooldownSeconds:        defaultCooldownSeconds,
		NotifyOnResolved:       true,
	}
}

// Normalize replaces missing or invalid numeric thresholds with defaults without altering boolean toggles.
func (c RulesConfig) Normalize() RulesConfig {
	if c.PeerOfflineSeconds <= 0 {
		c.PeerOfflineSeconds = defaultPeerOfflineSeconds
	}
	if c.KomdigiStaleSeconds <= 0 {
		c.KomdigiStaleSeconds = defaultKomdigiStaleSeconds
	}
	if c.ServfailSpikeThreshold <= 0 {
		c.ServfailSpikeThreshold = defaultServfailSpikeThreshold
	}
	if c.RRLSpikeThreshold <= 0 {
		c.RRLSpikeThreshold = defaultRRLSpikeThreshold
	}
	if math.IsNaN(c.DiskHighPct) || math.IsInf(c.DiskHighPct, 0) || c.DiskHighPct <= 0 {
		c.DiskHighPct = defaultDiskHighPct
	} else if c.DiskHighPct > 100 {
		c.DiskHighPct = 100
	}
	if c.CooldownSeconds <= 0 {
		c.CooldownSeconds = defaultCooldownSeconds
	}
	return c
}

// ParseRulesConfig parses alert_rules JSON on top of DefaultRulesConfig so omitted booleans keep defaults
// while explicit false values are preserved.
func ParseRulesConfig(raw string) (RulesConfig, error) {
	cfg := DefaultRulesConfig()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return RulesConfig{}, fmt.Errorf("parse alert_rules: %w", err)
	}
	return cfg.Normalize(), nil
}

// WebhookTarget configures an outbound notification destination.
type WebhookTarget struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	Type           WebhookType `json:"type"`
	URL            string      `json:"url"`
	TelegramChatID string      `json:"telegram_chat_id,omitempty"`
	Enabled        bool        `json:"enabled"`
	MinSeverity    string      `json:"min_severity"`
}

// ParseWebhookTargets parses webhooks JSON formatted as either a JSON array or {"targets":[...]}.
func ParseWebhookTargets(raw string) ([]WebhookTarget, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}

	var targets []WebhookTarget
	if trimmed[0] == '{' {
		var wrapper struct {
			Targets []WebhookTarget `json:"targets"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("parse webhooks object: %w", err)
		}
		targets = wrapper.Targets
	} else {
		if err := json.Unmarshal(trimmed, &targets); err != nil {
			return nil, fmt.Errorf("parse webhooks array: %w", err)
		}
	}

	for i := range targets {
		targets[i].Type = WebhookType(strings.ToLower(strings.TrimSpace(string(targets[i].Type))))
		if targets[i].Type == "" {
			targets[i].Type = WebhookGenericJSON
		}
		targets[i].MinSeverity = normalizeSeverity(targets[i].MinSeverity)
	}
	return targets, nil
}

// SeverityRank returns a comparable rank for severity strings (info=1, warning=2, critical=3, unknown=0).
func SeverityRank(s string) int {
	switch normalizeSeverity(s) {
	case SeverityInfo:
		return 1
	case SeverityWarning:
		return 2
	case SeverityCritical:
		return 3
	default:
		return 0
	}
}

// DefaultRuleSeverity returns the default alert severity for a rule type.
func DefaultRuleSeverity(ruleType string) string {
	switch ruleType {
	case RuleEdgeDown, RuleUnboundDown, RulePeerOffline, RuleDiskHigh, RuleKomdigiFailed:
		return SeverityCritical
	case RuleKomdigiStale, RuleServfailSpike, RuleRRLSpike, RuleTLSCertExpiring:
		return SeverityWarning
	default:
		return SeverityWarning
	}
}

// ShouldNotify reports whether target is enabled and accepts alerts at severity.
func ShouldNotify(target WebhookTarget, severity string) bool {
	if !target.Enabled {
		return false
	}
	minRank := SeverityRank(target.MinSeverity)
	if minRank == 0 {
		return true
	}
	return SeverityRank(severity) >= minRank
}

func normalizeSeverity(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
