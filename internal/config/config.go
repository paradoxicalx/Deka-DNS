package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// NodeRole identifies a node's cluster replication role.
type NodeRole string

const (
	RoleRPZPuller NodeRole = "rpz_puller"
	RoleRPZMirror NodeRole = "rpz_mirror"
	RoleResolver  NodeRole = "resolver"
)

// Config holds control-plane runtime settings loaded from YAML and defaults.
type Config struct {
	DataDir            string        `yaml:"data_dir"`
	ListenAddr         string        `yaml:"listen_addr"`
	AdvertiseAddr      string        `yaml:"advertise_addr"`
	NodeName           string        `yaml:"node_name"`
	NodeRole           NodeRole      `yaml:"node_role"`
	CustomTLSCert      string        `yaml:"custom_tls_cert"`
	CustomTLSKey       string        `yaml:"custom_tls_key"`
	HeartbeatInterval  time.Duration `yaml:"heartbeat_interval"`
	PeerTimeout        time.Duration `yaml:"peer_timeout"`
	EdgeSocketPath     string        `yaml:"edge_socket_path"`
	EdgeDNSAddr        string        `yaml:"edge_dns_addr"`
	UnboundAddr        string        `yaml:"unbound_addr"`
	UnboundControlAddr string        `yaml:"unbound_control_addr"`
	UnboundConfPath    string        `yaml:"unbound_conf_path"`
	BlockPageEnabled   bool          `yaml:"block_page_enabled"`
	BlockPageHTTPAddr  string        `yaml:"block_page_http_addr"`
	BlockPageHTTPSAddr string        `yaml:"block_page_https_addr"`

	TelemetryMode           string        `yaml:"telemetry_mode"`
	TelemetryRawMaxPerSec   int           `yaml:"telemetry_raw_max_per_sec"`
	TelemetryRetentionHours int           `yaml:"telemetry_retention_hours"`
	TelemetryMaxDBBytes     int64         `yaml:"telemetry_max_db_bytes"`
	MetricsInterval         time.Duration `yaml:"metrics_interval"`
	AlertEvalInterval       time.Duration `yaml:"alert_eval_interval"`
	WebhookAllowPrivate     bool          `yaml:"webhook_allow_private"`
	ProvisionArtifactsDir   string        `yaml:"provision_artifacts_dir"`

	UpdateRepo          string        `yaml:"update_repo"`
	UpdateToken         string        `yaml:"update_token"`
	UpdateInstallDir    string        `yaml:"update_install_dir"`
	UpdateCheckInterval time.Duration `yaml:"update_check_interval"`
}

// Default returns a Config populated with safe default values.
func Default() Config {
	return Config{
		DataDir:                 "/var/lib/deka-dns",
		ListenAddr:              ":8443",
		NodeRole:                RoleResolver,
		HeartbeatInterval:       10 * time.Second,
		PeerTimeout:             3 * time.Second,
		EdgeSocketPath:          "/run/deka-dns/edge.sock",
		EdgeDNSAddr:             "127.0.0.1:53",
		UnboundAddr:             "127.0.0.1:5353",
		UnboundControlAddr:      "127.0.0.1:8953",
		UnboundConfPath:         "/etc/unbound/unbound.conf.d/deka-dns.conf",
		BlockPageEnabled:        false,
		BlockPageHTTPAddr:       ":80",
		BlockPageHTTPSAddr:      ":443",
		TelemetryMode:           "adaptive",
		TelemetryRawMaxPerSec:   250,
		TelemetryRetentionHours: 24,
		TelemetryMaxDBBytes:     2 << 30,
		MetricsInterval:         5 * time.Second,
		AlertEvalInterval:       10 * time.Second,
		WebhookAllowPrivate:     false,
		ProvisionArtifactsDir:   "/var/lib/deka-dns/artifacts",
		UpdateRepo:              "paradoxicalx/Deka-DNS",
		UpdateInstallDir:        "/usr/local/bin",
		UpdateCheckInterval:     15 * time.Minute,
	}
}

// Load starts from Default() and overlays values from the YAML file at path when non-empty.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	return cfg, nil
}

// Validate checks that all required fields and invariants in Config are satisfied.
func (c Config) Validate() error {
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("data_dir must not be empty")
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr must not be empty")
	}
	switch c.NodeRole {
	case RoleRPZPuller, RoleRPZMirror, RoleResolver:
	default:
		return fmt.Errorf("invalid node_role %q: must be rpz_puller, rpz_mirror, or resolver", c.NodeRole)
	}
	if c.HeartbeatInterval <= 0 {
		return errors.New("heartbeat_interval must be > 0")
	}
	if c.PeerTimeout <= 0 {
		return errors.New("peer_timeout must be > 0")
	}
	if (c.CustomTLSCert == "") != (c.CustomTLSKey == "") {
		return errors.New("custom_tls_cert and custom_tls_key must either both be set or both be empty")
	}
	mode := strings.ToLower(strings.TrimSpace(c.TelemetryMode))
	switch mode {
	case "", "adaptive", "full", "rollups_only":
	default:
		return fmt.Errorf("invalid telemetry_mode %q: must be adaptive, full, or rollups_only", c.TelemetryMode)
	}
	if c.TelemetryRawMaxPerSec < 0 || (mode != "" && c.TelemetryRawMaxPerSec == 0) {
		return errors.New("telemetry_raw_max_per_sec must be > 0")
	}
	if c.TelemetryRetentionHours != 0 && (c.TelemetryRetentionHours < 1 || c.TelemetryRetentionHours > 168) {
		return errors.New("telemetry_retention_hours must be between 1 and 168")
	}
	if c.TelemetryMaxDBBytes < 0 {
		return errors.New("telemetry_max_db_bytes must be >= 0")
	}
	if c.MetricsInterval < 0 || (mode != "" && c.MetricsInterval == 0) {
		return errors.New("metrics_interval must be > 0")
	}
	if c.AlertEvalInterval < 0 || (mode != "" && c.AlertEvalInterval == 0) {
		return errors.New("alert_eval_interval must be > 0")
	}
	if c.UpdateCheckInterval < 0 {
		return errors.New("update_check_interval must be >= 0")
	}
	return nil
}
