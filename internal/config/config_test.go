package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigValues(t *testing.T) {
	cfg := Default()
	if cfg.DataDir != "/var/lib/deka-dns" {
		t.Fatalf("expected DataDir /var/lib/deka-dns, got %q", cfg.DataDir)
	}
	if cfg.ListenAddr != ":8443" {
		t.Fatalf("expected ListenAddr :8443, got %q", cfg.ListenAddr)
	}
	if cfg.HeartbeatInterval != 10*time.Second {
		t.Fatalf("expected HeartbeatInterval 10s, got %v", cfg.HeartbeatInterval)
	}
	if cfg.PeerTimeout != 3*time.Second {
		t.Fatalf("expected PeerTimeout 3s, got %v", cfg.PeerTimeout)
	}
	if cfg.NodeRole != RoleResolver {
		t.Fatalf("expected default role resolver, got %q", cfg.NodeRole)
	}
	if cfg.EdgeSocketPath != "/run/deka-dns/edge.sock" ||
		cfg.EdgeDNSAddr != "127.0.0.1:53" ||
		cfg.UnboundAddr != "127.0.0.1:5353" ||
		cfg.UnboundControlAddr != "127.0.0.1:8953" ||
		cfg.UnboundConfPath != "/etc/unbound/unbound.conf.d/deka-dns.conf" ||
		cfg.BlockPageEnabled ||
		cfg.BlockPageHTTPAddr != ":80" ||
		cfg.BlockPageHTTPSAddr != ":443" {
		t.Fatalf("unexpected default Milestone 3 config values: %+v", cfg)
	}
}

func TestLoadFromYAMLAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw := "data_dir: " + dir + "\nlisten_addr: 0.0.0.0:9443\nadvertise_addr: 10.0.0.1:9443\nnode_name: ns1\nnode_role: rpz_puller\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.NodeName != "ns1" || cfg.NodeRole != RoleRPZPuller || cfg.ListenAddr != "0.0.0.0:9443" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	bad := cfg
	bad.NodeRole = "master"
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for invalid node_role")
	}

	partialTLS := cfg
	partialTLS.CustomTLSCert = "/tmp/ui.crt"
	partialTLS.CustomTLSKey = ""
	if err := partialTLS.Validate(); err == nil {
		t.Fatal("expected error when only one of custom_tls_cert/custom_tls_key is set")
	}
}

func TestLoadEmptyPathAndErrors(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("expected Load(\"\") to return defaults without error, got %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected default config to be valid, got %v", err)
	}

	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error loading missing config file")
	}

	badYAML := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("data_dir: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badYAML); err == nil {
		t.Fatal("expected error loading invalid YAML")
	}
}

func TestValidateAdditionalRules(t *testing.T) {
	valid := Default()
	valid.NodeRole = RoleRPZMirror
	valid.CustomTLSCert = "/tmp/ui.crt"
	valid.CustomTLSKey = "/tmp/ui.key"
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid config with rpz_mirror and both TLS fields, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"empty data_dir", func(c *Config) { c.DataDir = "" }},
		{"empty listen_addr", func(c *Config) { c.ListenAddr = "" }},
		{"zero heartbeat_interval", func(c *Config) { c.HeartbeatInterval = 0 }},
		{"negative peer_timeout", func(c *Config) { c.PeerTimeout = -time.Second }},
		{"key without cert", func(c *Config) { c.CustomTLSCert = ""; c.CustomTLSKey = "/tmp/ui.key" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
