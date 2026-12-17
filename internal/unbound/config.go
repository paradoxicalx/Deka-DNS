package unbound

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	defaultListenAddr          = "127.0.0.1@5353"
	defaultControlAddr         = "127.0.0.1@8953"
	defaultListenPort          = 5353
	defaultControlPort         = 8953
	defaultServeExpiredTTL     = 86400
	defaultRootHintsPath       = "/usr/share/dns/root.hints"
	defaultAutoTrustAnchorPath = "/var/lib/unbound/root.key"
)

// Config defines the managed Unbound recursive resolver settings.
type Config struct {
	ListenAddr          string   `json:"listen_addr"`
	ControlAddr         string   `json:"control_addr"`
	NumThreads          int      `json:"num_threads"`
	MsgCacheSizeMB      int      `json:"msg_cache_size_mb"`
	RRSetCacheSizeMB    int      `json:"rrset_cache_size_mb"`
	OutgoingRange       int      `json:"outgoing_range"`
	SoReuseport         bool     `json:"so_reuseport"`
	Prefetch            bool     `json:"prefetch"`
	PrefetchKey         bool     `json:"prefetch_key"`
	QnameMinimisation   bool     `json:"qname_minimisation"`
	ServeExpired        bool     `json:"serve_expired"`
	ServeExpiredTTL     int      `json:"serve_expired_ttl"`
	EDNSBufferSize      int      `json:"edns_buffer_size,omitempty"`
	DisableDNSSEC       bool     `json:"disable_dnssec,omitempty"`
	Forwarders          []string `json:"forwarders,omitempty"`
	ForwardFirst        bool     `json:"forward_first,omitempty"`
	RootHintsPath       string   `json:"root_hints_path"`
	AutoTrustAnchorPath string   `json:"auto_trust_anchor_path"`
}

// AutoTuneConfig computes recommended Unbound parameters from host CPU count and total RAM (MB),
// enforcing strict loopback-only listen and control addresses.
func AutoTuneConfig(numCPU int, totalRAMMB int) Config {
	threads := numCPU
	if threads < 1 {
		threads = 1
	}
	if threads > 16 {
		threads = 16
	}

	ram := totalRAMMB
	if ram < 256 {
		ram = 512
	}

	msgCacheMB := ram / 16
	if msgCacheMB < 16 {
		msgCacheMB = 16
	}
	if msgCacheMB > 1024 {
		msgCacheMB = 1024
	}
	rrsetCacheMB := msgCacheMB * 2

	outgoingRange := 4096
	if ram >= 4096 {
		outgoingRange = 8192
	}

	return Config{
		ListenAddr:          defaultListenAddr,
		ControlAddr:         defaultControlAddr,
		NumThreads:          threads,
		MsgCacheSizeMB:      msgCacheMB,
		RRSetCacheSizeMB:    rrsetCacheMB,
		OutgoingRange:       outgoingRange,
		SoReuseport:         threads > 1,
		Prefetch:            true,
		PrefetchKey:         true,
		QnameMinimisation:   true,
		ServeExpired:        true,
		ServeExpiredTTL:     defaultServeExpiredTTL,
		RootHintsPath:       defaultRootHintsPath,
		AutoTrustAnchorPath: defaultAutoTrustAnchorPath,
	}
}

// RenderConfig renders a concise, hardened Unbound configuration (~35 lines).
// It strictly rejects non-loopback ListenAddr or ControlAddr values.
func RenderConfig(cfg Config) (string, error) {
	listenHost, listenPort, err := parseLoopbackAddr(cfg.ListenAddr, defaultListenPort)
	if err != nil {
		return "", fmt.Errorf("unbound: invalid listen_addr %q: %w", cfg.ListenAddr, err)
	}
	controlHost, controlPort, err := parseLoopbackAddr(cfg.ControlAddr, defaultControlPort)
	if err != nil {
		return "", fmt.Errorf("unbound: invalid control_addr %q: %w", cfg.ControlAddr, err)
	}

	if err := validateConfigPath(cfg.RootHintsPath, "root_hints_path"); err != nil {
		return "", err
	}
	if err := validateConfigPath(cfg.AutoTrustAnchorPath, "auto_trust_anchor_path"); err != nil {
		return "", err
	}
	if cfg.EDNSBufferSize != 0 && (cfg.EDNSBufferSize < 512 || cfg.EDNSBufferSize > 4096) {
		return "", fmt.Errorf("unbound: edns_buffer_size must be 0 or between 512 and 4096 (got %d)", cfg.EDNSBufferSize)
	}

	var forwarders []string
	if len(cfg.Forwarders) > 0 {
		seen := make(map[string]struct{}, len(cfg.Forwarders))
		for _, raw := range cfg.Forwarders {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			formatted, fErr := parseForwarderAddr(raw)
			if fErr != nil {
				return "", fmt.Errorf("unbound: invalid forwarder %q: %w", raw, fErr)
			}
			if _, exists := seen[formatted]; exists {
				continue
			}
			seen[formatted] = struct{}{}
			forwarders = append(forwarders, formatted)
		}
	}

	numThreads := cfg.NumThreads
	if numThreads <= 0 {
		numThreads = 1
	}
	msgCacheMB := cfg.MsgCacheSizeMB
	if msgCacheMB <= 0 {
		msgCacheMB = 64
	}
	rrsetCacheMB := cfg.RRSetCacheSizeMB
	if rrsetCacheMB <= 0 {
		rrsetCacheMB = msgCacheMB * 2
	}
	outgoingRange := cfg.OutgoingRange
	if outgoingRange <= 0 {
		outgoingRange = 4096
	}
	serveExpiredTTL := cfg.ServeExpiredTTL
	if cfg.ServeExpired && serveExpiredTTL <= 0 {
		serveExpiredTTL = defaultServeExpiredTTL
	}

	var b strings.Builder
	b.WriteString("# Managed by Deka-DNS; manual edits will be overwritten.\n")
	b.WriteString("server:\n")
	fmt.Fprintf(&b, "  interface: %s@%d\n", listenHost, listenPort)
	b.WriteString("  do-ip4: yes\n")
	b.WriteString("  do-ip6: yes\n")
	b.WriteString("  do-udp: yes\n")
	b.WriteString("  do-tcp: yes\n")
	b.WriteString("  access-control: 127.0.0.0/8 allow\n")
	b.WriteString("  access-control: 0.0.0.0/0 refuse\n")
	b.WriteString("  access-control: ::1/128 allow\n")
	b.WriteString("  access-control: ::/0 refuse\n")
	b.WriteString("  harden-glue: yes\n")
	if cfg.DisableDNSSEC {
		b.WriteString("  module-config: \"iterator\"\n")
		b.WriteString("  harden-dnssec-stripped: no\n")
	} else {
		b.WriteString("  harden-dnssec-stripped: yes\n")
	}
	if cfg.EDNSBufferSize > 0 {
		fmt.Fprintf(&b, "  edns-buffer-size: %d\n", cfg.EDNSBufferSize)
		fmt.Fprintf(&b, "  max-udp-size: %d\n", cfg.EDNSBufferSize)
	}
	fmt.Fprintf(&b, "  qname-minimisation: %s\n", yesNo(cfg.QnameMinimisation))
	fmt.Fprintf(&b, "  prefetch: %s\n", yesNo(cfg.Prefetch))
	fmt.Fprintf(&b, "  prefetch-key: %s\n", yesNo(cfg.PrefetchKey))
	fmt.Fprintf(&b, "  serve-expired: %s\n", yesNo(cfg.ServeExpired))
	if cfg.ServeExpired {
		fmt.Fprintf(&b, "  serve-expired-ttl: %d\n", serveExpiredTTL)
	}
	fmt.Fprintf(&b, "  num-threads: %d\n", numThreads)
	fmt.Fprintf(&b, "  msg-cache-size: %dm\n", msgCacheMB)
	fmt.Fprintf(&b, "  rrset-cache-size: %dm\n", rrsetCacheMB)
	fmt.Fprintf(&b, "  outgoing-range: %d\n", outgoingRange)
	fmt.Fprintf(&b, "  so-reuseport: %s\n", yesNo(cfg.SoReuseport))
	b.WriteString("  hide-identity: yes\n")
	b.WriteString("  hide-version: yes\n")
	if strings.TrimSpace(cfg.RootHintsPath) != "" {
		fmt.Fprintf(&b, "  root-hints: %q\n", strings.TrimSpace(cfg.RootHintsPath))
	}
	if !cfg.DisableDNSSEC && strings.TrimSpace(cfg.AutoTrustAnchorPath) != "" {
		fmt.Fprintf(&b, "  auto-trust-anchor-file: %q\n", strings.TrimSpace(cfg.AutoTrustAnchorPath))
	}
	b.WriteString("\nremote-control:\n")
	b.WriteString("  control-enable: yes\n")
	fmt.Fprintf(&b, "  control-interface: %s\n", controlHost)
	fmt.Fprintf(&b, "  control-port: %d\n", controlPort)

	if len(forwarders) > 0 {
		b.WriteString("\nforward-zone:\n")
		b.WriteString("  name: \".\"\n")
		if cfg.ForwardFirst {
			b.WriteString("  forward-first: yes\n")
		}
		for _, addr := range forwarders {
			fmt.Fprintf(&b, "  forward-addr: %s\n", addr)
		}
	}

	return b.String(), nil
}

func splitLiteralIPPort(raw string) (netip.Addr, int, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, 0, false, errors.New("address is required")
	}
	if strings.ContainsAny(s, " \t\r\n\x00\"") {
		return netip.Addr{}, 0, false, errors.New("address contains invalid whitespace or control characters")
	}

	var hostStr, portStr string
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.IndexByte(s, ']')
		if end <= 1 {
			return netip.Addr{}, 0, false, errors.New("malformed bracketed IPv6 address")
		}
		hostStr = s[1:end]
		rest := s[end+1:]
		if rest != "" {
			if rest[0] != '@' && rest[0] != ':' {
				return netip.Addr{}, 0, false, errors.New("invalid port separator after bracketed address")
			}
			portStr = rest[1:]
			if portStr == "" {
				return netip.Addr{}, 0, false, errors.New("empty port after separator")
			}
		}
	case strings.ContainsRune(s, '@'):
		idx := strings.LastIndexByte(s, '@')
		hostStr = s[:idx]
		portStr = s[idx+1:]
		if hostStr == "" || portStr == "" {
			return netip.Addr{}, 0, false, errors.New("malformed host@port address")
		}
	default:
		if _, err := netip.ParseAddr(s); err == nil {
			hostStr = s
		} else {
			h, p, splitErr := net.SplitHostPort(s)
			if splitErr != nil {
				return netip.Addr{}, 0, false, fmt.Errorf("invalid address format: %w", splitErr)
			}
			if p == "" {
				return netip.Addr{}, 0, false, errors.New("empty port")
			}
			hostStr = h
			portStr = p
		}
	}

	addr, err := netip.ParseAddr(hostStr)
	if err != nil {
		return netip.Addr{}, 0, false, fmt.Errorf("host must be a literal IP address: %w", err)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, 0, false, errors.New("IPv6 zone IDs are not permitted")
	}

	if portStr == "" {
		return addr, 0, false, nil
	}
	parsed, err := strconv.Atoi(portStr)
	if err != nil || parsed < 1 || parsed > 65535 {
		return netip.Addr{}, 0, false, fmt.Errorf("invalid port %q", portStr)
	}
	return addr, parsed, true, nil
}

// parseLoopbackAddr parses host@port, host:port, [::1]@port, [::1]:port, or a bare IP
// and strictly requires the host to be 127.0.0.1 or ::1.
func parseLoopbackAddr(raw string, defaultPort int) (string, int, error) {
	addr, port, hasPort, err := splitLiteralIPPort(raw)
	if err != nil {
		return "", 0, err
	}
	ipv4Loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if addr != ipv4Loopback && addr != netip.IPv6Loopback() {
		return "", 0, fmt.Errorf("non-loopback host %q is forbidden; only 127.0.0.1 or ::1 is allowed", addr.String())
	}
	if !hasPort {
		port = defaultPort
	}
	return addr.String(), port, nil
}

func parseForwarderAddr(raw string) (string, error) {
	addr, port, hasPort, err := splitLiteralIPPort(raw)
	if err != nil {
		return "", err
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("forwarder host %q cannot be loopback, unspecified, or multicast", addr.String())
	}
	if hasPort {
		return fmt.Sprintf("%s@%d", addr.String(), port), nil
	}
	return addr.String(), nil
}

func validateConfigPath(path, field string) error {
	if strings.ContainsAny(path, "\r\n\x00\"") {
		return fmt.Errorf("unbound: %s contains forbidden characters", field)
	}
	return nil
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
