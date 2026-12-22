package provisioner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/reverse"
	"github.com/deka-dns/deka-dns/internal/unbound"
	"gopkg.in/yaml.v3"
)

const (
	remoteDataDir        = "/var/lib/deka-dns"
	remoteBackupsDir     = "/var/lib/deka-dns/backups"
	remoteSnapshotsDir   = "/var/lib/deka-dns/snapshots"
	remoteConfigDir      = "/etc/deka-dns"
	remoteConfigPath     = "/etc/deka-dns/config.yaml"
	remoteEdgeBinPath    = "/usr/local/bin/deka-edge"
	remoteControlBinPath = "/usr/local/bin/deka-dns"
	remoteEdgeUnitPath   = "/etc/systemd/system/deka-edge.service"
	remoteDNSUnitPath    = "/etc/systemd/system/deka-dns.service"
	remoteUnboundConf    = "/etc/unbound/unbound.conf.d/deka-dns.conf"
	remoteUnboundConfRHL = "/etc/unbound/conf.d/deka-dns.conf"
	maxZoneFileBytes     = 16 << 20
	defaultVerifyRetries = 5
	defaultVerifyDelay   = 500 * time.Millisecond
)

// DefaultEdgeServiceUnit defines the systemd unit for the independent deka-edge Rust data plane.
const DefaultEdgeServiceUnit = `[Unit]
Description=Deka-DNS Edge Data Plane (Rust)
Documentation=https://github.com/deka-dns/deka-dns
After=network-online.target unbound.service
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=deka-dns
RuntimeDirectoryMode=0700
StateDirectory=deka-dns
StateDirectoryMode=0750
ExecStart=/usr/local/bin/deka-edge --listen-udp 0.0.0.0:53,[::]:53 --listen-tcp 0.0.0.0:53,[::]:53 --listen-dot 0.0.0.0:853,[::]:853 --dot-cert /var/lib/deka-dns/certs/tls-cert.pem --dot-key /var/lib/deka-dns/certs/tls-key.pem --upstream 127.0.0.1:5353 --snapshot /var/lib/deka-dns/snapshots/active-edge.bin --ipc-socket /run/deka-dns/edge.sock
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=1048576
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
`

// DefaultControlServiceUnit defines the systemd unit for the deka-dns Go control plane.
const DefaultControlServiceUnit = `[Unit]
Description=Deka-DNS Control Plane & Cluster Node (Go)
Documentation=https://github.com/deka-dns/deka-dns
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
StateDirectory=deka-dns
StateDirectoryMode=0750
ExecStart=/usr/local/bin/deka-dns serve --config /etc/deka-dns/config.yaml
LimitNOFILE=65536
Restart=always
RestartSec=3s

[Install]
WantedBy=multi-user.target
`

// DefaultVerifyFunc verifies that deka-edge and deka-dns systemd units are active
// and that the edge DNS listener on :53 is bound, retrying briefly for unit startup.
func DefaultVerifyFunc(ctx context.Context, sess RemoteSession, _ TargetSpec) error {
	var lastErr error
	for attempt := 0; attempt < defaultVerifyRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = verifyOnce(ctx, sess)
		if lastErr == nil {
			return nil
		}
		if attempt < defaultVerifyRetries-1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(defaultVerifyDelay):
			}
		}
	}
	return lastErr
}

func verifyOnce(ctx context.Context, sess RemoteSession) error {
	if _, _, err := sess.Run(ctx, "systemctl is-active --quiet deka-edge"); err != nil {
		return fmt.Errorf("deka-edge service is not active: %w", err)
	}
	if _, _, err := sess.Run(ctx, "systemctl is-active --quiet deka-dns"); err != nil {
		return fmt.Errorf("deka-dns service is not active: %w", err)
	}
	if _, _, err := sess.Run(ctx, `sh -c 'if command -v dig >/dev/null 2>&1; then dig +time=2 +tries=1 @127.0.0.1 localhost A >/dev/null; else ss -tuln | grep -Eq "(:|\])53([^0-9]|$)"; fi'`); err != nil {
		return fmt.Errorf("dns listener verification on :53 failed: %w", err)
	}
	return nil
}

// ProvisionNode runs the zero-touch provisioning pipeline over an open RemoteSession:
// preflight inspection, optional BIND9 reverse-zone extraction + backup + stop,
// Unbound installation & loopback configuration, binary/unit/config upload, cluster join,
// service startup (deka-edge before deka-dns), optional firewall configuration, and verification.
// If any step fails after BIND9 is stopped and RollbackOnFailure is true, BIND9 is restored.
// Callers should also invoke spec.ClearSecrets() after ProvisionNode returns.
func ProvisionNode(
	ctx context.Context,
	cfg EngineConfig,
	sess RemoteSession,
	spec TargetSpec,
	pre *PreflightReport,
	verifyFn VerifyFunc,
	logFn func(string),
) (ProvisionResult, error) {
	defer spec.ClearSecrets()

	res := ProvisionResult{
		NodeName:             strings.TrimSpace(spec.NodeName),
		ImportedReverseZones: []reverse.BindImportResult{},
		Status:               "failed",
	}

	if sess == nil {
		return res, errors.New("provisioner: nil RemoteSession")
	}
	if err := validateTargetSpec(&spec); err != nil {
		return res, err
	}
	res.NodeName = spec.NodeName

	safeLogLine := makeRedactedLineLogger(logFn, spec)
	safeLog := func(format string, args ...any) {
		safeLogLine(fmt.Sprintf(format, args...))
	}
	if verifyFn == nil {
		verifyFn = DefaultVerifyFunc
	}

	var report PreflightReport
	if pre != nil {
		report = *pre
	} else {
		var err error
		report, err = RunPreflight(ctx, sess, spec.Host, safeLogLine)
		if err != nil {
			return res, sanitizeError(err, spec)
		}
	}

	arch := normalizeArch(spec.BinaryArch)
	if arch == "" {
		arch = normalizeArch(report.Arch)
	}
	if arch != "amd64" && arch != "arm64" {
		return res, fmt.Errorf("provisioner: unsupported target architecture %q", arch)
	}
	res.Arch = arch

	edgeLocalPath, ctrlLocalPath, err := cfg.resolveArtifacts(arch)
	if err != nil {
		return res, err
	}

	var bind9Stopped bool
	var backupPath string
	bindSvc := report.Bind9ServiceName
	if bindSvc == "" {
		bindSvc = "bind9"
	}

	rollbackIfNeeded := func(cause error) (ProvisionResult, error) {
		cause = sanitizeError(cause, spec)
		if bind9Stopped && spec.RollbackOnFailure {
			safeLog("Provisioning failed (%v); rolling back to BIND9 backup %s", cause, backupPath)
			if rbErr := performBind9Rollback(ctx, sess, backupPath, bindSvc, safeLog); rbErr != nil {
				return res, fmt.Errorf("%w (rollback also failed: %v)", cause, rbErr)
			}
			res.RollbackPerformed = true
			res.Status = "rolled_back"
		}
		return res, cause
	}

	if report.Bind9Detected {
		imported, err := importBind9ReverseZones(ctx, sess, report.ReverseZoneFiles, safeLog)
		if err != nil {
			return res, sanitizeError(err, spec)
		}
		res.ImportedReverseZones = imported

		nowFn := cfg.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		ts := nowFn().UTC().Format("20060102-150405")
		backupPath = fmt.Sprintf("%s/pre-migration-bind9-%s.tar.gz", remoteBackupsDir, ts)
		if err := createBind9Backup(ctx, sess, backupPath, safeLog); err != nil {
			return res, sanitizeError(err, spec)
		}
		res.Bind9BackupPath = backupPath

		if err := stopAndDisableBind9(ctx, sess, bindSvc, safeLog); err != nil {
			return res, sanitizeError(err, spec)
		}
		bind9Stopped = true
	}

	unboundConfPath, err := ensureUnboundConfigured(ctx, sess, report, safeLog)
	if err != nil {
		return rollbackIfNeeded(err)
	}

	if err := deployBinariesAndUnits(ctx, sess, edgeLocalPath, ctrlLocalPath, unboundConfPath, spec, safeLog); err != nil {
		return rollbackIfNeeded(err)
	}

	if err := runClusterJoin(ctx, sess, spec, safeLog); err != nil {
		return rollbackIfNeeded(err)
	}

	disableResolvedStubListener(ctx, sess, safeLog)

	if err := startDekaServices(ctx, sess, safeLog); err != nil {
		return rollbackIfNeeded(err)
	}

	if spec.EnableFirewall {
		if err := configureFirewall(ctx, sess, safeLog); err != nil {
			return rollbackIfNeeded(err)
		}
	}

	verifyCtx := ctx
	var verifyCancel context.CancelFunc
	if cfg.VerifyTimeout > 0 {
		verifyCtx, verifyCancel = context.WithTimeout(ctx, cfg.VerifyTimeout)
	}
	if verifyCancel != nil {
		defer verifyCancel()
	}

	safeLog("Verifying node health and DNS resolution")
	if err := verifyFn(verifyCtx, sess, spec); err != nil {
		return rollbackIfNeeded(fmt.Errorf("post-deploy verification failed: %w", err))
	}

	res.Status = "provisioned"
	safeLog("Provisioned node %s (%s) successfully", spec.NodeName, arch)
	return res, nil
}

func validateTargetSpec(spec *TargetSpec) error {
	spec.Host = strings.TrimSpace(spec.Host)
	spec.NodeName = strings.TrimSpace(spec.NodeName)
	spec.AdvertiseAddr = strings.TrimSpace(spec.AdvertiseAddr)
	spec.JoinToken = strings.TrimSpace(spec.JoinToken)

	if spec.Host == "" {
		return errors.New("provisioner: host is required")
	}
	if spec.NodeName == "" {
		return errors.New("provisioner: node_name is required")
	}
	if spec.AdvertiseAddr == "" {
		return errors.New("provisioner: advertise_addr is required")
	}
	if spec.JoinToken == "" {
		return errors.New("provisioner: join_token is required")
	}
	if spec.NodeRole == "" {
		spec.NodeRole = config.RoleResolver
	}
	switch spec.NodeRole {
	case config.RoleRPZPuller, config.RoleRPZMirror, config.RoleResolver:
	default:
		return fmt.Errorf("provisioner: invalid node_role %q", spec.NodeRole)
	}
	for _, field := range []struct {
		name string
		val  string
	}{
		{"host", spec.Host},
		{"node_name", spec.NodeName},
		{"advertise_addr", spec.AdvertiseAddr},
		{"join_token", spec.JoinToken},
	} {
		if err := validateNoNul(field.val, field.name); err != nil {
			return err
		}
	}
	return nil
}

func (c EngineConfig) resolveArtifacts(arch string) (edgePath, ctrlPath string, err error) {
	if c.ArtifactResolver != nil {
		return c.ArtifactResolver(arch)
	}
	edgePath = strings.TrimSpace(c.EdgeBinaryPath)
	ctrlPath = strings.TrimSpace(c.ControlBinaryPath)

	if edgePath == "" {
		if strings.TrimSpace(c.ArtifactDir) == "" {
			return "", "", errors.New("provisioner: artifact_dir or explicit binary paths are required")
		}
		edgePath = firstExistingFile(
			filepath.Join(c.ArtifactDir, "deka-edge-"+arch),
			filepath.Join(c.ArtifactDir, "deka-edge"),
		)
	}
	if ctrlPath == "" {
		if strings.TrimSpace(c.ArtifactDir) == "" {
			return "", "", errors.New("provisioner: artifact_dir or explicit binary paths are required")
		}
		ctrlPath = firstExistingFile(
			filepath.Join(c.ArtifactDir, "deka-dns-"+arch),
			filepath.Join(c.ArtifactDir, "deka-dns"),
		)
	}

	if edgePath == "" {
		return "", "", fmt.Errorf("provisioner: deka-edge binary for %s not found in %q", arch, c.ArtifactDir)
	}
	if ctrlPath == "" {
		return "", "", fmt.Errorf("provisioner: deka-dns binary for %s not found in %q", arch, c.ArtifactDir)
	}
	if _, err := os.Stat(edgePath); err != nil {
		return "", "", fmt.Errorf("provisioner: stat deka-edge binary %q: %w", edgePath, err)
	}
	if _, err := os.Stat(ctrlPath); err != nil {
		return "", "", fmt.Errorf("provisioner: stat deka-dns binary %q: %w", ctrlPath, err)
	}
	return edgePath, ctrlPath, nil
}

func firstExistingFile(candidates ...string) string {
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func importBind9ReverseZones(
	ctx context.Context,
	sess RemoteSession,
	zoneFiles []string,
	logStepFn func(string, ...any),
) ([]reverse.BindImportResult, error) {
	imported := make([]reverse.BindImportResult, 0, len(zoneFiles))
	for _, zp := range zoneFiles {
		raw, err := sess.DownloadFile(ctx, zp, maxZoneFileBytes)
		if err != nil {
			return nil, fmt.Errorf("download BIND9 reverse zone %q: %w", zp, err)
		}
		originHint := inferReverseOriginFromFilename(zp)
		res, err := reverse.ParseBindReverseZone(bytes.NewReader(raw), originHint)
		if err != nil {
			logStepFn("Skipping BIND9 zone %s during read-only import: %v", zp, err)
			continue
		}
		imported = append(imported, res)
		logStepFn("Imported BIND9 reverse zone %s (%d PTRs)", res.Zone.Zone, res.ImportedPTRCount)
	}
	return imported, nil
}

func inferReverseOriginFromFilename(zp string) string {
	base := strings.ToLower(path.Base(zp))
	for _, suffix := range []string{".in-addr.arpa", ".ip6.arpa"} {
		idx := strings.Index(base, suffix)
		if idx <= 0 {
			continue
		}
		candidate := base[:idx+len(suffix)]
		candidate = strings.TrimPrefix(candidate, "db.")
		candidate = strings.TrimPrefix(candidate, "zone.")
		return candidate + "."
	}
	return ""
}

func createBind9Backup(ctx context.Context, sess RemoteSession, backupPath string, logStepFn func(string, ...any)) error {
	logStepFn("Creating pre-migration BIND9 backup at %s", backupPath)
	cmd := fmt.Sprintf(
		`mkdir -p %s && srcs=""; for p in /etc/bind /var/named /var/cache/bind /etc/named.conf; do [ -e "$p" ] && srcs="$srcs $p"; done; if [ -z "$srcs" ]; then echo "no BIND9 configuration directories found to back up" >&2; exit 1; fi; tar -czf %s $srcs && test -s %s`,
		ShellQuote(remoteBackupsDir),
		ShellQuote(backupPath),
		ShellQuote(backupPath),
	)
	if _, stderr, err := sess.Run(ctx, cmd); err != nil {
		return fmt.Errorf("create BIND9 backup %s: %w (%s)", backupPath, err, strings.TrimSpace(stderr))
	}
	return nil
}

func stopAndDisableBind9(ctx context.Context, sess RemoteSession, svcName string, logStepFn func(string, ...any)) error {
	logStepFn("Stopping and disabling legacy BIND9 service (%s)", svcName)
	qSvc := ShellQuote(svcName)
	cmd := fmt.Sprintf("systemctl stop %s && systemctl disable %s", qSvc, qSvc)
	if _, stderr, err := sess.Run(ctx, cmd); err != nil {
		return fmt.Errorf("stop/disable %s: %w (%s)", svcName, err, strings.TrimSpace(stderr))
	}
	return nil
}

func ensureUnboundConfigured(ctx context.Context, sess RemoteSession, report PreflightReport, logStepFn func(string, ...any)) (string, error) {
	if !report.UnboundInstalled {
		logStepFn("Installing Unbound recursive backend via %s", report.PackageManager)
		var installCmd string
		switch report.PackageManager {
		case "apt":
			installCmd = "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unbound dns-root-data"
		case "dnf":
			installCmd = "dnf install -y -q unbound"
		default:
			return "", fmt.Errorf("cannot install unbound: unsupported package manager %q", report.PackageManager)
		}
		if _, stderr, err := sess.Run(ctx, installCmd); err != nil {
			return "", fmt.Errorf("install unbound: %w (%s)", err, strings.TrimSpace(stderr))
		}
	}

	_, _, _ = sess.Run(ctx, "systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true")

	confPath := detectUnboundConfPath(ctx, sess, report)
	rootHintsPath, trustAnchorPath := detectUnboundDataPaths(ctx, sess)

	numCPU, totalRAMMB := detectRemoteResources(ctx, sess)
	uCfg := unbound.AutoTuneConfig(numCPU, totalRAMMB)
	uCfg.RootHintsPath = rootHintsPath
	uCfg.AutoTrustAnchorPath = trustAnchorPath

	rendered, err := unbound.RenderConfig(uCfg)
	if err != nil {
		return "", fmt.Errorf("render unbound config: %w", err)
	}

	logStepFn("Uploading loopback Unbound configuration to %s", confPath)
	if err := sess.UploadBytes(ctx, confPath, []byte(rendered), 0o644); err != nil {
		return "", fmt.Errorf("upload unbound config: %w", err)
	}

	logStepFn("Ensuring Unbound remote-control TLS keys exist")
	setupCmd := `sh -c 'if [ ! -f /etc/unbound/unbound_server.key ]; then if [ -x /usr/sbin/unbound-control-setup ]; then /usr/sbin/unbound-control-setup >/dev/null; elif [ -x /usr/bin/unbound-control-setup ]; then /usr/bin/unbound-control-setup >/dev/null; else unbound-control-setup >/dev/null; fi; fi'`
	if _, stderr, err := sess.Run(ctx, setupCmd); err != nil {
		return "", fmt.Errorf("unbound-control-setup failed: %w (%s)", err, strings.TrimSpace(stderr))
	}

	if _, stderr, err := sess.Run(ctx, "unbound-checkconf "+ShellQuote(confPath)); err != nil {
		return "", fmt.Errorf("unbound-checkconf failed: %w (%s)", err, strings.TrimSpace(stderr))
	}
	if _, stderr, err := sess.Run(ctx, "systemctl enable unbound && systemctl restart unbound"); err != nil {
		return "", fmt.Errorf("start unbound service: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return confPath, nil
}

func detectUnboundConfPath(ctx context.Context, sess RemoteSession, report PreflightReport) string {
	out, _, err := sess.Run(ctx, `sh -c 'if [ -d /etc/unbound/unbound.conf.d ] && grep -qsE "unbound\.conf\.d" /etc/unbound/unbound.conf 2>/dev/null; then echo "/etc/unbound/unbound.conf.d/deka-dns.conf"; elif [ -d /etc/unbound/conf.d ] && grep -qsE "conf\.d" /etc/unbound/unbound.conf 2>/dev/null; then echo "/etc/unbound/conf.d/deka-dns.conf"; elif [ -d /etc/unbound/conf.d ]; then echo "/etc/unbound/conf.d/deka-dns.conf"; elif [ -d /etc/unbound/unbound.conf.d ]; then echo "/etc/unbound/unbound.conf.d/deka-dns.conf"; fi'`)
	if err == nil {
		if trimmed := strings.TrimSpace(out); trimmed != "" {
			return trimmed
		}
	}
	if report.PackageManager == "dnf" {
		return remoteUnboundConfRHL
	}
	return remoteUnboundConf
}

func detectUnboundDataPaths(ctx context.Context, sess RemoteSession) (rootHints, trustAnchor string) {
	out, _, err := sess.Run(ctx, `sh -c 'for p in /usr/share/dns/root.hints /var/lib/unbound/root.hints /etc/unbound/root.hints /etc/unbound/named.root; do if [ -f "$p" ]; then echo "HINTS:$p"; break; fi; done; for p in /var/lib/unbound/root.key /etc/unbound/root.key /usr/share/dns/root.key; do if [ -f "$p" ]; then echo "KEY:$p"; break; fi; done; if [ -f /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf ] && grep -qsE "^[[:space:]]*auto-trust-anchor-file:" /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf; then echo "TRUST_IN_DROPIN:1"; fi'`)
	if err != nil {
		return "", ""
	}
	var trustInDropin bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HINTS:") {
			rootHints = strings.TrimSpace(strings.TrimPrefix(line, "HINTS:"))
		} else if strings.HasPrefix(line, "KEY:") {
			trustAnchor = strings.TrimSpace(strings.TrimPrefix(line, "KEY:"))
		} else if line == "TRUST_IN_DROPIN:1" {
			trustInDropin = true
		}
	}
	if trustInDropin {
		trustAnchor = ""
	}
	return rootHints, trustAnchor
}

func disableResolvedStubListener(ctx context.Context, sess RemoteSession, logStepFn func(string, ...any)) {
	cmd := `sh -c 'if systemctl is-active --quiet systemd-resolved 2>/dev/null; then mkdir -p /etc/systemd/resolved.conf.d && printf "[Resolve]\nDNSStubListener=no\n" > /etc/systemd/resolved.conf.d/no-stub.conf && systemctl restart systemd-resolved && if [ -f /run/systemd/resolve/resolv.conf ]; then ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf; fi; echo "DISABLED"; fi'`
	out, _, err := sess.Run(ctx, cmd)
	if err == nil && strings.Contains(out, "DISABLED") {
		logStepFn("Disabled systemd-resolved stub listener (:53)")
	}
}

func detectRemoteResources(ctx context.Context, sess RemoteSession) (numCPU, totalRAMMB int) {
	numCPU = 2
	totalRAMMB = 2048

	if out, _, err := sess.Run(ctx, "nproc 2>/dev/null || echo 2"); err == nil {
		if v, convErr := strconv.Atoi(strings.TrimSpace(out)); convErr == nil && v > 0 {
			numCPU = v
		}
	}
	if out, _, err := sess.Run(ctx, "grep -m1 MemTotal /proc/meminfo 2>/dev/null || true"); err == nil {
		fields := strings.Fields(out)
		if len(fields) >= 2 {
			if kb, convErr := strconv.Atoi(fields[1]); convErr == nil && kb > 0 {
				totalRAMMB = kb / 1024
			}
		}
	}
	return numCPU, totalRAMMB
}

func deployBinariesAndUnits(
	ctx context.Context,
	sess RemoteSession,
	edgeLocalPath, ctrlLocalPath, unboundConfPath string,
	spec TargetSpec,
	logStepFn func(string, ...any),
) error {
	prepCmd := fmt.Sprintf(
		"mkdir -p %s %s %s /run/deka-dns && chmod 0700 /run/deka-dns",
		ShellQuote(remoteConfigDir),
		ShellQuote(remoteSnapshotsDir),
		ShellQuote(remoteBackupsDir),
	)
	if _, stderr, err := sess.Run(ctx, prepCmd); err != nil {
		return fmt.Errorf("prepare remote directories: %w (%s)", err, strings.TrimSpace(stderr))
	}

	logStepFn("Uploading deka-edge binary to %s", remoteEdgeBinPath)
	if err := sess.UploadFile(ctx, edgeLocalPath, remoteEdgeBinPath, 0o755); err != nil {
		return fmt.Errorf("upload deka-edge binary: %w", err)
	}

	logStepFn("Uploading deka-dns binary to %s", remoteControlBinPath)
	if err := sess.UploadFile(ctx, ctrlLocalPath, remoteControlBinPath, 0o755); err != nil {
		return fmt.Errorf("upload deka-dns binary: %w", err)
	}

	logStepFn("Installing systemd unit %s", remoteEdgeUnitPath)
	if err := sess.UploadBytes(ctx, remoteEdgeUnitPath, []byte(DefaultEdgeServiceUnit), 0o644); err != nil {
		return fmt.Errorf("upload deka-edge.service: %w", err)
	}

	logStepFn("Installing systemd unit %s", remoteDNSUnitPath)
	if err := sess.UploadBytes(ctx, remoteDNSUnitPath, []byte(DefaultControlServiceUnit), 0o644); err != nil {
		return fmt.Errorf("upload deka-dns.service: %w", err)
	}

	nodeCfg := config.Default()
	nodeCfg.DataDir = remoteDataDir
	nodeCfg.AdvertiseAddr = spec.AdvertiseAddr
	nodeCfg.NodeName = spec.NodeName
	nodeCfg.NodeRole = spec.NodeRole
	if unboundConfPath != "" {
		nodeCfg.UnboundConfPath = unboundConfPath
	}
	cfgYAML, err := yaml.Marshal(nodeCfg)
	if err != nil {
		return fmt.Errorf("marshal node config YAML: %w", err)
	}
	logStepFn("Uploading node configuration to %s", remoteConfigPath)
	if err := sess.UploadBytes(ctx, remoteConfigPath, cfgYAML, 0o600); err != nil {
		return fmt.Errorf("upload config.yaml: %w", err)
	}

	if _, stderr, err := sess.Run(ctx, "systemctl daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func runClusterJoin(ctx context.Context, sess RemoteSession, spec TargetSpec, logStepFn func(string, ...any)) error {
	logStepFn("Joining cluster as %s (%s, role=%s)", spec.NodeName, spec.AdvertiseAddr, spec.NodeRole)
	cmd := fmt.Sprintf(
		"%s join --token %s --name %s --advertise %s --role %s --data-dir %s",
		remoteControlBinPath,
		ShellQuote(spec.JoinToken),
		ShellQuote(spec.NodeName),
		ShellQuote(spec.AdvertiseAddr),
		ShellQuote(string(spec.NodeRole)),
		ShellQuote(remoteDataDir),
	)
	if _, stderr, err := sess.Run(ctx, cmd); err != nil {
		return sanitizeError(fmt.Errorf("deka-dns join failed: %w (%s)", err, strings.TrimSpace(stderr)), spec)
	}
	return nil
}

func startDekaServices(ctx context.Context, sess RemoteSession, logStepFn func(string, ...any)) error {
	logStepFn("Enabling and starting deka-edge.service")
	if _, stderr, err := sess.Run(ctx, "systemctl enable deka-edge && systemctl restart deka-edge"); err != nil {
		return fmt.Errorf("start deka-edge.service: %w (%s)", err, strings.TrimSpace(stderr))
	}
	logStepFn("Enabling and starting deka-dns.service")
	if _, stderr, err := sess.Run(ctx, "systemctl enable deka-dns && systemctl restart deka-dns"); err != nil {
		return fmt.Errorf("start deka-dns.service: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func configureFirewall(ctx context.Context, sess RemoteSession, logStepFn func(string, ...any)) error {
	logStepFn("Configuring firewall rules for DNS (53/udp, 53/tcp) and cluster/UI (8443/tcp)")
	cmd := `sh -c 'if command -v ufw >/dev/null 2>&1; then ufw allow 53/udp && ufw allow 53/tcp && ufw allow 8443/tcp; elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --add-port=53/udp --add-port=53/tcp --add-port=8443/tcp && firewall-cmd --reload; fi'`
	if _, stderr, err := sess.Run(ctx, cmd); err != nil {
		return fmt.Errorf("configure firewall: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func performBind9Rollback(
	ctx context.Context,
	sess RemoteSession,
	backupPath, bindSvc string,
	logStepFn func(string, ...any),
) error {
	if _, _, err := sess.Run(ctx, "systemctl stop deka-dns deka-edge || true"); err != nil {
		return fmt.Errorf("stop deka services during rollback: %w", err)
	}
	if _, _, err := sess.Run(ctx, "systemctl disable deka-dns deka-edge || true"); err != nil {
		return fmt.Errorf("disable deka services during rollback: %w", err)
	}
	if backupPath != "" {
		untarCmd := fmt.Sprintf("tar -xzf %s -C /", ShellQuote(backupPath))
		if _, stderr, err := sess.Run(ctx, untarCmd); err != nil {
			return fmt.Errorf("restore BIND9 backup %s: %w (%s)", backupPath, err, strings.TrimSpace(stderr))
		}
	}
	qSvc := ShellQuote(bindSvc)
	restoreSvcCmd := fmt.Sprintf("systemctl enable %s && systemctl start %s", qSvc, qSvc)
	if _, stderr, err := sess.Run(ctx, restoreSvcCmd); err != nil {
		return fmt.Errorf("restart BIND9 service %s: %w (%s)", bindSvc, err, strings.TrimSpace(stderr))
	}
	logStepFn("Rollback completed: restored %s from %s", bindSvc, backupPath)
	return nil
}

func logStep(logFn func(string), format string, args ...any) {
	if logFn == nil {
		return
	}
	logFn(fmt.Sprintf(format, args...))
}

func makeRedactedLineLogger(logFn func(string), spec TargetSpec) func(string) {
	return func(msg string) {
		if logFn == nil {
			return
		}
		logFn(redactSecrets(msg, spec))
	}
}

func sanitizeError(err error, spec TargetSpec) error {
	if err == nil {
		return nil
	}
	msg := redactSecrets(err.Error(), spec)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func redactSecrets(msg string, spec TargetSpec) string {
	for _, secret := range []string{
		spec.Password,
		spec.PrivateKeyPEM,
		spec.Passphrase,
		spec.JoinToken,
	} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
		}
	}
	return msg
}
