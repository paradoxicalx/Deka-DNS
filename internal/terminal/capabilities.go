package terminal

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	// DefaultControlUnitPath is the default systemd unit path for deka-dns.
	DefaultControlUnitPath = "/etc/systemd/system/deka-dns.service"
	// DefaultProcStatusPath is the Linux procfs status file for the current process.
	DefaultProcStatusPath = "/proc/self/status"

	capNetRawBit = 13

	// ManualRepairCommand fixes restrictive systemd capability bounds and restarts deka-dns.
	ManualRepairCommand = "sed -i '/^AmbientCapabilities=CAP_NET_BIND_SERVICE$/d; /^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$/d' /etc/systemd/system/deka-dns.service && systemctl daemon-reload && systemctl restart deka-dns"
)

// CapabilityDiagnostics reports whether the control-plane process or its systemd unit restricts CAP_NET_RAW.
type CapabilityDiagnostics struct {
	CapabilitiesRestricted bool   `json:"capabilities_restricted"`
	HasCapNetRaw           bool   `json:"has_cap_net_raw"`
	CapBnd                 string `json:"cap_bnd,omitempty"`
	CapEff                 string `json:"cap_eff,omitempty"`
	UnitPath               string `json:"unit_path"`
	UnitExists             bool   `json:"unit_exists"`
	UnitRestrictsCapNetRaw bool   `json:"unit_restricts_cap_net_raw"`
	NeedsRestartOnly       bool   `json:"needs_restart_only"`
	CanAutoRepair          bool   `json:"can_auto_repair"`
	Reason                 string `json:"reason,omitempty"`
	ManualCommand          string `json:"manual_command,omitempty"`
}

// InspectOptions parameterizes capability inspection for both live hosts and unit tests.
type InspectOptions struct {
	GOOS             string
	EUID             int
	ProcStatusPath   string
	UnitPath         string
	SystemctlPresent bool
}

// CapabilityRepairResult summarizes changes applied to the systemd unit file.
type CapabilityRepairResult struct {
	UnitPath string `json:"unit_path"`
	Changed  bool   `json:"changed"`
}

// ParseProcStatusCaps extracts CapBnd, CapEff, CAP_NET_RAW availability, and NoNewPrivs from /proc/<pid>/status.
func ParseProcStatusCaps(raw string) (capBnd string, capEff string, hasCapNetRaw bool, noNewPrivs bool, err error) {
	var foundBnd bool
	for _, line := range strings.Split(raw, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "CapBnd":
			capBnd = val
			foundBnd = true
		case "CapEff":
			capEff = val
		case "NoNewPrivs":
			noNewPrivs = val == "1"
		}
	}
	if !foundBnd {
		return capBnd, capEff, false, noNewPrivs, fmt.Errorf("CapBnd not found in proc status")
	}
	mask, err := strconv.ParseUint(capBnd, 16, 64)
	if err != nil {
		return capBnd, capEff, false, noNewPrivs, fmt.Errorf("parse CapBnd %q: %w", capBnd, err)
	}
	hasCapNetRaw = (mask & (1 << capNetRawBit)) != 0
	return capBnd, capEff, hasCapNetRaw, noNewPrivs, nil
}

// UnitRestrictsCapNetRaw reports whether a systemd unit's [Service] section excludes CAP_NET_RAW.
func UnitRestrictsCapNetRaw(unitText string) bool {
	inService := false
	hasPositive := false
	cleared := false
	negatedNetRaw := false
	positiveSet := make(map[string]bool)

	for _, rawLine := range strings.Split(unitText, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inService = strings.EqualFold(line, "[Service]")
			continue
		}
		if !inService {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "CapabilityBoundingSet" {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			hasPositive = false
			positiveSet = make(map[string]bool)
			cleared = true
			continue
		}
		if strings.HasPrefix(val, "~") {
			for _, tok := range strings.Fields(strings.TrimPrefix(val, "~")) {
				if strings.EqualFold(tok, "CAP_NET_RAW") {
					negatedNetRaw = true
				}
			}
			continue
		}
		hasPositive = true
		cleared = false
		for _, tok := range strings.Fields(val) {
			positiveSet[strings.ToUpper(tok)] = true
		}
	}

	if negatedNetRaw || cleared {
		return true
	}
	if hasPositive && !positiveSet["CAP_NET_RAW"] {
		return true
	}
	return false
}

// StripServiceCapabilityRestrictions removes AmbientCapabilities and CapabilityBoundingSet lines from [Service].
func StripServiceCapabilityRestrictions(unitText string) (string, bool) {
	hasCRLF := strings.Contains(unitText, "\r\n")
	lines := strings.Split(unitText, "\n")
	out := make([]string, 0, len(lines))
	inService := false
	changed := false

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inService = strings.EqualFold(trimmed, "[Service]")
		} else if inService {
			if key, _, ok := strings.Cut(trimmed, "="); ok {
				k := strings.TrimSpace(key)
				if k == "AmbientCapabilities" || k == "CapabilityBoundingSet" {
					changed = true
					continue
				}
			}
		}
		out = append(out, strings.TrimSuffix(rawLine, "\r"))
	}

	if !changed {
		return unitText, false
	}
	sep := "\n"
	if hasCRLF {
		sep = "\r\n"
	}
	return strings.Join(out, sep), true
}

// InspectCapabilities checks whether CAP_NET_RAW is restricted in the running process or systemd unit.
func InspectCapabilities(opts InspectOptions) CapabilityDiagnostics {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	unitPath := opts.UnitPath
	if unitPath == "" {
		unitPath = DefaultControlUnitPath
	}
	procPath := opts.ProcStatusPath
	if procPath == "" {
		procPath = DefaultProcStatusPath
	}

	if goos != "linux" {
		return CapabilityDiagnostics{
			CapabilitiesRestricted: false,
			HasCapNetRaw:           true,
			UnitPath:               unitPath,
		}
	}

	diag := CapabilityDiagnostics{
		HasCapNetRaw: true,
		UnitPath:     unitPath,
	}

	if rawStatus, err := os.ReadFile(procPath); err == nil {
		if bnd, eff, hasNetRaw, _, pErr := ParseProcStatusCaps(string(rawStatus)); pErr == nil {
			diag.CapBnd = bnd
			diag.CapEff = eff
			diag.HasCapNetRaw = hasNetRaw
		}
	}

	if rawUnit, err := os.ReadFile(unitPath); err == nil {
		diag.UnitExists = true
		diag.UnitRestrictsCapNetRaw = UnitRestrictsCapNetRaw(string(rawUnit))
	}

	diag.CapabilitiesRestricted = !diag.HasCapNetRaw || diag.UnitRestrictsCapNetRaw
	if !diag.CapabilitiesRestricted {
		return diag
	}

	diag.NeedsRestartOnly = !diag.HasCapNetRaw && !diag.UnitRestrictsCapNetRaw
	diag.ManualCommand = ManualRepairCommand

	switch {
	case !diag.UnitExists:
		diag.CanAutoRepair = false
		diag.Reason = "Control-plane process lacks CAP_NET_RAW and systemd unit file was not found"
	case opts.EUID != 0:
		diag.CanAutoRepair = false
		diag.Reason = "Automatic repair requires root privileges (EUID 0)"
	case !opts.SystemctlPresent:
		diag.CanAutoRepair = false
		diag.Reason = "systemctl binary not found on host"
	case diag.NeedsRestartOnly:
		diag.CanAutoRepair = true
		diag.Reason = "Systemd unit file is already updated, but deka-dns.service still needs daemon-reload and restart for CAP_NET_RAW to take effect"
	default:
		diag.CanAutoRepair = true
		diag.Reason = "deka-dns.service restricts Linux capabilities (missing CAP_NET_RAW), blocking tools like ping in the Web Terminal"
	}

	return diag
}

// InspectHostCapabilities inspects the local Linux host using default paths and effective UID.
func InspectHostCapabilities() CapabilityDiagnostics {
	_, err := exec.LookPath("systemctl")
	return InspectCapabilities(InspectOptions{
		GOOS:             runtime.GOOS,
		EUID:             os.Geteuid(),
		ProcStatusPath:   DefaultProcStatusPath,
		UnitPath:         DefaultControlUnitPath,
		SystemctlPresent: err == nil,
	})
}

// RepairSystemdUnitCapabilities removes restrictive capability bounds from unitPath and runs reloadFn if changed.
func RepairSystemdUnitCapabilities(unitPath string, reloadFn func() error) (CapabilityRepairResult, error) {
	if strings.TrimSpace(unitPath) == "" {
		unitPath = DefaultControlUnitPath
	}
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		return CapabilityRepairResult{UnitPath: unitPath}, fmt.Errorf("read %s: %w", unitPath, err)
	}

	updated, changed := StripServiceCapabilityRestrictions(string(raw))
	if !changed {
		return CapabilityRepairResult{UnitPath: unitPath, Changed: false}, nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(unitPath), ".deka-dns.service.tmp-*")
	if err != nil {
		return CapabilityRepairResult{UnitPath: unitPath}, fmt.Errorf("create temp unit file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.WriteString(updated); err != nil {
		_ = tmp.Close()
		return CapabilityRepairResult{UnitPath: unitPath}, fmt.Errorf("write temp unit file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return CapabilityRepairResult{UnitPath: unitPath}, fmt.Errorf("chmod temp unit file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return CapabilityRepairResult{UnitPath: unitPath}, fmt.Errorf("close temp unit file: %w", err)
	}
	if err := os.Rename(tmpPath, unitPath); err != nil {
		return CapabilityRepairResult{UnitPath: unitPath}, fmt.Errorf("replace %s: %w", unitPath, err)
	}
	cleanupTmp = false

	if reloadFn != nil {
		if err := reloadFn(); err != nil {
			return CapabilityRepairResult{UnitPath: unitPath, Changed: true}, fmt.Errorf("reload systemd: %w", err)
		}
	}

	return CapabilityRepairResult{UnitPath: unitPath, Changed: true}, nil
}

// RepairHostSystemdUnitCapabilities repairs /etc/systemd/system/deka-dns.service and executes systemctl daemon-reload.
func RepairHostSystemdUnitCapabilities(ctx context.Context) (CapabilityRepairResult, error) {
	daemonReload := func() error {
		out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	res, err := RepairSystemdUnitCapabilities(DefaultControlUnitPath, daemonReload)
	if err != nil {
		return res, err
	}
	if !res.Changed {
		// Still ensure systemd reloads any prior on-disk edit before restart.
		if rErr := daemonReload(); rErr != nil {
			return res, rErr
		}
	}
	return res, nil
}
