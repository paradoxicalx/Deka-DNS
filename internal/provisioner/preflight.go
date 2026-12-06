package provisioner

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

var (
	bindZoneBlockRe = regexp.MustCompile(`(?is)zone\s+"([^"]+)"\s*(?:IN\s*)?\{([^}]*)\}`)
	bindFileStmtRe  = regexp.MustCompile(`(?i)file\s+"([^"]+)"`)
	bindDirStmtRe   = regexp.MustCompile(`(?i)directory\s+"([^"]+)"`)
)

// RunPreflight inspects the target VPS over sess without making any mutations,
// detecting distro/package manager, CPU architecture, BIND9 installation and reverse
// zone files, port occupancy (:53/:80/:443), and Unbound availability.
func RunPreflight(ctx context.Context, sess RemoteSession, host string, logFn func(string)) (PreflightReport, error) {
	if sess == nil {
		return PreflightReport{}, errors.New("provisioner: nil RemoteSession")
	}
	logStep(logFn, "Running preflight inspection on %s", host)

	report := PreflightReport{
		Host:             host,
		ReverseZoneFiles: []string{},
		Warnings:         []string{},
	}

	osRelOut, _, _ := sess.Run(ctx, "cat /etc/os-release 2>/dev/null || true")
	report.Distro, report.PackageManager = parseOSRelease(osRelOut)
	if report.PackageManager == "" {
		pmOut, _, _ := sess.Run(ctx, "sh -c 'if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; fi'")
		report.PackageManager = strings.TrimSpace(pmOut)
	}
	if report.PackageManager == "" {
		report.Warnings = append(report.Warnings, "unable to detect supported package manager (apt or dnf)")
	}

	archOut, _, err := sess.Run(ctx, "uname -m")
	if err != nil {
		return PreflightReport{}, fmt.Errorf("preflight uname -m: %w", err)
	}
	report.Arch = normalizeArch(archOut)
	if report.Arch != "amd64" && report.Arch != "arm64" {
		report.Warnings = append(report.Warnings, fmt.Sprintf("unsupported or unrecognized CPU architecture %q", report.Arch))
	}

	bindOut, _, _ := sess.Run(ctx, `sh -c 'for s in bind9 named; do if systemctl is-active --quiet "$s" 2>/dev/null || systemctl is-enabled --quiet "$s" 2>/dev/null; then echo "SVC:$s"; break; fi; done; for p in /etc/bind/named.conf /etc/named.conf; do if [ -f "$p" ]; then echo "CONF:$p"; fi; done'`)
	svcName, confFound := parseBindDetection(bindOut)
	if svcName != "" || confFound {
		report.Bind9Detected = true
		if svcName == "" {
			if report.PackageManager == "dnf" {
				svcName = "named"
			} else {
				svcName = "bind9"
			}
		}
		report.Bind9ServiceName = svcName
		report.ReverseZoneFiles = discoverBindReverseZoneFiles(ctx, sess)
		logStep(logFn, "Detected legacy BIND9 (%s) with %d reverse zone file(s)", report.Bind9ServiceName, len(report.ReverseZoneFiles))
	}

	ssOut, _, ssErr := sess.Run(ctx, "ss -tulnH 2>/dev/null || ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null || true")
	if ssErr == nil {
		report.Port53Busy, report.Port80Busy, report.Port443Busy = parseListeningPorts(ssOut)
		if report.Port53Busy && !report.Bind9Detected {
			report.Warnings = append(report.Warnings, "port 53 is already in use by another process (e.g., systemd-resolved)")
		}
		if report.Port80Busy {
			report.Warnings = append(report.Warnings, "port 80 is already in use; built-in HTTP block page may conflict")
		}
		if report.Port443Busy {
			report.Warnings = append(report.Warnings, "port 443 is already in use; built-in HTTPS block page may conflict")
		}
	}

	_, _, ubErr := sess.Run(ctx, "command -v unbound >/dev/null 2>&1")
	report.UnboundInstalled = ubErr == nil

	return report, nil
}

func parseOSRelease(raw string) (distro, pkgMgr string) {
	var id, idLike string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		}
	}
	distro = id
	if distro == "" {
		distro = "unknown"
	}

	switch id {
	case "ubuntu", "debian":
		pkgMgr = "apt"
	case "rhel", "centos", "rocky", "almalinux", "fedora", "ol":
		pkgMgr = "dnf"
	default:
		switch {
		case strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu"):
			pkgMgr = "apt"
		case strings.Contains(idLike, "rhel") || strings.Contains(idLike, "fedora") || strings.Contains(idLike, "centos"):
			pkgMgr = "dnf"
		}
	}
	return distro, pkgMgr
}

func normalizeArch(raw string) string {
	arch := strings.ToLower(strings.TrimSpace(raw))
	switch arch {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return arch
	}
}

func parseBindDetection(out string) (svcName string, confFound bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "SVC:") {
			if svcName == "" {
				svcName = strings.TrimSpace(strings.TrimPrefix(line, "SVC:"))
			}
		} else if strings.HasPrefix(line, "CONF:") {
			confFound = true
		}
	}
	return svcName, confFound
}

func discoverBindReverseZoneFiles(ctx context.Context, sess RemoteSession) []string {
	seen := make(map[string]struct{})
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		seen[p] = struct{}{}
	}

	confText, _, err := sess.Run(ctx, "named-checkconf -p 2>/dev/null")
	if err == nil && strings.TrimSpace(confText) != "" {
		for _, p := range extractReverseZonePathsFromNamedConf(confText) {
			addPath(p)
		}
	} else {
		rawConf, _, _ := sess.Run(ctx, "cat /etc/bind/named.conf /etc/bind/named.conf.local /etc/bind/named.conf.default-zones /etc/named.conf 2>/dev/null || true")
		for _, p := range extractReverseZonePathsFromNamedConf(rawConf) {
			addPath(p)
		}
	}

	findOut, _, _ := sess.Run(ctx, `find /etc/bind /var/named -maxdepth 3 -type f \( -name '*in-addr.arpa*' -o -name '*ip6.arpa*' \) 2>/dev/null || true`)
	for _, line := range strings.Split(findOut, "\n") {
		addPath(line)
	}

	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

func extractReverseZonePathsFromNamedConf(conf string) []string {
	baseDir := "/etc/bind"
	if m := bindDirStmtRe.FindStringSubmatch(conf); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
		baseDir = strings.TrimSpace(m[1])
	}

	var result []string
	matches := bindZoneBlockRe.FindAllStringSubmatch(conf, -1)
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		zoneName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(m[1])), ".")
		if !strings.HasSuffix(zoneName, ".in-addr.arpa") && !strings.HasSuffix(zoneName, ".ip6.arpa") {
			continue
		}
		fileMatch := bindFileStmtRe.FindStringSubmatch(m[2])
		if len(fileMatch) < 2 {
			continue
		}
		zp := strings.TrimSpace(fileMatch[1])
		if zp == "" {
			continue
		}
		if !strings.HasPrefix(zp, "/") {
			zp = path.Join(baseDir, zp)
		}
		result = append(result, zp)
	}
	return result
}

func parseListeningPorts(out string) (port53, port80, port443 bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for _, f := range fields {
			if !strings.Contains(f, ":") {
				continue
			}
			idx := strings.LastIndexByte(f, ':')
			portPart := f[idx+1:]
			switch portPart {
			case "53":
				port53 = true
			case "80":
				port80 = true
			case "443":
				port443 = true
			}
		}
	}
	return port53, port80, port443
}
