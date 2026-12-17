package updater

import (
	"regexp"
	"strconv"
	"strings"
)

var validTagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$`)

// NormalizeVersion trims whitespace and ensures a leading "v" when a version starts with a digit.
func NormalizeVersion(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	if s[0] >= '0' && s[0] <= '9' {
		return "v" + s
	}
	return s
}

// IsValidTag returns true when tag matches the expected vX.Y.Z[-prerelease] release tag format.
func IsValidTag(tag string) bool {
	return validTagPattern.MatchString(strings.TrimSpace(tag))
}

// IsNewer returns true when latest is strictly greater than current according to semver comparison.
func IsNewer(latest, current string) bool {
	if strings.TrimSpace(latest) == "" || strings.TrimSpace(current) == "" {
		return false
	}
	return CompareSemver(latest, current) > 0
}

// CompareSemver compares two version strings numerically on major.minor.patch and prerelease identifiers.
// It ignores build metadata after "+". A release version beats a prerelease with the same core.
func CompareSemver(a, b string) int {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA && !okB {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	if !okA {
		return -1
	}
	if !okB {
		return 1
	}
	for i := 0; i < 3; i++ {
		if pa.core[i] < pb.core[i] {
			return -1
		}
		if pa.core[i] > pb.core[i] {
			return 1
		}
	}
	if pa.pre == "" && pb.pre == "" {
		return 0
	}
	if pa.pre == "" {
		return 1
	}
	if pb.pre == "" {
		return -1
	}
	return comparePrerelease(pa.pre, pb.pre)
}

type parsedSemver struct {
	core [3]int
	pre  string
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedSemver{}, false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return parsedSemver{}, false
	}
	var out parsedSemver
	out.pre = pre
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return parsedSemver{}, false
		}
		out.core[i] = n
	}
	return out, true
}

func comparePrerelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		ia, errA := strconv.Atoi(pa[i])
		ib, errB := strconv.Atoi(pb[i])
		switch {
		case errA == nil && errB == nil:
			if ia < ib {
				return -1
			}
			if ia > ib {
				return 1
			}
		case errA == nil && errB != nil:
			return -1
		case errA != nil && errB == nil:
			return 1
		default:
			if c := strings.Compare(pa[i], pb[i]); c != 0 {
				return c
			}
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}
