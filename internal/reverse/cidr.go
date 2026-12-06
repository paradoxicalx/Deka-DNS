package reverse

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"

	"github.com/deka-dns/deka-dns/internal/edge"
)

// ReverseBlockInput defines the operator configuration for an IPv4 or IPv6
// CIDR block to be expanded into authoritative ReverseZoneSpec entries.
type ReverseBlockInput struct {
	CIDR            string
	TTL             uint32
	SOA             edge.SoaSpec
	NSRecords       []string
	Glue            []edge.GlueSpec
	AutoPTRTemplate string
	Overrides       map[string]string
}

// ValidateAutoPTRTemplate validates an Auto-PTR hostname template against the
// placeholder tokens supported by deka-edge ({a}, {b}, {c}, {d}, {ip-dash}, {nibble}).
// An empty template disables Auto-PTR generation and is valid.
func ValidateAutoPTRTemplate(tmpl string, ipv6 bool) error {
	if tmpl == "" {
		return nil
	}
	trimmed := strings.TrimSpace(tmpl)
	if trimmed == "" {
		return errors.New("reverse: auto PTR template cannot be whitespace-only")
	}

	if err := validateTemplateTokens(trimmed, ipv6); err != nil {
		return err
	}

	var expanded string
	if ipv6 {
		expanded = strings.NewReplacer(
			"{nibble}", "1000000000000000000000008bd01002",
			"{ip-dash}", "2001-0db8-0000-0000-0000-0000-0000-0001",
		).Replace(trimmed)
	} else {
		expanded = strings.NewReplacer(
			"{a}", "192",
			"{b}", "0",
			"{c}", "2",
			"{d}", "1",
			"{ip-dash}", "192-0-2-1",
			"{nibble}", "1.2.0.192",
		).Replace(trimmed)
	}

	if _, err := normalizeFQDN(expanded, "expanded auto_ptr_template"); err != nil {
		return err
	}
	return nil
}

// BuildReverseZonesFromCIDR splits IPv4 /16../24 blocks into standard /24
// in-addr.arpa. zones and converts nibble-aligned IPv6 /32../64 blocks into
// ip6.arpa. zones, validating all FQDNs, templates, glue, and override IPs.
func BuildReverseZonesFromCIDR(in ReverseBlockInput) ([]edge.ReverseZoneSpec, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(in.CIDR))
	if err != nil {
		return nil, fmt.Errorf("reverse: invalid CIDR %q: %w", in.CIDR, err)
	}
	prefix = prefix.Masked()
	addr := prefix.Addr()

	if addr.Is4In6() {
		return nil, fmt.Errorf("reverse: IPv4-mapped IPv6 CIDR %q is not supported", in.CIDR)
	}
	isV6 := addr.Is6()

	if isV6 {
		if prefix.Bits() < 32 || prefix.Bits() > 64 || prefix.Bits()%4 != 0 {
			return nil, fmt.Errorf("reverse: IPv6 CIDR prefix /%d must be nibble-aligned between /32 and /64", prefix.Bits())
		}
	} else {
		if prefix.Bits() < 16 || prefix.Bits() > 24 {
			return nil, fmt.Errorf("reverse: IPv4 CIDR prefix /%d must be between /16 and /24", prefix.Bits())
		}
	}

	soa, err := normalizeSOA(in.SOA)
	if err != nil {
		return nil, err
	}

	nsRecords, err := normalizeNSList(in.NSRecords)
	if err != nil {
		return nil, err
	}

	glue, err := normalizeGlueList(in.Glue)
	if err != nil {
		return nil, err
	}

	if err := ValidateAutoPTRTemplate(in.AutoPTRTemplate, isV6); err != nil {
		return nil, err
	}
	var autoTemplate *string
	if in.AutoPTRTemplate != "" {
		normTmpl := normalizeTemplateFQDN(in.AutoPTRTemplate)
		autoTemplate = &normTmpl
	}

	normalizedOverrides, err := normalizeOverrides(in.Overrides, prefix, isV6)
	if err != nil {
		return nil, err
	}

	if isV6 {
		zoneName := ipv6PrefixToZone(addr, prefix.Bits())
		return []edge.ReverseZoneSpec{
			{
				Zone:            zoneName,
				TTL:             in.TTL,
				SOA:             soa,
				NSRecords:       cloneStrings(nsRecords),
				Glue:            cloneGlue(glue),
				AutoPTRTemplate: cloneStringPtr(autoTemplate),
				Overrides:       normalizedOverrides,
			},
		}, nil
	}

	slash24Count := 1 << (24 - prefix.Bits())
	b := addr.As4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])

	zones := make([]edge.ReverseZoneSpec, slash24Count)
	for i := 0; i < slash24Count; i++ {
		netInt := base + uint32(i)*256
		o0 := byte(netInt >> 24)
		o1 := byte(netInt >> 16)
		o2 := byte(netInt >> 8)
		zones[i] = edge.ReverseZoneSpec{
			Zone:            fmt.Sprintf("%d.%d.%d.in-addr.arpa.", o2, o1, o0),
			TTL:             in.TTL,
			SOA:             soa,
			NSRecords:       cloneStrings(nsRecords),
			Glue:            cloneGlue(glue),
			AutoPTRTemplate: cloneStringPtr(autoTemplate),
			Overrides:       make(map[string]string),
		}
	}

	for ipStr, target := range normalizedOverrides {
		ipAddr, _ := netip.ParseAddr(ipStr)
		o := ipAddr.As4()
		ipBase := uint32(o[0])<<24 | uint32(o[1])<<16 | uint32(o[2])<<8
		idx := int((ipBase - base) >> 8)
		zones[idx].Overrides[ipStr] = target
	}

	return zones, nil
}

func validateTemplateTokens(tmpl string, ipv6 bool) error {
	for i := 0; i < len(tmpl); i++ {
		switch tmpl[i] {
		case '}':
			return fmt.Errorf("reverse: unmatched '}' in auto PTR template %q", tmpl)
		case '{':
			end := strings.IndexByte(tmpl[i+1:], '}')
			if end < 0 {
				return fmt.Errorf("reverse: unclosed '{' in auto PTR template %q", tmpl)
			}
			token := tmpl[i+1 : i+1+end]
			if strings.ContainsRune(token, '{') {
				return fmt.Errorf("reverse: nested '{' in auto PTR template %q", tmpl)
			}
			switch token {
			case "ip-dash", "nibble":
			case "a", "b", "c", "d":
				if ipv6 {
					return fmt.Errorf("reverse: IPv4 token {%s} is not valid for IPv6 auto PTR template", token)
				}
			default:
				return fmt.Errorf("reverse: unsupported auto PTR template token {%s}", token)
			}
			i += 1 + end
		}
	}
	return nil
}

func normalizeTemplateFQDN(tmpl string) string {
	trimmed := strings.ToLower(strings.TrimSpace(tmpl))
	if !strings.HasSuffix(trimmed, ".") {
		trimmed += "."
	}
	return trimmed
}

func normalizeFQDN(raw string, context string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("reverse: empty %s", context)
	}
	if trimmed == "." {
		return "", fmt.Errorf("reverse: %s cannot be root '.'", context)
	}
	fqdn := strings.ToLower(trimmed)
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	if err := validateDNSName(fqdn, context); err != nil {
		return "", err
	}
	return fqdn, nil
}

func validateDNSName(fqdn string, context string) error {
	withoutRoot := strings.TrimSuffix(fqdn, ".")
	if withoutRoot == "" {
		return fmt.Errorf("reverse: %s cannot be root '.'", context)
	}
	labels := strings.Split(withoutRoot, ".")
	wireLen := 1 // root null label
	for _, lbl := range labels {
		if len(lbl) == 0 {
			return fmt.Errorf("reverse: invalid %s %q: empty label", context, fqdn)
		}
		if len(lbl) > 63 {
			return fmt.Errorf("reverse: invalid %s %q: label %q exceeds 63 bytes", context, fqdn, lbl)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("reverse: invalid %s %q: label %q cannot start or end with '-'", context, fqdn, lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' && c != '_' {
				return fmt.Errorf("reverse: invalid %s %q: illegal character %q in label", context, fqdn, c)
			}
		}
		wireLen += 1 + len(lbl)
	}
	if wireLen > 255 {
		return fmt.Errorf("reverse: invalid %s %q: total wire length %d exceeds 255", context, fqdn, wireLen)
	}
	return nil
}

func normalizeSOA(soa edge.SoaSpec) (edge.SoaSpec, error) {
	mname, err := normalizeFQDN(soa.MName, "SOA mname")
	if err != nil {
		return edge.SoaSpec{}, err
	}
	rname, err := normalizeFQDN(soa.RName, "SOA rname")
	if err != nil {
		return edge.SoaSpec{}, err
	}
	if soa.Refresh > math.MaxInt32 {
		return edge.SoaSpec{}, fmt.Errorf("reverse: SOA refresh %d overflows int32", soa.Refresh)
	}
	if soa.Retry > math.MaxInt32 {
		return edge.SoaSpec{}, fmt.Errorf("reverse: SOA retry %d overflows int32", soa.Retry)
	}
	if soa.Expire > math.MaxInt32 {
		return edge.SoaSpec{}, fmt.Errorf("reverse: SOA expire %d overflows int32", soa.Expire)
	}
	soa.MName = mname
	soa.RName = rname
	return soa, nil
}

func normalizeNSList(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, ns := range raw {
		norm, err := normalizeFQDN(ns, "NS record")
		if err != nil {
			return nil, err
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func normalizeGlueList(raw []edge.GlueSpec) ([]edge.GlueSpec, error) {
	out := make([]edge.GlueSpec, 0, len(raw))
	for _, g := range raw {
		name, err := normalizeFQDN(g.Name, "glue name")
		if err != nil {
			return nil, err
		}
		v4 := make([]string, 0, len(g.IPv4))
		for _, s := range g.IPv4 {
			ip, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || !ip.Is4() {
				return nil, fmt.Errorf("reverse: invalid glue IPv4 %q for %s", s, name)
			}
			v4 = append(v4, ip.String())
		}
		v6 := make([]string, 0, len(g.IPv6))
		for _, s := range g.IPv6 {
			ip, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || !ip.Is6() || ip.Is4In6() {
				return nil, fmt.Errorf("reverse: invalid glue IPv6 %q for %s", s, name)
			}
			v6 = append(v6, ip.String())
		}
		out = append(out, edge.GlueSpec{
			Name: name,
			IPv4: v4,
			IPv6: v6,
		})
	}
	return out, nil
}

func normalizeOverrides(raw map[string]string, prefix netip.Prefix, isV6 bool) (map[string]string, error) {
	out := make(map[string]string, len(raw))
	for rawIP, rawTarget := range raw {
		ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			return nil, fmt.Errorf("reverse: invalid override IP %q: %w", rawIP, err)
		}
		if ip.Is4In6() {
			return nil, fmt.Errorf("reverse: IPv4-mapped IPv6 override %q is not supported", rawIP)
		}
		if ip.Is6() != isV6 {
			return nil, fmt.Errorf("reverse: override IP %s does not match CIDR address family", ip)
		}
		if !prefix.Contains(ip) {
			return nil, fmt.Errorf("reverse: override IP %s is outside CIDR %s", ip, prefix)
		}
		target, err := normalizeFQDN(rawTarget, "override PTR target")
		if err != nil {
			return nil, err
		}
		out[ip.String()] = target
	}
	return out, nil
}

func ipv6PrefixToZone(addr netip.Addr, prefixBits int) string {
	b := addr.As16()
	nibbleCount := prefixBits / 4
	nibbles := make([]byte, 0, nibbleCount)
	for i := 0; i < nibbleCount; i++ {
		byteVal := b[i/2]
		var nibble byte
		if i%2 == 0 {
			nibble = byteVal >> 4
		} else {
			nibble = byteVal & 0x0f
		}
		nibbles = append(nibbles, "0123456789abcdef"[nibble])
	}
	var sb strings.Builder
	for i := len(nibbles) - 1; i >= 0; i-- {
		sb.WriteByte(nibbles[i])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa.")
	return sb.String()
}

func cloneStrings(s []string) []string {
	out := make([]string, len(s))
	copy(out, s)
	return out
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneGlue(g []edge.GlueSpec) []edge.GlueSpec {
	out := make([]edge.GlueSpec, len(g))
	for i, item := range g {
		out[i] = edge.GlueSpec{
			Name: item.Name,
			IPv4: cloneStrings(item.IPv4),
			IPv6: cloneStrings(item.IPv6),
		}
	}
	return out
}
