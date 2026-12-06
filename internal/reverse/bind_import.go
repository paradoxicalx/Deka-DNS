package reverse

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/miekg/dns"
)

// BindImportResult summarizes a legacy BIND9 reverse zone import along with any
// majority Auto-PTR template detected from the imported PTR records.
type BindImportResult struct {
	Zone             edge.ReverseZoneSpec `json:"zone"`
	ImportedPTRCount int                  `json:"imported_ptr_count"`
	DetectedTemplate string               `json:"detected_template"`
	OverrideCount    int                  `json:"override_count"`
}

// ParseBindReverseZone parses a legacy BIND9 reverse zone file containing $TTL,
// $ORIGIN, SOA, NS, glue A/AAAA, and PTR records. Non-reverse forward zones are
// rejected to enforce the reverse-only legacy BIND9 migration boundary.
func ParseBindReverseZone(r io.Reader, originHint string) (BindImportResult, error) {
	if r == nil {
		return BindImportResult{}, errors.New("reverse: nil BIND zone reader")
	}

	initOrigin := ""
	if strings.TrimSpace(originHint) != "" {
		normHint, err := normalizeFQDN(originHint, "origin hint")
		if err != nil {
			return BindImportResult{}, err
		}
		if !isReverseOrigin(normHint) {
			return BindImportResult{}, fmt.Errorf("reverse: non-reverse origin hint %q rejected (must end with .in-addr.arpa. or .ip6.arpa.)", normHint)
		}
		initOrigin = normHint
	}

	zp := dns.NewZoneParser(r, initOrigin, "")

	var soa *dns.SOA
	type nsEntry struct {
		owner  string
		target string
	}
	var rawNS []nsEntry
	glueV4 := make(map[string][]string)
	glueV6 := make(map[string][]string)
	var ptrRecords []*dns.PTR
	var fallbackTTL uint32

	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if fallbackTTL == 0 && rr.Header().Ttl > 0 {
			fallbackTTL = rr.Header().Ttl
		}
		switch rec := rr.(type) {
		case *dns.SOA:
			if soa != nil {
				return BindImportResult{}, errors.New("reverse: multiple SOA records in BIND zone")
			}
			soa = rec
		case *dns.NS:
			owner, err := normalizeFQDN(rec.Hdr.Name, "NS owner")
			if err != nil {
				return BindImportResult{}, err
			}
			target, err := normalizeFQDN(rec.Ns, "NS record")
			if err != nil {
				return BindImportResult{}, err
			}
			rawNS = append(rawNS, nsEntry{owner: owner, target: target})
		case *dns.A:
			owner, err := normalizeFQDN(rec.Hdr.Name, "A record owner")
			if err != nil {
				return BindImportResult{}, err
			}
			addr, ok := netip.AddrFromSlice(rec.A.To4())
			if !ok {
				return BindImportResult{}, fmt.Errorf("reverse: invalid A record IP %v for %s", rec.A, owner)
			}
			glueV4[owner] = appendUniqueString(glueV4[owner], addr.String())
		case *dns.AAAA:
			owner, err := normalizeFQDN(rec.Hdr.Name, "AAAA record owner")
			if err != nil {
				return BindImportResult{}, err
			}
			addr, ok := netip.AddrFromSlice(rec.AAAA.To16())
			if !ok || addr.Is4In6() {
				return BindImportResult{}, fmt.Errorf("reverse: invalid AAAA record IP %v for %s", rec.AAAA, owner)
			}
			glueV6[owner] = appendUniqueString(glueV6[owner], addr.String())
		case *dns.PTR:
			ptrRecords = append(ptrRecords, rec)
		}
	}
	if err := zp.Err(); err != nil {
		return BindImportResult{}, fmt.Errorf("reverse: parse BIND zone: %w", err)
	}
	if soa == nil {
		return BindImportResult{}, errors.New("reverse: BIND zone missing SOA record")
	}

	origin, err := normalizeFQDN(soa.Hdr.Name, "SOA zone")
	if err != nil {
		return BindImportResult{}, err
	}
	if !isReverseOrigin(origin) {
		return BindImportResult{}, fmt.Errorf("reverse: non-reverse zone %q rejected (must end with .in-addr.arpa. or .ip6.arpa.)", origin)
	}

	isV6, zonePrefix, err := classifyReverseOrigin(origin)
	if err != nil {
		return BindImportResult{}, err
	}

	normSOA, err := normalizeSOA(edge.SoaSpec{
		MName:   soa.Ns,
		RName:   soa.Mbox,
		Serial:  soa.Serial,
		Refresh: soa.Refresh,
		Retry:   soa.Retry,
		Expire:  soa.Expire,
		Minimum: soa.Minttl,
	})
	if err != nil {
		return BindImportResult{}, err
	}

	ttl := soa.Hdr.Ttl
	if ttl == 0 {
		ttl = fallbackTTL
	}

	nsRecords := make([]string, 0, len(rawNS))
	nsSeen := make(map[string]struct{}, len(rawNS))
	for _, entry := range rawNS {
		if entry.owner != origin {
			continue
		}
		if _, exists := nsSeen[entry.target]; !exists {
			nsSeen[entry.target] = struct{}{}
			nsRecords = append(nsRecords, entry.target)
		}
	}
	glue := buildMatchedGlue(nsRecords, glueV4, glueV6)

	parsedPTRs := make(map[netip.Addr]string, len(ptrRecords))
	for _, ptr := range ptrRecords {
		qname, err := normalizeFQDN(ptr.Hdr.Name, "PTR owner")
		if err != nil {
			return BindImportResult{}, err
		}
		ip, err := parseReversePTRName(qname, isV6)
		if err != nil {
			return BindImportResult{}, err
		}
		if !zonePrefix.Contains(ip) {
			return BindImportResult{}, fmt.Errorf("reverse: PTR %q (%s) is outside zone %q", qname, ip, origin)
		}
		target, err := normalizeFQDN(ptr.Ptr, "PTR target")
		if err != nil {
			return BindImportResult{}, err
		}
		parsedPTRs[ip] = target
	}

	detectedTemplate, autoPTRTemplate, overrides := detectMajorityPTRTemplate(parsedPTRs, isV6)

	zone := edge.ReverseZoneSpec{
		Zone:            origin,
		TTL:             ttl,
		SOA:             normSOA,
		NSRecords:       nsRecords,
		Glue:            glue,
		AutoPTRTemplate: autoPTRTemplate,
		Overrides:       overrides,
	}

	return BindImportResult{
		Zone:             zone,
		ImportedPTRCount: len(parsedPTRs),
		DetectedTemplate: detectedTemplate,
		OverrideCount:    len(overrides),
	}, nil
}

func isReverseOrigin(origin string) bool {
	return strings.HasSuffix(origin, ".in-addr.arpa.") || strings.HasSuffix(origin, ".ip6.arpa.")
}

func classifyReverseOrigin(origin string) (bool, netip.Prefix, error) {
	if strings.HasSuffix(origin, ".in-addr.arpa.") {
		prefixPart := strings.TrimSuffix(origin, ".in-addr.arpa.")
		labels := strings.Split(prefixPart, ".")
		if len(labels) < 1 || len(labels) > 4 {
			return false, netip.Prefix{}, fmt.Errorf("reverse: invalid IPv4 reverse zone %q", origin)
		}
		var octets [4]byte
		for idx := 0; idx < len(labels); idx++ {
			lbl := labels[len(labels)-1-idx]
			val, err := strconv.ParseUint(lbl, 10, 8)
			if err != nil {
				return false, netip.Prefix{}, fmt.Errorf("reverse: invalid IPv4 reverse zone %q", origin)
			}
			octets[idx] = byte(val)
		}
		pfx := netip.PrefixFrom(netip.AddrFrom4(octets), len(labels)*8)
		return false, pfx, nil
	}

	if strings.HasSuffix(origin, ".ip6.arpa.") {
		prefixPart := strings.TrimSuffix(origin, ".ip6.arpa.")
		labels := strings.Split(prefixPart, ".")
		if len(labels) < 1 || len(labels) > 32 {
			return false, netip.Prefix{}, fmt.Errorf("reverse: invalid IPv6 reverse zone %q", origin)
		}
		var raw [16]byte
		for idx := 0; idx < len(labels); idx++ {
			lbl := labels[len(labels)-1-idx]
			if len(lbl) != 1 {
				return false, netip.Prefix{}, fmt.Errorf("reverse: invalid IPv6 reverse zone %q", origin)
			}
			nib, err := strconv.ParseUint(lbl, 16, 8)
			if err != nil {
				return false, netip.Prefix{}, fmt.Errorf("reverse: invalid IPv6 reverse zone %q", origin)
			}
			if idx%2 == 0 {
				raw[idx/2] |= byte(nib) << 4
			} else {
				raw[idx/2] |= byte(nib)
			}
		}
		pfx := netip.PrefixFrom(netip.AddrFrom16(raw), len(labels)*4)
		return true, pfx, nil
	}

	return false, netip.Prefix{}, fmt.Errorf("reverse: non-reverse zone %q", origin)
}

func parseReversePTRName(qname string, isV6 bool) (netip.Addr, error) {
	if !isV6 {
		if !strings.HasSuffix(qname, ".in-addr.arpa.") {
			return netip.Addr{}, fmt.Errorf("reverse: PTR %q is not an in-addr.arpa. name", qname)
		}
		hostPart := strings.TrimSuffix(qname, ".in-addr.arpa.")
		labels := strings.Split(hostPart, ".")
		if len(labels) != 4 {
			return netip.Addr{}, fmt.Errorf("reverse: IPv4 PTR %q must have 4 host octets", qname)
		}
		var octets [4]byte
		for i := 0; i < 4; i++ {
			val, err := strconv.ParseUint(labels[3-i], 10, 8)
			if err != nil {
				return netip.Addr{}, fmt.Errorf("reverse: invalid IPv4 PTR %q", qname)
			}
			octets[i] = byte(val)
		}
		return netip.AddrFrom4(octets), nil
	}

	if !strings.HasSuffix(qname, ".ip6.arpa.") {
		return netip.Addr{}, fmt.Errorf("reverse: PTR %q is not an ip6.arpa. name", qname)
	}
	hostPart := strings.TrimSuffix(qname, ".ip6.arpa.")
	labels := strings.Split(hostPart, ".")
	if len(labels) != 32 {
		return netip.Addr{}, fmt.Errorf("reverse: IPv6 PTR %q must have 32 nibbles", qname)
	}
	var raw [16]byte
	for i := 0; i < 32; i++ {
		lbl := labels[31-i]
		if len(lbl) != 1 {
			return netip.Addr{}, fmt.Errorf("reverse: invalid IPv6 PTR %q", qname)
		}
		nib, err := strconv.ParseUint(lbl, 16, 8)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("reverse: invalid IPv6 PTR %q", qname)
		}
		if i%2 == 0 {
			raw[i/2] |= byte(nib) << 4
		} else {
			raw[i/2] |= byte(nib)
		}
	}
	return netip.AddrFrom16(raw), nil
}

func buildMatchedGlue(nsRecords []string, glueV4, glueV6 map[string][]string) []edge.GlueSpec {
	glue := make([]edge.GlueSpec, 0)
	for _, ns := range nsRecords {
		v4 := glueV4[ns]
		v6 := glueV6[ns]
		if len(v4) == 0 && len(v6) == 0 {
			continue
		}
		if v4 == nil {
			v4 = []string{}
		}
		if v6 == nil {
			v6 = []string{}
		}
		glue = append(glue, edge.GlueSpec{
			Name: ns,
			IPv4: cloneStrings(v4),
			IPv6: cloneStrings(v6),
		})
	}
	return glue
}

func detectMajorityPTRTemplate(ptrs map[netip.Addr]string, isV6 bool) (string, *string, map[string]string) {
	overrides := make(map[string]string, len(ptrs))
	if isV6 || len(ptrs) == 0 {
		for ip, target := range ptrs {
			overrides[ip.String()] = target
		}
		return "", nil, overrides
	}

	suffixCounts := make(map[string]int)
	for ip, target := range ptrs {
		o := ip.As4()
		dashPrefix := fmt.Sprintf("%d-%d-%d-%d.", o[0], o[1], o[2], o[3])
		if strings.HasPrefix(target, dashPrefix) && len(target) > len(dashPrefix) {
			suffix := target[len(dashPrefix):]
			suffixCounts[suffix]++
		}
	}

	var bestSuffix string
	bestCount := 0
	for suffix, count := range suffixCounts {
		if count > bestCount || (count == bestCount && suffix < bestSuffix) {
			bestSuffix = suffix
			bestCount = count
		}
	}

	if bestCount == 0 || bestCount*2 < len(ptrs) {
		for ip, target := range ptrs {
			overrides[ip.String()] = target
		}
		return "", nil, overrides
	}

	tmpl := "{a}-{b}-{c}-{d}." + bestSuffix
	if err := ValidateAutoPTRTemplate(tmpl, false); err != nil {
		for ip, target := range ptrs {
			overrides[ip.String()] = target
		}
		return "", nil, overrides
	}

	// Only emit overrides that diverge from the majority template.
	clear(overrides)
	for ip, target := range ptrs {
		o := ip.As4()
		expected := fmt.Sprintf("%d-%d-%d-%d.%s", o[0], o[1], o[2], o[3], bestSuffix)
		if target != expected {
			overrides[ip.String()] = target
		}
	}

	// Sort keys is not needed for map, but ensure map is non-nil.
	return tmpl, &tmpl, overrides
}

func appendUniqueString(slice []string, val string) []string {
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}
