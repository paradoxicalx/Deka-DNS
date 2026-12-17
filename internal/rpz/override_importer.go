package rpz

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/deka-dns/deka-dns/internal/edge"
)

const defaultOverrideImportTTL uint32 = 300

// OverrideImportPreview summarizes parsing a BIND9 RPZ or hosts/zone snippet into
// LocalOverrideSpec entries and whitelist passthru domains.
type OverrideImportPreview struct {
	Overrides        []edge.LocalOverrideSpec `json:"overrides"`
	WhitelistDomains []string                 `json:"whitelist_domains"`
	InvalidCount     int                      `json:"invalid_count"`
	DuplicateCount   int                      `json:"duplicate_count"`
	SkippedMetaCount int                      `json:"skipped_meta_count"`
}

func normalizeExactOverrideDomain(raw, effectiveZone string) (string, bool) {
	cleaned := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if cleaned == "" {
		return "", false
	}
	if effectiveZone != "" {
		if cleaned == effectiveZone {
			return "", false
		}
		suffix := "." + effectiveZone
		if strings.HasSuffix(cleaned, suffix) {
			cleaned = strings.TrimSuffix(cleaned, suffix)
		}
	}
	if cleaned == "" || strings.Contains(cleaned, "*") {
		return "", false
	}
	if !isValidDomain(cleaned) {
		return "", false
	}
	return cleaned, true
}

func extractTxtValue(code string, rrType string) (string, bool) {
	// Locate the TXT token case-insensitively and keep the remainder of the line intact.
	fields := strings.Fields(code)
	idx := -1
	for i, f := range fields {
		if strings.EqualFold(f, rrType) {
			idx = i
			break
		}
	}
	if idx < 0 || idx+1 >= len(fields) {
		return "", false
	}
	val := strings.Join(fields[idx+1:], " ")
	// Re-slice from code when quoted so internal whitespace is preserved.
	if qStart := strings.IndexByte(code, '"'); qStart >= 0 {
		if qEnd := strings.LastIndexByte(code, '"'); qEnd > qStart {
			val = code[qStart+1 : qEnd]
		}
	} else {
		val = strings.Trim(val, `"`)
	}
	if val == "" || len(val) > 255 {
		return "", false
	}
	return val, true
}

func stripZoneInlineComment(line string) string {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			if i == 0 || line[i-1] != '\\' {
				inQuotes = !inQuotes
			}
		case '#', ';':
			if !inQuotes {
				return line[:i]
			}
		}
	}
	return line
}

// ParseBindOverrideSnippet parses a BIND9 RPZ snippet (such as forcesafesearch) or zone text
// into deduplicated LocalOverrideSpec records and rpz-passthru whitelist entries.
func ParseBindOverrideSnippet(r io.Reader, zoneHint string, defaultTTL uint32) (OverrideImportPreview, error) {
	if r == nil {
		return OverrideImportPreview{}, errors.New("rpz: nil override snippet reader")
	}
	if defaultTTL == 0 {
		defaultTTL = defaultOverrideImportTTL
	}

	effectiveZone := ""
	if strings.TrimSpace(zoneHint) != "" {
		if z, err := sanitizeZoneName(zoneHint); err == nil {
			effectiveZone = z
		}
	}

	var (
		preview     = OverrideImportPreview{Overrides: []edge.LocalOverrideSpec{}, WhitelistDomains: []string{}}
		overrideMap = make(map[string]*edge.LocalOverrideSpec)
		wlSet       = make(map[string]struct{})
		currentTTL  = defaultTTL
		inParens    bool
		first       = true
		br          = bufio.NewReaderSize(r, 64*1024)
	)

	for {
		line, readErr := br.ReadString('\n')
		if first {
			line = strings.TrimPrefix(line, "\uFEFF")
			first = false
		}

		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") && !strings.HasPrefix(trimmed, "//") {
			code := strings.TrimSpace(stripZoneInlineComment(trimmed))
			if code != "" {
				switch {
				case inParens:
					if strings.Contains(code, ")") {
						inParens = false
					}
				case strings.HasPrefix(code, "$"):
					fields := strings.Fields(code)
					if len(fields) >= 2 && strings.EqualFold(fields[0], "$ORIGIN") && effectiveZone == "" {
						if z, err := sanitizeZoneName(fields[1]); err == nil {
							effectiveZone = z
						}
					} else if len(fields) >= 2 && strings.EqualFold(fields[0], "$TTL") {
						if parsed, err := strconv.ParseUint(fields[1], 10, 32); err == nil && parsed > 0 {
							currentTTL = uint32(parsed)
						}
					}
					preview.SkippedMetaCount++
				default:
					fields := strings.Fields(code)
					if len(fields) == 0 {
						break
					}

					// Apex or omitted-owner meta records (e.g. "@ IN SOA ... (" or indented "NS localhost.").
					firstUpper := strings.ToUpper(fields[0])
					if fields[0] == "@" || firstUpper == "SOA" || firstUpper == "NS" || firstUpper == "PTR" || firstUpper == "MX" || firstUpper == "SRV" {
						if strings.Contains(code, "(") && !strings.Contains(code, ")") {
							inParens = true
						}
						preview.SkippedMetaCount++
						break
					}

					idx := 1
					recTTL := currentTTL
					if idx < len(fields) {
						if parsedTTL, err := strconv.ParseUint(fields[idx], 10, 32); err == nil && parsedTTL > 0 {
							recTTL = uint32(parsedTTL)
							idx++
						}
					}
					if idx < len(fields) {
						cls := strings.ToUpper(fields[idx])
						if cls == "IN" || cls == "CH" || cls == "HS" {
							idx++
						}
					}
					if idx >= len(fields) {
						preview.InvalidCount++
						break
					}

					rrType := strings.ToUpper(fields[idx])
					idx++
					if rrType == "SOA" || rrType == "NS" || rrType == "PTR" || rrType == "MX" || rrType == "SRV" {
						if strings.Contains(code, "(") && !strings.Contains(code, ")") {
							inParens = true
						}
						preview.SkippedMetaCount++
						break
					}

					if idx >= len(fields) {
						preview.InvalidCount++
						break
					}

					rawOwner := fields[0]
					switch rrType {
					case "CNAME":
						if len(fields)-idx != 1 {
							preview.InvalidCount++
							break
						}
						targetClean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fields[idx]), "."))
						if targetClean == "rpz-passthru" || strings.HasPrefix(targetClean, "rpz-passthru.") {
							dom, ok := normalizeImportDomain(rawOwner, effectiveZone)
							if !ok {
								preview.InvalidCount++
								break
							}
							if _, exists := wlSet[dom]; exists {
								preview.DuplicateCount++
								break
							}
							wlSet[dom] = struct{}{}
							preview.WhitelistDomains = append(preview.WhitelistDomains, dom)
							break
						}

						ownerName, ok := normalizeExactOverrideDomain(rawOwner, effectiveZone)
						if !ok || !isValidDomain(targetClean) {
							preview.InvalidCount++
							break
						}
						targetFQDN := targetClean + "."
						if existing, exists := overrideMap[ownerName]; exists {
							if len(existing.A) > 0 || len(existing.AAAA) > 0 || len(existing.TXT) > 0 {
								preview.InvalidCount++
								break
							}
							if existing.CNAME != nil && *existing.CNAME == targetFQDN {
								preview.DuplicateCount++
								break
							}
							preview.InvalidCount++
							break
						}
						overrideMap[ownerName] = &edge.LocalOverrideSpec{
							Name:  ownerName,
							TTL:   recTTL,
							A:     []string{},
							AAAA:  []string{},
							CNAME: &targetFQDN,
							TXT:   []string{},
						}

					case "A":
						if len(fields)-idx != 1 {
							preview.InvalidCount++
							break
						}
						rawIP := strings.TrimSpace(fields[idx])
						ip := net.ParseIP(rawIP)
						if ip == nil || ip.To4() == nil || strings.Contains(rawIP, ":") {
							preview.InvalidCount++
							break
						}
						ownerName, ok := normalizeExactOverrideDomain(rawOwner, effectiveZone)
						if !ok {
							preview.InvalidCount++
							break
						}
						canon := ip.To4().String()
						existing, exists := overrideMap[ownerName]
						if exists {
							if existing.CNAME != nil {
								preview.InvalidCount++
								break
							}
							if slices.Contains(existing.A, canon) {
								preview.DuplicateCount++
								break
							}
							existing.A = append(existing.A, canon)
						} else {
							overrideMap[ownerName] = &edge.LocalOverrideSpec{
								Name: ownerName,
								TTL:  recTTL,
								A:    []string{canon},
								AAAA: []string{},
								TXT:  []string{},
							}
						}

					case "AAAA":
						if len(fields)-idx != 1 {
							preview.InvalidCount++
							break
						}
						rawIP := strings.TrimSpace(fields[idx])
						ip := net.ParseIP(rawIP)
						if ip == nil || ip.To4() != nil || !strings.Contains(rawIP, ":") {
							preview.InvalidCount++
							break
						}
						ownerName, ok := normalizeExactOverrideDomain(rawOwner, effectiveZone)
						if !ok {
							preview.InvalidCount++
							break
						}
						canon := ip.String()
						existing, exists := overrideMap[ownerName]
						if exists {
							if existing.CNAME != nil {
								preview.InvalidCount++
								break
							}
							if slices.Contains(existing.AAAA, canon) {
								preview.DuplicateCount++
								break
							}
							existing.AAAA = append(existing.AAAA, canon)
						} else {
							overrideMap[ownerName] = &edge.LocalOverrideSpec{
								Name: ownerName,
								TTL:  recTTL,
								A:    []string{},
								AAAA: []string{canon},
								TXT:  []string{},
							}
						}

					case "TXT":
						txtVal, okTxt := extractTxtValue(code, rrType)
						if !okTxt {
							preview.InvalidCount++
							break
						}
						ownerName, ok := normalizeExactOverrideDomain(rawOwner, effectiveZone)
						if !ok {
							preview.InvalidCount++
							break
						}
						existing, exists := overrideMap[ownerName]
						if exists {
							if existing.CNAME != nil {
								preview.InvalidCount++
								break
							}
							if slices.Contains(existing.TXT, txtVal) {
								preview.DuplicateCount++
								break
							}
							existing.TXT = append(existing.TXT, txtVal)
						} else {
							overrideMap[ownerName] = &edge.LocalOverrideSpec{
								Name: ownerName,
								TTL:  recTTL,
								A:    []string{},
								AAAA: []string{},
								TXT:  []string{txtVal},
							}
						}

					default:
						preview.InvalidCount++
					}
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return OverrideImportPreview{}, fmt.Errorf("rpz: read override snippet: %w", readErr)
		}
	}

	preview.Overrides = make([]edge.LocalOverrideSpec, 0, len(overrideMap))
	for _, spec := range overrideMap {
		preview.Overrides = append(preview.Overrides, *spec)
	}
	slices.SortFunc(preview.Overrides, func(a, b edge.LocalOverrideSpec) int {
		return strings.Compare(a.Name, b.Name)
	})
	slices.Sort(preview.WhitelistDomains)
	return preview, nil
}
