package rpz

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// ImportPreview summarizes the result of parsing a bulk blocklist file.
type ImportPreview struct {
	Format         string   `json:"format"`
	ValidDomains   []string `json:"valid_domains"`
	InvalidCount   int      `json:"invalid_count"`
	DuplicateCount int      `json:"duplicate_count"`
}

var hostsBoilerplate = map[string]struct{}{
	"localhost":             {},
	"localhost.localdomain": {},
	"local":                 {},
	"broadcasthost":         {},
	"ip6-localhost":         {},
	"ip6-loopback":          {},
	"ip6-localnet":          {},
	"ip6-mcastprefix":       {},
	"ip6-allnodes":          {},
	"ip6-allrouters":        {},
	"ip6-allhosts":          {},
	"0.0.0.0":               {},
}

var bindKeywords = map[string]struct{}{
	"IN":    {},
	"CH":    {},
	"HS":    {},
	"CNAME": {},
	"A":     {},
	"AAAA":  {},
	"TXT":   {},
	"SOA":   {},
	"NS":    {},
	"PTR":   {},
	"MX":    {},
	"SRV":   {},
}

func stripInlineComment(line string) string {
	if idx := strings.IndexAny(line, "#;"); idx >= 0 {
		return line[:idx]
	}
	return line
}

func normalizeImportDomain(raw, effectiveZone string) (string, bool) {
	cleaned := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if cleaned == "" {
		return "", false
	}
	if effectiveZone != "" {
		if cleaned == effectiveZone {
			return "", false
		}
		if strings.HasSuffix(cleaned, "."+effectiveZone) {
			return NormalizeRPZTrigger(cleaned, effectiveZone)
		}
	}
	return NormalizeRPZTrigger(cleaned, "")
}

func isBindZoneLine(fields []string) (isBind bool, isMetaRR bool, isPassthru bool) {
	if len(fields) == 0 {
		return false, false, false
	}
	if fields[0] == "@" {
		isBind = true
	}
	for i := 1; i < len(fields); i++ {
		tok := strings.ToUpper(fields[i])
		if _, ok := bindKeywords[tok]; ok {
			isBind = true
		} else if i == 1 {
			if _, err := strconv.ParseUint(tok, 10, 32); err == nil && len(fields) >= 3 {
				if _, ok2 := bindKeywords[strings.ToUpper(fields[2])]; ok2 {
					isBind = true
				}
			}
		}
		switch tok {
		case "SOA", "NS", "PTR", "MX", "SRV":
			isMetaRR = true
		case "CNAME":
			if i+1 < len(fields) {
				target := strings.ToLower(strings.TrimSuffix(fields[i+1], "."))
				if target == "rpz-passthru" || strings.HasPrefix(target, "rpz-passthru.") {
					isPassthru = true
				}
			}
		}
	}
	if fields[0] == "@" {
		isMetaRR = true
	}
	return isBind, isMetaRR, isPassthru
}

// ParseBulkBlocklist auto-detects plain domain lists, /etc/hosts files, and BIND RPZ
// zone snippets, normalizing and deduplicating valid blocked domains.
func ParseBulkBlocklist(r io.Reader, zoneHint string) (ImportPreview, error) {
	if r == nil {
		return ImportPreview{}, errors.New("rpz: nil blocklist reader")
	}

	effectiveZone := ""
	if strings.TrimSpace(zoneHint) != "" {
		if z, err := sanitizeZoneName(zoneHint); err == nil {
			effectiveZone = z
		}
	}

	var (
		preview  ImportPreview
		seen     = make(map[string]struct{})
		br       = bufio.NewReaderSize(r, 64*1024)
		sawHosts bool
		sawRPZ   bool
		inParens bool
		first    = true
	)

	addDomain := func(raw string) {
		dom, ok := normalizeImportDomain(raw, effectiveZone)
		if !ok {
			preview.InvalidCount++
			return
		}
		if _, exists := seen[dom]; exists {
			preview.DuplicateCount++
			return
		}
		seen[dom] = struct{}{}
		preview.ValidDomains = append(preview.ValidDomains, dom)
	}

	for {
		line, readErr := br.ReadString('\n')
		if first {
			line = strings.TrimPrefix(line, "\uFEFF")
			first = false
		}

		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, ";") && !strings.HasPrefix(line, "!") && !strings.HasPrefix(line, "//") {
			code := strings.TrimSpace(stripInlineComment(line))
			if code != "" {
				if inParens {
					if strings.Contains(code, ")") {
						inParens = false
					}
				} else if strings.HasPrefix(code, "$") {
					sawRPZ = true
					fields := strings.Fields(code)
					if len(fields) >= 2 && strings.EqualFold(fields[0], "$ORIGIN") && effectiveZone == "" {
						if z, err := sanitizeZoneName(fields[1]); err == nil {
							effectiveZone = z
						}
					}
				} else {
					fields := strings.Fields(code)
					switch {
					case len(fields) >= 2 && net.ParseIP(fields[0]) != nil:
						sawHosts = true
						for _, hostTok := range fields[1:] {
							lowered := strings.ToLower(strings.TrimSuffix(hostTok, "."))
							if _, skip := hostsBoilerplate[lowered]; skip {
								continue
							}
							dom := strings.ToLower(strings.TrimSuffix(hostTok, "."))
							if !isValidDomain(dom) {
								preview.InvalidCount++
								continue
							}
							if _, exists := seen[dom]; exists {
								preview.DuplicateCount++
								continue
							}
							seen[dom] = struct{}{}
							preview.ValidDomains = append(preview.ValidDomains, dom)
						}

					case len(fields) >= 2:
						isBind, isMetaRR, isPassthru := isBindZoneLine(fields)
						if isBind {
							sawRPZ = true
							if strings.Contains(code, "(") && !strings.Contains(code, ")") {
								inParens = true
							}
							if isMetaRR || isPassthru {
								break
							}
							addDomain(fields[0])
						} else {
							preview.InvalidCount++
						}

					case len(fields) == 1:
						addDomain(fields[0])
					}
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return ImportPreview{}, fmt.Errorf("rpz: read blocklist: %w", readErr)
		}
	}

	switch {
	case sawHosts && sawRPZ:
		preview.Format = "mixed"
	case sawHosts:
		preview.Format = "hosts"
	case sawRPZ:
		preview.Format = "rpz"
	default:
		preview.Format = "plain"
	}

	return preview, nil
}
