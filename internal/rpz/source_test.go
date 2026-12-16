package rpz

import (
	"strings"
	"testing"
)

func validSource(id string) Source {
	return Source{
		ID:                  id,
		Name:                "Example list",
		Zone:                "block.example",
		Servers:             []string{"192.0.2.10:53"},
		PollIntervalSeconds: 300,
		Mode:                ModeDirectPull,
		Enabled:             true,
	}
}

func TestValidateSourceAcceptsAWellFormedSource(t *testing.T) {
	if err := ValidateSource(validSource("example")); err != nil {
		t.Fatalf("expected a valid source, got %v", err)
	}
}

func TestValidateSourceRejectsBadFields(t *testing.T) {
	cases := map[string]func(*Source){
		"empty id":             func(s *Source) { s.ID = "" },
		"id with slash":        func(s *Source) { s.ID = "a/b" },
		"id with upper case":   func(s *Source) { s.ID = "Example" },
		"id starting with dot": func(s *Source) { s.ID = ".hidden" },
		"id too long":          func(s *Source) { s.ID = strings.Repeat("a", maxSourceIDLen+1) },
		"empty zone":           func(s *Source) { s.Zone = "" },
		"zone with traversal":  func(s *Source) { s.Zone = "../etc" },
		"no servers on pull":   func(s *Source) { s.Servers = nil },
		"blank server":         func(s *Source) { s.Servers = []string{"  "} },
		"too many servers":     func(s *Source) { s.Servers = make([]string, maxSourceServers+1) },
		"interval too small":   func(s *Source) { s.PollIntervalSeconds = 5 },
		"interval too large":   func(s *Source) { s.PollIntervalSeconds = maxPollIntervalSeconds + 1 },
		"unknown mode":         func(s *Source) { s.Mode = "carrier_pigeon" },
		"name too long":        func(s *Source) { s.Name = strings.Repeat("n", maxSourceNameLen+1) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := validSource("example")
			mutate(&s)
			if s.Servers != nil && len(s.Servers) > maxSourceServers {
				for i := range s.Servers {
					s.Servers[i] = "192.0.2.1:53"
				}
			}
			if err := ValidateSource(s); err == nil {
				t.Fatalf("expected %q to be rejected", name)
			}
		})
	}
}

func TestValidateSourceAllowsMirrorWithoutServers(t *testing.T) {
	s := validSource("mirrored")
	s.Mode = ModeClusterMirror
	s.Servers = nil
	if err := ValidateSource(s); err != nil {
		t.Fatalf("a cluster mirror source pulls from a peer, so it needs no servers: %v", err)
	}
}

func TestValidateSourcesRejectsDuplicateIDsAndTooMany(t *testing.T) {
	if err := ValidateSources([]Source{validSource("a"), validSource("a")}); err == nil {
		t.Fatal("expected duplicate ids to be rejected")
	}
	many := make([]Source, 0, MaxSources+1)
	for i := 0; i <= MaxSources; i++ {
		many = append(many, validSource("s"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26))))
	}
	if err := ValidateSources(many); err == nil {
		t.Fatalf("expected more than %d sources to be rejected", MaxSources)
	}
	if err := ValidateSources(nil); err != nil {
		t.Fatalf("an empty list is valid (nothing is configured): %v", err)
	}
}

func TestSourcesFromLegacyKeepsTheZoneAsTheID(t *testing.T) {
	legacy := KomdigiConfig{
		Enabled:             true,
		Zone:                "trustpositifkominfo",
		PrimaryServers:      []string{"192.0.2.1:53", "192.0.2.2:53"},
		PollIntervalSeconds: 600,
		Mode:                ModeDirectPull,
		AllowLargeShrink:    true,
	}
	got := SourcesFromLegacy(legacy)
	if len(got) != 1 {
		t.Fatalf("expected exactly one migrated source, got %d", len(got))
	}
	s := got[0]
	if s.ID != "trustpositifkominfo" || s.Zone != "trustpositifkominfo" {
		t.Fatalf("id and zone must equal the old zone so the stored bundle and state are reused: %+v", s)
	}
	if !s.Enabled || s.PollIntervalSeconds != 600 || !s.AllowLargeShrink || len(s.Servers) != 2 || s.Mode != ModeDirectPull {
		t.Fatalf("legacy settings were not carried over: %+v", s)
	}
	if err := ValidateSource(s); err != nil {
		t.Fatalf("a migrated source must itself be valid: %v", err)
	}
}

func TestSourcesFromLegacyDefaultsMissingFields(t *testing.T) {
	got := SourcesFromLegacy(KomdigiConfig{Enabled: true})
	if len(got) != 1 || got[0].Zone == "" || got[0].PollIntervalSeconds <= 0 || got[0].Mode == "" {
		t.Fatalf("expected defaults to be filled in, got %+v", got)
	}
}

func TestMergeSortedDomainsDeduplicatesAndStaysSorted(t *testing.T) {
	a := []string{"a.example", "c.example", "e.example"}
	b := []string{"b.example", "c.example", "f.example"}
	c := []string{"c.example", "z.example"}
	got := MergeSortedDomains(a, b, c)
	want := []string{"a.example", "b.example", "c.example", "e.example", "f.example", "z.example"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("merge mismatch:\n got %v\nwant %v", got, want)
	}
	if one := MergeSortedDomains(a); strings.Join(one, ",") != strings.Join(a, ",") {
		t.Fatalf("a single list must come back unchanged, got %v", one)
	}
	if none := MergeSortedDomains(); len(none) != 0 {
		t.Fatalf("no lists must merge to nothing, got %v", none)
	}
}

func TestCombinedSerial(t *testing.T) {
	if got := CombinedSerial(nil); got != 0 {
		t.Fatalf("no sources must give serial 0, got %d", got)
	}
	if got := CombinedSerial([]SourceSerial{{ID: "only", Serial: 2026120599}}); got != 2026120599 {
		t.Fatalf("a single source must keep its own serial for compatibility, got %d", got)
	}
	a := SourceSerial{ID: "a", Serial: 10}
	b := SourceSerial{ID: "b", Serial: 20}
	if CombinedSerial([]SourceSerial{a, b}) != CombinedSerial([]SourceSerial{b, a}) {
		t.Fatal("the combined serial must not depend on source order")
	}
	if CombinedSerial([]SourceSerial{a, b}) == CombinedSerial([]SourceSerial{a, {ID: "b", Serial: 21}}) {
		t.Fatal("changing one source's serial must change the combined serial")
	}
	if CombinedSerial([]SourceSerial{a, b}) == CombinedSerial([]SourceSerial{a, {ID: "c", Serial: 20}}) {
		t.Fatal("replacing a source must change the combined serial even when serials match")
	}
}
