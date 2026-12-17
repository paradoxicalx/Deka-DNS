package rpz

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseBindOverrideSnippetSafeSearchAndPassthru(t *testing.T) {
	snippet := strings.Join([]string{
		"$TTL 128",
		"; comment line",
		"$ORIGIN forcesafesearch.",
		"@ IN SOA localhost. root.localhost. (",
		"    2474766874 ; serial",
		"    1d ; refresh",
		"    2h ; retry",
		"    4w ; expire",
		"    1h ; default_ttl",
		"    )",
		"    NS localhost.",
		"*.reddit.com. CNAME rpz-passthru.",
		"google.com CNAME forcesafesearch.google.com.",
		"www.google.co.id IN CNAME forcesafesearch.google.com.",
		"google.com CNAME forcesafesearch.google.com.",
		"*.wild.test CNAME target.test.",
		"not-a-valid-line",
	}, "\n")

	prev, err := ParseBindOverrideSnippet(strings.NewReader(snippet), "", 300)
	if err != nil {
		t.Fatalf("ParseBindOverrideSnippet failed: %v", err)
	}

	wantWL := []string{"reddit.com"}
	if !reflect.DeepEqual(prev.WhitelistDomains, wantWL) {
		t.Fatalf("WhitelistDomains = %v, want %v", prev.WhitelistDomains, wantWL)
	}
	if len(prev.Overrides) != 2 {
		t.Fatalf("len(Overrides) = %d, want 2 (%+v)", len(prev.Overrides), prev.Overrides)
	}
	if prev.Overrides[0].Name != "google.com" || prev.Overrides[0].TTL != 128 || prev.Overrides[0].CNAME == nil || *prev.Overrides[0].CNAME != "forcesafesearch.google.com." {
		t.Fatalf("unexpected override[0]: %+v", prev.Overrides[0])
	}
	if prev.Overrides[1].Name != "www.google.co.id" || prev.Overrides[1].TTL != 128 || prev.Overrides[1].CNAME == nil || *prev.Overrides[1].CNAME != "forcesafesearch.google.com." {
		t.Fatalf("unexpected override[1]: %+v", prev.Overrides[1])
	}
	if prev.DuplicateCount != 1 {
		t.Fatalf("DuplicateCount = %d, want 1", prev.DuplicateCount)
	}
	if prev.SkippedMetaCount < 2 {
		t.Fatalf("SkippedMetaCount = %d, want >= 2", prev.SkippedMetaCount)
	}
	if prev.InvalidCount != 2 {
		t.Fatalf("InvalidCount = %d, want 2", prev.InvalidCount)
	}
}

func TestParseBindOverrideSnippetConcreteRecordsAndConflicts(t *testing.T) {
	snippet := strings.Join([]string{
		"portal.isp.internal. 60 IN A 10.0.0.1",
		"portal.isp.internal. 60 IN A 10.0.0.2",
		"portal.isp.internal. IN AAAA 2001:db8::1",
		`portal.isp.internal. TXT "v=spf1 ~all"`,
		"portal.isp.internal. CNAME conflicting.isp.internal.",
		"cdn.isp.internal. CNAME real.cdn.net.",
		"cdn.isp.internal. A 1.2.3.4",
	}, "\n")

	prev, err := ParseBindOverrideSnippet(strings.NewReader(snippet), "", 300)
	if err != nil {
		t.Fatalf("ParseBindOverrideSnippet failed: %v", err)
	}
	if len(prev.Overrides) != 2 {
		t.Fatalf("len(Overrides) = %d, want 2", len(prev.Overrides))
	}
	if prev.InvalidCount != 2 {
		t.Fatalf("InvalidCount = %d, want 2", prev.InvalidCount)
	}

	cdn := prev.Overrides[0]
	if cdn.Name != "cdn.isp.internal" || cdn.TTL != 300 || cdn.CNAME == nil || *cdn.CNAME != "real.cdn.net." {
		t.Fatalf("unexpected cdn override: %+v", cdn)
	}

	portal := prev.Overrides[1]
	if portal.Name != "portal.isp.internal" || portal.TTL != 60 {
		t.Fatalf("unexpected portal header: %+v", portal)
	}
	if !reflect.DeepEqual(portal.A, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Fatalf("portal.A = %v", portal.A)
	}
	if !reflect.DeepEqual(portal.AAAA, []string{"2001:db8::1"}) {
		t.Fatalf("portal.AAAA = %v", portal.AAAA)
	}
	if !reflect.DeepEqual(portal.TXT, []string{"v=spf1 ~all"}) {
		t.Fatalf("portal.TXT = %v", portal.TXT)
	}
}
