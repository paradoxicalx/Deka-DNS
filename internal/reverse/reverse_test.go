package reverse

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/deka-dns/deka-dns/internal/edge"
)

func sampleSOA() edge.SoaSpec {
	return edge.SoaSpec{
		MName:   "ns.deka.net.id",
		RName:   "root.ns.deka.net.id",
		Serial:  2026120501,
		Refresh: 3600,
		Retry:   900,
		Expire:  604800,
		Minimum: 300,
	}
}

func TestBuildReverseZonesFromCIDR_IPv4SplitAndOverrides(t *testing.T) {
	zones, err := BuildReverseZonesFromCIDR(ReverseBlockInput{
		CIDR:      "103.180.196.0/23",
		TTL:       3600,
		SOA:       sampleSOA(),
		NSRecords: []string{"ns.deka.net.id", "ns2.deka.net.id."},
		Glue: []edge.GlueSpec{
			{
				Name: "ns.deka.net.id",
				IPv4: []string{"103.180.196.169"},
			},
		},
		AutoPTRTemplate: "{a}-{b}-{c}-{d}.as149369.deka.net.id",
		Overrides: map[string]string{
			"103.180.196.10": "mail.klien.co.id",
			"103.180.197.25": "mx.other.co.id.",
		},
	})
	if err != nil {
		t.Fatalf("BuildReverseZonesFromCIDR returned error: %v", err)
	}
	if len(zones) != 2 {
		t.Fatalf("expected 2 /24 zones for /23, got %d", len(zones))
	}

	z0, z1 := zones[0], zones[1]
	if z0.Zone != "196.180.103.in-addr.arpa." {
		t.Fatalf("unexpected zone[0]: %q", z0.Zone)
	}
	if z1.Zone != "197.180.103.in-addr.arpa." {
		t.Fatalf("unexpected zone[1]: %q", z1.Zone)
	}

	if z0.SOA.MName != "ns.deka.net.id." || z0.SOA.RName != "root.ns.deka.net.id." {
		t.Fatalf("unexpected normalized SOA: %+v", z0.SOA)
	}
	if len(z0.NSRecords) != 2 || z0.NSRecords[0] != "ns.deka.net.id." || z0.NSRecords[1] != "ns2.deka.net.id." {
		t.Fatalf("unexpected NSRecords: %v", z0.NSRecords)
	}
	if len(z0.Glue) != 1 || z0.Glue[0].Name != "ns.deka.net.id." {
		t.Fatalf("unexpected Glue: %+v", z0.Glue)
	}
	if z0.AutoPTRTemplate == nil || *z0.AutoPTRTemplate != "{a}-{b}-{c}-{d}.as149369.deka.net.id." {
		t.Fatalf("unexpected AutoPTRTemplate: %v", z0.AutoPTRTemplate)
	}

	if len(z0.Overrides) != 1 || z0.Overrides["103.180.196.10"] != "mail.klien.co.id." {
		t.Fatalf("unexpected zone[0] overrides: %v", z0.Overrides)
	}
	if len(z1.Overrides) != 1 || z1.Overrides["103.180.197.25"] != "mx.other.co.id." {
		t.Fatalf("unexpected zone[1] overrides: %v", z1.Overrides)
	}
}

func TestBuildReverseZonesFromCIDR_IPv6(t *testing.T) {
	zones, err := BuildReverseZonesFromCIDR(ReverseBlockInput{
		CIDR:            "2400:1234:ab00::/48",
		TTL:             3600,
		SOA:             sampleSOA(),
		NSRecords:       []string{"ns.deka.net.id."},
		AutoPTRTemplate: "{nibble}.v6.deka.net.id.",
		Overrides: map[string]string{
			"2400:1234:ab00:0:0:0:0:1": "gw.deka.net.id",
		},
	})
	if err != nil {
		t.Fatalf("BuildReverseZonesFromCIDR IPv6 returned error: %v", err)
	}
	if len(zones) != 1 {
		t.Fatalf("expected 1 IPv6 zone, got %d", len(zones))
	}
	z := zones[0]
	wantZone := "0.0.b.a.4.3.2.1.0.0.4.2.ip6.arpa."
	if z.Zone != wantZone {
		t.Fatalf("expected zone %q, got %q", wantZone, z.Zone)
	}
	if z.Overrides["2400:1234:ab00::1"] != "gw.deka.net.id." {
		t.Fatalf("expected canonical IPv6 override, got %v", z.Overrides)
	}
}

func TestParseBindReverseZone_DekaISPZone(t *testing.T) {
	bindZone := `
$TTL 3600
$ORIGIN 196.180.103.in-addr.arpa.
@   IN SOA ns.deka.net.id. root.ns.deka.net.id. (
        2026120501 ; serial
        3600       ; refresh
        900        ; retry
        604800     ; expire
        300        ; minimum
    )
@   IN NS  ns.deka.net.id.
ns.deka.net.id. IN A 103.180.196.169

1   IN PTR 103-180-196-1.as149369.deka.net.id.
2   IN PTR 103-180-196-2.as149369.deka.net.id.
3   IN PTR 103-180-196-3.as149369.deka.net.id.
4   IN PTR 103-180-196-4.as149369.deka.net.id.
5   IN PTR 103-180-196-5.as149369.deka.net.id.
6   IN PTR 103-180-196-6.as149369.deka.net.id.
7   IN PTR 103-180-196-7.as149369.deka.net.id.
8   IN PTR 103-180-196-8.as149369.deka.net.id.
9   IN PTR 103-180-196-9.as149369.deka.net.id.
10  IN PTR mail.klien.co.id.
11  IN PTR 103-180-196-11.as149369.deka.net.id.
`
	res, err := ParseBindReverseZone(strings.NewReader(bindZone), "")
	if err != nil {
		t.Fatalf("ParseBindReverseZone returned error: %v", err)
	}
	if res.Zone.Zone != "196.180.103.in-addr.arpa." {
		t.Fatalf("unexpected zone: %q", res.Zone.Zone)
	}
	if res.Zone.TTL != 3600 {
		t.Fatalf("expected TTL 3600, got %d", res.Zone.TTL)
	}
	if res.Zone.SOA.MName != "ns.deka.net.id." || res.Zone.SOA.Serial != 2026120501 {
		t.Fatalf("unexpected SOA: %+v", res.Zone.SOA)
	}
	if len(res.Zone.NSRecords) != 1 || res.Zone.NSRecords[0] != "ns.deka.net.id." {
		t.Fatalf("unexpected NSRecords: %v", res.Zone.NSRecords)
	}
	if len(res.Zone.Glue) != 1 || res.Zone.Glue[0].Name != "ns.deka.net.id." || len(res.Zone.Glue[0].IPv4) != 1 || res.Zone.Glue[0].IPv4[0] != "103.180.196.169" {
		t.Fatalf("unexpected Glue: %+v", res.Zone.Glue)
	}
	if res.ImportedPTRCount != 11 {
		t.Fatalf("expected ImportedPTRCount 11, got %d", res.ImportedPTRCount)
	}
	wantTmpl := "{a}-{b}-{c}-{d}.as149369.deka.net.id."
	if res.DetectedTemplate != wantTmpl {
		t.Fatalf("expected DetectedTemplate %q, got %q", wantTmpl, res.DetectedTemplate)
	}
	if res.Zone.AutoPTRTemplate == nil || *res.Zone.AutoPTRTemplate != wantTmpl {
		t.Fatalf("expected Zone.AutoPTRTemplate %q, got %v", wantTmpl, res.Zone.AutoPTRTemplate)
	}
	if res.OverrideCount != 1 {
		t.Fatalf("expected OverrideCount 1, got %d", res.OverrideCount)
	}
	if res.Zone.Overrides["103.180.196.10"] != "mail.klien.co.id." {
		t.Fatalf("expected override 103.180.196.10 -> mail.klien.co.id., got %v", res.Zone.Overrides)
	}
}

func TestParseBindReverseZone_BelowMajorityKeepsAllOverrides(t *testing.T) {
	bindZone := `
$TTL 3600
@ IN SOA ns.deka.net.id. root.ns.deka.net.id. 2026120501 3600 900 604800 300
@ IN NS  ns.deka.net.id.
1 IN PTR 103-180-196-1.as149369.deka.net.id.
2 IN PTR 103-180-196-2.as149369.deka.net.id.
3 IN PTR mail1.klien.co.id.
4 IN PTR mail2.klien.co.id.
5 IN PTR web.klien.co.id.
`
	res, err := ParseBindReverseZone(strings.NewReader(bindZone), "196.180.103.in-addr.arpa")
	if err != nil {
		t.Fatalf("ParseBindReverseZone returned error: %v", err)
	}
	if res.DetectedTemplate != "" || res.Zone.AutoPTRTemplate != nil {
		t.Fatalf("expected no detected template when <50%% match, got %q", res.DetectedTemplate)
	}
	if res.ImportedPTRCount != 5 || res.OverrideCount != 5 || len(res.Zone.Overrides) != 5 {
		t.Fatalf("expected 5 overrides, got count=%d len=%d", res.OverrideCount, len(res.Zone.Overrides))
	}
}

func TestParseBindReverseZone_IPv6(t *testing.T) {
	bindZone := `
$TTL 3600
$ORIGIN 0.0.b.a.4.3.2.1.0.0.4.2.ip6.arpa.
@ IN SOA ns.deka.net.id. root.ns.deka.net.id. 2026120501 3600 900 604800 300
@ IN NS  ns.deka.net.id.
1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 IN PTR gw.deka.net.id.
`
	res, err := ParseBindReverseZone(strings.NewReader(bindZone), "")
	if err != nil {
		t.Fatalf("ParseBindReverseZone IPv6 returned error: %v", err)
	}
	if res.Zone.Zone != "0.0.b.a.4.3.2.1.0.0.4.2.ip6.arpa." {
		t.Fatalf("unexpected zone: %q", res.Zone.Zone)
	}
	if res.Zone.Overrides["2400:1234:ab00::1"] != "gw.deka.net.id." {
		t.Fatalf("unexpected IPv6 overrides: %v", res.Zone.Overrides)
	}
}

func TestValidationErrors(t *testing.T) {
	t.Run("invalid CIDRs", func(t *testing.T) {
		badCIDRs := []string{
			"",
			"not-a-cidr",
			"10.0.0.0/8",
			"103.180.196.0/25",
			"2400:1234::/49",
			"2400:1234::/24",
			"2400:1234::/80",
		}
		for _, cidr := range badCIDRs {
			_, err := BuildReverseZonesFromCIDR(ReverseBlockInput{
				CIDR: cidr,
				SOA:  sampleSOA(),
			})
			if err == nil {
				t.Errorf("expected error for CIDR %q, got nil", cidr)
			}
		}
	})

	t.Run("bad AutoPTRTemplate", func(t *testing.T) {
		cases := []struct {
			tmpl string
			ipv6 bool
		}{
			{"   ", false},
			{"{unknown}.deka.net.id.", false},
			{"{a}-{b}-{c}-{d}.v6.deka.net.id.", true},
			{"bad label.deka.net.id.", false},
			{"invalid..deka.net.id.", false},
			{"{unclosed.deka.net.id.", false},
		}
		for _, tc := range cases {
			if err := ValidateAutoPTRTemplate(tc.tmpl, tc.ipv6); err == nil {
				t.Errorf("expected ValidateAutoPTRTemplate(%q, %v) error, got nil", tc.tmpl, tc.ipv6)
			}
		}
		if err := ValidateAutoPTRTemplate("", false); err != nil {
			t.Errorf("empty template should be allowed, got %v", err)
		}
	})

	t.Run("out of block override IP", func(t *testing.T) {
		_, err := BuildReverseZonesFromCIDR(ReverseBlockInput{
			CIDR: "103.180.196.0/23",
			SOA:  sampleSOA(),
			Overrides: map[string]string{
				"103.180.198.1": "outside.deka.net.id.",
			},
		})
		if err == nil {
			t.Fatal("expected error for out-of-block override IP")
		}
	})

	t.Run("non-reverse BIND9 forward zone rejected", func(t *testing.T) {
		forwardZone := `
$TTL 3600
$ORIGIN example.com.
@   IN SOA ns1.example.com. hostmaster.example.com. 2026120501 3600 900 604800 300
@   IN NS  ns1.example.com.
www IN A   103.180.196.10
`
		if _, err := ParseBindReverseZone(strings.NewReader(forwardZone), ""); err == nil {
			t.Fatal("expected forward zone to be rejected")
		}
		if _, err := ParseBindReverseZone(strings.NewReader(forwardZone), "example.com."); err == nil {
			t.Fatal("expected forward zone with forward originHint to be rejected")
		}
	})

	t.Run("out-of-zone PTR in BIND9 zone rejected", func(t *testing.T) {
		badPtrZone := `
$TTL 3600
$ORIGIN 196.180.103.in-addr.arpa.
@ IN SOA ns.deka.net.id. root.ns.deka.net.id. 2026120501 3600 900 604800 300
@ IN NS  ns.deka.net.id.
1.197.180.103.in-addr.arpa. IN PTR rogue.deka.net.id.
`
		if _, err := ParseBindReverseZone(strings.NewReader(badPtrZone), ""); err == nil {
			t.Fatal("expected out-of-zone PTR to be rejected")
		}
	})

	t.Run("missing SOA rejected", func(t *testing.T) {
		noSOAZone := `
$TTL 3600
$ORIGIN 196.180.103.in-addr.arpa.
@ IN NS ns.deka.net.id.
1 IN PTR host.deka.net.id.
`
		if _, err := ParseBindReverseZone(strings.NewReader(noSOAZone), ""); err == nil {
			t.Fatal("expected zone without SOA to be rejected")
		}
	})
}

func TestBuildReverseZonesFromCIDR_EmptyTemplateAndSlash22(t *testing.T) {
	zones, err := BuildReverseZonesFromCIDR(ReverseBlockInput{
		CIDR:      "103.180.196.0/22",
		TTL:       300,
		SOA:       sampleSOA(),
		NSRecords: []string{"ns.deka.net.id."},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(zones) != 4 {
		t.Fatalf("expected 4 zones for /22, got %d", len(zones))
	}
	wantZones := []string{
		"196.180.103.in-addr.arpa.",
		"197.180.103.in-addr.arpa.",
		"198.180.103.in-addr.arpa.",
		"199.180.103.in-addr.arpa.",
	}
	for i, want := range wantZones {
		if zones[i].Zone != want {
			t.Errorf("zone[%d] = %q, want %q", i, zones[i].Zone, want)
		}
		if zones[i].AutoPTRTemplate != nil {
			t.Errorf("zone[%d].AutoPTRTemplate should be nil when empty", i)
		}
		if zones[i].Overrides == nil || zones[i].Glue == nil {
			t.Errorf("zone[%d] slices/maps must be non-nil", i)
		}
	}
}

func TestBuildReverseZonesFromCIDR_DeduplicatesNSRecords(t *testing.T) {
	zones, err := BuildReverseZonesFromCIDR(ReverseBlockInput{
		CIDR:      "103.180.196.0/24",
		TTL:       3600,
		SOA:       sampleSOA(),
		NSRecords: []string{"ns1.deka.net.id", "NS1.DEKA.NET.ID.", "ns2.deka.net.id."},
	})
	if err != nil {
		t.Fatalf("BuildReverseZonesFromCIDR failed: %v", err)
	}
	if len(zones) != 1 || len(zones[0].NSRecords) != 2 ||
		zones[0].NSRecords[0] != "ns1.deka.net.id." || zones[0].NSRecords[1] != "ns2.deka.net.id." {
		t.Fatalf("expected deduplicated NSRecords [ns1.deka.net.id. ns2.deka.net.id.], got %v", zones[0].NSRecords)
	}
}

func TestBindImportResultJSONSnakeCase(t *testing.T) {
	res := BindImportResult{
		Zone: edge.ReverseZoneSpec{
			Zone:      "196.180.103.in-addr.arpa.",
			TTL:       3600,
			SOA:       sampleSOA(),
			NSRecords: []string{"ns1.deka.net.id."},
			Glue:      []edge.GlueSpec{},
			Overrides: map[string]string{},
		},
		ImportedPTRCount: 10,
		DetectedTemplate: "{a}-{b}-{c}-{d}.deka.net.id.",
		OverrideCount:    2,
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("Marshal BindImportResult failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("Unmarshal BindImportResult map failed: %v", err)
	}
	for _, key := range []string{"zone", "imported_ptr_count", "detected_template", "override_count"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("expected snake_case JSON key %q in BindImportResult, got %s", key, string(raw))
		}
	}
	for _, badKey := range []string{"Zone", "ImportedPTRCount", "DetectedTemplate", "OverrideCount"} {
		if _, ok := m[badKey]; ok {
			t.Fatalf("unexpected PascalCase JSON key %q in BindImportResult: %s", badKey, string(raw))
		}
	}
}
