package terminal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcStatusCaps(t *testing.T) {
	restricted := "Name:\tdeka-dns\nUid:\t0\t0\t0\t0\nCapInh:\t0000000000000400\nCapPrm:\t0000000000000400\nCapEff:\t0000000000000400\nCapBnd:\t0000000000000400\nCapAmb:\t0000000000000400\nNoNewPrivs:\t0\n"
	bnd, eff, hasNetRaw, noNewPrivs, err := ParseProcStatusCaps(restricted)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bnd != "0000000000000400" || eff != "0000000000000400" {
		t.Fatalf("unexpected caps bnd=%q eff=%q", bnd, eff)
	}
	if hasNetRaw {
		t.Fatalf("expected hasNetRaw=false for CapBnd=0000000000000400")
	}
	if noNewPrivs {
		t.Fatalf("expected noNewPrivs=false")
	}

	unrestricted := "Name:\tdeka-dns\nCapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t1\n"
	bnd, eff, hasNetRaw, noNewPrivs, err = ParseProcStatusCaps(unrestricted)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bnd != "000001ffffffffff" || eff != "000001ffffffffff" {
		t.Fatalf("unexpected caps bnd=%q eff=%q", bnd, eff)
	}
	if !hasNetRaw {
		t.Fatalf("expected hasNetRaw=true for CapBnd=000001ffffffffff")
	}
	if !noNewPrivs {
		t.Fatalf("expected noNewPrivs=true")
	}
}

func TestUnitRestrictsCapNetRaw(t *testing.T) {
	cases := []struct {
		name string
		unit string
		want bool
	}{
		{
			name: "bind service only",
			unit: "[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
			want: true,
		},
		{
			name: "negated cap_net_raw",
			unit: "[Service]\nCapabilityBoundingSet=~CAP_NET_RAW\n",
			want: true,
		},
		{
			name: "empty capability bounding set",
			unit: "[Service]\nCapabilityBoundingSet=\n",
			want: true,
		},
		{
			name: "includes cap_net_raw",
			unit: "[Service]\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n",
			want: false,
		},
		{
			name: "no bounding set",
			unit: "[Service]\nExecStart=/usr/local/bin/deka-dns serve\nLimitNOFILE=65536\n",
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := UnitRestrictsCapNetRaw(tc.unit); got != tc.want {
				t.Fatalf("UnitRestrictsCapNetRaw() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStripServiceCapabilityRestrictions(t *testing.T) {
	orig := `[Unit]
Description=Deka-DNS Control Plane & Cluster Node (Go)

[Service]
Type=simple
StateDirectory=deka-dns
ExecStart=/usr/local/bin/deka-dns serve --config /etc/deka-dns/config.yaml
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`
	updated, changed := StripServiceCapabilityRestrictions(orig)
	if !changed {
		t.Fatalf("expected changed=true")
	}
	if strings.Contains(updated, "AmbientCapabilities=") || strings.Contains(updated, "CapabilityBoundingSet=") {
		t.Fatalf("expected capability lines removed, got:\n%s", updated)
	}
	if !strings.Contains(updated, "ExecStart=/usr/local/bin/deka-dns serve --config /etc/deka-dns/config.yaml") ||
		!strings.Contains(updated, "LimitNOFILE=65536") ||
		!strings.Contains(updated, "WantedBy=multi-user.target") {
		t.Fatalf("expected non-capability directives preserved, got:\n%s", updated)
	}

	again, changed2 := StripServiceCapabilityRestrictions(updated)
	if changed2 {
		t.Fatalf("expected second pass changed=false")
	}
	if again != updated {
		t.Fatalf("expected unchanged text on second pass")
	}
}

func TestInspectCapabilities(t *testing.T) {
	dir := t.TempDir()
	restrictedProc := filepath.Join(dir, "status_restricted")
	healthyProc := filepath.Join(dir, "status_healthy")
	restrictedUnit := filepath.Join(dir, "deka-dns-restricted.service")
	cleanUnit := filepath.Join(dir, "deka-dns-clean.service")

	if err := os.WriteFile(restrictedProc, []byte("CapEff:\t0000000000000400\nCapBnd:\t0000000000000400\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(healthyProc, []byte("CapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restrictedUnit, []byte("[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cleanUnit, []byte("[Service]\nExecStart=/usr/local/bin/deka-dns serve\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("healthy linux node", func(t *testing.T) {
		d := InspectCapabilities(InspectOptions{
			GOOS:             "linux",
			EUID:             0,
			ProcStatusPath:   healthyProc,
			UnitPath:         cleanUnit,
			SystemctlPresent: true,
		})
		if d.CapabilitiesRestricted || !d.HasCapNetRaw || d.UnitRestrictsCapNetRaw {
			t.Fatalf("expected healthy diagnostics, got %+v", d)
		}
	})

	t.Run("restricted unit and process as root", func(t *testing.T) {
		d := InspectCapabilities(InspectOptions{
			GOOS:             "linux",
			EUID:             0,
			ProcStatusPath:   restrictedProc,
			UnitPath:         restrictedUnit,
			SystemctlPresent: true,
		})
		if !d.CapabilitiesRestricted || d.HasCapNetRaw || !d.UnitRestrictsCapNetRaw || !d.CanAutoRepair || d.NeedsRestartOnly {
			t.Fatalf("unexpected diagnostics: %+v", d)
		}
	})

	t.Run("restart only when unit already clean", func(t *testing.T) {
		d := InspectCapabilities(InspectOptions{
			GOOS:             "linux",
			EUID:             0,
			ProcStatusPath:   restrictedProc,
			UnitPath:         cleanUnit,
			SystemctlPresent: true,
		})
		if !d.CapabilitiesRestricted || d.HasCapNetRaw || d.UnitRestrictsCapNetRaw || !d.NeedsRestartOnly || !d.CanAutoRepair {
			t.Fatalf("expected needs_restart_only=true and can_auto_repair=true, got %+v", d)
		}
	})

	t.Run("non-root falls back to manual command", func(t *testing.T) {
		d := InspectCapabilities(InspectOptions{
			GOOS:             "linux",
			EUID:             1000,
			ProcStatusPath:   restrictedProc,
			UnitPath:         restrictedUnit,
			SystemctlPresent: true,
		})
		if !d.CapabilitiesRestricted || d.CanAutoRepair || d.ManualCommand == "" {
			t.Fatalf("expected can_auto_repair=false with manual_command, got %+v", d)
		}
	})

	t.Run("non-linux os", func(t *testing.T) {
		d := InspectCapabilities(InspectOptions{
			GOOS:           "darwin",
			EUID:           0,
			ProcStatusPath: restrictedProc,
			UnitPath:       restrictedUnit,
		})
		if d.CapabilitiesRestricted {
			t.Fatalf("expected capabilities_restricted=false on non-linux, got %+v", d)
		}
	})
}

func TestRepairSystemdUnitCapabilities(t *testing.T) {
	dir := t.TempDir()
	unitPath := filepath.Join(dir, "deka-dns.service")
	orig := "[Unit]\nDescription=Test\n[Service]\nExecStart=/usr/local/bin/deka-dns serve\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
	if err := os.WriteFile(unitPath, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	reloadCalls := 0
	res, err := RepairSystemdUnitCapabilities(unitPath, func() error {
		reloadCalls++
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Changed || reloadCalls != 1 {
		t.Fatalf("expected Changed=true and reloadCalls=1, got res=%+v reloadCalls=%d", res, reloadCalls)
	}

	gotBytes, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if UnitRestrictsCapNetRaw(string(gotBytes)) {
		t.Fatalf("unit still restricts cap_net_raw:\n%s", string(gotBytes))
	}

	res2, err := RepairSystemdUnitCapabilities(unitPath, func() error {
		reloadCalls++
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected second run error: %v", err)
	}
	if res2.Changed || reloadCalls != 1 {
		t.Fatalf("expected idempotent second run (Changed=false, reloadCalls=1), got res=%+v reloadCalls=%d", res2, reloadCalls)
	}
}
