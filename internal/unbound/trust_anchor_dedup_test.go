package unbound

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const stockAnchorFragment = `# Written by package unbound
server:
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
`

func applyDefault(t *testing.T, confDir string) string {
	t.Helper()
	confPath := filepath.Join(confDir, "deka-dns.conf")
	mgr := NewManager(confPath, "127.0.0.1@8953", "127.0.0.1:5353", openTestStore(t), &mockRunner{},
		func(ctx context.Context, addr string) error { return nil })
	if _, err := mgr.Apply(context.Background(), AutoTuneConfig(4, 4096), "operator", "test"); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	b, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// On Debian and Ubuntu the unbound package already ships a drop-in with the same
// auto-trust-anchor-file. Both loaded together make Unbound report "trust anchor presented twice"
// once it has rewritten root.key, so it cannot be restarted. unbound-checkconf on the staged file
// alone never sees the other drop-in, so the duplicate has to be avoided when rendering.
func TestApplyDoesNotDeclareTheTrustAnchorAnotherDropInAlreadyDeclares(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "root-auto-trust-anchor-file.conf"), []byte(stockAnchorFragment), 0o644); err != nil {
		t.Fatal(err)
	}

	got := applyDefault(t, dir)
	if strings.Contains(got, "auto-trust-anchor-file") {
		t.Fatalf("the drop-in must leave the anchor to the existing declaration:\n%s", got)
	}
	if !strings.Contains(got, "interface: 127.0.0.1@5353") && !strings.Contains(got, "5353") {
		t.Fatalf("the rest of the config must be intact:\n%s", got)
	}
}

// Without another declaration (other distributions, minimal installs) DNSSEC validation still
// needs the anchor, so it must be written.
func TestApplyStillDeclaresTheTrustAnchorWhenNobodyElseDoes(t *testing.T) {
	dir := t.TempDir()
	other := "server:\n    auto-trust-anchor-file: \"/some/other/root.key\"\n"
	if err := os.WriteFile(filepath.Join(dir, "other-anchor.conf"), []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	// A commented-out line and a non-conf file must not count as a declaration either.
	if err := os.WriteFile(filepath.Join(dir, "commented.conf"), []byte("# auto-trust-anchor-file: \"/var/lib/unbound/root.key\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte(stockAnchorFragment), 0o644); err != nil {
		t.Fatal(err)
	}

	got := applyDefault(t, dir)
	if !strings.Contains(got, `auto-trust-anchor-file: "/var/lib/unbound/root.key"`) {
		t.Fatalf("the anchor must be declared when no other drop-in declares it:\n%s", got)
	}
}

// Re-applying over its own previous file must keep the declaration: our own file is not "another".
func TestApplyKeepsItsOwnTrustAnchorOnReapply(t *testing.T) {
	dir := t.TempDir()
	first := applyDefault(t, dir)
	second := applyDefault(t, dir)
	for i, got := range []string{first, second} {
		if !strings.Contains(got, `auto-trust-anchor-file: "/var/lib/unbound/root.key"`) {
			t.Fatalf("apply #%d lost the anchor:\n%s", i+1, got)
		}
	}
}
