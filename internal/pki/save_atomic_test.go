package pki

import (
	"os"
	"path/filepath"
	"testing"
)

func testBundle() *Bundle {
	return &Bundle{
		CACertPEM:   []byte("ca-cert"),
		NodeCertPEM: []byte("node-cert"),
		NodeKeyPEM:  []byte("node-key"),
		CAKeyPEM:    []byte("ca-key"),
	}
}

// ca.crt is the "this node is initialized" marker. If a later file fails to write, the marker must
// not exist, otherwise the node is stuck half-initialized: it looks joined but has no key.
func TestSaveBundleWritesTheMarkerLastSoAFailureLeavesNoMarker(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	if err := os.MkdirAll(filepath.Join(dir, "ca.key"), 0o700); err != nil { // a directory in the way
		t.Fatal(err)
	}
	if err := SaveBundle(dir, testBundle()); err == nil {
		t.Fatal("SaveBundle must fail when ca.key cannot be written")
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.crt")); err == nil {
		t.Fatal("ca.crt (the initialization marker) exists after a failed save")
	}
}

func TestSaveBundleReplacesFilesAtomicallyWithStrictModesAndNoLeftovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A key left world-readable by an older version or a manual copy.
	keyPath := filepath.Join(dir, "node.key")
	if err := os.WriteFile(keyPath, []byte("old-key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SaveBundle(dir, testBundle()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("node.key must end up 0600, got %o", info.Mode().Perm())
	}
	if got, _ := os.ReadFile(keyPath); string(got) != "node-key" {
		t.Fatalf("node.key content not replaced: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch e.Name() {
		case "ca.crt", "node.crt", "node.key", "ca.key":
		default:
			t.Fatalf("unexpected leftover file %q in the pki dir", e.Name())
		}
	}
}

// The replacement file must never exist with the old, looser mode while it holds the new key.
func TestWriteFileWithPermNeverExposesNewContentUnderAnOldMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldInfo, _ := os.Stat(path)
	if err := writeFileWithPerm(path, []byte("new-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	newInfo, _ := os.Stat(path)
	if os.SameFile(oldInfo, newInfo) {
		t.Fatal("the file was rewritten in place: the new secret briefly lived under the old 0644 inode")
	}
}
