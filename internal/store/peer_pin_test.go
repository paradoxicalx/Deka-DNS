package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestPinPeerCertKeepsTheFirstFingerprint(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "pins.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	got, err := st.PinPeerCert(ctx, "n2", "aa11")
	if err != nil || got != "aa11" {
		t.Fatalf("first sighting must be pinned: got %q err=%v", got, err)
	}
	// A later, different certificate for the same node ID never replaces the pin.
	got, err = st.PinPeerCert(ctx, "n2", "bb22")
	if err != nil || got != "aa11" {
		t.Fatalf("pin must stay on the first fingerprint, got %q err=%v", got, err)
	}
	// Pins are per node.
	if got, _ := st.PinPeerCert(ctx, "n3", "bb22"); got != "bb22" {
		t.Fatalf("other node pins independently, got %q", got)
	}
	if err := st.DeletePeerCertPin(ctx, "n2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.PinPeerCert(ctx, "n2", "cc33"); got != "cc33" {
		t.Fatalf("after clearing, the next sighting is pinned, got %q", got)
	}
}
