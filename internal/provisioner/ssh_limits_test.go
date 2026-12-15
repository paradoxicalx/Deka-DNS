package provisioner

import (
	"context"
	"strings"
	"testing"
)

func TestSyncBufferCapsRemoteOutput(t *testing.T) {
	b := &syncBuffer{limit: 16}
	n, err := b.Write([]byte(strings.Repeat("a", 10)))
	if n != 10 || err != nil {
		t.Fatalf("write within the cap: n=%d err=%v", n, err)
	}
	// Writes past the cap are accepted (so the remote command is not broken) but not stored.
	n, err = b.Write([]byte(strings.Repeat("b", 100)))
	if n != 100 || err != nil {
		t.Fatalf("an over-cap write must still report success: n=%d err=%v", n, err)
	}
	got := b.String()
	if !strings.HasPrefix(got, strings.Repeat("a", 10)+strings.Repeat("b", 6)) {
		t.Fatalf("output must keep exactly the first 16 bytes, got %q", got)
	}
	if !strings.Contains(got, "truncated") || len(got) > 16+64 {
		t.Fatalf("a truncated output must say so and stay small, got %d bytes: %q", len(got), got)
	}
}

func TestSyncBufferDefaultCapIsBounded(t *testing.T) {
	var b syncBuffer
	chunk := []byte(strings.Repeat("x", 64*1024))
	for i := 0; i < 200; i++ { // 12.5 MiB offered
		if _, err := b.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(b.String()); got > maxRemoteOutputBytes+64 {
		t.Fatalf("a zero-value buffer must default to the cap, kept %d bytes", got)
	}
}

func TestDownloadFileRequiresAPositiveLimit(t *testing.T) {
	var s *SSHSession
	for _, limit := range []int64{0, -1} {
		_, err := s.DownloadFile(context.Background(), "/etc/x", limit)
		if err == nil || !strings.Contains(err.Error(), "maxBytes") {
			t.Fatalf("limit %d must be rejected up front, got %v", limit, err)
		}
	}
}
