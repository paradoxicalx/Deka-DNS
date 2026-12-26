//go:build linux

package terminal

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClampSize(t *testing.T) {
	t.Parallel()

	c, r := ClampSize(0, -1)
	if c != DefaultCols || r != DefaultRows {
		t.Fatalf("expected default %dx%d, got %dx%d", DefaultCols, DefaultRows, c, r)
	}
	c, r = ClampSize(2, 2)
	if c != MinCols || r != MinRows {
		t.Fatalf("expected min %dx%d, got %dx%d", MinCols, MinRows, c, r)
	}
	c, r = ClampSize(999, 999)
	if c != MaxCols || r != MaxRows {
		t.Fatalf("expected max %dx%d, got %dx%d", MaxCols, MaxRows, c, r)
	}
}

func TestPTYSpawnResizeIOAndClose(t *testing.T) {
	t.Parallel()

	sp := &LocalSpawner{ShellPath: "/bin/sh"}
	sess, err := sp.Spawn(context.Background(), 80, 24)
	if err != nil {
		t.Fatalf("Spawn failed: %v", err)
	}
	defer sess.Close()

	if err := sess.Resize(100, 30); err != nil {
		t.Fatalf("Resize failed: %v", err)
	}

	var mu sync.Mutex
	var out strings.Builder
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, rErr := sess.Read(buf)
			if n > 0 {
				mu.Lock()
				out.Write(buf[:n])
				mu.Unlock()
			}
			if rErr != nil && rErr != io.EOF {
				return
			}
			if rErr == io.EOF {
				return
			}
		}
	}()

	if _, err := sess.Write([]byte("echo HELLO_DEKA_PTY\nexit 0\n")); err != nil {
		t.Fatalf("Write to PTY failed: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- sess.Wait()
	}()

	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("Wait returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for shell exit")
	}

	// The read side ends by itself once the shell is gone. Closing first would drop output that
	// was not read yet.
	select {
	case <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for PTY reader to drain")
	}

	_ = sess.Close()

	mu.Lock()
	got := out.String()
	mu.Unlock()
	if !strings.Contains(got, "HELLO_DEKA_PTY") {
		t.Fatalf("expected PTY output to contain HELLO_DEKA_PTY, got %q", got)
	}
}
