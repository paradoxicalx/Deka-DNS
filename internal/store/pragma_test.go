package store

import (
	"context"
	"database/sql/driver"
	"path/filepath"
	"testing"
)

// A recycled connection must come back with the same pragmas. Setting them once through db.Exec
// only configured whichever connection happened to serve that statement.
func TestPragmasSurviveAReplacedConnection(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "deka-dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	conn, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Returning driver.ErrBadConn from Raw makes database/sql discard this connection.
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()

	var fk, busy int
	if err := st.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatal(err)
	}
	if fk != 1 || busy != 5000 {
		t.Fatalf("a replacement connection lost its pragmas: foreign_keys=%d busy_timeout=%d", fk, busy)
	}
}
