package terminal

import (
	"context"
	"io"
)

const (
	DefaultCols = 120
	DefaultRows = 36
	MinCols     = 10
	MaxCols     = 500
	MinRows     = 5
	MaxRows     = 200
)

// Session represents a live interactive PTY shell session.
type Session interface {
	io.ReadWriteCloser
	Resize(cols, rows uint16) error
	Wait() error
	Shell() string
}

// Spawner creates new interactive PTY shell sessions.
type Spawner interface {
	Spawn(ctx context.Context, cols, rows uint16) (Session, error)
}

// ClampSize normalizes and clamps requested terminal dimensions into safe bounds.
func ClampSize(cols, rows int) (uint16, uint16) {
	if cols <= 0 {
		cols = DefaultCols
	} else if cols < MinCols {
		cols = MinCols
	} else if cols > MaxCols {
		cols = MaxCols
	}

	if rows <= 0 {
		rows = DefaultRows
	} else if rows < MinRows {
		rows = MinRows
	} else if rows > MaxRows {
		rows = MaxRows
	}

	return uint16(cols), uint16(rows)
}
