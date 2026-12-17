//go:build !linux

package terminal

import (
	"context"
	"errors"
)

// LocalSpawner is unsupported on non-Linux hosts.
type LocalSpawner struct {
	ShellPath string
}

// NewLocalSpawner returns a stub Spawner on non-Linux platforms.
func NewLocalSpawner() *LocalSpawner {
	return &LocalSpawner{}
}

// Spawn returns an unsupported-OS error on non-Linux hosts.
func (s *LocalSpawner) Spawn(_ context.Context, _, _ uint16) (Session, error) {
	return nil, errors.New("interactive PTY terminal is only supported on Linux")
}
