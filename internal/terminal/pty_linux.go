//go:build linux

package terminal

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// LocalSpawner launches real interactive Linux PTY sessions using /dev/ptmx.
type LocalSpawner struct {
	ShellPath string
}

// NewLocalSpawner constructs a LocalSpawner using the system shell (/bin/bash or /bin/sh).
func NewLocalSpawner() *LocalSpawner {
	return &LocalSpawner{}
}

func (s *LocalSpawner) resolveShell() string {
	if s != nil && strings.TrimSpace(s.ShellPath) != "" {
		return strings.TrimSpace(s.ShellPath)
	}
	for _, candidate := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	return "/bin/sh"
}

// Spawn allocates a master/slave PTY pair, configures initial window size, and starts the shell process.
func (s *LocalSpawner) Spawn(ctx context.Context, cols, rows uint16) (Session, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	c, r := ClampSize(int(cols), int(rows))
	shell := s.resolveShell()

	masterFd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	masterFile := os.NewFile(uintptr(masterFd), "/dev/ptmx")
	cleanupMaster := true
	defer func() {
		if cleanupMaster && masterFile != nil {
			_ = masterFile.Close()
		}
	}()

	if err := unix.IoctlSetPointerInt(masterFd, unix.TIOCSPTLCK, 0); err != nil {
		return nil, fmt.Errorf("unlock pty: %w", err)
	}
	ptyNum, err := unix.IoctlGetInt(masterFd, unix.TIOCGPTN)
	if err != nil {
		return nil, fmt.Errorf("get pty number: %w", err)
	}

	ptsPath := "/dev/pts/" + strconv.Itoa(ptyNum)
	slaveFd, err := unix.Open(ptsPath, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", ptsPath, err)
	}
	slaveFile := os.NewFile(uintptr(slaveFd), ptsPath)
	defer slaveFile.Close()

	if err := unix.IoctlSetWinsize(masterFd, unix.TIOCSWINSZ, &unix.Winsize{
		Row: r,
		Col: c,
	}); err != nil {
		return nil, fmt.Errorf("set initial winsize: %w", err)
	}

	var args []string
	if strings.HasSuffix(shell, "/bash") {
		args = []string{"-i"}
	}
	cmd := exec.Command(shell, args...)
	homeDir := os.Getenv("HOME")
	if strings.TrimSpace(homeDir) == "" {
		homeDir = "/root"
	}
	cmd.Dir = homeDir
	if _, statErr := os.Stat(homeDir); statErr != nil {
		cmd.Dir = "/"
	}
	cmd.Env = []string{
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + homeDir,
		"LANG=C.UTF-8",
	}
	cmd.Stdin = slaveFile
	cmd.Stdout = slaveFile
	cmd.Stderr = slaveFile
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start shell %q: %w", shell, err)
	}
	// Close slave fd in parent immediately so master EOF triggers cleanly when child exits.
	_ = slaveFile.Close()
	cleanupMaster = false

	sess := &linuxSession{
		master: masterFile,
		cmd:    cmd,
		shell:  shell,
		waitCh: make(chan error, 1),
	}
	go func() {
		sess.waitCh <- cmd.Wait()
		close(sess.waitCh)
	}()
	return sess, nil
}

type linuxSession struct {
	master    *os.File
	cmd       *exec.Cmd
	shell     string
	waitCh    chan error
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
}

func (l *linuxSession) Shell() string {
	return l.shell
}

func (l *linuxSession) Read(p []byte) (int, error) {
	return l.master.Read(p)
}

func (l *linuxSession) Write(p []byte) (int, error) {
	return l.master.Write(p)
}

func (l *linuxSession) Resize(cols, rows uint16) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return os.ErrClosed
	}
	c, r := ClampSize(int(cols), int(rows))
	return unix.IoctlSetWinsize(int(l.master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Row: r,
		Col: c,
	})
}

func (l *linuxSession) Wait() error {
	err, ok := <-l.waitCh
	if !ok {
		return nil
	}
	return err
}

func (l *linuxSession) Close() error {
	var closeErr error
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		closeErr = l.master.Close()
		l.mu.Unlock()

		if l.cmd != nil && l.cmd.Process != nil {
			pid := l.cmd.Process.Pid
			_ = syscall.Kill(-pid, syscall.SIGHUP)
			select {
			case <-l.waitCh:
			case <-time.After(500 * time.Millisecond):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				select {
				case <-l.waitCh:
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
	})
	return closeErr
}
