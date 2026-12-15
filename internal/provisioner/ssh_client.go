package provisioner

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	defaultSSHDialTimeout = 15 * time.Second
	cancelWaitGrace       = 2 * time.Second
)

// maxRemoteOutputBytes caps how much stdout or stderr of a remote command is kept in memory.
// The remote host is not trusted to stay quiet: a runaway or hostile command must not be able to
// grow the control plane's memory without bound.
const maxRemoteOutputBytes = 1 << 20

type syncBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int // 0 means maxRemoteOutputBytes
	truncated bool
}

// Write stores up to the cap and silently drops the rest. It always reports the full length as
// written so the remote command is never blocked or failed by the cap.
func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.limit
	if limit <= 0 {
		limit = maxRemoteOutputBytes
	}
	if room := limit - b.buf.Len(); room > 0 {
		keep := p
		if len(keep) > room {
			keep = keep[:room]
		}
		b.buf.Write(keep)
		if len(keep) < len(p) {
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return b.buf.String() + "\n[output truncated]"
	}
	return b.buf.String()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr contextReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

// ShellQuote escapes s for safe interpolation as a single POSIX shell argument.
// NUL bytes are stripped before single-quote escaping.
func ShellQuote(s string) string {
	clean := strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

func validateNoNul(s, field string) error {
	if strings.ContainsRune(s, '\x00') {
		return fmt.Errorf("provisioner: %s contains NUL byte", field)
	}
	return nil
}

func normalizeSHA256Fingerprint(fp string) string {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "SHA256:") {
		return "SHA256:" + trimmed[7:]
	}
	return "SHA256:" + trimmed
}

// buildHostKeyCallback constructs an SSH host-key verification callback.
// When HostKeyFingerprint is set, it is enforced with constant-time comparison even if
// TrustHostKey is true. When HostKeyFingerprint is empty, TrustHostKey must be true (TOFU).
func buildHostKeyCallback(spec TargetSpec) (ssh.HostKeyCallback, *string) {
	observed := new(string)
	expected := normalizeSHA256Fingerprint(spec.HostKeyFingerprint)

	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		actual := ssh.FingerprintSHA256(key)
		*observed = actual

		if expected != "" {
			if len(actual) != len(expected) || subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
				return fmt.Errorf("ssh host key mismatch: got %s, expected %s", actual, expected)
			}
			return nil
		}
		if spec.TrustHostKey {
			return nil
		}
		return fmt.Errorf("ssh host key verification failed for %s: host_key_fingerprint is required when trust_host_key is false (observed %s)", spec.Host, actual)
	}
	return cb, observed
}

// SSHDialer dials target VPS hosts over SSH and opens an SFTP subsystem.
type SSHDialer struct {
	DialTimeout time.Duration
}

// Dial connects to spec.Host:spec.Port over SSH, authenticates with private key and/or
// password, verifies the host key, and returns an SFTP-backed RemoteSession.
func (d SSHDialer) Dial(ctx context.Context, spec TargetSpec) (RemoteSession, error) {
	host := strings.TrimSpace(spec.Host)
	if host == "" {
		return nil, errors.New("provisioner: target host is required")
	}
	if err := validateNoNul(host, "host"); err != nil {
		return nil, err
	}
	port := spec.Port
	if port <= 0 {
		port = 22
	}
	username := strings.TrimSpace(spec.Username)
	if username == "" {
		username = "root"
	}

	authMethods, err := buildAuthMethods(spec)
	if err != nil {
		return nil, err
	}
	if len(authMethods) == 0 {
		return nil, errors.New("provisioner: either password or private_key_pem is required")
	}

	hostKeyCB, observedFP := buildHostKeyCallback(spec)
	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = defaultSSHDialTimeout
	}

	sshCfg := &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	netDialer := net.Dialer{Timeout: timeout}
	rawConn, err := netDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	_ = rawConn.SetDeadline(deadline)

	clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	client := ssh.NewClient(clientConn, chans, reqs)
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("open sftp subsystem %s: %w", addr, err)
	}

	return &SSHSession{
		client:              client,
		sftp:                sftpClient,
		ObservedFingerprint: *observedFP,
	}, nil
}

func buildAuthMethods(spec TargetSpec) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod

	if strings.TrimSpace(spec.PrivateKeyPEM) != "" {
		keyBytes := []byte(spec.PrivateKeyPEM)
		defer clear(keyBytes)

		var signer ssh.Signer
		var err error
		if spec.Passphrase != "" {
			passBytes := []byte(spec.Passphrase)
			defer clear(passBytes)
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, passBytes)
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("parse ssh private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if spec.Password != "" {
		methods = append(methods, ssh.Password(spec.Password))
	}

	return methods, nil
}

// SSHSession wraps an active SSH client and SFTP subsystem.
type SSHSession struct {
	client              *ssh.Client
	sftp                *sftp.Client
	ObservedFingerprint string
}

// Run executes cmd on the remote host via a fresh SSH session, honoring ctx cancellation.
func (s *SSHSession) Run(ctx context.Context, cmd string) (string, string, error) {
	if s == nil || s.client == nil {
		return "", "", errors.New("provisioner: ssh session is closed")
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}

	sess, err := s.client.NewSession()
	if err != nil {
		return "", "", fmt.Errorf("new ssh session: %w", err)
	}
	defer sess.Close()

	var stdout, stderr syncBuffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	if err := sess.Start(cmd); err != nil {
		return stdout.String(), stderr.String(), fmt.Errorf("start remote command: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Wait()
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		_ = sess.Close()
		select {
		case <-done:
		case <-time.After(cancelWaitGrace):
		}
		return stdout.String(), stderr.String(), ctx.Err()
	case err := <-done:
		return stdout.String(), stderr.String(), err
	}
}

// UploadBytes writes data to remotePath with permissions mode using a staged SFTP rename.
func (s *SSHSession) UploadBytes(ctx context.Context, remotePath string, data []byte, mode os.FileMode) error {
	return s.uploadReader(ctx, remotePath, bytes.NewReader(data), mode)
}

// UploadFile streams a local file to remotePath with permissions mode via SFTP.
func (s *SSHSession) UploadFile(ctx context.Context, localPath, remotePath string, mode os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open local file %q: %w", localPath, err)
	}
	defer f.Close()
	return s.uploadReader(ctx, remotePath, f, mode)
}

func (s *SSHSession) uploadReader(ctx context.Context, remotePath string, r io.Reader, mode os.FileMode) error {
	if s == nil || s.sftp == nil {
		return errors.New("provisioner: sftp client is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateNoNul(remotePath, "remote_path"); err != nil {
		return err
	}

	dir := path.Dir(remotePath)
	if dir != "." && dir != "/" {
		if err := s.sftp.MkdirAll(dir); err != nil {
			return fmt.Errorf("sftp mkdir %q: %w", dir, err)
		}
	}

	tmpPath := fmt.Sprintf("%s.deka-tmp-%d", remotePath, time.Now().UnixNano())
	f, err := s.sftp.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("sftp open %q: %w", tmpPath, err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = s.sftp.Remove(tmpPath)
		}
	}()

	if err := s.sftp.Chmod(tmpPath, mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("sftp chmod %q: %w", tmpPath, err)
	}
	if _, err := io.Copy(f, contextReader{ctx: ctx, r: r}); err != nil {
		_ = f.Close()
		return fmt.Errorf("sftp write %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("sftp close %q: %w", tmpPath, err)
	}
	if err := s.sftp.PosixRename(tmpPath, remotePath); err != nil {
		if renameErr := s.sftp.Rename(tmpPath, remotePath); renameErr != nil {
			return fmt.Errorf("sftp rename %q -> %q: %w", tmpPath, remotePath, renameErr)
		}
	}
	cleanupTmp = false
	return nil
}

// DownloadFile reads up to maxBytes from remotePath over SFTP.
func (s *SSHSession) DownloadFile(ctx context.Context, remotePath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("provisioner: maxBytes must be positive")
	}
	if s == nil || s.sftp == nil {
		return nil, errors.New("provisioner: sftp client is closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateNoNul(remotePath, "remote_path"); err != nil {
		return nil, err
	}

	f, err := s.sftp.Open(remotePath)
	if err != nil {
		return nil, fmt.Errorf("sftp open %q: %w", remotePath, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("sftp read %q: %w", remotePath, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("remote file %q exceeds max size %d bytes", remotePath, maxBytes)
	}
	return data, nil
}

// Close closes both SFTP and SSH connections.
func (s *SSHSession) Close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	if s.sftp != nil {
		if err := s.sftp.Close(); err != nil {
			firstErr = err
		}
	}
	if s.client != nil {
		if err := s.client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
