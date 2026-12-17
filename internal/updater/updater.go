package updater

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	defaultRepo         = "paradoxicalx/Deka-DNS"
	defaultInstallDir   = "/usr/local/bin"
	defaultCheckTTL     = 15 * time.Minute
	defaultRestartDelay = 800 * time.Millisecond
	updateStateFile     = "update-state.json"
)

var (
	ErrUpdateInProgress   = errors.New("an update is already in progress")
	ErrSelfUpdateDisabled = errors.New("self-update is unavailable on this node")
	ErrInvalidInput       = errors.New("invalid update parameter")
)

// JobState represents the lifecycle stage of a single node's update job.
type JobState string

const (
	JobIdle        JobState = "idle"
	JobDownloading JobState = "downloading"
	JobVerifying   JobState = "verifying"
	JobInstalling  JobState = "installing"
	JobRestarting  JobState = "restarting"
	JobCompleted   JobState = "completed"
	JobFailed      JobState = "failed"
)

// UpdateJob records the progress and outcome of a node's binary update run.
type UpdateJob struct {
	ID            string   `json:"id"`
	TargetVersion string   `json:"target_version"`
	Component     string   `json:"component"`
	State         JobState `json:"state"`
	Message       string   `json:"message"`
	Changed       []string `json:"changed,omitempty"`
	Logs          []string `json:"logs,omitempty"`
	Error         string   `json:"error,omitempty"`
	StartedAt     int64    `json:"started_at"`
	FinishedAt    int64    `json:"finished_at,omitempty"`
	StartedBy     string   `json:"started_by,omitempty"`
}

// LocalUpdateStatus summarizes update availability and active/last update state on a node.
type LocalUpdateStatus struct {
	NodeID           string       `json:"node_id"`
	NodeName         string       `json:"node_name"`
	CurrentVersion   string       `json:"current_version"`
	Arch             string       `json:"arch"`
	Repo             string       `json:"repo"`
	Enabled          bool         `json:"enabled"`
	CanSelfUpdate    bool         `json:"can_self_update"`
	SelfUpdateReason string       `json:"self_update_reason,omitempty"`
	LatestVersion    string       `json:"latest_version,omitempty"`
	UpdateAvailable  bool         `json:"update_available"`
	Release          *ReleaseInfo `json:"release,omitempty"`
	CheckedAt        int64        `json:"checked_at,omitempty"`
	CheckError       string       `json:"check_error,omitempty"`
	Job              *UpdateJob   `json:"job,omitempty"`
}

// Restarter handles restarting Deka-DNS systemd units or signaling self-exit.
type Restarter interface {
	RestartEdge(ctx context.Context) error
	RestartControlPlane(ctx context.Context) error
}

// SystemdRestarter restarts systemd units on Linux and falls back to OnSelfRestart for control plane.
type SystemdRestarter struct {
	OnSelfRestart func()
}

func (r SystemdRestarter) RestartEdge(ctx context.Context) error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil
	}
	check := exec.CommandContext(ctx, "systemctl", "list-unit-files", "deka-edge.service")
	out, err := check.Output()
	if err != nil || !strings.Contains(string(out), "deka-edge.service") {
		return nil
	}
	c, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(c, "systemctl", "restart", "deka-edge.service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart deka-edge.service: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := exec.CommandContext(c, "systemctl", "is-active", "--quiet", "deka-edge.service").Run(); err != nil {
		return fmt.Errorf("deka-edge.service failed health check after restart: %w", err)
	}
	return nil
}

func (r SystemdRestarter) RestartControlPlane(ctx context.Context) error {
	if _, err := exec.LookPath("systemctl"); err == nil {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(c, "systemctl", "is-active", "--quiet", "deka-dns.service").Run(); err == nil {
			if out, err := exec.CommandContext(c, "systemctl", "restart", "--no-block", "deka-dns.service").CombinedOutput(); err == nil {
				return nil
			} else if r.OnSelfRestart == nil {
				return fmt.Errorf("systemctl restart deka-dns.service: %w: %s", err, strings.TrimSpace(string(out)))
			}
		}
	}
	if r.OnSelfRestart != nil {
		r.OnSelfRestart()
	}
	return nil
}

// Config configures a node's updater Service.
type Config struct {
	CurrentVersion string
	Repo           string
	Token          string
	DataDir        string
	InstallDir     string
	CheckTTL       time.Duration
	Enabled        bool
	Arch           string
	OS             string
	Restarter      Restarter
	OnSelfRestart  func()
	GitHub         *GitHubClient
	RestartDelay   time.Duration
}

// Service manages update detection and safe binary upgrades on a single Deka-DNS node.
type Service struct {
	cfg    Config
	github *GitHubClient

	checkMu sync.Mutex

	mu         sync.RWMutex
	release    *ReleaseInfo
	checkedAt  int64
	checkError string
	job        *UpdateJob
}

// NewService constructs a Service and reconciles any persisted update-state.json across restarts.
func NewService(cfg Config) *Service {
	if strings.TrimSpace(cfg.Repo) == "" {
		cfg.Repo = defaultRepo
	}
	if strings.TrimSpace(cfg.InstallDir) == "" {
		cfg.InstallDir = defaultInstallDir
	}
	if cfg.CheckTTL <= 0 {
		cfg.CheckTTL = defaultCheckTTL
	}
	if strings.TrimSpace(cfg.Arch) == "" {
		cfg.Arch = runtime.GOARCH
	}
	if strings.TrimSpace(cfg.OS) == "" {
		cfg.OS = runtime.GOOS
	}
	if cfg.RestartDelay <= 0 {
		cfg.RestartDelay = defaultRestartDelay
	}
	if cfg.Restarter == nil {
		cfg.Restarter = SystemdRestarter{OnSelfRestart: cfg.OnSelfRestart}
	}
	gh := cfg.GitHub
	if gh == nil {
		gh = NewGitHubClient("", cfg.Repo, cfg.Token, nil)
	}

	s := &Service{
		cfg:    cfg,
		github: gh,
	}
	s.loadPersistedJob()
	return s
}

// Capability reports whether this node can perform in-place binary self-updates.
func (s *Service) Capability() (bool, string) {
	if !s.cfg.Enabled {
		return false, "self-update disabled in node configuration"
	}
	if s.cfg.OS != "linux" {
		return false, fmt.Sprintf("self-update requires linux (running %s)", s.cfg.OS)
	}
	if s.cfg.Arch != "amd64" && s.cfg.Arch != "arm64" {
		return false, fmt.Sprintf("unsupported architecture %s", s.cfg.Arch)
	}
	probe, err := os.CreateTemp(s.cfg.InstallDir, ".deka-write-probe-*")
	if err != nil {
		return false, fmt.Sprintf("install dir %s is not writable: %v", s.cfg.InstallDir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true, ""
}

// Check returns the current update status, refreshing GitHub Releases unless skipRemote is true or cache is warm.
func (s *Service) Check(ctx context.Context, force bool, skipRemote bool) LocalUpdateStatus {
	if !skipRemote && s.cfg.Enabled {
		s.checkMu.Lock()
		s.mu.RLock()
		fresh := s.checkedAt > 0 && time.Since(time.Unix(s.checkedAt, 0)) < s.cfg.CheckTTL && s.checkError == ""
		s.mu.RUnlock()

		if force || !fresh {
			rel, err := s.github.FetchRelease(ctx, "latest")
			now := time.Now().UTC().Unix()
			s.mu.Lock()
			s.checkedAt = now
			if err != nil {
				s.checkError = err.Error()
			} else {
				s.checkError = ""
				relCopy := rel
				relCopy.Assets = nil
				s.release = &relCopy
			}
			s.mu.Unlock()
		}
		s.checkMu.Unlock()
	}

	return s.snapshot()
}

func (s *Service) snapshot() LocalUpdateStatus {
	canUpdate, reason := s.Capability()

	s.mu.RLock()
	defer s.mu.RUnlock()

	curVer := NormalizeVersion(s.cfg.CurrentVersion)
	var relCopy *ReleaseInfo
	latestVer := ""
	if s.release != nil {
		c := *s.release
		relCopy = &c
		latestVer = NormalizeVersion(c.TagName)
	}

	var jobCopy *UpdateJob
	if s.job != nil {
		jc := *s.job
		jc.Changed = append([]string(nil), s.job.Changed...)
		jc.Logs = append([]string(nil), s.job.Logs...)
		jobCopy = &jc
	}

	return LocalUpdateStatus{
		CurrentVersion:   curVer,
		Arch:             s.cfg.Arch,
		Repo:             s.cfg.Repo,
		Enabled:          s.cfg.Enabled,
		CanSelfUpdate:    canUpdate,
		SelfUpdateReason: reason,
		LatestVersion:    latestVer,
		UpdateAvailable:  latestVer != "" && IsNewer(latestVer, curVer),
		Release:          relCopy,
		CheckedAt:        s.checkedAt,
		CheckError:       s.checkError,
		Job:              jobCopy,
	}
}

// StartApply validates input and launches an asynchronous download/verify/install/restart update job.
func (s *Service) StartApply(ctx context.Context, targetVersion, component, actor string) (UpdateJob, error) {
	if can, reason := s.Capability(); !can {
		return UpdateJob{}, fmt.Errorf("%w: %s", ErrSelfUpdateDisabled, reason)
	}

	comp := strings.ToLower(strings.TrimSpace(component))
	if comp == "" {
		comp = "all"
	}
	switch comp {
	case "all", "deka-dns", "deka-edge":
	default:
		return UpdateJob{}, fmt.Errorf("%w: component must be all, deka-dns, or deka-edge", ErrInvalidInput)
	}

	target := strings.TrimSpace(targetVersion)
	if target == "" || strings.EqualFold(target, "latest") {
		target = "latest"
	} else {
		target = NormalizeVersion(target)
		if !IsValidTag(target) {
			return UpdateJob{}, fmt.Errorf("%w: invalid target_version %q", ErrInvalidInput, targetVersion)
		}
	}

	s.mu.Lock()
	if s.job != nil && isActiveJobState(s.job.State) {
		s.mu.Unlock()
		return UpdateJob{}, ErrUpdateInProgress
	}

	jobID, err := newJobID()
	if err != nil {
		s.mu.Unlock()
		return UpdateJob{}, err
	}
	job := &UpdateJob{
		ID:            jobID,
		TargetVersion: target,
		Component:     comp,
		State:         JobDownloading,
		Message:       "Resolving release metadata...",
		StartedAt:     time.Now().UTC().Unix(),
		StartedBy:     strings.TrimSpace(actor),
	}
	job.Logs = append(job.Logs, fmt.Sprintf("Starting update (%s -> %s, component=%s)", NormalizeVersion(s.cfg.CurrentVersion), target, comp))
	s.job = job
	s.persistJobLocked()
	jobCopy := *job
	jobCopy.Logs = append([]string(nil), job.Logs...)
	s.mu.Unlock()

	go s.runApply(jobID, target, comp)
	return jobCopy, nil
}

func isActiveJobState(st JobState) bool {
	switch st {
	case JobDownloading, JobVerifying, JobInstalling, JobRestarting:
		return true
	default:
		return false
	}
}

func (s *Service) updateJob(fn func(j *UpdateJob)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.job == nil {
		return
	}
	fn(s.job)
	s.persistJobLocked()
}

func (s *Service) runApply(jobID, target, component string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	failJob := func(err error) {
		s.updateJob(func(j *UpdateJob) {
			if j.ID != jobID {
				return
			}
			j.State = JobFailed
			j.Error = err.Error()
			j.Message = "Update failed"
			j.FinishedAt = time.Now().UTC().Unix()
			j.Logs = append(j.Logs, "ERROR: "+err.Error())
		})
	}

	rel, err := s.github.FetchRelease(ctx, target)
	if err != nil {
		failJob(fmt.Errorf("fetch release %s: %w", target, err))
		return
	}
	resolvedTag := NormalizeVersion(rel.TagName)
	s.updateJob(func(j *UpdateJob) {
		j.TargetVersion = resolvedTag
		j.Message = fmt.Sprintf("Downloading SHA256SUMS.txt for %s...", resolvedTag)
		j.Logs = append(j.Logs, "Resolved release tag: "+resolvedTag)
	})
	s.mu.Lock()
	relSummary := rel
	relSummary.Assets = nil
	s.release = &relSummary
	s.checkedAt = time.Now().UTC().Unix()
	s.checkError = ""
	s.mu.Unlock()

	sumsAsset, ok := findAsset(rel, "SHA256SUMS.txt")
	if !ok {
		failJob(fmt.Errorf("SHA256SUMS.txt missing from release %s", resolvedTag))
		return
	}
	var sumsBuf bytes.Buffer
	if _, err := s.github.DownloadAsset(ctx, sumsAsset, maxSumsBytes, &sumsBuf); err != nil {
		failJob(fmt.Errorf("download SHA256SUMS.txt: %w", err))
		return
	}
	sums := ParseSHA256Sums(sumsBuf.String())

	var targets []string
	if component == "all" || component == "deka-dns" {
		targets = append(targets, "deka-dns")
	}
	if component == "all" || component == "deka-edge" {
		targets = append(targets, "deka-edge")
	}

	tmpDir, err := os.MkdirTemp("", "deka-update-*")
	if err != nil {
		failJob(fmt.Errorf("create temp dir: %w", err))
		return
	}
	defer os.RemoveAll(tmpDir)

	changed := make([]string, 0, len(targets))
	downloaded := make(map[string]string, len(targets))

	for _, bin := range targets {
		assetName := fmt.Sprintf("%s-linux-%s", bin, s.cfg.Arch)
		expectedSum, ok := sums[assetName]
		if !ok {
			failJob(fmt.Errorf("checksum entry missing for %s", assetName))
			return
		}
		asset, ok := findAsset(rel, assetName)
		if !ok {
			failJob(fmt.Errorf("release asset %s not found in %s", assetName, resolvedTag))
			return
		}

		dst := filepath.Join(s.cfg.InstallDir, bin)
		if curSum, sumErr := fileSHA256(dst); sumErr == nil && curSum == expectedSum {
			s.updateJob(func(j *UpdateJob) {
				j.Logs = append(j.Logs, fmt.Sprintf("%s is already up to date (sha256 %s)", bin, curSum[:12]))
			})
			continue
		}

		s.updateJob(func(j *UpdateJob) {
			j.State = JobDownloading
			j.Message = fmt.Sprintf("Downloading %s...", assetName)
		})
		tmpFile := filepath.Join(tmpDir, assetName)
		f, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			failJob(fmt.Errorf("create temp file for %s: %w", bin, err))
			return
		}
		actualSum, dlErr := s.github.DownloadAsset(ctx, asset, maxBinaryBytes, f)
		closeErr := f.Close()
		if dlErr != nil {
			failJob(fmt.Errorf("download %s: %w", assetName, dlErr))
			return
		}
		if closeErr != nil {
			failJob(fmt.Errorf("close %s: %w", assetName, closeErr))
			return
		}

		s.updateJob(func(j *UpdateJob) {
			j.State = JobVerifying
			j.Message = fmt.Sprintf("Verifying SHA256 for %s...", assetName)
		})
		if actualSum != expectedSum {
			failJob(fmt.Errorf("SHA256 mismatch for %s (expected %s, got %s)", assetName, expectedSum[:12], actualSum[:12]))
			return
		}
		s.updateJob(func(j *UpdateJob) {
			j.Logs = append(j.Logs, fmt.Sprintf("Verified %s (sha256 %s)", assetName, actualSum[:12]))
		})
		changed = append(changed, bin)
		downloaded[bin] = tmpFile
	}

	if len(changed) == 0 {
		s.updateJob(func(j *UpdateJob) {
			j.State = JobCompleted
			j.Changed = nil
			j.Message = fmt.Sprintf("Already up to date (%s)", resolvedTag)
			j.FinishedAt = time.Now().UTC().Unix()
			j.Logs = append(j.Logs, "No binary changes required")
		})
		return
	}

	s.updateJob(func(j *UpdateJob) {
		j.State = JobInstalling
		j.Changed = append([]string(nil), changed...)
		j.Message = fmt.Sprintf("Installing %s...", strings.Join(changed, ", "))
	})

	backupDir := filepath.Join(s.cfg.DataDir, "backups")
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		failJob(fmt.Errorf("create backup dir: %w", err))
		return
	}

	for _, bin := range changed {
		dst := filepath.Join(s.cfg.InstallDir, bin)
		bak := filepath.Join(backupDir, bin+".bak")
		if _, statErr := os.Stat(dst); statErr == nil {
			if err := copyFileAtomic(dst, bak, 0o755); err != nil {
				failJob(fmt.Errorf("backup %s: %w", bin, err))
				return
			}
			s.updateJob(func(j *UpdateJob) {
				j.Logs = append(j.Logs, fmt.Sprintf("Backed up %s -> %s", dst, bak))
			})
		}
		if err := copyFileAtomic(downloaded[bin], dst, 0o755); err != nil {
			failJob(fmt.Errorf("install %s: %w", bin, err))
			return
		}
		s.updateJob(func(j *UpdateJob) {
			j.Logs = append(j.Logs, fmt.Sprintf("Installed %s", dst))
		})
	}

	hasEdge := containsString(changed, "deka-edge")
	hasControlPlane := containsString(changed, "deka-dns")

	if hasEdge {
		s.updateJob(func(j *UpdateJob) {
			j.State = JobRestarting
			j.Message = "Restarting deka-edge.service..."
		})
		if err := s.cfg.Restarter.RestartEdge(ctx); err != nil {
			bak := filepath.Join(backupDir, "deka-edge.bak")
			dst := filepath.Join(s.cfg.InstallDir, "deka-edge")
			if _, statErr := os.Stat(bak); statErr == nil {
				_ = copyFileAtomic(bak, dst, 0o755)
				_ = s.cfg.Restarter.RestartEdge(ctx)
			}
			failJob(fmt.Errorf("restart deka-edge (rolled back): %w", err))
			return
		}
		s.updateJob(func(j *UpdateJob) {
			j.Logs = append(j.Logs, "deka-edge.service restarted cleanly")
		})
	}

	if hasControlPlane {
		s.updateJob(func(j *UpdateJob) {
			j.State = JobRestarting
			j.Message = fmt.Sprintf("Restarting deka-dns into %s...", resolvedTag)
			j.Logs = append(j.Logs, "Triggering deka-dns control-plane restart")
		})
		time.Sleep(s.cfg.RestartDelay)
		if err := s.cfg.Restarter.RestartControlPlane(ctx); err != nil {
			failJob(fmt.Errorf("restart deka-dns: %w", err))
			return
		}
		return
	}

	s.updateJob(func(j *UpdateJob) {
		j.State = JobCompleted
		j.Message = fmt.Sprintf("Updated to %s", resolvedTag)
		j.FinishedAt = time.Now().UTC().Unix()
		j.Logs = append(j.Logs, "Update complete")
	})
}

func (s *Service) stateFilePath() string {
	if strings.TrimSpace(s.cfg.DataDir) == "" {
		return ""
	}
	return filepath.Join(s.cfg.DataDir, updateStateFile)
}

func (s *Service) persistJobLocked() {
	p := s.stateFilePath()
	if p == "" || s.job == nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o750)
	data, err := json.MarshalIndent(s.job, "", "  ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

func (s *Service) loadPersistedJob() {
	p := s.stateFilePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var job UpdateJob
	if err := json.Unmarshal(raw, &job); err != nil {
		return
	}
	curVer := NormalizeVersion(s.cfg.CurrentVersion)
	targetVer := NormalizeVersion(job.TargetVersion)
	if isActiveJobState(job.State) {
		now := time.Now().UTC().Unix()
		if curVer != "" && targetVer != "" && CompareSemver(curVer, targetVer) >= 0 {
			job.State = JobCompleted
			job.FinishedAt = now
			job.Message = fmt.Sprintf("Updated to %s", curVer)
			job.Logs = append(job.Logs, "Control plane restarted on "+curVer)
		} else {
			job.State = JobFailed
			job.FinishedAt = now
			job.Error = "update interrupted by service restart"
			if targetVer != "" {
				job.Message = "Update interrupted before reaching " + targetVer
			} else {
				job.Message = "Update interrupted by service restart"
			}
			job.Logs = append(job.Logs, "ERROR: update interrupted by service restart")
		}
		s.job = &job
		s.persistJobLocked()
		return
	}
	s.job = &job
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFileAtomic(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmpPath := dstPath + ".new"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := dst.Chmod(mode); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, dstPath)
}

func containsString(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func newJobID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "upd_" + hex.EncodeToString(b[:]), nil
}
