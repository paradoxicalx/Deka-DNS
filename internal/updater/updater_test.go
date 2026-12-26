package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeRestarter struct {
	mu           sync.Mutex
	order        []string
	edgeFailOnce bool
	edgeErr      error
	ctrlErr      error
	ctrlCalls    atomic.Int32
}

func (f *fakeRestarter) RestartEdge(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "edge")
	if f.edgeFailOnce {
		f.edgeFailOnce = false
		if f.edgeErr != nil {
			return f.edgeErr
		}
		return errors.New("edge failed to start")
	}
	return f.edgeErr
}

func (f *fakeRestarter) RestartControlPlane(_ context.Context) error {
	f.mu.Lock()
	f.order = append(f.order, "control_plane")
	err := f.ctrlErr
	f.mu.Unlock()
	f.ctrlCalls.Add(1)
	return err
}

func (f *fakeRestarter) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.order))
	copy(out, f.order)
	return out
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCompareSemverAndIsNewer(t *testing.T) {
	t.Parallel()

	cases := []struct {
		latest  string
		current string
		newer   bool
	}{
		{"v0.2.0", "0.1.0", true},
		{"v0.2.0", "v0.1.0", true},
		{"v0.2.0", "0.2.0-dev", true},
		{"v0.2.0", "0.2.0", false},
		{"0.1.0", "v0.2.0", false},
		{"v0.3.0-rc.1", "0.2.0", true},
		{"v1.0.0", "v0.9.9", true},
		{"v0.2.1", "v0.2.0", true},
		{"v0.2.0", "v0.2.0+build1", false},
		{"", "0.2.0", false},
		{"v0.2.0", "", false},
	}

	for _, tc := range cases {
		if got := IsNewer(tc.latest, tc.current); got != tc.newer {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.newer)
		}
	}

	if CompareSemver("v0.2.0-beta.2", "v0.2.0-beta.1") <= 0 {
		t.Errorf("expected beta.2 > beta.1")
	}
	if !IsValidTag("v0.2.0") || !IsValidTag("v1.2.3-rc.1") {
		t.Errorf("expected valid semver tags to pass")
	}
	if IsValidTag("latest") || IsValidTag("0.2.0") || IsValidTag("v0.2") || IsValidTag("v0.2.0/../../bad") {
		t.Errorf("expected invalid tags to be rejected")
	}
}

type mockReleaseFixture struct {
	mu       sync.Mutex
	tag      string
	dnsBin   []byte
	edgeBin  []byte
	badSum   bool
	relHits  atomic.Int32
	assetHit atomic.Int32
}

func (m *mockReleaseFixture) server(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		tag := m.tag
		dnsBin := m.dnsBin
		edgeBin := m.edgeBin
		badSum := m.badSum
		m.mu.Unlock()

		sums := shaHex(dnsBin) + "  deka-dns-linux-amd64\n" + shaHex(edgeBin) + "  deka-edge-linux-amd64\n"
		if badSum {
			sums = "0000000000000000000000000000000000000000000000000000000000000000  deka-dns-linux-amd64\n" +
				shaHex(edgeBin) + "  deka-edge-linux-amd64\n"
		}

		switch r.URL.Path {
		case "/repos/paradoxicalx/Deka-DNS/releases/latest", "/repos/paradoxicalx/Deka-DNS/releases/tags/" + tag:
			m.relHits.Add(1)
			rel := ReleaseInfo{
				TagName:     tag,
				Name:        "Release " + tag,
				Body:        "Changelog for " + tag,
				HTMLURL:     srv.URL + "/releases/" + tag,
				PublishedAt: "2026-12-16T14:00:00Z",
				Assets: []ReleaseAsset{
					{Name: "SHA256SUMS.txt", APIURL: srv.URL + "/assets/SHA256SUMS.txt", Size: int64(len(sums))},
					{Name: "deka-dns-linux-amd64", APIURL: srv.URL + "/assets/deka-dns-linux-amd64", Size: int64(len(dnsBin))},
					{Name: "deka-edge-linux-amd64", APIURL: srv.URL + "/assets/deka-edge-linux-amd64", Size: int64(len(edgeBin))},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/assets/SHA256SUMS.txt":
			m.assetHit.Add(1)
			_, _ = w.Write([]byte(sums))
		case "/assets/deka-dns-linux-amd64":
			m.assetHit.Add(1)
			_, _ = w.Write(dnsBin)
		case "/assets/deka-edge-linux-amd64":
			m.assetHit.Add(1)
			_, _ = w.Write(edgeBin)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// waitJobDone waits for a finished job. JobRestarting is not finished: a failed edge restart still
// goes through it on the way to JobFailed.
func waitJobDone(t *testing.T, svc *Service) LocalUpdateStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := svc.Check(context.Background(), false, true)
		if st.Job != nil && (st.Job.State == JobCompleted || st.Job.State == JobFailed) {
			return st
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for update job")
	return LocalUpdateStatus{}
}

func TestCheckCachesAndForceRefreshes(t *testing.T) {
	t.Parallel()

	fix := &mockReleaseFixture{tag: "v0.3.0", dnsBin: []byte("dns"), edgeBin: []byte("edge")}
	srv := fix.server(t)

	installDir := t.TempDir()
	dataDir := t.TempDir()
	svc := NewService(Config{
		CurrentVersion: "0.2.0",
		Repo:           "paradoxicalx/Deka-DNS",
		DataDir:        dataDir,
		InstallDir:     installDir,
		CheckTTL:       15 * time.Minute,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		GitHub:         NewGitHubClient(srv.URL, "paradoxicalx/Deka-DNS", "", srv.Client()),
	})

	st1 := svc.Check(context.Background(), false, false)
	if !st1.UpdateAvailable || st1.LatestVersion != "v0.3.0" {
		t.Fatalf("expected update available v0.3.0, got %+v", st1)
	}
	if !st1.CanSelfUpdate {
		t.Fatalf("expected CanSelfUpdate=true, got reason=%q", st1.SelfUpdateReason)
	}

	st2 := svc.Check(context.Background(), false, false)
	if st2.LatestVersion != "v0.3.0" {
		t.Fatalf("unexpected cached status: %+v", st2)
	}
	if got := fix.relHits.Load(); got != 1 {
		t.Fatalf("expected 1 cached GitHub fetch, got %d", got)
	}

	_ = svc.Check(context.Background(), true, false)
	if got := fix.relHits.Load(); got != 2 {
		t.Fatalf("expected 2 GitHub fetches after force=true, got %d", got)
	}
}

func TestApplyDownloadsVerifiesInstallsAndRestarts(t *testing.T) {
	t.Parallel()

	oldDNS := []byte("old-deka-dns-binary")
	oldEdge := []byte("old-deka-edge-binary")
	newDNS := []byte("new-deka-dns-binary-v0.3.0")
	newEdge := []byte("new-deka-edge-binary-v0.3.0")

	fix := &mockReleaseFixture{tag: "v0.3.0", dnsBin: newDNS, edgeBin: newEdge}
	srv := fix.server(t)

	installDir := t.TempDir()
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(installDir, "deka-dns"), oldDNS, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "deka-edge"), oldEdge, 0o755); err != nil {
		t.Fatal(err)
	}

	restarter := &fakeRestarter{}
	svc := NewService(Config{
		CurrentVersion: "0.2.0",
		Repo:           "paradoxicalx/Deka-DNS",
		DataDir:        dataDir,
		InstallDir:     installDir,
		CheckTTL:       15 * time.Minute,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		Restarter:      restarter,
		RestartDelay:   10 * time.Millisecond,
		GitHub:         NewGitHubClient(srv.URL, "paradoxicalx/Deka-DNS", "", srv.Client()),
	})

	job, err := svc.StartApply(context.Background(), "v0.3.0", "all", "admin")
	if err != nil {
		t.Fatalf("StartApply error: %v", err)
	}
	if job.TargetVersion != "v0.3.0" {
		t.Fatalf("unexpected target version: %+v", job)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if restarter.ctrlCalls.Load() > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if restarter.ctrlCalls.Load() == 0 {
		st := svc.Check(context.Background(), false, true)
		t.Fatalf("expected RestartControlPlane to be called, status=%+v", st)
	}

	order := restarter.calls()
	if len(order) != 2 || order[0] != "edge" || order[1] != "control_plane" {
		t.Fatalf("unexpected restart order %v, want [edge control_plane]", order)
	}

	gotDNS, err := os.ReadFile(filepath.Join(installDir, "deka-dns"))
	if err != nil || !bytes.Equal(gotDNS, newDNS) {
		t.Fatalf("deka-dns binary not updated: err=%v len=%d", err, len(gotDNS))
	}
	gotEdge, err := os.ReadFile(filepath.Join(installDir, "deka-edge"))
	if err != nil || !bytes.Equal(gotEdge, newEdge) {
		t.Fatalf("deka-edge binary not updated: err=%v len=%d", err, len(gotEdge))
	}

	bakDNS, err := os.ReadFile(filepath.Join(dataDir, "backups", "deka-dns.bak"))
	if err != nil || !bytes.Equal(bakDNS, oldDNS) {
		t.Fatalf("deka-dns backup missing/mismatch: err=%v", err)
	}
	bakEdge, err := os.ReadFile(filepath.Join(dataDir, "backups", "deka-edge.bak"))
	if err != nil || !bytes.Equal(bakEdge, oldEdge) {
		t.Fatalf("deka-edge backup missing/mismatch: err=%v", err)
	}

	// Simulate control-plane restart on the new version: update-state.json should promote to completed.
	svcAfterRestart := NewService(Config{
		CurrentVersion: "0.3.0",
		Repo:           "paradoxicalx/Deka-DNS",
		DataDir:        dataDir,
		InstallDir:     installDir,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
	})
	stAfter := svcAfterRestart.Check(context.Background(), false, true)
	if stAfter.Job == nil || stAfter.Job.State != JobCompleted {
		t.Fatalf("expected restarted service to promote job to completed, got %+v", stAfter.Job)
	}
}

func TestApplyRejectsSHA256Mismatch(t *testing.T) {
	t.Parallel()

	oldDNS := []byte("original-dns")
	fix := &mockReleaseFixture{tag: "v0.3.0", dnsBin: []byte("new-dns"), edgeBin: []byte("new-edge"), badSum: true}
	srv := fix.server(t)

	installDir := t.TempDir()
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(installDir, "deka-dns"), oldDNS, 0o755); err != nil {
		t.Fatal(err)
	}

	restarter := &fakeRestarter{}
	svc := NewService(Config{
		CurrentVersion: "0.2.0",
		DataDir:        dataDir,
		InstallDir:     installDir,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		Restarter:      restarter,
		RestartDelay:   10 * time.Millisecond,
		GitHub:         NewGitHubClient(srv.URL, "paradoxicalx/Deka-DNS", "", srv.Client()),
	})

	if _, err := svc.StartApply(context.Background(), "v0.3.0", "all", "admin"); err != nil {
		t.Fatal(err)
	}
	st := waitJobDone(t, svc)
	if st.Job == nil || st.Job.State != JobFailed {
		t.Fatalf("expected failed job on SHA256 mismatch, got %+v", st.Job)
	}

	gotDNS, _ := os.ReadFile(filepath.Join(installDir, "deka-dns"))
	if !bytes.Equal(gotDNS, oldDNS) {
		t.Fatalf("existing binary modified despite SHA256 mismatch")
	}
	if len(restarter.calls()) != 0 {
		t.Fatalf("unexpected restarts on SHA256 mismatch: %v", restarter.calls())
	}
}

func TestApplySkipsUnchangedBinaries(t *testing.T) {
	t.Parallel()

	sameDNS := []byte("identical-dns")
	sameEdge := []byte("identical-edge")
	fix := &mockReleaseFixture{tag: "v0.3.0", dnsBin: sameDNS, edgeBin: sameEdge}
	srv := fix.server(t)

	installDir := t.TempDir()
	dataDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(installDir, "deka-dns"), sameDNS, 0o755)
	_ = os.WriteFile(filepath.Join(installDir, "deka-edge"), sameEdge, 0o755)

	restarter := &fakeRestarter{}
	svc := NewService(Config{
		CurrentVersion: "0.2.0",
		DataDir:        dataDir,
		InstallDir:     installDir,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		Restarter:      restarter,
		RestartDelay:   10 * time.Millisecond,
		GitHub:         NewGitHubClient(srv.URL, "paradoxicalx/Deka-DNS", "", srv.Client()),
	})

	if _, err := svc.StartApply(context.Background(), "v0.3.0", "all", "admin"); err != nil {
		t.Fatal(err)
	}
	st := waitJobDone(t, svc)
	if st.Job == nil || st.Job.State != JobCompleted {
		t.Fatalf("expected completed job when binaries already match, got %+v", st.Job)
	}
	if len(st.Job.Changed) != 0 {
		t.Fatalf("expected no changed binaries, got %v", st.Job.Changed)
	}
	if len(restarter.calls()) != 0 {
		t.Fatalf("expected no restarts when binaries unchanged, got %v", restarter.calls())
	}
}

func TestApplyRollsBackEdgeOnRestartFailure(t *testing.T) {
	t.Parallel()

	oldDNS := []byte("old-dns")
	oldEdge := []byte("old-edge")
	newDNS := []byte("new-dns")
	newEdge := []byte("new-edge")

	fix := &mockReleaseFixture{tag: "v0.3.0", dnsBin: newDNS, edgeBin: newEdge}
	srv := fix.server(t)

	installDir := t.TempDir()
	dataDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(installDir, "deka-dns"), oldDNS, 0o755)
	_ = os.WriteFile(filepath.Join(installDir, "deka-edge"), oldEdge, 0o755)

	restarter := &fakeRestarter{edgeFailOnce: true}
	svc := NewService(Config{
		CurrentVersion: "0.2.0",
		DataDir:        dataDir,
		InstallDir:     installDir,
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		Restarter:      restarter,
		RestartDelay:   10 * time.Millisecond,
		GitHub:         NewGitHubClient(srv.URL, "paradoxicalx/Deka-DNS", "", srv.Client()),
	})

	if _, err := svc.StartApply(context.Background(), "v0.3.0", "all", "admin"); err != nil {
		t.Fatal(err)
	}
	st := waitJobDone(t, svc)
	if st.Job == nil || st.Job.State != JobFailed {
		t.Fatalf("expected failed job on edge restart error, got %+v", st.Job)
	}

	gotEdge, _ := os.ReadFile(filepath.Join(installDir, "deka-edge"))
	if !bytes.Equal(gotEdge, oldEdge) {
		t.Fatalf("expected deka-edge to be rolled back to original bytes")
	}
	if restarter.ctrlCalls.Load() != 0 {
		t.Fatalf("control plane should not restart when edge restart fails")
	}
}

func TestApplyRejectsConcurrentJob(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/paradoxicalx/Deka-DNS/releases/tags/v0.3.0" {
			close(started)
			<-release
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	svc := NewService(Config{
		CurrentVersion: "0.2.0",
		DataDir:        t.TempDir(),
		InstallDir:     t.TempDir(),
		Enabled:        true,
		Arch:           "amd64",
		OS:             "linux",
		GitHub:         NewGitHubClient(srv.URL, "paradoxicalx/Deka-DNS", "", srv.Client()),
	})

	if _, err := svc.StartApply(context.Background(), "v0.3.0", "all", "admin"); err != nil {
		t.Fatal(err)
	}
	<-started
	_, err := svc.StartApply(context.Background(), "v0.3.0", "all", "admin")
	if !errors.Is(err, ErrUpdateInProgress) {
		close(release)
		t.Fatalf("expected ErrUpdateInProgress, got %v", err)
	}
	close(release)
	_ = waitJobDone(t, svc)
}

func TestLoadPersistedJobRecoversInterruptedAndUpgradedStates(t *testing.T) {
	t.Parallel()

	t.Run("interrupted_active_job_marks_failed_and_unblocks", func(t *testing.T) {
		dataDir := t.TempDir()
		installDir := t.TempDir()
		stale := UpdateJob{
			ID:            "upd_stale1",
			TargetVersion: "v0.5.0",
			Component:     "all",
			State:         JobDownloading,
			Message:       "Downloading deka-dns-linux-amd64...",
			StartedAt:     1700000000,
		}
		raw, _ := json.Marshal(stale)
		if err := os.WriteFile(filepath.Join(dataDir, updateStateFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		ghSrv := httptest.NewServer(http.NotFoundHandler())
		defer ghSrv.Close()

		svc := NewService(Config{
			CurrentVersion: "v0.4.0",
			DataDir:        dataDir,
			InstallDir:     installDir,
			Enabled:        true,
			Arch:           "amd64",
			OS:             "linux",
			GitHub:         NewGitHubClient(ghSrv.URL, "paradoxicalx/Deka-DNS", "", ghSrv.Client()),
		})

		st := svc.Check(context.Background(), false, true)
		if st.Job == nil || st.Job.State != JobFailed {
			t.Fatalf("expected interrupted downloading job to recover as JobFailed, got %+v", st.Job)
		}

		if _, err := svc.StartApply(context.Background(), "v0.5.0", "all", "admin"); errors.Is(err, ErrUpdateInProgress) {
			t.Fatalf("expected StartApply not to be blocked by ErrUpdateInProgress, got %v", err)
		}
		// The apply runs in the background and writes to dataDir; let it end before TempDir cleanup.
		waitJobDone(t, svc)
	})

	t.Run("restarting_job_with_newer_version_marks_completed", func(t *testing.T) {
		dataDir := t.TempDir()
		installDir := t.TempDir()
		stale := UpdateJob{
			ID:            "upd_stale2",
			TargetVersion: "v0.5.0",
			Component:     "all",
			State:         JobRestarting,
			Message:       "Restarting deka-dns into v0.5.0...",
			StartedAt:     1700000000,
		}
		raw, _ := json.Marshal(stale)
		if err := os.WriteFile(filepath.Join(dataDir, updateStateFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		svc := NewService(Config{
			CurrentVersion: "v0.5.1",
			DataDir:        dataDir,
			InstallDir:     installDir,
			Enabled:        true,
			Arch:           "amd64",
			OS:             "linux",
		})

		st := svc.Check(context.Background(), false, true)
		if st.Job == nil || st.Job.State != JobCompleted {
			t.Fatalf("expected restarting job on newer version v0.5.1 to recover as JobCompleted, got %+v", st.Job)
		}
	})
}
