package provisioner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

type stubDialer struct {
	mu      sync.Mutex
	dialFn  func(ctx context.Context, spec TargetSpec) (RemoteSession, error)
	dialed  []TargetSpec
	errNext error
}

func (d *stubDialer) Dial(ctx context.Context, spec TargetSpec) (RemoteSession, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, spec)
	err := d.errNext
	fn := d.dialFn
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if fn != nil {
		return fn(ctx, spec)
	}
	return newMockRemoteSession(), nil
}

func newTestClusterStoreAndMgr(t *testing.T) (*store.Store, *cluster.Manager) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "deka-dns.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.SetMeta(ctx, "jwt_secret", "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("set jwt_secret: %v", err)
	}

	bundle, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "cluster-1", "node-1", "127.0.0.1:8443")
	if err != nil {
		t.Fatalf("init cluster CA: %v", err)
	}
	mgr := cluster.NewManager(st, bundle, "node-1", "cluster-1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 3*time.Second)
	return st, mgr
}

func waitForJobDone(t *testing.T, jm *JobManager, id string) ProvisionJob {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, ok := jm.GetJob(id)
		if !ok {
			t.Fatalf("job %q disappeared", id)
		}
		if job.Status == "succeeded" || job.Status == "failed" {
			return job
		}
		time.Sleep(10 * time.Millisecond)
	}
	job, _ := jm.GetJob(id)
	t.Fatalf("timed out waiting for job %q; last status=%q logs=%v", id, job.Status, job.Logs)
	return ProvisionJob{}
}

func TestJobManager_PreflightAndProvisionSuccessAndSecretRedaction(t *testing.T) {
	st, mgr := newTestClusterStoreAndMgr(t)
	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")

	sess := newMockRemoteSession()
	sess.osRelease = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
	sess.arch = "x86_64"
	sess.unboundFound = true
	sess.ufwFound = true

	dialer := &stubDialer{
		dialFn: func(_ context.Context, _ TargetSpec) (RemoteSession, error) {
			return sess, nil
		},
	}

	jm := NewJobManager(EngineConfig{
		ArtifactDir:   artDir,
		VerifyTimeout: 2 * time.Second,
	}, dialer, st, mgr, 3*time.Second)
	defer jm.Shutdown()

	if jobs := jm.ListJobs(); jobs == nil || len(jobs) != 0 {
		t.Fatalf("expected non-nil empty jobs slice, got %#v", jobs)
	}

	actor := auth.Claims{Username: "admin", Role: auth.RoleAdmin}
	secretPass := "UltraSecretSSHPass!99"
	secretKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nTOPSECRETKEYBLOB\n-----END OPENSSH PRIVATE KEY-----"
	secretPhrase := "KeyPassphrase#42"

	preJob, err := jm.StartPreflight(context.Background(), TargetSpec{
		Host:          "10.20.0.10",
		Port:          22,
		Username:      "root",
		Password:      secretPass,
		PrivateKeyPEM: secretKey,
		Passphrase:    secretPhrase,
		TrustHostKey:  true,
	}, actor)
	if err != nil {
		t.Fatalf("StartPreflight failed: %v", err)
	}
	if preJob.Kind != "preflight" || preJob.Host != "10.20.0.10" {
		t.Fatalf("unexpected preflight job metadata: %+v", preJob)
	}

	_, logCh, cancelSub, ok := jm.SubscribeLogs(preJob.ID)
	if !ok {
		t.Fatalf("expected SubscribeLogs to find job %q", preJob.ID)
	}
	defer cancelSub()

	donePre := waitForJobDone(t, jm, preJob.ID)
	if donePre.Status != "succeeded" || donePre.Preflight == nil || donePre.Preflight.Arch != "amd64" {
		t.Fatalf("expected succeeded preflight job with amd64 report, got %+v", donePre)
	}

	// Drain live channel until closed.
	for range logCh {
	}

	// Now start provision WITHOUT JoinToken so JobManager mints a single-use token.
	provJob, err := jm.StartProvision(context.Background(), TargetSpec{
		Host:              "10.20.0.10",
		Port:              22,
		Username:          "root",
		Password:          secretPass,
		PrivateKeyPEM:     secretKey,
		Passphrase:        secretPhrase,
		TrustHostKey:      true,
		NodeName:          "ns-edge-2",
		AdvertiseAddr:     "10.20.0.10:8443",
		NodeRole:          config.RoleResolver,
		EnableFirewall:    true,
		RollbackOnFailure: true,
	}, actor)
	if err != nil {
		t.Fatalf("StartProvision failed: %v", err)
	}
	doneProv := waitForJobDone(t, jm, provJob.ID)
	if doneProv.Status != "succeeded" || doneProv.Result == nil || doneProv.Result.Status != "provisioned" {
		t.Fatalf("expected succeeded provision job, got %+v", doneProv)
	}

	// Confirm Dial received the minted join token and it starts with deka_join_.
	dialer.mu.Lock()
	if len(dialer.dialed) != 2 {
		dialer.mu.Unlock()
		t.Fatalf("expected 2 dial calls, got %d", len(dialer.dialed))
	}
	mintedToken := dialer.dialed[1].JoinToken
	dialer.mu.Unlock()
	if !strings.HasPrefix(mintedToken, "deka_join_") {
		t.Fatalf("expected minted join token with deka_join_ prefix, got %q", mintedToken)
	}

	// ListJobs must return newest first.
	list := jm.ListJobs()
	if len(list) != 2 || list[0].ID != provJob.ID || list[1].ID != preJob.ID {
		t.Fatalf("expected ListJobs newest-first [%s, %s], got %+v", provJob.ID, preJob.ID, list)
	}

	// Verify serialized jobs and SQLite audit_logs contain ZERO secrets.
	rawJobs, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("marshal jobs: %v", err)
	}
	audits, err := st.ListAuditLogs(context.Background(), 50)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	rawAudits, err := json.Marshal(audits)
	if err != nil {
		t.Fatalf("marshal audits: %v", err)
	}

	combined := string(rawJobs) + "\n" + string(rawAudits)
	for _, secret := range []string{secretPass, secretKey, "TOPSECRETKEYBLOB", secretPhrase, mintedToken} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into jobs or audit_logs: %s", secret, combined)
		}
	}

	var foundPreflightAudit, foundProvisionAudit bool
	for _, a := range audits {
		if a.Action == "node.preflight" {
			foundPreflightAudit = true
		}
		if a.Action == "node.provision" {
			foundProvisionAudit = true
		}
	}
	if !foundPreflightAudit || !foundProvisionAudit {
		t.Fatalf("expected node.preflight and node.provision audit logs, got %+v", audits)
	}
}

func TestJobManager_Bind9ReverseZonesMergedWithoutAutoSync(t *testing.T) {
	st, mgr := newTestClusterStoreAndMgr(t)
	artDir := t.TempDir()
	createFakeArtifacts(t, artDir, "amd64")

	// Seed an offline peer and verify neither local nor peer policy is auto-synced.
	if err := st.UpsertPeer(context.Background(), store.Peer{
		NodeID:               "offline-peer",
		Name:                 "ns-offline",
		AdvertiseAddr:        "10.0.0.99:8443",
		Role:                 "resolver",
		Status:               "offline",
		AppliedPolicyVersion: 0,
		TargetPolicyVersion:  0,
		UpdatedLamport:       1,
		UpdatedBy:            "node-1",
	}); err != nil {
		t.Fatalf("seed offline peer: %v", err)
	}

	sess := newMockRemoteSession()
	sess.osRelease = "ID=debian\nVERSION_ID=\"12\"\n"
	sess.arch = "x86_64"
	sess.bind9Active = true
	sess.bindSvcName = "bind9"
	sess.unboundFound = true
	sess.namedConf = `zone "196.180.103.in-addr.arpa" { type master; file "/etc/bind/db.196.180.103.in-addr.arpa"; };`
	sess.files["/etc/bind/db.196.180.103.in-addr.arpa"] = []byte(`$TTL 3600
$ORIGIN 196.180.103.in-addr.arpa.
@ IN SOA ns1.deka.net.id. noc.deka.net.id. 2026120501 3600 600 604800 300
@ IN NS ns1.deka.net.id.
1 IN PTR gw.deka.net.id.
`)

	dialer := &stubDialer{
		dialFn: func(_ context.Context, _ TargetSpec) (RemoteSession, error) {
			return sess, nil
		},
	}
	jm := NewJobManager(EngineConfig{ArtifactDir: artDir, VerifyTimeout: time.Second}, dialer, st, mgr, 3*time.Second)
	defer jm.Shutdown()

	job, err := jm.StartProvision(context.Background(), TargetSpec{
		Host:          "10.20.0.20",
		Port:          22,
		Username:      "root",
		Password:      "bind-pass",
		TrustHostKey:  true,
		NodeName:      "ns-bind-mig",
		AdvertiseAddr: "10.20.0.20:8443",
		NodeRole:      config.RoleResolver,
	}, auth.Claims{Username: "admin", Role: auth.RoleAdmin})
	if err != nil {
		t.Fatalf("StartProvision failed: %v", err)
	}
	done := waitForJobDone(t, jm, job.ID)
	if done.Status != "succeeded" || done.Result == nil || len(done.Result.ImportedReverseZones) != 1 {
		t.Fatalf("expected 1 imported reverse zone in result, got %+v", done)
	}

	pol, err := st.GetClusterPolicy(context.Background(), "reverse_zones")
	if err != nil {
		t.Fatalf("expected reverse_zones cluster policy to be updated, got err=%v", err)
	}
	var zones []edge.ReverseZoneSpec
	if err := json.Unmarshal([]byte(pol.PayloadJSON), &zones); err != nil {
		t.Fatalf("unmarshal reverse_zones: %v", err)
	}
	if len(zones) != 1 || zones[0].Zone != "196.180.103.in-addr.arpa." {
		t.Fatalf("unexpected merged reverse_zones: %+v", zones)
	}

	// applied_policy_version must remain unset/0 (never auto-synced).
	if raw, ok, _ := st.GetMeta(context.Background(), "applied_policy_version"); ok && raw != "" && raw != "0" {
		t.Fatalf("expected applied_policy_version to remain 0 (Pending Sync), got %q", raw)
	}
}

func TestJobManager_BoundsAndShutdown(t *testing.T) {
	st, mgr := newTestClusterStoreAndMgr(t)
	dialer := &stubDialer{}
	jm := NewJobManager(EngineConfig{}, dialer, st, mgr, 2*time.Second)

	// Retain at most 100 jobs.
	actor := auth.Claims{Username: "admin", Role: auth.RoleAdmin}
	var lastID string
	for i := 0; i < 105; i++ {
		j, err := jm.StartPreflight(context.Background(), TargetSpec{
			Host:         fmt.Sprintf("10.0.0.%d", i+1),
			Password:     "p",
			TrustHostKey: true,
		}, actor)
		if err != nil {
			t.Fatalf("StartPreflight %d failed: %v", i, err)
		}
		lastID = j.ID
		waitForJobDone(t, jm, j.ID)
	}
	jobs := jm.ListJobs()
	if len(jobs) != maxJobs {
		t.Fatalf("expected %d retained jobs, got %d", maxJobs, len(jobs))
	}
	if jobs[0].ID != lastID {
		t.Fatalf("expected newest job %q first, got %q", lastID, jobs[0].ID)
	}

	// Retain at most 2000 log lines per job.
	jm.mu.Lock()
	jm.jobs["log-cap-test"] = &jobEntry{
		job: ProvisionJob{ID: "log-cap-test", Kind: "preflight", Status: "running", Logs: []string{}},
	}
	jm.order = append(jm.order, "log-cap-test")
	jm.mu.Unlock()
	for i := 0; i < maxLogLines+150; i++ {
		jm.appendLog("log-cap-test", fmt.Sprintf("line-%d", i), TargetSpec{})
	}
	capped, ok := jm.GetJob("log-cap-test")
	if !ok || len(capped.Logs) != maxLogLines {
		t.Fatalf("expected %d capped log lines, got ok=%v len=%d", maxLogLines, ok, len(capped.Logs))
	}
	if capped.Logs[0] != "line-150" {
		t.Fatalf("expected oldest lines trimmed cleanly, got first=%q", capped.Logs[0])
	}

	// SubscribeLogs on already-finished job returns closed channel cleanly.
	backlog, ch, cancel, ok := jm.SubscribeLogs(lastID)
	if !ok || len(backlog) == 0 {
		t.Fatalf("expected backlog for finished job, got ok=%v len=%d", ok, len(backlog))
	}
	cancel()
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("expected closed channel for already-finished job")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out reading closed channel")
	}

	// Blocking dialer must cancel cleanly on Shutdown().
	started := make(chan struct{})
	blockingDialer := &stubDialer{
		dialFn: func(ctx context.Context, _ TargetSpec) (RemoteSession, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	jm2 := NewJobManager(EngineConfig{}, blockingDialer, st, mgr, time.Second)
	jBlock, err := jm2.StartPreflight(context.Background(), TargetSpec{Host: "10.9.9.9", Password: "p", TrustHostKey: true}, actor)
	if err != nil {
		t.Fatalf("StartPreflight blocking failed: %v", err)
	}
	<-started
	jm2.Shutdown()

	after, ok := jm2.GetJob(jBlock.ID)
	if !ok || after.Status != "failed" {
		t.Fatalf("expected canceled job to transition to failed on Shutdown, got %+v", after)
	}
	if _, err := jm2.StartPreflight(context.Background(), TargetSpec{Host: "10.9.9.10", Password: "p", TrustHostKey: true}, actor); !errors.Is(err, ErrJobManagerClosed) {
		t.Fatalf("expected ErrJobManagerClosed after Shutdown, got %v", err)
	}
}
