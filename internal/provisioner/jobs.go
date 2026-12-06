package provisioner

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/reverse"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	maxJobs                  = 100
	maxLogLines              = 2000
	defaultPreflightTimeout  = 2 * time.Minute
	defaultProvisionTimeout  = 15 * time.Minute
	defaultProvisionTokenTTL = 15 * time.Minute
	defaultPeerVerifyTimeout = 3 * time.Second
	auditPersistTimeout      = 2 * time.Second
	reverseZonesPolicyKey    = "reverse_zones"
	jobKindPreflight         = "preflight"
	jobKindProvision         = "provision"
	jobStatusRunning         = "running"
	jobStatusSucceeded       = "succeeded"
	jobStatusFailed          = "failed"
)

// ErrJobManagerClosed indicates the JobManager has been shut down and no longer accepts new jobs.
var ErrJobManagerClosed = errors.New("provisioner: job manager is closed")

// ProvisionJob represents the non-secret runtime state and live log stream of an async
// preflight or VPS provisioning job.
type ProvisionJob struct {
	ID        string           `json:"id"`
	Kind      string           `json:"kind"`
	Host      string           `json:"host"`
	NodeName  string           `json:"node_name,omitempty"`
	NodeRole  config.NodeRole  `json:"node_role,omitempty"`
	Arch      string           `json:"arch,omitempty"`
	Status    string           `json:"status"`
	CreatedAt int64            `json:"created_at"`
	UpdatedAt int64            `json:"updated_at"`
	CreatedBy string           `json:"created_by"`
	Logs      []string         `json:"logs"`
	Preflight *PreflightReport `json:"preflight,omitempty"`
	Result    *ProvisionResult `json:"result,omitempty"`
	Error     string           `json:"error,omitempty"`
}

type jobEntry struct {
	job       ProvisionJob
	subs      map[uint64]chan string
	nextSubID uint64
	done      bool
}

// JobManager coordinates bounded async preflight and zero-touch VPS provisioning jobs,
// live log subscriptions, secret redaction, and audit logging.
type JobManager struct {
	cfg         EngineConfig
	dialer      SessionDialer
	st          *store.Store
	mgr         *cluster.Manager
	peerTimeout time.Duration
	verifyFn    VerifyFunc

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	policyMu sync.Mutex
	mu       sync.RWMutex
	closed   bool
	jobs     map[string]*jobEntry
	order    []string
}

// NewJobManager constructs a JobManager for asynchronous SSH preflight and node provisioning.
func NewJobManager(
	cfg EngineConfig,
	dialer SessionDialer,
	st *store.Store,
	mgr *cluster.Manager,
	peerTimeout time.Duration,
) *JobManager {
	if peerTimeout <= 0 {
		peerTimeout = defaultPeerVerifyTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &JobManager{
		cfg:         cfg,
		dialer:      dialer,
		st:          st,
		mgr:         mgr,
		peerTimeout: peerTimeout,
		ctx:         ctx,
		cancel:      cancel,
		jobs:        make(map[string]*jobEntry),
		order:       make([]string, 0),
	}
}

// Shutdown cancels all active provisioning jobs and waits for background goroutines to exit.
func (m *JobManager) Shutdown() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		if m.cancel != nil {
			m.cancel()
		}
	}
	m.mu.Unlock()
	m.wg.Wait()
}

// StartPreflight validates target connectivity parameters and launches an async read-only preflight job.
func (m *JobManager) StartPreflight(ctx context.Context, spec TargetSpec, actor auth.Claims) (ProvisionJob, error) {
	defer spec.ClearSecrets()

	if err := checkContext(ctx); err != nil {
		return ProvisionJob{}, err
	}
	if m == nil || m.dialer == nil {
		return ProvisionJob{}, errors.New("provisioner: job manager is not configured")
	}

	normalizeTargetConn(&spec)
	if spec.Host == "" {
		return ProvisionJob{}, errors.New("provisioner: host is required")
	}
	if err := validateNoNul(spec.Host, "host"); err != nil {
		return ProvisionJob{}, err
	}

	jobID, err := newJobUUIDv4()
	if err != nil {
		return ProvisionJob{}, err
	}
	now := m.now().UTC().Unix()
	actorName := normalizeActor(actor)

	job := ProvisionJob{
		ID:        jobID,
		Kind:      jobKindPreflight,
		Host:      spec.Host,
		NodeName:  strings.TrimSpace(spec.NodeName),
		NodeRole:  spec.NodeRole,
		Arch:      strings.TrimSpace(spec.BinaryArch),
		Status:    jobStatusRunning,
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: actorName,
		Logs:      []string{},
	}

	jobSpec := spec
	if err := m.registerJobAndStart(job, func() {
		defer m.wg.Done()
		defer jobSpec.ClearSecrets()
		m.runPreflightJob(jobID, jobSpec, actor)
	}); err != nil {
		jobSpec.ClearSecrets()
		return ProvisionJob{}, err
	}
	return cloneProvisionJob(job), nil
}

// StartProvision validates target and node identity parameters, mints a single-use join token if
// omitted, and launches an async zero-touch VPS provisioning job.
func (m *JobManager) StartProvision(ctx context.Context, spec TargetSpec, actor auth.Claims) (ProvisionJob, error) {
	defer spec.ClearSecrets()

	if err := checkContext(ctx); err != nil {
		return ProvisionJob{}, err
	}
	if m == nil || m.dialer == nil {
		return ProvisionJob{}, errors.New("provisioner: job manager is not configured")
	}

	normalizeTargetConn(&spec)
	spec.NodeName = strings.TrimSpace(spec.NodeName)
	spec.AdvertiseAddr = strings.TrimSpace(spec.AdvertiseAddr)
	spec.JoinToken = strings.TrimSpace(spec.JoinToken)
	if spec.NodeRole == "" {
		spec.NodeRole = config.RoleResolver
	}

	var mintedTokenID string
	if spec.JoinToken == "" {
		if m.mgr == nil {
			return ProvisionJob{}, errors.New("provisioner: join_token is required when cluster manager is unavailable")
		}
		tokStr, tokMeta, err := m.mgr.CreateJoinToken(ctx, normalizeActor(actor), defaultProvisionTokenTTL, 1)
		if err != nil {
			return ProvisionJob{}, fmt.Errorf("provisioner: mint join token: %w", err)
		}
		spec.JoinToken = tokStr
		mintedTokenID = tokMeta.ID
	}

	if err := validateTargetSpec(&spec); err != nil {
		return ProvisionJob{}, err
	}

	jobID, err := newJobUUIDv4()
	if err != nil {
		return ProvisionJob{}, err
	}
	now := m.now().UTC().Unix()
	actorName := normalizeActor(actor)

	job := ProvisionJob{
		ID:        jobID,
		Kind:      jobKindProvision,
		Host:      spec.Host,
		NodeName:  spec.NodeName,
		NodeRole:  spec.NodeRole,
		Arch:      strings.TrimSpace(spec.BinaryArch),
		Status:    jobStatusRunning,
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: actorName,
		Logs:      []string{},
	}

	jobSpec := spec
	if err := m.registerJobAndStart(job, func() {
		defer m.wg.Done()
		defer jobSpec.ClearSecrets()
		m.runProvisionJob(jobID, jobSpec, actor, mintedTokenID)
	}); err != nil {
		jobSpec.ClearSecrets()
		return ProvisionJob{}, err
	}
	return cloneProvisionJob(job), nil
}

// GetJob returns a thread-safe snapshot of a job by ID.
func (m *JobManager) GetJob(id string) (ProvisionJob, bool) {
	if m == nil {
		return ProvisionJob{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.jobs[id]
	if !ok {
		return ProvisionJob{}, false
	}
	return cloneProvisionJob(entry.job), true
}

// ListJobs returns a non-nil slice of retained jobs ordered newest first.
func (m *JobManager) ListJobs() []ProvisionJob {
	out := make([]ProvisionJob, 0)
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	for i := len(m.order) - 1; i >= 0; i-- {
		if entry, ok := m.jobs[m.order[i]]; ok {
			out = append(out, cloneProvisionJob(entry.job))
		}
	}
	return out
}

// SubscribeLogs atomically returns the existing log backlog for id, a live log channel
// (closed automatically when the job finishes), and an unsubscribe callback.
func (m *JobManager) SubscribeLogs(id string) ([]string, <-chan string, func(), bool) {
	if m == nil {
		return nil, nil, nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.jobs[id]
	if !ok {
		return nil, nil, nil, false
	}
	backlog := append([]string(nil), entry.job.Logs...)
	if entry.done {
		closedCh := make(chan string)
		close(closedCh)
		return backlog, closedCh, func() {}, true
	}

	if entry.subs == nil {
		entry.subs = make(map[uint64]chan string)
	}
	subID := entry.nextSubID
	entry.nextSubID++
	ch := make(chan string, 256)
	entry.subs[subID] = ch

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			m.unsubscribe(id, subID)
		})
	}
	return backlog, ch, cancel, true
}

func (m *JobManager) unsubscribe(jobID string, subID uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.jobs[jobID]
	if !ok || entry.subs == nil {
		return
	}
	if ch, exists := entry.subs[subID]; exists {
		delete(entry.subs, subID)
		close(ch)
	}
}

func (m *JobManager) registerJobAndStart(job ProvisionJob, fn func()) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrJobManagerClosed
	}

	m.evictOldestIfFullLocked()
	m.jobs[job.ID] = &jobEntry{
		job:  cloneProvisionJob(job),
		subs: make(map[uint64]chan string),
	}
	m.order = append(m.order, job.ID)
	m.wg.Add(1)
	go fn()
	return nil
}

func (m *JobManager) evictOldestIfFullLocked() {
	for len(m.order) >= maxJobs {
		evictIdx := -1
		for i, id := range m.order {
			if e, ok := m.jobs[id]; ok && e.done {
				evictIdx = i
				break
			}
		}
		if evictIdx == -1 {
			evictIdx = 0
		}
		evictID := m.order[evictIdx]
		if e, ok := m.jobs[evictID]; ok {
			for subID, ch := range e.subs {
				delete(e.subs, subID)
				close(ch)
			}
			e.done = true
			delete(m.jobs, evictID)
		}
		m.order = append(m.order[:evictIdx], m.order[evictIdx+1:]...)
	}
}

func (m *JobManager) runPreflightJob(jobID string, spec TargetSpec, actor auth.Claims) {
	jobCtx, cancel := context.WithTimeout(m.ctx, defaultPreflightTimeout)
	defer cancel()

	logLine := func(line string) {
		m.appendLog(jobID, line, spec)
	}

	logLine(fmt.Sprintf("Connecting via SSH to %s:%d as %s", spec.Host, spec.Port, spec.Username))
	sess, err := m.dialer.Dial(jobCtx, spec)
	if err != nil {
		cleanErr := sanitizeError(err, spec)
		logLine("Preflight failed: " + cleanErr.Error())
		m.finishPreflight(jobID, nil, cleanErr)
		m.recordAudit(actor, spec, "node.preflight", spec.Host, map[string]any{
			"job_id": jobID,
			"host":   spec.Host,
			"port":   spec.Port,
			"status": jobStatusFailed,
			"error":  cleanErr.Error(),
		})
		return
	}
	defer func() { _ = sess.Close() }()

	report, err := RunPreflight(jobCtx, sess, spec.Host, logLine)
	if err != nil {
		cleanErr := sanitizeError(err, spec)
		logLine("Preflight failed: " + cleanErr.Error())
		m.finishPreflight(jobID, nil, cleanErr)
		m.recordAudit(actor, spec, "node.preflight", spec.Host, map[string]any{
			"job_id": jobID,
			"host":   spec.Host,
			"port":   spec.Port,
			"status": jobStatusFailed,
			"error":  cleanErr.Error(),
		})
		return
	}

	logLine(fmt.Sprintf(
		"Preflight completed: distro=%s pkg=%s arch=%s bind9=%t unbound=%t",
		report.Distro, report.PackageManager, report.Arch, report.Bind9Detected, report.UnboundInstalled,
	))
	m.finishPreflight(jobID, &report, nil)
	m.recordAudit(actor, spec, "node.preflight", spec.Host, map[string]any{
		"job_id":             jobID,
		"host":               spec.Host,
		"port":               spec.Port,
		"distro":             report.Distro,
		"package_manager":    report.PackageManager,
		"arch":               report.Arch,
		"bind9_detected":     report.Bind9Detected,
		"reverse_zone_count": len(report.ReverseZoneFiles),
		"unbound_installed":  report.UnboundInstalled,
		"status":             jobStatusSucceeded,
	})
}

func (m *JobManager) runProvisionJob(jobID string, spec TargetSpec, actor auth.Claims, mintedTokenID string) {
	jobCtx, cancel := context.WithTimeout(m.ctx, defaultProvisionTimeout)
	defer cancel()

	logLine := func(line string) {
		m.appendLog(jobID, line, spec)
	}

	logLine(fmt.Sprintf("Connecting via SSH to %s:%d as %s", spec.Host, spec.Port, spec.Username))
	sess, err := m.dialer.Dial(jobCtx, spec)
	if err != nil {
		cleanErr := sanitizeError(err, spec)
		logLine("Provisioning failed: " + cleanErr.Error())
		m.finishProvision(jobID, nil, cleanErr)
		m.recordAudit(actor, spec, "node.provision", spec.NodeName, map[string]any{
			"job_id":         jobID,
			"host":           spec.Host,
			"port":           spec.Port,
			"node_name":      spec.NodeName,
			"advertise_addr": spec.AdvertiseAddr,
			"node_role":      spec.NodeRole,
			"token_id":       mintedTokenID,
			"status":         jobStatusFailed,
			"error":          cleanErr.Error(),
		})
		return
	}
	defer func() { _ = sess.Close() }()

	res, err := ProvisionNode(jobCtx, m.cfg, sess, spec, nil, m.verifyFn, logLine)
	if err != nil {
		cleanErr := sanitizeError(err, spec)
		logLine("Provisioning failed: " + cleanErr.Error())
		var resPtr *ProvisionResult
		if res.NodeName != "" || res.RollbackPerformed || res.Bind9BackupPath != "" || len(res.ImportedReverseZones) > 0 {
			resCopy := res
			resPtr = &resCopy
		}
		m.finishProvision(jobID, resPtr, cleanErr)
		m.recordAudit(actor, spec, "node.provision", spec.NodeName, map[string]any{
			"job_id":             jobID,
			"host":               spec.Host,
			"port":               spec.Port,
			"node_name":          spec.NodeName,
			"advertise_addr":     spec.AdvertiseAddr,
			"node_role":          spec.NodeRole,
			"arch":               res.Arch,
			"rollback_performed": res.RollbackPerformed,
			"token_id":           mintedTokenID,
			"status":             jobStatusFailed,
			"error":              cleanErr.Error(),
		})
		return
	}

	if len(res.ImportedReverseZones) > 0 {
		mergedCount, newTargetVer, mergeErr := m.mergeImportedReverseZones(jobCtx, res.ImportedReverseZones)
		if mergeErr != nil {
			logLine("Warning: failed to merge imported BIND9 reverse zones into cluster policy: " + sanitizeError(mergeErr, spec).Error())
		} else if mergedCount > 0 {
			logLine(fmt.Sprintf(
				"Merged %d imported BIND9 reverse zone(s) into cluster policy %s (target_policy_version=%d; pending manual Sync Now)",
				mergedCount, reverseZonesPolicyKey, newTargetVer,
			))
		}
	}

	m.logOptionalPeerStatus(jobCtx, spec, logLine)

	resCopy := res
	m.finishProvision(jobID, &resCopy, nil)
	m.recordAudit(actor, spec, "node.provision", spec.NodeName, map[string]any{
		"job_id":                       jobID,
		"host":                         spec.Host,
		"port":                         spec.Port,
		"node_name":                    spec.NodeName,
		"advertise_addr":               spec.AdvertiseAddr,
		"node_role":                    spec.NodeRole,
		"arch":                         res.Arch,
		"bind9_backup_path":            res.Bind9BackupPath,
		"imported_reverse_zones_count": len(res.ImportedReverseZones),
		"rollback_performed":           res.RollbackPerformed,
		"token_id":                     mintedTokenID,
		"status":                       jobStatusSucceeded,
	})
}

func (m *JobManager) mergeImportedReverseZones(ctx context.Context, imported []reverse.BindImportResult) (int, int64, error) {
	if m.st == nil || m.mgr == nil || len(imported) == 0 {
		return 0, 0, nil
	}

	m.policyMu.Lock()
	defer m.policyMu.Unlock()

	var existing []edge.ReverseZoneSpec
	pol, err := m.st.GetClusterPolicy(ctx, reverseZonesPolicyKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, 0, err
	}
	if err == nil && strings.TrimSpace(pol.PayloadJSON) != "" && strings.TrimSpace(pol.PayloadJSON) != "null" {
		if unmarshalErr := json.Unmarshal([]byte(pol.PayloadJSON), &existing); unmarshalErr != nil {
			return 0, 0, fmt.Errorf("parse existing %s policy: %w", reverseZonesPolicyKey, unmarshalErr)
		}
	}

	seen := make(map[string]struct{}, len(existing))
	for _, z := range existing {
		seen[strings.ToLower(strings.TrimSpace(z.Zone))] = struct{}{}
	}

	added := 0
	for _, imp := range imported {
		key := strings.ToLower(strings.TrimSpace(imp.Zone.Zone))
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		existing = append(existing, imp.Zone)
		added++
	}
	if added == 0 {
		return 0, pol.Version, nil
	}

	payloadBytes, err := json.Marshal(existing)
	if err != nil {
		return 0, 0, fmt.Errorf("marshal merged %s policy: %w", reverseZonesPolicyKey, err)
	}
	maxVer, err := m.st.MaxTargetPolicyVersion(ctx)
	if err != nil {
		return 0, 0, err
	}
	lamport, err := m.st.NextLamport(ctx)
	if err != nil {
		return 0, 0, err
	}

	nextPol := store.ClusterPolicy{
		Key:            reverseZonesPolicyKey,
		PayloadJSON:    string(payloadBytes),
		Version:        maxVer + 1,
		UpdatedLamport: lamport,
		UpdatedBy:      m.mgr.SelfID(),
	}
	if err := m.st.UpsertClusterPolicy(ctx, nextPol); err != nil {
		return 0, 0, err
	}
	return added, nextPol.Version, nil
}

func (m *JobManager) logOptionalPeerStatus(ctx context.Context, spec TargetSpec, logLine func(string)) {
	if m.st == nil {
		return
	}
	peers, err := m.st.ListPeers(ctx, false)
	if err != nil {
		return
	}
	now := m.now().UTC()
	for _, p := range peers {
		if strings.EqualFold(p.Name, spec.NodeName) || strings.EqualFold(p.AdvertiseAddr, spec.AdvertiseAddr) {
			status := p.Status
			if m.mgr != nil {
				status = m.mgr.ComputePeerStatus(p, now)
			}
			logLine(fmt.Sprintf("Cluster peer %s (%s) status: %s", p.Name, p.NodeID, status))
			return
		}
	}
	logLine(fmt.Sprintf("Node %s provisioned; awaiting first mTLS gossip heartbeat", spec.NodeName))
}

func (m *JobManager) appendLog(jobID, line string, spec TargetSpec) {
	clean := redactSecrets(line, spec)
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.jobs[jobID]
	if !ok || entry.done {
		return
	}
	entry.job.Logs = append(entry.job.Logs, clean)
	if len(entry.job.Logs) > maxLogLines {
		excess := len(entry.job.Logs) - maxLogLines
		trimmed := make([]string, maxLogLines)
		copy(trimmed, entry.job.Logs[excess:])
		entry.job.Logs = trimmed
	}
	entry.job.UpdatedAt = m.now().UTC().Unix()

	for _, ch := range entry.subs {
		select {
		case ch <- clean:
		default:
		}
	}
}

func (m *JobManager) finishPreflight(jobID string, report *PreflightReport, runErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.jobs[jobID]
	if !ok || entry.done {
		return
	}
	if report != nil {
		repCopy := *report
		repCopy.ReverseZoneFiles = append([]string(nil), report.ReverseZoneFiles...)
		repCopy.Warnings = append([]string(nil), report.Warnings...)
		entry.job.Preflight = &repCopy
		if repCopy.Arch != "" {
			entry.job.Arch = repCopy.Arch
		}
	}
	if runErr != nil {
		entry.job.Status = jobStatusFailed
		entry.job.Error = runErr.Error()
	} else {
		entry.job.Status = jobStatusSucceeded
	}
	entry.job.UpdatedAt = m.now().UTC().Unix()
	closeEntrySubscribersLocked(entry)
}

func (m *JobManager) finishProvision(jobID string, res *ProvisionResult, runErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.jobs[jobID]
	if !ok || entry.done {
		return
	}
	if res != nil {
		resCopy := *res
		resCopy.ImportedReverseZones = append([]reverse.BindImportResult(nil), res.ImportedReverseZones...)
		entry.job.Result = &resCopy
		if resCopy.Arch != "" {
			entry.job.Arch = resCopy.Arch
		}
	}
	if runErr != nil {
		entry.job.Status = jobStatusFailed
		entry.job.Error = runErr.Error()
	} else {
		entry.job.Status = jobStatusSucceeded
	}
	entry.job.UpdatedAt = m.now().UTC().Unix()
	closeEntrySubscribersLocked(entry)
}

func closeEntrySubscribersLocked(entry *jobEntry) {
	entry.done = true
	for subID, ch := range entry.subs {
		delete(entry.subs, subID)
		close(ch)
	}
}

func (m *JobManager) recordAudit(actor auth.Claims, spec TargetSpec, action, target string, detail map[string]any) {
	if m.st == nil {
		return
	}
	id, err := newJobUUIDv4()
	if err != nil {
		return
	}
	detailBytes, err := json.Marshal(detail)
	if err != nil {
		detailBytes = []byte("{}")
	}
	cleanDetail := redactSecrets(string(detailBytes), spec)

	selfID := ""
	if m.mgr != nil {
		selfID = m.mgr.SelfID()
	}
	role := string(actor.Role)
	if role == "" {
		role = string(auth.RoleAdmin)
	}

	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(m.ctx), auditPersistTimeout)
	defer cancel()

	_ = m.st.InsertAuditLog(auditCtx, store.AuditLog{
		ID:           id,
		TS:           m.now().UTC().Unix(),
		Actor:        normalizeActor(actor),
		ActorRole:    role,
		NodeID:       selfID,
		Action:       action,
		Target:       redactSecrets(target, spec),
		DetailJSON:   cleanDetail,
		OriginNodeID: selfID,
	})
}

func (m *JobManager) now() time.Time {
	if m != nil && m.cfg.Now != nil {
		return m.cfg.Now()
	}
	return time.Now()
}

func cloneProvisionJob(j ProvisionJob) ProvisionJob {
	cp := j
	if j.Logs != nil {
		cp.Logs = append([]string(nil), j.Logs...)
	} else {
		cp.Logs = []string{}
	}
	if j.Preflight != nil {
		p := *j.Preflight
		p.ReverseZoneFiles = append([]string(nil), j.Preflight.ReverseZoneFiles...)
		p.Warnings = append([]string(nil), j.Preflight.Warnings...)
		cp.Preflight = &p
	}
	if j.Result != nil {
		r := *j.Result
		r.ImportedReverseZones = append([]reverse.BindImportResult(nil), j.Result.ImportedReverseZones...)
		cp.Result = &r
	}
	return cp
}

func normalizeTargetConn(spec *TargetSpec) {
	spec.Host = strings.TrimSpace(spec.Host)
	if spec.Port <= 0 {
		spec.Port = 22
	}
	spec.Username = strings.TrimSpace(spec.Username)
	if spec.Username == "" {
		spec.Username = "root"
	}
}

func normalizeActor(actor auth.Claims) string {
	name := strings.TrimSpace(actor.Username)
	if name == "" {
		return "system"
	}
	return name
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func newJobUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
