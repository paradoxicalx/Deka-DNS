package provisioner

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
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
	maxPeerStatusWait        = 2 * time.Second
	peerStatusPollInterval   = 50 * time.Millisecond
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

	mu     sync.RWMutex
	closed bool
	jobs   map[string]*jobEntry
	order  []string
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

func (m *JobManager) isClosed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.closed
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
	if m.isClosed() {
		return ProvisionJob{}, ErrJobManagerClosed
	}

	if err := validateTargetConnFields(&spec); err != nil {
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
	if m.isClosed() {
		return ProvisionJob{}, ErrJobManagerClosed
	}

	if err := validateProvisionPreToken(&spec); err != nil {
		return ProvisionJob{}, err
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
		m.revokeMintedToken(mintedTokenID)
		return ProvisionJob{}, err
	}

	jobID, err := newJobUUIDv4()
	if err != nil {
		m.revokeMintedToken(mintedTokenID)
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
		m.revokeMintedToken(mintedTokenID)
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
		m.revokeMintedToken(mintedTokenID)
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
		m.revokeMintedToken(mintedTokenID)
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

func (m *JobManager) revokeMintedToken(tokenID string) {
	if m == nil || m.st == nil || strings.TrimSpace(tokenID) == "" {
		return
	}
	revCtx, cancel := context.WithTimeout(context.WithoutCancel(m.ctx), auditPersistTimeout)
	defer cancel()
	_ = m.st.RevokeJoinToken(revCtx, tokenID)
}

func (m *JobManager) mergeImportedReverseZones(ctx context.Context, imported []reverse.BindImportResult) (int, int64, error) {
	if m.st == nil || m.mgr == nil || len(imported) == 0 {
		return 0, 0, nil
	}

	var added int
	pol, err := m.st.ApplyPolicyTransform(ctx, reverseZonesPolicyKey, m.mgr.SelfID(), func(existingPol *store.ClusterPolicy) (string, error) {
		var existing []edge.ReverseZoneSpec
		if existingPol != nil && strings.TrimSpace(existingPol.PayloadJSON) != "" && strings.TrimSpace(existingPol.PayloadJSON) != "null" {
			if unmarshalErr := json.Unmarshal([]byte(existingPol.PayloadJSON), &existing); unmarshalErr != nil {
				return "", fmt.Errorf("parse existing %s policy: %w", reverseZonesPolicyKey, unmarshalErr)
			}
		}

		seen := make(map[string]struct{}, len(existing))
		for _, z := range existing {
			seen[strings.ToLower(strings.TrimSpace(z.Zone))] = struct{}{}
		}

		added = 0
		for _, imp := range imported {
			key := strings.ToLower(strings.TrimSpace(imp.Zone.Zone))
			if key == "" {
				continue
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			existing = append(existing, cloneReverseZoneSpec(imp.Zone))
			added++
		}
		if added == 0 {
			return "", store.ErrPolicyUnchanged
		}

		payloadBytes, marshalErr := json.Marshal(existing)
		if marshalErr != nil {
			return "", fmt.Errorf("marshal merged %s policy: %w", reverseZonesPolicyKey, marshalErr)
		}
		return string(payloadBytes), nil
	})
	if err != nil {
		return 0, 0, err
	}
	return added, pol.Version, nil
}

func (m *JobManager) logOptionalPeerStatus(ctx context.Context, spec TargetSpec, logLine func(string)) {
	if m.st == nil {
		return
	}

	waitBudget := m.peerTimeout
	if waitBudget <= 0 {
		waitBudget = defaultPeerVerifyTimeout
	}
	if waitBudget > maxPeerStatusWait {
		waitBudget = maxPeerStatusWait
	}

	pollCtx, cancel := context.WithTimeout(ctx, waitBudget)
	defer cancel()

	var lastFound *store.Peer
	var lastStatus string
	checkOnce := func() bool {
		peers, err := m.st.ListPeers(pollCtx, false)
		if err != nil {
			return false
		}
		now := m.now().UTC()
		for i := range peers {
			p := peers[i]
			if strings.EqualFold(p.Name, spec.NodeName) || strings.EqualFold(p.AdvertiseAddr, spec.AdvertiseAddr) {
				status := p.Status
				if m.mgr != nil {
					status = m.mgr.ComputePeerStatus(p, now)
				}
				pCopy := p
				lastFound = &pCopy
				lastStatus = status
				return strings.EqualFold(status, "online")
			}
		}
		return false
	}

	if checkOnce() && lastFound != nil {
		logLine(fmt.Sprintf("Cluster peer %s (%s) status: %s", lastFound.Name, lastFound.NodeID, lastStatus))
		return
	}

	ticker := time.NewTicker(peerStatusPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-pollCtx.Done():
			if lastFound != nil {
				logLine(fmt.Sprintf("Cluster peer %s (%s) status: %s", lastFound.Name, lastFound.NodeID, lastStatus))
				return
			}
			logLine(fmt.Sprintf("Node %s provisioned; awaiting first mTLS gossip heartbeat", spec.NodeName))
			return
		case <-ticker.C:
			if checkOnce() && lastFound != nil {
				logLine(fmt.Sprintf("Cluster peer %s (%s) status: %s", lastFound.Name, lastFound.NodeID, lastStatus))
				return
			}
		}
	}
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
		resCopy := cloneProvisionResult(*res)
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
	sanitized := sanitizeAuditDetail(detail, spec)
	detailBytes, err := json.Marshal(sanitized)
	if err != nil {
		detailBytes = []byte("{}")
	}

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
		DetailJSON:   string(detailBytes),
		OriginNodeID: selfID,
	})
}

func sanitizeAuditDetail(detail map[string]any, spec TargetSpec) map[string]any {
	if detail == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(detail))
	for k, v := range detail {
		out[k] = sanitizeAuditValue(v, spec)
	}
	return out
}

func sanitizeAuditValue(v any, spec TargetSpec) any {
	switch val := v.(type) {
	case string:
		return redactSecrets(val, spec)
	case config.NodeRole:
		return config.NodeRole(redactSecrets(string(val), spec))
	case []string:
		cp := make([]string, len(val))
		for i, s := range val {
			cp[i] = redactSecrets(s, spec)
		}
		return cp
	case map[string]any:
		return sanitizeAuditDetail(val, spec)
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = sanitizeAuditValue(item, spec)
		}
		return cp
	default:
		return v
	}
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
		r := cloneProvisionResult(*j.Result)
		cp.Result = &r
	}
	return cp
}

func cloneProvisionResult(r ProvisionResult) ProvisionResult {
	cp := r
	if r.ImportedReverseZones != nil {
		cp.ImportedReverseZones = make([]reverse.BindImportResult, len(r.ImportedReverseZones))
		for i, imp := range r.ImportedReverseZones {
			cp.ImportedReverseZones[i] = cloneBindImportResult(imp)
		}
	}
	return cp
}

func cloneBindImportResult(imp reverse.BindImportResult) reverse.BindImportResult {
	cp := imp
	cp.Zone = cloneReverseZoneSpec(imp.Zone)
	return cp
}

func cloneReverseZoneSpec(z edge.ReverseZoneSpec) edge.ReverseZoneSpec {
	cp := z
	cp.NSRecords = slices.Clone(z.NSRecords)
	if z.Glue != nil {
		cp.Glue = make([]edge.GlueSpec, len(z.Glue))
		for i, g := range z.Glue {
			cp.Glue[i] = edge.GlueSpec{
				Name: g.Name,
				IPv4: slices.Clone(g.IPv4),
				IPv6: slices.Clone(g.IPv6),
			}
		}
	}
	if z.AutoPTRTemplate != nil {
		tpl := *z.AutoPTRTemplate
		cp.AutoPTRTemplate = &tpl
	}
	cp.Overrides = maps.Clone(z.Overrides)
	return cp
}

func validateTargetConnFields(spec *TargetSpec) error {
	if spec.Port < 0 || spec.Port > 65535 {
		return errors.New("provisioner: port must be between 1 and 65535")
	}
	spec.Host = strings.TrimSpace(spec.Host)
	if spec.Host == "" {
		return errors.New("provisioner: host is required")
	}
	if spec.Port == 0 {
		spec.Port = 22
	}
	spec.Username = strings.TrimSpace(spec.Username)
	if spec.Username == "" {
		spec.Username = "root"
	}
	spec.HostKeyFingerprint = strings.TrimSpace(spec.HostKeyFingerprint)

	for _, field := range []struct {
		name string
		val  string
	}{
		{"host", spec.Host},
		{"username", spec.Username},
		{"host_key_fingerprint", spec.HostKeyFingerprint},
	} {
		if err := validateNoNul(field.val, field.name); err != nil {
			return err
		}
	}
	return nil
}

func validateProvisionPreToken(spec *TargetSpec) error {
	if err := validateTargetConnFields(spec); err != nil {
		return err
	}
	spec.NodeName = strings.TrimSpace(spec.NodeName)
	spec.AdvertiseAddr = strings.TrimSpace(spec.AdvertiseAddr)
	spec.JoinToken = strings.TrimSpace(spec.JoinToken)
	if spec.NodeName == "" {
		return errors.New("provisioner: node_name is required")
	}
	if spec.AdvertiseAddr == "" {
		return errors.New("provisioner: advertise_addr is required")
	}
	if spec.NodeRole == "" {
		spec.NodeRole = config.RoleResolver
	}
	switch spec.NodeRole {
	case config.RoleRPZPuller, config.RoleRPZMirror, config.RoleResolver:
	default:
		return fmt.Errorf("provisioner: invalid node_role %q", spec.NodeRole)
	}
	for _, field := range []struct {
		name string
		val  string
	}{
		{"node_name", spec.NodeName},
		{"advertise_addr", spec.AdvertiseAddr},
		{"join_token", spec.JoinToken},
	} {
		if err := validateNoNul(field.val, field.name); err != nil {
			return err
		}
	}
	return nil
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
