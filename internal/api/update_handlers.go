package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/updater"
)

const clusterUpdateStateFile = "cluster-update-state.json"

// SetAppVersion records the running control-plane binary version reported by LocalInfo.
func (s *Server) SetAppVersion(v string) {
	s.clusterUpdMu.Lock()
	s.appVersion = updater.NormalizeVersion(v)
	s.clusterUpdMu.Unlock()
}

func (s *Server) getAppVersion() string {
	s.clusterUpdMu.Lock()
	defer s.clusterUpdMu.Unlock()
	return s.appVersion
}

// SetDataDir sets the data directory used to persist rolling cluster-update state across restarts.
func (s *Server) SetDataDir(dir string) {
	s.clusterUpdMu.Lock()
	s.dataDir = strings.TrimSpace(dir)
	s.loadClusterUpdateJobLocked()
	s.clusterUpdMu.Unlock()
}

// SetUpdater attaches the node-local binary updater service.
func (s *Server) SetUpdater(u *updater.Service) {
	s.updaterSvc.Store(u)
}

func (s *Server) getUpdater() *updater.Service {
	return s.updaterSvc.Load()
}

// TriggerUpdateRequest specifies parameters for applying an update on one node or across the cluster.
type TriggerUpdateRequest struct {
	TargetVersion string   `json:"target_version"`
	Component     string   `json:"component"`
	NodeIDs       []string `json:"node_ids,omitempty"`
}

// ClusterUpdateNodeStatus describes version, capability, and update status for one cluster peer.
type ClusterUpdateNodeStatus struct {
	NodeID           string             `json:"node_id"`
	Name             string             `json:"name"`
	Role             string             `json:"role"`
	AdvertiseAddr    string             `json:"advertise_addr"`
	IsSelf           bool               `json:"is_self"`
	Status           string             `json:"status"`
	CurrentVersion   string             `json:"current_version,omitempty"`
	Arch             string             `json:"arch,omitempty"`
	CanSelfUpdate    bool               `json:"can_self_update"`
	SelfUpdateReason string             `json:"self_update_reason,omitempty"`
	UpdateAvailable  bool               `json:"update_available"`
	Job              *updater.UpdateJob `json:"job,omitempty"`
	Error            string             `json:"error,omitempty"`
}

// ClusterUpdateNodeStep tracks one peer's progress inside a ClusterUpdateJob.
type ClusterUpdateNodeStep struct {
	NodeID        string `json:"node_id"`
	Name          string `json:"name"`
	AdvertiseAddr string `json:"advertise_addr"`
	IsSelf        bool   `json:"is_self"`
	FromVersion   string `json:"from_version"`
	ToVersion     string `json:"to_version"`
	State         string `json:"state"`
	Message       string `json:"message,omitempty"`
	Error         string `json:"error,omitempty"`
	StartedAt     int64  `json:"started_at,omitempty"`
	FinishedAt    int64  `json:"finished_at,omitempty"`
}

// ClusterUpdateJob tracks an ordered rolling update across cluster peers.
type ClusterUpdateJob struct {
	ID            string                  `json:"id"`
	TargetVersion string                  `json:"target_version"`
	Component     string                  `json:"component"`
	State         string                  `json:"state"`
	StartedBy     string                  `json:"started_by,omitempty"`
	StartedAt     int64                   `json:"started_at"`
	FinishedAt    int64                   `json:"finished_at,omitempty"`
	Nodes         []ClusterUpdateNodeStep `json:"nodes"`
}

// ClusterUpdateStatusResponse aggregates latest release metadata, peer versions, and any rolling job.
type ClusterUpdateStatusResponse struct {
	ClusterID     string                    `json:"cluster_id"`
	Repo          string                    `json:"repo"`
	LatestVersion string                    `json:"latest_version,omitempty"`
	Release       *updater.ReleaseInfo      `json:"release,omitempty"`
	CheckedAt     int64                     `json:"checked_at,omitempty"`
	CheckError    string                    `json:"check_error,omitempty"`
	TotalNodes    int                       `json:"total_nodes"`
	OnlineNodes   int                       `json:"online_nodes"`
	OutdatedNodes int                       `json:"outdated_nodes"`
	Nodes         []ClusterUpdateNodeStatus `json:"nodes"`
	ClusterJob    *ClusterUpdateJob         `json:"cluster_job,omitempty"`
}

func (s *Server) handleLocalUpdateStatus(w http.ResponseWriter, r *http.Request) {
	upd := s.getUpdater()
	if upd == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "updater service is not configured")
		return
	}
	force := parseQueryBool(r.URL.Query().Get("force"))
	skipRemote := parseQueryBool(r.URL.Query().Get("skip_remote"))

	st := upd.Check(r.Context(), force, skipRemote)
	st.NodeID = s.mgr.SelfID()
	st.NodeName = s.mgr.NodeName()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleLocalUpdateApply(w http.ResponseWriter, r *http.Request) {
	upd := s.getUpdater()
	if upd == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "updater service is not configured")
		return
	}

	var req TriggerUpdateRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	job, err := upd.StartApply(ctx, req.TargetVersion, req.Component, claims.Username)
	if err != nil {
		switch {
		case errors.Is(err, updater.ErrUpdateInProgress):
			writeError(w, http.StatusConflict, "UPDATE_IN_PROGRESS", err.Error())
		case errors.Is(err, updater.ErrSelfUpdateDisabled), errors.Is(err, updater.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "UPDATE_ERROR", err.Error())
		}
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "node.update_start", s.mgr.SelfID(), map[string]any{
		"job_id":         job.ID,
		"target_version": job.TargetVersion,
		"component":      job.Component,
	})
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleClusterUpdatesStatus(w http.ResponseWriter, r *http.Request) {
	upd := s.getUpdater()
	if upd == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "updater service is not configured")
		return
	}

	ctx := r.Context()
	force := parseQueryBool(r.URL.Query().Get("force"))
	localCheck := upd.Check(ctx, force, false)

	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)
	nodeStatuses := s.probePeerUpdateStatuses(ctx, peers, claims, localCheck)

	onlineCount := 0
	outdatedCount := 0
	for i := range nodeStatuses {
		if nodeStatuses[i].Status == "online" {
			onlineCount++
			if localCheck.LatestVersion != "" && updater.IsNewer(localCheck.LatestVersion, nodeStatuses[i].CurrentVersion) {
				nodeStatuses[i].UpdateAvailable = true
				outdatedCount++
			}
		}
	}

	jobSnapshot := s.reconcileAndSnapshotClusterJob(localCheck.CurrentVersion)

	writeJSON(w, http.StatusOK, ClusterUpdateStatusResponse{
		ClusterID:     s.mgr.ClusterID(),
		Repo:          localCheck.Repo,
		LatestVersion: localCheck.LatestVersion,
		Release:       localCheck.Release,
		CheckedAt:     localCheck.CheckedAt,
		CheckError:    localCheck.CheckError,
		TotalNodes:    len(peers),
		OnlineNodes:   onlineCount,
		OutdatedNodes: outdatedCount,
		Nodes:         nodeStatuses,
		ClusterJob:    jobSnapshot,
	})
}

func (s *Server) handleClusterUpdatesApply(w http.ResponseWriter, r *http.Request) {
	upd := s.getUpdater()
	if upd == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "updater service is not configured")
		return
	}

	var req TriggerUpdateRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	comp := strings.ToLower(strings.TrimSpace(req.Component))
	if comp == "" {
		comp = "all"
	}
	switch comp {
	case "all", "deka-dns", "deka-edge":
	default:
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "component must be all, deka-dns, or deka-edge")
		return
	}

	s.clusterUpdMu.Lock()
	if s.clusterUpdJob != nil && s.clusterUpdJob.State == "running" {
		s.clusterUpdMu.Unlock()
		writeError(w, http.StatusConflict, "UPDATE_IN_PROGRESS", "a cluster rolling update is already running")
		return
	}
	s.clusterUpdMu.Unlock()

	ctx := r.Context()
	targetVer := strings.TrimSpace(req.TargetVersion)
	var localCheck updater.LocalUpdateStatus
	if targetVer == "" || strings.EqualFold(targetVer, "latest") {
		localCheck = upd.Check(ctx, true, false)
		if localCheck.LatestVersion == "" {
			msg := localCheck.CheckError
			if msg == "" {
				msg = "unable to resolve latest release from GitHub"
			}
			writeError(w, http.StatusBadGateway, "RELEASE_CHECK_FAILED", msg)
			return
		}
		targetVer = localCheck.LatestVersion
	} else {
		targetVer = updater.NormalizeVersion(targetVer)
		if !updater.IsValidTag(targetVer) {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", fmt.Sprintf("invalid target_version %q", req.TargetVersion))
			return
		}
		localCheck = upd.Check(ctx, false, true)
	}

	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	nodeStatuses := s.probePeerUpdateStatuses(ctx, peers, claimsOrSystem(ctx), localCheck)

	var filterSet map[string]struct{}
	if len(req.NodeIDs) > 0 {
		filterSet = make(map[string]struct{}, len(req.NodeIDs))
		for _, id := range req.NodeIDs {
			trimmed := strings.TrimSpace(id)
			if trimmed != "" {
				filterSet[trimmed] = struct{}{}
			}
		}
	}

	// Order remote peers first (alphabetically by name/id), and put self last so the
	// coordinator and browser session remain up until every peer has been updated.
	sort.SliceStable(nodeStatuses, func(i, j int) bool {
		if nodeStatuses[i].IsSelf != nodeStatuses[j].IsSelf {
			return !nodeStatuses[i].IsSelf
		}
		if nodeStatuses[i].Name != nodeStatuses[j].Name {
			return nodeStatuses[i].Name < nodeStatuses[j].Name
		}
		return nodeStatuses[i].NodeID < nodeStatuses[j].NodeID
	})

	now := time.Now().UTC().Unix()
	steps := make([]ClusterUpdateNodeStep, 0, len(nodeStatuses))
	peerByID := make(map[string]store.Peer, len(peers))
	for _, p := range peers {
		peerByID[p.NodeID] = p
	}

	queuedCount := 0
	failedCount := 0
	for _, ns := range nodeStatuses {
		if filterSet != nil {
			if _, ok := filterSet[ns.NodeID]; !ok {
				continue
			}
		}
		step := ClusterUpdateNodeStep{
			NodeID:        ns.NodeID,
			Name:          ns.Name,
			AdvertiseAddr: ns.AdvertiseAddr,
			IsSelf:        ns.IsSelf,
			FromVersion:   ns.CurrentVersion,
			ToVersion:     targetVer,
		}
		switch {
		case ns.Status != "online":
			step.State = "skipped"
			step.Message = "Node offline / unreachable"
			step.FinishedAt = now
		case updater.NormalizeVersion(ns.CurrentVersion) == updater.NormalizeVersion(targetVer):
			step.State = "skipped"
			step.Message = "Already up to date"
			step.FinishedAt = now
		case !ns.CanSelfUpdate:
			step.State = "failed"
			step.Error = ns.SelfUpdateReason
			step.Message = "Self-update unavailable"
			step.FinishedAt = now
			failedCount++
		default:
			step.State = "queued"
			step.Message = "Waiting in rolling queue"
			queuedCount++
		}
		steps = append(steps, step)
	}

	jobID, err := newClusterUpdateID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)
	job := &ClusterUpdateJob{
		ID:            jobID,
		TargetVersion: targetVer,
		Component:     comp,
		State:         "running",
		StartedBy:     claims.Username,
		StartedAt:     now,
		Nodes:         steps,
	}

	if queuedCount == 0 {
		job.FinishedAt = now
		if failedCount > 0 {
			job.State = "completed_with_errors"
		} else {
			job.State = "completed"
		}
	}

	s.clusterUpdMu.Lock()
	if s.clusterUpdJob != nil && s.clusterUpdJob.State == "running" {
		s.clusterUpdMu.Unlock()
		writeError(w, http.StatusConflict, "UPDATE_IN_PROGRESS", "a cluster rolling update is already running")
		return
	}
	s.clusterUpdJob = job
	s.persistClusterUpdateJobLocked()
	jobResp := cloneClusterUpdateJob(job)
	s.clusterUpdMu.Unlock()

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.update_all_start", s.mgr.ClusterID(), map[string]any{
		"job_id":         jobID,
		"target_version": targetVer,
		"component":      comp,
		"queued_nodes":   queuedCount,
	})

	if queuedCount == 0 {
		writeJSON(w, http.StatusOK, jobResp)
		return
	}

	go s.runClusterRollingUpdate(jobID, targetVer, comp, claims, peerByID)
	writeJSON(w, http.StatusAccepted, jobResp)
}

func claimsOrSystem(ctx context.Context) auth.Claims {
	claims, ok := auth.ClaimsFromContext(ctx)
	if !ok {
		return auth.Claims{Username: "system", Role: auth.RoleAdmin}
	}
	return claims
}

func (s *Server) probePeerUpdateStatuses(
	ctx context.Context,
	peers []store.Peer,
	claims auth.Claims,
	localCheck updater.LocalUpdateStatus,
) []ClusterUpdateNodeStatus {
	selfID := s.mgr.SelfID()
	results := make([]ClusterUpdateNodeStatus, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func(idx int, p store.Peer) {
			defer wg.Done()
			if p.NodeID == selfID {
				results[idx] = ClusterUpdateNodeStatus{
					NodeID:           p.NodeID,
					Name:             s.mgr.NodeName(),
					Role:             string(s.mgr.Role()),
					AdvertiseAddr:    s.mgr.AdvertiseAddr(),
					IsSelf:           true,
					Status:           "online",
					CurrentVersion:   localCheck.CurrentVersion,
					Arch:             localCheck.Arch,
					CanSelfUpdate:    localCheck.CanSelfUpdate,
					SelfUpdateReason: localCheck.SelfUpdateReason,
					Job:              localCheck.Job,
				}
				return
			}

			peerCtx, cancel := context.WithTimeout(ctx, s.peerTimeout())
			defer cancel()
			var st updater.LocalUpdateStatus
			err := s.callPeerJSONWithLimit(
				peerCtx,
				p,
				claims,
				http.MethodGet,
				"/api/v1/local/update/status",
				url.Values{"skip_remote": {"1"}},
				nil,
				&st,
				4<<20,
			)
			if err != nil {
				results[idx] = ClusterUpdateNodeStatus{
					NodeID:        p.NodeID,
					Name:          p.Name,
					Role:          p.Role,
					AdvertiseAddr: p.AdvertiseAddr,
					IsSelf:        false,
					Status:        "offline",
					Error:         err.Error(),
				}
				return
			}
			results[idx] = ClusterUpdateNodeStatus{
				NodeID:           p.NodeID,
				Name:             firstNonEmpty(st.NodeName, p.Name, p.NodeID),
				Role:             p.Role,
				AdvertiseAddr:    p.AdvertiseAddr,
				IsSelf:           false,
				Status:           "online",
				CurrentVersion:   st.CurrentVersion,
				Arch:             st.Arch,
				CanSelfUpdate:    st.CanSelfUpdate,
				SelfUpdateReason: st.SelfUpdateReason,
				Job:              st.Job,
			}
		}(i, peer)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Name != results[j].Name {
			return results[i].Name < results[j].Name
		}
		return results[i].NodeID < results[j].NodeID
	})
	return results
}

func (s *Server) runClusterRollingUpdate(
	jobID, targetVer, component string,
	claims auth.Claims,
	peerByID map[string]store.Peer,
) {
	pollInterval := s.updatePollInterval
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	nodeTimeout := s.updateNodeTimeout
	if nodeTimeout <= 0 {
		nodeTimeout = 180 * time.Second
	}

	reqBytes, _ := json.Marshal(TriggerUpdateRequest{
		TargetVersion: targetVer,
		Component:     component,
	})

	updateStep := func(nodeID string, fn func(st *ClusterUpdateNodeStep)) {
		s.clusterUpdMu.Lock()
		defer s.clusterUpdMu.Unlock()
		if s.clusterUpdJob == nil || s.clusterUpdJob.ID != jobID {
			return
		}
		for i := range s.clusterUpdJob.Nodes {
			if s.clusterUpdJob.Nodes[i].NodeID == nodeID {
				fn(&s.clusterUpdJob.Nodes[i])
				break
			}
		}
		s.persistClusterUpdateJobLocked()
	}

	s.clusterUpdMu.Lock()
	var stepIDs []string
	if s.clusterUpdJob != nil && s.clusterUpdJob.ID == jobID {
		for _, n := range s.clusterUpdJob.Nodes {
			if n.State == "queued" {
				stepIDs = append(stepIDs, n.NodeID)
			}
		}
	}
	s.clusterUpdMu.Unlock()

	selfID := s.mgr.SelfID()
	for _, nodeID := range stepIDs {
		now := time.Now().UTC().Unix()
		updateStep(nodeID, func(st *ClusterUpdateNodeStep) {
			st.State = "updating"
			st.Message = "Triggering update..."
			st.StartedAt = now
		})

		if nodeID == selfID {
			upd := s.getUpdater()
			if upd == nil {
				updateStep(nodeID, func(st *ClusterUpdateNodeStep) {
					st.State = "failed"
					st.Error = "updater service unavailable"
					st.FinishedAt = time.Now().UTC().Unix()
				})
				continue
			}
			applyCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, err := upd.StartApply(applyCtx, targetVer, component, claims.Username)
			cancel()
			if err != nil {
				updateStep(nodeID, func(st *ClusterUpdateNodeStep) {
					st.State = "failed"
					st.Error = err.Error()
					st.Message = "Failed to start self-update"
					st.FinishedAt = time.Now().UTC().Unix()
				})
				continue
			}

			deadline := time.Now().Add(nodeTimeout)
			done := false
			for time.Now().Before(deadline) {
				time.Sleep(pollInterval)
				st := upd.Check(context.Background(), false, true)
				if st.Job == nil {
					continue
				}
				switch st.Job.State {
				case updater.JobCompleted:
					updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
						step.State = "completed"
						step.Message = st.Job.Message
						step.FinishedAt = time.Now().UTC().Unix()
					})
					done = true
				case updater.JobFailed:
					updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
						step.State = "failed"
						step.Error = st.Job.Error
						step.Message = st.Job.Message
						step.FinishedAt = time.Now().UTC().Unix()
					})
					done = true
				case updater.JobRestarting:
					updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
						step.State = "restarting"
						step.Message = st.Job.Message
					})
					if len(st.Job.Changed) > 0 && containsStr(st.Job.Changed, "deka-dns") {
						// Self control plane is restarting; next process boot will reconcile completion.
						done = true
					}
				default:
					updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
						step.State = "updating"
						step.Message = st.Job.Message
					})
				}
				if done {
					break
				}
			}
			if !done {
				updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
					step.State = "failed"
					step.Error = "timed out waiting for self-update"
					step.FinishedAt = time.Now().UTC().Unix()
				})
			}
			continue
		}

		peer, ok := peerByID[nodeID]
		if !ok {
			updateStep(nodeID, func(st *ClusterUpdateNodeStep) {
				st.State = "failed"
				st.Error = "peer metadata missing"
				st.FinishedAt = time.Now().UTC().Unix()
			})
			continue
		}

		var applyJob updater.UpdateJob
		applyCtx, applyCancel := context.WithTimeout(context.Background(), max(s.peerTimeout()*2, 10*time.Second))
		applyErr := s.callPeerJSONWithLimit(applyCtx, peer, claims, http.MethodPost, "/api/v1/local/update/apply", nil, reqBytes, &applyJob, 1<<20)
		applyCancel()
		if applyErr != nil {
			updateStep(nodeID, func(st *ClusterUpdateNodeStep) {
				st.State = "failed"
				st.Error = applyErr.Error()
				st.Message = "Failed to trigger update on peer"
				st.FinishedAt = time.Now().UTC().Unix()
			})
			continue
		}

		deadline := time.Now().Add(nodeTimeout)
		finished := false
		for time.Now().Before(deadline) {
			time.Sleep(pollInterval)

			pollCtx, pollCancel := context.WithTimeout(context.Background(), max(s.peerTimeout(), 5*time.Second))
			var peerStatus updater.LocalUpdateStatus
			pollErr := s.callPeerJSONWithLimit(
				pollCtx,
				peer,
				claims,
				http.MethodGet,
				"/api/v1/local/update/status",
				url.Values{"skip_remote": {"1"}},
				nil,
				&peerStatus,
				1<<20,
			)
			pollCancel()

			if pollErr != nil {
				updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
					step.State = "waiting_reconnect"
					step.Message = "Waiting for node to restart and reconnect..."
				})
				continue
			}

			if peerStatus.Job != nil && peerStatus.Job.State == updater.JobFailed {
				updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
					step.State = "failed"
					step.Error = peerStatus.Job.Error
					step.Message = peerStatus.Job.Message
					step.FinishedAt = time.Now().UTC().Unix()
				})
				finished = true
				break
			}

			verMatches := updater.NormalizeVersion(peerStatus.CurrentVersion) == updater.NormalizeVersion(targetVer)
			jobDone := peerStatus.Job == nil || peerStatus.Job.State == updater.JobCompleted || peerStatus.Job.State == updater.JobIdle
			if verMatches && jobDone {
				updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
					step.State = "completed"
					step.Message = "Updated to " + updater.NormalizeVersion(peerStatus.CurrentVersion)
					step.FinishedAt = time.Now().UTC().Unix()
				})
				finished = true
				break
			}

			if peerStatus.Job != nil && peerStatus.Job.State == updater.JobRestarting {
				updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
					step.State = "restarting"
					step.Message = peerStatus.Job.Message
				})
			} else if peerStatus.Job != nil {
				updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
					step.State = "updating"
					step.Message = peerStatus.Job.Message
				})
			}
		}

		if !finished {
			updateStep(nodeID, func(step *ClusterUpdateNodeStep) {
				step.State = "failed"
				step.Error = "timed out waiting for peer to complete update and reconnect"
				step.FinishedAt = time.Now().UTC().Unix()
			})
		}
	}

	s.clusterUpdMu.Lock()
	if s.clusterUpdJob != nil && s.clusterUpdJob.ID == jobID {
		stillRestartingSelf := false
		anyFailed := false
		anyCompleted := false
		for _, n := range s.clusterUpdJob.Nodes {
			if n.IsSelf && n.State == "restarting" {
				stillRestartingSelf = true
			}
			if n.State == "failed" {
				anyFailed = true
			}
			if n.State == "completed" {
				anyCompleted = true
			}
		}
		if !stillRestartingSelf {
			s.clusterUpdJob.FinishedAt = time.Now().UTC().Unix()
			switch {
			case anyFailed && anyCompleted:
				s.clusterUpdJob.State = "completed_with_errors"
			case anyFailed:
				s.clusterUpdJob.State = "failed"
			default:
				s.clusterUpdJob.State = "completed"
			}
		}
		s.persistClusterUpdateJobLocked()
	}
	s.clusterUpdMu.Unlock()
}

func (s *Server) reconcileAndSnapshotClusterJob(selfVersion string) *ClusterUpdateJob {
	s.clusterUpdMu.Lock()
	defer s.clusterUpdMu.Unlock()
	if s.clusterUpdJob == nil {
		return nil
	}
	targetNorm := updater.NormalizeVersion(s.clusterUpdJob.TargetVersion)
	selfNorm := updater.NormalizeVersion(selfVersion)
	changed := false
	for i := range s.clusterUpdJob.Nodes {
		n := &s.clusterUpdJob.Nodes[i]
		if n.IsSelf && (n.State == "restarting" || n.State == "updating" || n.State == "waiting_reconnect") &&
			selfNorm != "" && targetNorm != "" && updater.CompareSemver(selfNorm, targetNorm) >= 0 {
			n.State = "completed"
			n.Message = "Updated to " + selfNorm
			n.FinishedAt = time.Now().UTC().Unix()
			changed = true
		}
	}
	if changed && s.clusterUpdJob.State == "running" {
		anyFailed := false
		allSettled := true
		for _, n := range s.clusterUpdJob.Nodes {
			if n.State == "queued" || n.State == "updating" || n.State == "restarting" || n.State == "waiting_reconnect" {
				allSettled = false
			}
			if n.State == "failed" {
				anyFailed = true
			}
		}
		if allSettled {
			s.clusterUpdJob.FinishedAt = time.Now().UTC().Unix()
			if anyFailed {
				s.clusterUpdJob.State = "completed_with_errors"
			} else {
				s.clusterUpdJob.State = "completed"
			}
		}
		s.persistClusterUpdateJobLocked()
	}
	return cloneClusterUpdateJob(s.clusterUpdJob)
}

func (s *Server) persistClusterUpdateJobLocked() {
	if s.dataDir == "" || s.clusterUpdJob == nil {
		return
	}
	p := filepath.Join(s.dataDir, clusterUpdateStateFile)
	_ = os.MkdirAll(filepath.Dir(p), 0o750)
	data, err := json.MarshalIndent(s.clusterUpdJob, "", "  ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

func (s *Server) loadClusterUpdateJobLocked() {
	if s.dataDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.dataDir, clusterUpdateStateFile))
	if err != nil {
		return
	}
	var job ClusterUpdateJob
	if err := json.Unmarshal(raw, &job); err != nil {
		return
	}
	s.clusterUpdJob = &job
	if job.State != "running" {
		return
	}

	now := time.Now().UTC().Unix()
	selfNorm := updater.NormalizeVersion(s.appVersion)
	targetNorm := updater.NormalizeVersion(job.TargetVersion)
	anyFailed := false
	anyCompleted := false
	for i := range s.clusterUpdJob.Nodes {
		n := &s.clusterUpdJob.Nodes[i]
		switch n.State {
		case "queued", "updating", "restarting", "waiting_reconnect":
			if n.IsSelf && selfNorm != "" && targetNorm != "" && updater.CompareSemver(selfNorm, targetNorm) >= 0 {
				n.State = "completed"
				n.Message = "Updated to " + selfNorm
				n.FinishedAt = now
				anyCompleted = true
			} else {
				n.State = "failed"
				n.Error = "Interrupted by control-plane restart"
				n.Message = "Interrupted by control-plane restart"
				n.FinishedAt = now
				anyFailed = true
			}
		case "completed":
			anyCompleted = true
		case "failed":
			anyFailed = true
		}
	}
	s.clusterUpdJob.FinishedAt = now
	switch {
	case anyFailed && anyCompleted:
		s.clusterUpdJob.State = "completed_with_errors"
	case anyFailed:
		s.clusterUpdJob.State = "failed"
	default:
		s.clusterUpdJob.State = "completed"
	}
	s.persistClusterUpdateJobLocked()
}

func cloneClusterUpdateJob(src *ClusterUpdateJob) *ClusterUpdateJob {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Nodes = make([]ClusterUpdateNodeStep, len(src.Nodes))
	copy(cp.Nodes, src.Nodes)
	return &cp
}

func parseQueryBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func containsStr(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func newClusterUpdateID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "cupd_" + hex.EncodeToString(b[:]), nil
}
