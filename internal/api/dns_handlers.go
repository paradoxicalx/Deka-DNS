package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/blockpage"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/diag"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/reverse"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/deka-dns/deka-dns/internal/unbound"
	"github.com/klauspost/compress/zstd"
)

const (
	maxImportBodyBytes      = 32 << 20
	rpzBundleHeaderPrefix   = "# deka-rpz v1 serial="
	defaultUnboundListLimit = 50
)

// DNSServices holds Milestone 3 data-plane, RPZ, Unbound, Block Page, and Syncer dependencies
// attached to Server via SetDNSServices.
type DNSServices struct {
	Edge        *edge.Client
	EdgeDNSAddr string
	RPZ         *rpz.Syncer
	Unbound     *unbound.Manager
	BlockPage   *blockpage.Server
	Syncer      *syncer.Coordinator
}

// SetDNSServices attaches (or clears when nil) Milestone 3 DNS runtime services in a thread-safe manner.
func (s *Server) SetDNSServices(svc *DNSServices) {
	s.dnsSvc.Store(svc)
}

func (s *Server) getDNSServices() *DNSServices {
	return s.dnsSvc.Load()
}

// ClusterDigResponse aggregates parallel dig query results across cluster peers.
type ClusterDigResponse struct {
	Domain      string            `json:"domain"`
	QType       string            `json:"qtype"`
	UseTCP      bool              `json:"use_tcp"`
	Results     []diag.DigResult  `json:"results"`
	Unreachable []UnreachablePeer `json:"unreachable"`
}

// ClusterSyncAllResponse summarizes the outcome of pushing Sync Now to all online pending peers.
type ClusterSyncAllResponse struct {
	TargetVersion int64                   `json:"target_version"`
	Synced        []syncer.SyncNodeResult `json:"synced"`
	Skipped       []string                `json:"skipped"`
	Unreachable   []UnreachablePeer       `json:"unreachable"`
}

func (s *Server) handleInternalRPZBundle(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.activePeerID(r); !ok {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "active cluster member mTLS client certificate required")
		return
	}

	svc := s.getDNSServices()
	if svc == nil || svc.RPZ == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "RPZ service is not configured")
		return
	}

	zone := strings.TrimSpace(r.URL.Query().Get("zone"))
	if zone == "" {
		zone = rpz.DefaultKomdigiZone
	}
	bundlePath := svc.RPZ.BundlePath(zone)
	if bundlePath == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "invalid RPZ zone name")
		return
	}

	f, err := os.Open(bundlePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "RPZ bundle has not been synced yet")
			return
		}
		writeError(w, http.StatusInternalServerError, "RPZ_READ_ERROR", err.Error())
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "RPZ_READ_ERROR", err.Error())
		return
	}

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		writeError(w, http.StatusInternalServerError, "RPZ_READ_ERROR", err.Error())
		return
	}
	shaHex := hex.EncodeToString(hasher.Sum(nil))

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusInternalServerError, "RPZ_READ_ERROR", err.Error())
		return
	}
	serial, err := readBundleHeaderSerial(f)
	if err != nil {
		cleanZone := strings.ToLower(strings.TrimSuffix(zone, "."))
		if st, dbErr := s.store.GetKomdigiSyncState(r.Context(), cleanZone); dbErr == nil {
			serial = st.SOASerial
		}
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusInternalServerError, "RPZ_READ_ERROR", err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-Deka-RPZ-SHA256", shaHex)
	w.Header().Set("X-Deka-RPZ-Serial", strconv.FormatUint(uint64(serial), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func readBundleHeaderSerial(r io.Reader) (uint32, error) {
	dec, err := zstd.NewReader(r)
	if err != nil {
		return 0, err
	}
	defer dec.Close()

	br := bufio.NewReaderSize(io.LimitReader(dec, 4096), 4096)
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, rpzBundleHeaderPrefix) {
		return 0, errors.New("missing bundle serial header")
	}
	raw := strings.TrimSpace(strings.TrimPrefix(trimmed, rpzBundleHeaderPrefix))
	parsed, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(parsed), nil
}

func (s *Server) handleLocalEdgeStats(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Edge == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "deka-edge IPC client is not configured")
		return
	}
	stats, err := svc.Edge.Stats(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "EDGE_UNAVAILABLE", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleLocalEdgeFlushCache(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Edge == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "deka-edge IPC client is not configured")
		return
	}
	if err := svc.Edge.FlushCache(r.Context()); err != nil {
		writeError(w, http.StatusBadGateway, "EDGE_UNAVAILABLE", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "edge.flush_cache", s.mgr.SelfID(), nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"node_id": s.mgr.SelfID(),
	})
}

func (s *Server) handleLocalKomdigiStatus(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.RPZ == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "RPZ service is not configured")
		return
	}

	zone := strings.TrimSpace(r.URL.Query().Get("zone"))
	if zone == "" {
		if pol, err := s.store.GetClusterPolicy(r.Context(), syncer.KeyKomdigiConfig); err == nil {
			var cfg rpz.KomdigiConfig
			if json.Unmarshal([]byte(pol.PayloadJSON), &cfg) == nil && strings.TrimSpace(cfg.Zone) != "" {
				zone = strings.TrimSpace(cfg.Zone)
			}
		}
	}
	if zone == "" {
		zone = rpz.DefaultKomdigiZone
	}
	if svc.RPZ.BundlePath(zone) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "invalid RPZ zone name")
		return
	}
	cleanZone := strings.ToLower(strings.TrimSuffix(zone, "."))

	st, err := s.store.GetKomdigiSyncState(r.Context(), cleanZone)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, store.KomdigiSyncState{Zone: cleanZone})
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleLocalKomdigiSync(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "policy sync coordinator is not configured")
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	res, err := svc.Syncer.PullKomdigiOrMirror(r.Context(), claims.Username)
	if err != nil {
		writeError(w, http.StatusBadGateway, "KOMDIGI_SYNC_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// rpzSourceStatus is one configured RPZ source together with this node's sync state for it.
type rpzSourceStatus struct {
	Source rpz.Source `json:"source"`
	// Applied reports whether this node already runs the source exactly as configured. A source
	// that was added or edited after the last Sync Now is neither synced nor blocking yet.
	Applied bool                    `json:"applied"`
	State   *store.KomdigiSyncState `json:"state"`
}

func (s *Server) handleLocalRPZSources(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "policy sync coordinator is not configured")
		return
	}
	configured, err := svc.Syncer.LoadRPZSources(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "POLICY_ERROR", err.Error())
		return
	}
	active, err := svc.Syncer.ActiveRPZSources(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "POLICY_ERROR", err.Error())
		return
	}
	activeByID := make(map[string]rpz.Source, len(active))
	for _, src := range active {
		activeByID[src.ID] = src
	}

	out := make([]rpzSourceStatus, 0, len(configured))
	pending := false
	for _, src := range configured {
		entry := rpzSourceStatus{Source: src}
		if running, ok := activeByID[src.ID]; ok && reflect.DeepEqual(running, src) {
			entry.Applied = true
		} else {
			pending = true
		}
		delete(activeByID, src.ID)
		st, stErr := s.store.GetKomdigiSyncState(r.Context(), src.ID)
		switch {
		case stErr == nil:
			entry.State = &st
		case !errors.Is(stErr, store.ErrNotFound):
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", stErr.Error())
			return
		}
		out = append(out, entry)
	}
	// A source this node still runs but the cluster no longer lists is waiting to be removed.
	if len(activeByID) > 0 {
		pending = true
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": out, "pending_apply": pending})
}

type rpzSyncRequest struct {
	// ID limits the sync to one source; empty means every enabled source.
	ID string `json:"id"`
}

type rpzSyncResult struct {
	SourceID     string `json:"source_id"`
	Serial       uint32 `json:"serial"`
	DomainCount  int    `json:"domain_count"`
	Changed      bool   `json:"changed"`
	TransferMode string `json:"transfer_mode,omitempty"`
	Error        string `json:"error,omitempty"`
}

func (s *Server) handleLocalRPZSync(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "policy sync coordinator is not configured")
		return
	}
	var req rpzSyncRequest
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "could not read request body")
			return
		}
		if len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeError(w, http.StatusBadRequest, "INVALID_JSON", "request body must be a JSON object")
				return
			}
		}
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	results, err := svc.Syncer.PullRPZSources(r.Context(), claims.Username, syncer.SourceSelector{ID: strings.TrimSpace(req.ID)})
	switch {
	case errors.Is(err, syncer.ErrUnknownSource):
		writeError(w, http.StatusNotFound, "SOURCE_NOT_FOUND", err.Error())
		return
	case errors.Is(err, syncer.ErrSourceDisabled):
		writeError(w, http.StatusConflict, "SOURCE_DISABLED", err.Error())
		return
	case err != nil:
		writeError(w, http.StatusBadGateway, "RPZ_APPLY_FAILED", err.Error())
		return
	}
	out := make([]rpzSyncResult, 0, len(results))
	for _, res := range results {
		item := rpzSyncResult{
			SourceID: res.SourceID, Serial: res.Result.Serial, DomainCount: res.Result.DomainCount,
			Changed: res.Result.Changed, TransferMode: res.Result.TransferMode,
		}
		if res.Err != nil {
			item.Error = res.Err.Error()
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (s *Server) handleLocalPolicyDiff(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "policy sync coordinator is not configured")
		return
	}
	diff, err := svc.Syncer.PolicyDiff(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "POLICY_DIFF_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

func (s *Server) handleLocalSyncNow(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "policy sync coordinator is not configured")
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	res, err := svc.Syncer.ApplyLocalNow(r.Context(), claims.Username)
	if err != nil {
		writeError(w, http.StatusBadGateway, "SYNC_NOW_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLocalUnboundSnapshots(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Unbound == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Unbound manager is not configured")
		return
	}

	limit := defaultUnboundListLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "limit must be a positive integer")
			return
		}
		if parsed > defaultUnboundListLimit {
			parsed = defaultUnboundListLimit
		}
		limit = parsed
	}

	snaps, err := s.store.ListUnboundSnapshots(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snaps)
}

type unboundApplyRequest struct {
	Config *unbound.Config `json:"config"`
	Note   string          `json:"note"`
}

func (s *Server) handleLocalUnboundApply(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Unbound == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Unbound manager is not configured")
		return
	}

	var req unboundApplyRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	ctx := r.Context()
	var cfg unbound.Config
	if req.Config != nil {
		cfg = *req.Config
	} else {
		cfg = unbound.AutoTuneConfig(runtime.NumCPU(), 1024)
		if pol, err := s.store.GetClusterPolicy(ctx, syncer.KeyUnboundConfig); err == nil {
			_ = json.Unmarshal([]byte(pol.PayloadJSON), &cfg)
		}
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	snap, err := svc.Unbound.Apply(ctx, cfg, claims.Username, req.Note)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "UNBOUND_APPLY_FAILED", err.Error())
		return
	}
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "unbound.apply", snap.ID, map[string]any{
		"snapshot_id": snap.ID,
		"note":        snap.Note,
	})
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleLocalUnboundRollback(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Unbound == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Unbound manager is not configured")
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "snapshot id is required")
		return
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	snap, err := svc.Unbound.Rollback(ctx, id, claims.Username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "unbound snapshot not found")
			return
		}
		writeError(w, http.StatusUnprocessableEntity, "UNBOUND_ROLLBACK_FAILED", err.Error())
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "unbound.rollback", snap.ID, map[string]any{
		"target_id":   id,
		"snapshot_id": snap.ID,
	})
	writeJSON(w, http.StatusOK, snap)
}

type unboundFlushRequest struct {
	Zone string `json:"zone"`
}

func (s *Server) handleLocalUnboundFlush(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Unbound == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Unbound manager is not configured")
		return
	}

	var req unboundFlushRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	ctx := r.Context()
	zone := strings.TrimSpace(req.Zone)
	var err error
	if zone == "" {
		err = svc.Unbound.FlushAll(ctx)
	} else {
		err = svc.Unbound.FlushZone(ctx, zone)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "UNBOUND_FLUSH_FAILED", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	s.recordAudit(ctx, claims, s.mgr.SelfID(), "unbound.flush", zone, map[string]string{
		"zone": zone,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"zone": zone,
	})
}

func (s *Server) handleLocalDig(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || strings.TrimSpace(svc.EdgeDNSAddr) == "" {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "edge DNS address is not configured")
		return
	}

	var req diag.DigRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Domain) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "domain is required")
		return
	}

	res := diag.RunDig(r.Context(), s.mgr.SelfID(), svc.EdgeDNSAddr, req, s.peerTimeout())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleClusterDig(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || strings.TrimSpace(svc.EdgeDNSAddr) == "" {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "edge DNS address is not configured")
		return
	}

	var req diag.DigRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Domain) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "domain is required")
		return
	}

	ctx := r.Context()
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)
	reqBytes, err := json.Marshal(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	type digItem struct {
		result      diag.DigResult
		unreachable *UnreachablePeer
	}
	items := make([]digItem, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func(idx int, p store.Peer) {
			defer wg.Done()
			peerCtx, cancel := context.WithTimeout(ctx, s.peerTimeout())
			defer cancel()

			if p.NodeID == s.mgr.SelfID() {
				items[idx] = digItem{
					result: diag.RunDig(peerCtx, p.NodeID, svc.EdgeDNSAddr, req, s.peerTimeout()),
				}
				return
			}

			var res diag.DigResult
			if callErr := s.callPeerJSON(peerCtx, p, claims, http.MethodPost, "/api/v1/local/dig", reqBytes, &res); callErr != nil {
				items[idx] = digItem{
					unreachable: &UnreachablePeer{
						NodeID:        p.NodeID,
						Name:          p.Name,
						AdvertiseAddr: p.AdvertiseAddr,
						Error:         callErr.Error(),
					},
				}
				return
			}
			items[idx] = digItem{result: res}
		}(i, peer)
	}
	wg.Wait()

	qtype := strings.ToUpper(strings.TrimSpace(req.QType))
	if qtype == "" {
		qtype = "A"
	}
	out := ClusterDigResponse{
		Domain:      strings.TrimSpace(req.Domain),
		QType:       qtype,
		UseTCP:      req.UseTCP,
		Results:     make([]diag.DigResult, 0, len(peers)),
		Unreachable: make([]UnreachablePeer, 0),
	}
	for _, it := range items {
		if it.unreachable != nil {
			out.Unreachable = append(out.Unreachable, *it.unreachable)
		} else {
			out.Results = append(out.Results, it.result)
		}
	}
	sort.Slice(out.Results, func(i, j int) bool { return out.Results[i].NodeID < out.Results[j].NodeID })
	sort.Slice(out.Unreachable, func(i, j int) bool { return out.Unreachable[i].NodeID < out.Unreachable[j].NodeID })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleClusterSyncAllPending(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.Syncer == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "policy sync coordinator is not configured")
		return
	}

	ctx := r.Context()
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	localTargetVer, err := s.store.MaxTargetPolicyVersion(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)

	var (
		gossipOnce       sync.Once
		gossipPayload    []byte
		gossipBuildErr   error
		getGossipPayload = func() ([]byte, error) {
			gossipOnce.Do(func() {
				lamport, lErr := s.store.NextLamport(ctx)
				if lErr != nil {
					gossipBuildErr = fmt.Errorf("advance lamport for gossip push: %w", lErr)
					return
				}
				gossipState, sErr := s.store.ExportGossipState(ctx, 500)
				if sErr != nil {
					gossipBuildErr = fmt.Errorf("export gossip state: %w", sErr)
					return
				}
				appliedSelf := int64(0)
				if raw, ok, _ := s.store.GetMeta(ctx, "applied_policy_version"); ok {
					appliedSelf, _ = strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				}
				gossipPayload, gossipBuildErr = json.Marshal(cluster.GossipPayload{
					SenderNodeID:               s.mgr.SelfID(),
					SenderLamport:              lamport,
					SenderEdgeVersion:          s.mgr.EdgeVersion(),
					SenderAppliedPolicyVersion: appliedSelf,
					State:                      gossipState,
				})
			})
			return gossipPayload, gossipBuildErr
		}
	)

	probeTimeout := s.peerTimeout() * 2
	syncBudget := max(s.peerTimeout()*24, 180*time.Second)

	type syncItem struct {
		synced      *syncer.SyncNodeResult
		skippedID   string
		unreachable *UnreachablePeer
	}
	items := make([]syncItem, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func(idx int, p store.Peer) {
			defer wg.Done()

			if p.NodeID == s.mgr.SelfID() {
				diffCtx, diffCancel := context.WithTimeout(ctx, probeTimeout)
				diff, diffErr := svc.Syncer.PolicyDiff(diffCtx)
				diffCancel()
				if diffErr != nil {
					items[idx] = syncItem{
						synced: &syncer.SyncNodeResult{
							NodeID: p.NodeID,
							Status: "failed",
							Error:  diffErr.Error(),
						},
					}
					return
				}
				if diff.SyncStatus != cluster.PolicyPendingSync {
					items[idx] = syncItem{skippedID: p.NodeID}
					return
				}
				syncCtx, syncCancel := context.WithTimeout(ctx, syncBudget)
				res, applyErr := svc.Syncer.ApplyLocalNow(syncCtx, claims.Username)
				syncCancel()
				if applyErr != nil && res.NodeID == "" {
					res.NodeID = p.NodeID
					res.Status = "failed"
					res.Error = applyErr.Error()
				}
				items[idx] = syncItem{synced: &res}
				return
			}

			diffCtx, diffCancel := context.WithTimeout(ctx, probeTimeout)
			var diff syncer.PolicyDiff
			diffErr := s.callPeerJSON(diffCtx, p, claims, http.MethodGet, "/api/v1/local/policy-diff", nil, &diff)
			diffCancel()
			if diffErr != nil {
				items[idx] = syncItem{
					unreachable: &UnreachablePeer{
						NodeID:        p.NodeID,
						Name:          p.Name,
						AdvertiseAddr: p.AdvertiseAddr,
						Error:         diffErr.Error(),
					},
				}
				return
			}

			if diff.TargetVersion < localTargetVer {
				payload, buildErr := getGossipPayload()
				if buildErr != nil {
					items[idx] = syncItem{
						synced: &syncer.SyncNodeResult{
							NodeID: p.NodeID,
							Status: "failed",
							Error:  buildErr.Error(),
						},
					}
					return
				}
				gossipCtx, gossipCancel := context.WithTimeout(ctx, probeTimeout)
				var gResp cluster.GossipResponse
				gossipErr := s.callPeerJSON(gossipCtx, p, claims, http.MethodPost, "/api/v1/internal/gossip", payload, &gResp)
				gossipCancel()
				if gossipErr != nil {
					var httpErr *peerHTTPError
					if errors.As(gossipErr, &httpErr) {
						items[idx] = syncItem{
							synced: &syncer.SyncNodeResult{
								NodeID: p.NodeID,
								Status: "failed",
								Error:  fmt.Sprintf("gossip push failed: %s", httpErr.Error()),
							},
						}
						return
					}
					items[idx] = syncItem{
						unreachable: &UnreachablePeer{
							NodeID:        p.NodeID,
							Name:          p.Name,
							AdvertiseAddr: p.AdvertiseAddr,
							Error:         fmt.Sprintf("gossip push failed: %s", gossipErr.Error()),
						},
					}
					return
				}
			}

			if diff.SyncStatus != cluster.PolicyPendingSync && diff.AppliedVersion >= localTargetVer {
				items[idx] = syncItem{skippedID: p.NodeID}
				return
			}

			syncCtx, syncCancel := context.WithTimeout(ctx, syncBudget)
			var res syncer.SyncNodeResult
			syncErr := s.callPeerJSON(syncCtx, p, claims, http.MethodPost, "/api/v1/local/sync-now", nil, &res)
			syncCancel()
			if syncErr != nil {
				var httpErr *peerHTTPError
				if errors.As(syncErr, &httpErr) || errors.Is(syncErr, context.DeadlineExceeded) {
					items[idx] = syncItem{
						synced: &syncer.SyncNodeResult{
							NodeID: p.NodeID,
							Status: "failed",
							Error:  syncErr.Error(),
						},
					}
					return
				}
				items[idx] = syncItem{
					unreachable: &UnreachablePeer{
						NodeID:        p.NodeID,
						Name:          p.Name,
						AdvertiseAddr: p.AdvertiseAddr,
						Error:         syncErr.Error(),
					},
				}
				return
			}
			items[idx] = syncItem{synced: &res}
		}(i, peer)
	}
	wg.Wait()

	out := ClusterSyncAllResponse{
		TargetVersion: localTargetVer,
		Synced:        make([]syncer.SyncNodeResult, 0, len(peers)),
		Skipped:       make([]string, 0),
		Unreachable:   make([]UnreachablePeer, 0),
	}
	for _, it := range items {
		switch {
		case it.unreachable != nil:
			out.Unreachable = append(out.Unreachable, *it.unreachable)
		case it.synced != nil:
			out.Synced = append(out.Synced, *it.synced)
		case it.skippedID != "":
			out.Skipped = append(out.Skipped, it.skippedID)
		}
	}
	sort.Slice(out.Synced, func(i, j int) bool { return out.Synced[i].NodeID < out.Synced[j].NodeID })
	sort.Strings(out.Skipped)
	sort.Slice(out.Unreachable, func(i, j int) bool { return out.Unreachable[i].NodeID < out.Unreachable[j].NodeID })

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.sync_all_pending", s.mgr.ClusterID(), map[string]any{
		"target_version": localTargetVer,
		"synced_count":   len(out.Synced),
		"skipped_count":  len(out.Skipped),
		"unreachable":    len(out.Unreachable),
	})
	writeJSON(w, http.StatusOK, out)
}

type rpzImportPreviewRequest struct {
	Content  string `json:"content"`
	ZoneHint string `json:"zone_hint"`
}

func (s *Server) handleClusterRPZImportPreview(w http.ResponseWriter, r *http.Request) {
	var req rpzImportPreviewRequest
	if err := decodeJSONBody(w, r, maxImportBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "content must not be empty")
		return
	}

	preview, err := rpz.ParseBulkBlocklist(strings.NewReader(req.Content), req.ZoneHint)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_BLOCKLIST", err.Error())
		return
	}
	if preview.ValidDomains == nil {
		preview.ValidDomains = []string{}
	}
	writeJSON(w, http.StatusOK, preview)
}

type rpzOverrideImportPreviewRequest struct {
	Content    string `json:"content"`
	ZoneHint   string `json:"zone_hint"`
	DefaultTTL uint32 `json:"default_ttl"`
}

func (s *Server) handleClusterRPZOverrideImportPreview(w http.ResponseWriter, r *http.Request) {
	var req rpzOverrideImportPreviewRequest
	if err := decodeJSONBody(w, r, maxImportBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "content must not be empty")
		return
	}

	preview, err := rpz.ParseBindOverrideSnippet(strings.NewReader(req.Content), req.ZoneHint, req.DefaultTTL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_OVERRIDE_SNIPPET", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

type reverseBindImportRequest struct {
	Content    string `json:"content"`
	OriginHint string `json:"origin_hint"`
}

func (s *Server) handleClusterReverseImportBind(w http.ResponseWriter, r *http.Request) {
	var req reverseBindImportRequest
	if err := decodeJSONBody(w, r, maxImportBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "content must not be empty")
		return
	}

	res, err := reverse.ParseBindReverseZone(strings.NewReader(req.Content), req.OriginHint)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_BIND_ZONE", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type blockPagePreviewRequest struct {
	Config         json.RawMessage `json:"config"`
	SampleDomain   string          `json:"sample_domain"`
	SampleClientIP string          `json:"sample_client_ip"`
}

func (s *Server) handleClusterBlockPagePreview(w http.ResponseWriter, r *http.Request) {
	svc := s.getDNSServices()
	if svc == nil || svc.BlockPage == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "block page server is not configured")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "request body must not be empty")
		return
	}

	var req blockPagePreviewRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	cfg := blockpage.DefaultConfig()
	rawConfig := bytes.TrimSpace(req.Config)
	if len(rawConfig) > 0 && !bytes.Equal(rawConfig, []byte("null")) {
		if err := json.Unmarshal(rawConfig, &cfg); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
	} else if err := json.Unmarshal(trimmed, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	rendered, err := svc.BlockPage.RenderPreview(cfg, req.SampleDomain, req.SampleClientIP)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_BLOCKPAGE_CONFIG", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"html": rendered,
	})
}

type peerHTTPError struct {
	Status int
	Body   string
}

func (e *peerHTTPError) Error() string {
	return fmt.Sprintf("peer returned status %d: %s", e.Status, e.Body)
}

func (s *Server) callPeerJSON(
	ctx context.Context,
	peer store.Peer,
	claims auth.Claims,
	method string,
	apiPath string,
	body []byte,
	out any,
) error {
	return s.callPeerJSONWithLimit(ctx, peer, claims, method, apiPath, nil, body, out, 8<<20)
}
