package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/klauspost/compress/zstd"
)

const (
	clusterBackupFormat  = "deka-dns-backup-v1"
	maxBackupRestoreBody = 16 << 20
	healthzCacheTTL      = 2 * time.Second
)

// ClusterBackupBundle represents a portable cluster policy snapshot exported by an administrator.
type ClusterBackupBundle struct {
	Format              string                     `json:"format"`
	ExportedAt          int64                      `json:"exported_at"`
	ClusterID           string                     `json:"cluster_id"`
	NodeID              string                     `json:"node_id"`
	NodeName            string                     `json:"node_name"`
	AppVersion          string                     `json:"app_version,omitempty"`
	TargetPolicyVersion int64                      `json:"target_policy_version"`
	Policies            map[string]json.RawMessage `json:"policies"`
}

// ClusterBackupRestoreRequest previews or restores selected cluster policy keys from a backup bundle.
type ClusterBackupRestoreRequest struct {
	DryRun   bool                       `json:"dry_run"`
	Keys     []string                   `json:"keys,omitempty"`
	Policies map[string]json.RawMessage `json:"policies"`
}

// ClusterBackupRestoreItem reports the diff/outcome status for a single restored policy key.
type ClusterBackupRestoreItem struct {
	Key        string `json:"key"`
	Status     string `json:"status"` // create | update | unchanged
	OldVersion int64  `json:"old_version,omitempty"`
	NewVersion int64  `json:"new_version,omitempty"`
}

// ClusterBackupRestoreResponse summarizes a backup restore dry-run or committed apply.
type ClusterBackupRestoreResponse struct {
	DryRun              bool                       `json:"dry_run"`
	RestoredCount       int                        `json:"restored_count"`
	UnchangedCount      int                        `json:"unchanged_count"`
	TargetPolicyVersion int64                      `json:"target_policy_version"`
	Items               []ClusterBackupRestoreItem `json:"items"`
}

// PolicySimulateRequest specifies the inputs for simulating deka-edge packet decision precedence.
type PolicySimulateRequest struct {
	Domain   string `json:"domain"`
	ClientIP string `json:"client_ip"`
	QType    string `json:"qtype,omitempty"`
}

// PolicySimulateStep documents one evaluation stage in PolicySimulateResponse.
type PolicySimulateStep struct {
	Step    string `json:"step"`
	Matched bool   `json:"matched"`
	Detail  string `json:"detail"`
}

// PolicySimulateResponse explains which rule allows, overrides, blocks, or refuses a DNS query.
type PolicySimulateResponse struct {
	Domain        string               `json:"domain"`
	ClientIP      string               `json:"client_ip"`
	QType         string               `json:"qtype"`
	Decision      string               `json:"decision"` // allow | block | override | refuse | reverse_auth
	Action        string               `json:"action,omitempty"`
	MatchedSource string               `json:"matched_source"`
	MatchedRule   string               `json:"matched_rule,omitempty"`
	MatchedSubnet string               `json:"matched_subnet,omitempty"`
	SubnetGroup   string               `json:"subnet_group,omitempty"`
	BlockIPv4     string               `json:"block_ipv4,omitempty"`
	BlockIPv6     string               `json:"block_ipv6,omitempty"`
	Trace         []PolicySimulateStep `json:"trace"`
}

// HealthzResponse reports DNS/control-plane readiness for Anycast/BGP/load-balancer health probes.
type HealthzResponse struct {
	OK              bool   `json:"ok"`
	NodeID          string `json:"node_id"`
	NodeName        string `json:"node_name"`
	Version         string `json:"version,omitempty"`
	EdgeUp          bool   `json:"edge_up"`
	UnboundUp       bool   `json:"unbound_up"`
	SnapshotVersion uint64 `json:"snapshot_version"`
	RPZDomainCount  int    `json:"rpz_domain_count"`
	PolicyInSync    bool   `json:"policy_in_sync"`
	CheckedAt       int64  `json:"checked_at"`
	Error           string `json:"error,omitempty"`
}

func (s *Server) handleClusterBackupExport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	policies, err := s.store.ListClusterPolicies(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	targetVer, err := s.store.MaxTargetPolicyVersion(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	out := make(map[string]json.RawMessage, len(policies))
	for _, p := range policies {
		trimmed := strings.TrimSpace(p.PayloadJSON)
		if trimmed == "" || !json.Valid([]byte(trimmed)) {
			continue
		}
		out[p.Key] = json.RawMessage(trimmed)
	}

	bundle := ClusterBackupBundle{
		Format:              clusterBackupFormat,
		ExportedAt:          time.Now().UTC().Unix(),
		ClusterID:           s.mgr.ClusterID(),
		NodeID:              s.mgr.SelfID(),
		NodeName:            s.mgr.NodeName(),
		AppVersion:          s.getAppVersion(),
		TargetPolicyVersion: targetVer,
		Policies:            out,
	}

	if parseQueryBool(r.URL.Query().Get("download")) {
		fname := fmt.Sprintf("deka-dns-backup-%s-%s.json",
			s.mgr.NodeName(),
			time.Now().UTC().Format("20060102-150405"),
		)
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fname))
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleClusterBackupRestore(w http.ResponseWriter, r *http.Request) {
	var req ClusterBackupRestoreRequest
	if err := decodeJSONBody(w, r, maxBackupRestoreBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if len(req.Policies) == 0 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "policies map cannot be empty")
		return
	}

	var keyFilter map[string]struct{}
	if len(req.Keys) > 0 {
		keyFilter = make(map[string]struct{}, len(req.Keys))
		for _, k := range req.Keys {
			trimmed := strings.TrimSpace(k)
			if trimmed != "" {
				keyFilter[trimmed] = struct{}{}
			}
		}
	}

	keys := make([]string, 0, len(req.Policies))
	for k := range req.Policies {
		if keyFilter != nil {
			if _, ok := keyFilter[k]; !ok {
				continue
			}
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "no matching policy keys selected for restore")
		return
	}
	sort.Strings(keys)

	normalizedPayloads := make(map[string]string, len(keys))
	for _, k := range keys {
		if !policyKeyPattern.MatchString(k) {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", fmt.Sprintf("invalid policy key %q", k))
			return
		}
		raw := req.Policies[k]
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" || !json.Valid([]byte(trimmed)) {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", fmt.Sprintf("policy %q has invalid JSON payload", k))
			return
		}
		if err := syncer.ValidatePolicyPayload(k, trimmed); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_POLICY", err.Error())
			return
		}
		normalizedPayloads[k] = trimmed
	}

	ctx := r.Context()
	existingList, err := s.store.ListClusterPolicies(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	existingByKey := make(map[string]store.ClusterPolicy, len(existingList))
	for _, p := range existingList {
		existingByKey[p.Key] = p
	}

	items := make([]ClusterBackupRestoreItem, 0, len(keys))
	restoredCount := 0
	unchangedCount := 0

	for _, k := range keys {
		nextPayload := normalizedPayloads[k]
		prev, exists := existingByKey[k]
		if exists && strings.TrimSpace(prev.PayloadJSON) == nextPayload {
			items = append(items, ClusterBackupRestoreItem{
				Key:        k,
				Status:     "unchanged",
				OldVersion: prev.Version,
				NewVersion: prev.Version,
			})
			unchangedCount++
			continue
		}
		status := "create"
		var oldVer int64
		if exists {
			status = "update"
			oldVer = prev.Version
		}
		if req.DryRun {
			items = append(items, ClusterBackupRestoreItem{
				Key:        k,
				Status:     status,
				OldVersion: oldVer,
				NewVersion: oldVer + 1,
			})
			restoredCount++
			continue
		}

		updated, err := s.commitPolicyUpdateIfMatch(ctx, k, nextPayload, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", fmt.Sprintf("restore policy %q: %v", k, err))
			return
		}
		items = append(items, ClusterBackupRestoreItem{
			Key:        k,
			Status:     status,
			OldVersion: oldVer,
			NewVersion: updated.Version,
		})
		restoredCount++
	}

	targetVer, err := s.store.MaxTargetPolicyVersion(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	if !req.DryRun {
		claims, _ := auth.ClaimsFromContext(ctx)
		s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.backup_restore", s.mgr.ClusterID(), map[string]any{
			"restored_count":        restoredCount,
			"unchanged_count":       unchangedCount,
			"target_policy_version": targetVer,
			"keys":                  keys,
		})
	}

	writeJSON(w, http.StatusOK, ClusterBackupRestoreResponse{
		DryRun:              req.DryRun,
		RestoredCount:       restoredCount,
		UnchangedCount:      unchangedCount,
		TargetPolicyVersion: targetVer,
		Items:               items,
	})
}

func (s *Server) handleLocalPolicySimulate(w http.ResponseWriter, r *http.Request) {
	var req PolicySimulateRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	domain := normalizeSimDomain(req.Domain)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "domain is required")
		return
	}
	clientIPStr := strings.TrimSpace(req.ClientIP)
	addr, err := netip.ParseAddr(clientIPStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", fmt.Sprintf("invalid client_ip %q", req.ClientIP))
		return
	}
	addr = addr.Unmap()
	qtype := strings.ToUpper(strings.TrimSpace(req.QType))
	if qtype == "" {
		qtype = "A"
	}

	ctx := r.Context()
	policies, err := s.store.ListClusterPolicies(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	byKey := make(map[string]string, len(policies))
	for _, p := range policies {
		byKey[p.Key] = p.PayloadJSON
	}

	resp := PolicySimulateResponse{
		Domain:   domain,
		ClientIP: addr.String(),
		QType:    qtype,
		Trace:    make([]PolicySimulateStep, 0, 8),
	}

	// Step 1: Authoritative Reverse DNS check (answers AA=1 for any source IP).
	var reverseZones []edge.ReverseZoneSpec
	if raw, ok := byKey[syncer.KeyReverseZones]; ok {
		_ = json.Unmarshal([]byte(raw), &reverseZones)
	}
	if revZone, revTarget, ok := matchSimReverseZone(domain, qtype, reverseZones); ok {
		resp.Trace = append(resp.Trace, PolicySimulateStep{
			Step:    "reverse_dns",
			Matched: true,
			Detail:  fmt.Sprintf("Matched authoritative reverse zone %s (%s)", revZone, revTarget),
		})
		resp.Decision = "reverse_auth"
		resp.Action = "AA=1"
		resp.MatchedSource = "reverse_dns"
		resp.MatchedRule = revZone
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "reverse_dns",
		Matched: false,
		Detail:  "Not matched by configured authoritative reverse DNS zones",
	})

	// Step 2: Client Subnet Policy (longest-prefix match; Zero Open Resolver).
	var subnets []edge.SubnetPolicySpec
	if raw, ok := byKey[syncer.KeySubnetPolicies]; ok {
		_ = json.Unmarshal([]byte(raw), &subnets)
	}
	matchedSubnet := matchSimSubnet(addr, subnets)
	if matchedSubnet == nil {
		resp.Trace = append(resp.Trace, PolicySimulateStep{
			Step:    "client_subnet",
			Matched: false,
			Detail:  fmt.Sprintf("No client subnet CIDR matches %s (Zero Open Resolver)", addr),
		})
		resp.Decision = "refuse"
		resp.Action = "REFUSED"
		resp.MatchedSource = "acl"
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.MatchedSubnet = matchedSubnet.CIDR
	resp.SubnetGroup = matchedSubnet.GroupName
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "client_subnet",
		Matched: true,
		Detail:  fmt.Sprintf("Matched CIDR %s (%s, allow_recursion=%v, filtering=%v)", matchedSubnet.CIDR, matchedSubnet.GroupName, matchedSubnet.AllowRecursion, matchedSubnet.FilteringEnabled),
	})

	if !matchedSubnet.AllowRecursion {
		resp.Decision = "refuse"
		resp.Action = "REFUSED"
		resp.MatchedSource = "subnet_policy"
		resp.MatchedRule = matchedSubnet.CIDR
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Step 3: Local Overrides.
	var overrides []edge.LocalOverrideSpec
	if raw, ok := byKey[syncer.KeyLocalOverrides]; ok {
		_ = json.Unmarshal([]byte(raw), &overrides)
	}
	for _, ov := range overrides {
		if normalizeSimDomain(ov.Name) == domain {
			detail := "Local override record"
			if ov.CNAME != nil && strings.TrimSpace(*ov.CNAME) != "" {
				detail = "CNAME " + strings.TrimSpace(*ov.CNAME)
			} else if len(ov.A) > 0 {
				detail = "A " + strings.Join(ov.A, ", ")
			}
			resp.Trace = append(resp.Trace, PolicySimulateStep{
				Step:    "local_override",
				Matched: true,
				Detail:  detail,
			})
			resp.Decision = "override"
			resp.Action = detail
			resp.MatchedSource = "local_override"
			resp.MatchedRule = normalizeSimDomain(ov.Name)
			writeJSON(w, http.StatusOK, resp)
			return
		}
	}
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "local_override",
		Matched: false,
		Detail:  "No local override matches domain",
	})

	if !matchedSubnet.FilteringEnabled {
		resp.Trace = append(resp.Trace, PolicySimulateStep{
			Step:    "filtering",
			Matched: false,
			Detail:  "Filtering disabled for subnet " + matchedSubnet.CIDR,
		})
		resp.Decision = "allow"
		resp.Action = "PASS"
		resp.MatchedSource = "filtering_disabled"
		resp.MatchedRule = matchedSubnet.CIDR
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Resolve effective block IPs for display.
	var bpOverlay struct {
		DefaultBlockIPv4 *string `json:"default_block_ipv4"`
		DefaultBlockIPv6 *string `json:"default_block_ipv6"`
	}
	if raw, ok := byKey[syncer.KeyBlockPageConfig]; ok {
		_ = json.Unmarshal([]byte(raw), &bpOverlay)
	}
	resp.BlockIPv4 = firstNonEmptyPtr(matchedSubnet.BlockIPv4, bpOverlay.DefaultBlockIPv4)
	resp.BlockIPv6 = firstNonEmptyPtr(matchedSubnet.BlockIPv6, bpOverlay.DefaultBlockIPv6)

	// Step 4: Global Whitelist.
	var globalWhitelist []string
	if raw, ok := byKey[syncer.KeyWhitelist]; ok {
		_ = json.Unmarshal([]byte(raw), &globalWhitelist)
	}
	if rule, ok := matchSimDomainSuffix(domain, globalWhitelist); ok {
		resp.Trace = append(resp.Trace, PolicySimulateStep{
			Step:    "global_whitelist",
			Matched: true,
			Detail:  "Allowed by global whitelist rule " + rule,
		})
		resp.Decision = "allow"
		resp.Action = "PASS"
		resp.MatchedSource = "global_whitelist"
		resp.MatchedRule = rule
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "global_whitelist",
		Matched: false,
		Detail:  "Not in global whitelist",
	})

	// Step 5: Subnet Whitelist.
	if rule, ok := matchSimDomainSuffix(domain, matchedSubnet.WhitelistDomains); ok {
		resp.Trace = append(resp.Trace, PolicySimulateStep{
			Step:    "subnet_whitelist",
			Matched: true,
			Detail:  fmt.Sprintf("Allowed by subnet %s whitelist rule %s", matchedSubnet.CIDR, rule),
		})
		resp.Decision = "allow"
		resp.Action = "PASS"
		resp.MatchedSource = "subnet_whitelist"
		resp.MatchedRule = rule
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "subnet_whitelist",
		Matched: false,
		Detail:  "Not in subnet whitelist",
	})

	// Step 6: Custom Blocklist.
	var customBlocklist []edge.CustomBlockRuleSpec
	if raw, ok := byKey[syncer.KeyCustomBlocklist]; ok {
		_ = json.Unmarshal([]byte(raw), &customBlocklist)
	}
	if rule, act, ok := matchSimCustomBlocklist(domain, customBlocklist, matchedSubnet.BlockAction); ok {
		actLabel := formatBlockAction(act)
		resp.Trace = append(resp.Trace, PolicySimulateStep{
			Step:    "custom_blocklist",
			Matched: true,
			Detail:  fmt.Sprintf("Blocked by custom rule %s (%s)", rule, actLabel),
		})
		resp.Decision = "block"
		resp.Action = actLabel
		resp.MatchedSource = "custom_blocklist"
		resp.MatchedRule = rule
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "custom_blocklist",
		Matched: false,
		Detail:  "Not in custom blocklist",
	})

	// Step 7: Enabled RPZ Source Bundles (streaming lookup).
	if svc := s.getDNSServices(); svc != nil && svc.RPZ != nil {
		var sources []rpz.Source
		if svc.Syncer != nil {
			sources, _ = svc.Syncer.LoadRPZSources(ctx)
		}
		if len(sources) == 0 {
			if raw, ok := byKey[syncer.KeyRPZSources]; ok {
				_ = json.Unmarshal([]byte(raw), &sources)
			}
		}
		for _, src := range sources {
			if !src.Enabled || strings.TrimSpace(src.Zone) == "" {
				continue
			}
			bundlePath := svc.RPZ.BundlePath(src.Zone)
			if bundlePath == "" {
				continue
			}
			if rule, ok := streamBundleContainsSuffix(ctx, bundlePath, domain); ok {
				actLabel := formatBlockAction(matchedSubnet.BlockAction)
				srcLabel := strings.TrimSpace(src.Name)
				if srcLabel == "" {
					srcLabel = src.Zone
				}
				resp.Trace = append(resp.Trace, PolicySimulateStep{
					Step:    "rpz_sources",
					Matched: true,
					Detail:  fmt.Sprintf("Blocked by RPZ %s (%s), action %s", srcLabel, rule, actLabel),
				})
				resp.Decision = "block"
				resp.Action = actLabel
				resp.MatchedSource = "rpz:" + srcLabel
				resp.MatchedRule = rule
				writeJSON(w, http.StatusOK, resp)
				return
			}
		}
	}
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "rpz_sources",
		Matched: false,
		Detail:  "Not matched in enabled local RPZ bundles",
	})

	// Step 8: Recursive Resolution Allowed.
	resp.Trace = append(resp.Trace, PolicySimulateStep{
		Step:    "recursive",
		Matched: true,
		Detail:  "Allowed for iterative recursion via Unbound (with L1 cache)",
	})
	resp.Decision = "allow"
	resp.Action = "PASS"
	resp.MatchedSource = "recursive"
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLocalMetricsPrometheus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hz := s.probeHealthz(ctx)

	var (
		qps         float64
		l1HitRatio  float64
		ubHitRatio  float64
		avgLatMs    float64
		p50LatMs    float64
		p95LatMs    float64
		p99LatMs    float64
		blocked     int64
		rrlDrops    int64
		rrlSlips    int64
		refused     int64
		servfail    int64
		droppedEvts int64
		cpuPct      float64
		memUsedMB   float64
		memTotalMB  float64
		diskUsedPct float64
		cacheEnt    int
	)

	foundMetrics := false
	if svc := s.getTelemetryServices(); svc != nil && svc.Collector != nil {
		if snap, ok := svc.Collector.Latest(); ok {
			m := snap.Metrics
			qps = m.QPS
			l1HitRatio = m.L1HitRatio
			ubHitRatio = m.UnboundHitRatio
			avgLatMs = m.AvgLatencyMs
			p50LatMs = m.P50LatencyMs
			p95LatMs = m.P95LatencyMs
			p99LatMs = m.P99LatencyMs
			blocked = m.BlockedCount
			rrlDrops = m.RRLDrops
			rrlSlips = m.RRLSlips
			refused = m.RefusedCount
			servfail = m.ServfailCount
			droppedEvts = m.DroppedEvents
			cpuPct = m.CPUPct
			memUsedMB = m.MemUsedMB
			memTotalMB = m.MemTotalMB
			diskUsedPct = m.DiskUsedPct
			foundMetrics = true
		}
	}
	if !foundMetrics {
		series, err := s.store.ListNodeMetrics(ctx, 0, time.Now().UTC().Unix()+60, "raw", 1)
		if err == nil && len(series.Raw) > 0 {
			m := series.Raw[len(series.Raw)-1]
			qps = m.QPS
			l1HitRatio = m.L1HitRatio
			ubHitRatio = m.UnboundHitRatio
			avgLatMs = m.AvgLatencyMs
			p50LatMs = m.P50LatencyMs
			p95LatMs = m.P95LatencyMs
			p99LatMs = m.P99LatencyMs
			blocked = m.BlockedCount
			rrlDrops = m.RRLDrops
			rrlSlips = m.RRLSlips
			refused = m.RefusedCount
			servfail = m.ServfailCount
			droppedEvts = m.DroppedEvents
			cpuPct = m.CPUPct
			memUsedMB = m.MemUsedMB
			memTotalMB = m.MemTotalMB
			diskUsedPct = m.DiskUsedPct
		}
	}

	var edgeStats *edge.StatsResponse
	if dnsSvc := s.getDNSServices(); dnsSvc != nil && dnsSvc.Edge != nil {
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := dnsSvc.Edge.Stats(pCtx)
		cancel()
		if err == nil {
			edgeStats = &st
			if cacheEnt == 0 {
				cacheEnt = st.CacheEntries
			}
		}
	}

	labels := fmt.Sprintf(`node_id="%s",node_name="%s",cluster_id="%s"`,
		escapePromLabel(s.mgr.SelfID()),
		escapePromLabel(s.mgr.NodeName()),
		escapePromLabel(s.mgr.ClusterID()),
	)

	boolVal := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}

	var sb strings.Builder
	writeGauge := func(name, help string, val any) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s gauge\n%s{%s} %v\n", name, help, name, name, labels, val)
	}
	writeCounter := func(name, help string, val uint64) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s counter\n%s{%s} %d\n", name, help, name, name, labels, val)
	}

	writeGauge("deka_dns_up", "Overall DNS node readiness (1 = healthy, 0 = degraded)", boolVal(hz.OK))
	writeGauge("deka_dns_edge_up", "deka-edge IPC health (1 = up, 0 = down)", boolVal(hz.EdgeUp))
	writeGauge("deka_dns_unbound_up", "Unbound local recursive backend health (1 = up, 0 = down)", boolVal(hz.UnboundUp))
	writeGauge("deka_dns_policy_in_sync", "Whether applied policy matches target cluster version (1 = in sync)", boolVal(hz.PolicyInSync))
	writeGauge("deka_dns_snapshot_version", "Active edge snapshot version", hz.SnapshotVersion)
	writeGauge("deka_dns_rpz_domains", "Total RPZ blocked domains loaded in active snapshot", hz.RPZDomainCount)
	writeGauge("deka_dns_l1_cache_entries", "Active entries in deka-edge L1 cache", cacheEnt)
	writeGauge("deka_dns_qps", "Current queries per second", qps)
	writeGauge("deka_dns_l1_hit_ratio", "deka-edge L1 cache hit ratio (0-1)", l1HitRatio)
	writeGauge("deka_dns_unbound_hit_ratio", "Unbound cache hit ratio (0-1)", ubHitRatio)
	writeGauge("deka_dns_latency_avg_ms", "Average query latency in milliseconds", avgLatMs)
	writeGauge("deka_dns_latency_p50_ms", "P50 upstream latency in milliseconds", p50LatMs)
	writeGauge("deka_dns_latency_p95_ms", "P95 upstream latency in milliseconds", p95LatMs)
	writeGauge("deka_dns_latency_p99_ms", "P99 upstream latency in milliseconds", p99LatMs)
	writeGauge("deka_dns_interval_blocked_count", "Blocked queries in latest telemetry interval", blocked)
	writeGauge("deka_dns_interval_rrl_drops", "RRL dropped queries in latest telemetry interval", rrlDrops)
	writeGauge("deka_dns_interval_rrl_slips", "RRL TC=1 slips in latest telemetry interval", rrlSlips)
	writeGauge("deka_dns_interval_refused_count", "Refused queries in latest telemetry interval", refused)
	writeGauge("deka_dns_interval_servfail_count", "SERVFAIL responses in latest telemetry interval", servfail)
	writeGauge("deka_dns_telemetry_dropped_events", "Telemetry ring buffer dropped events in latest interval", droppedEvts)
	writeGauge("deka_dns_host_cpu_percent", "Host CPU utilization percent", cpuPct)
	writeGauge("deka_dns_host_mem_used_mb", "Host memory used in MiB", memUsedMB)
	writeGauge("deka_dns_host_mem_total_mb", "Host memory total in MiB", memTotalMB)
	writeGauge("deka_dns_host_disk_used_percent", "Host disk utilization percent", diskUsedPct)
	if tm := s.getTLSManager(); tm != nil {
		if days, ok := tm.CertExpiryDays(); ok {
			writeGauge("deka_dns_tls_cert_expiry_days", "Days remaining before active UI/DoT TLS certificate expires", days)
		}
	}

	if edgeStats != nil {
		writeGauge("deka_dns_dot_listening", "Whether deka-edge DNS-over-TLS (:853) listener is bound (1 = yes)", boolVal(edgeStats.DotListening))
		writeGauge("deka_dns_dot_tls_loaded", "Whether deka-edge has loaded a valid DoT TLS certificate (1 = yes)", boolVal(edgeStats.DotTLSLoaded))
		c := edgeStats.Counters
		writeCounter("deka_edge_queries_total", "Cumulative DNS queries processed by deka-edge", c.TotalQueries)
		writeCounter("deka_edge_cache_hits_total", "Cumulative L1 cache hits", c.CacheHits)
		writeCounter("deka_edge_cache_misses_total", "Cumulative L1 cache misses", c.CacheMisses)
		writeCounter("deka_edge_blocked_rpz_total", "Cumulative RPZ blocked queries", c.BlockedKomdigi)
		writeCounter("deka_edge_blocked_custom_total", "Cumulative custom blocklist hits", c.BlockedCustom)
		writeCounter("deka_edge_refused_total", "Cumulative ACL REFUSED responses", c.RefusedCount)
		writeCounter("deka_edge_servfail_total", "Cumulative SERVFAIL responses", c.ServfailCount)
		writeCounter("deka_edge_rrl_drops_total", "Cumulative RRL drops", c.RrlDrops)
		writeCounter("deka_edge_rrl_slips_total", "Cumulative RRL TC=1 slips", c.RrlSlips)
		writeCounter("deka_edge_reverse_auth_hits_total", "Cumulative authoritative Reverse DNS answers", c.ReverseAuthHits)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, sb.String())
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	res := s.probeHealthz(r.Context())
	status := http.StatusOK
	if !res.OK {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(res)
	}
}

func (s *Server) probeHealthz(ctx context.Context) HealthzResponse {
	s.healthzMu.Lock()
	if s.healthzCache != nil && time.Since(s.healthzCacheAt) < healthzCacheTTL {
		cached := *s.healthzCache
		s.healthzMu.Unlock()
		return cached
	}
	s.healthzMu.Unlock()

	now := time.Now().UTC().Unix()
	inSync := true
	if info, err := s.localInfo(ctx); err == nil && info.TargetPolicyVersion > 0 {
		inSync = info.AppliedPolicyVersion >= info.TargetPolicyVersion
	}

	res := HealthzResponse{
		OK:           true,
		NodeID:       s.mgr.SelfID(),
		NodeName:     s.mgr.NodeName(),
		Version:      s.getAppVersion(),
		EdgeUp:       true,
		UnboundUp:    true,
		PolicyInSync: inSync,
		CheckedAt:    now,
	}

	if svc := s.getDNSServices(); svc != nil {
		var errs []string
		if svc.Edge != nil {
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			st, err := svc.Edge.Stats(pCtx)
			cancel()
			if err != nil {
				res.EdgeUp = false
				res.OK = false
				errs = append(errs, "edge: "+err.Error())
			} else {
				res.SnapshotVersion = st.SnapshotVersion
				res.RPZDomainCount = st.RPZDomainCount
			}
		}
		if svc.Unbound != nil {
			uCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, err := svc.Unbound.Stats(uCtx)
			cancel()
			if err != nil {
				res.UnboundUp = false
				res.OK = false
				errs = append(errs, "unbound: "+err.Error())
			}
		}
		if len(errs) > 0 {
			res.Error = strings.Join(errs, "; ")
		}
	}

	s.healthzMu.Lock()
	cp := res
	s.healthzCache = &cp
	s.healthzCacheAt = time.Now()
	s.healthzMu.Unlock()
	return res
}

func normalizeSimDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	for strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	return s
}

func domainAndParentSuffixes(domain string) map[string]struct{} {
	out := make(map[string]struct{}, 8)
	cur := normalizeSimDomain(domain)
	for cur != "" {
		out[cur] = struct{}{}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
	}
	return out
}

func matchSimReverseZone(domain, qtype string, zones []edge.ReverseZoneSpec) (string, string, bool) {
	if !strings.HasSuffix(domain, ".in-addr.arpa") && !strings.HasSuffix(domain, ".ip6.arpa") &&
		domain != "in-addr.arpa" && domain != "ip6.arpa" {
		return "", "", false
	}
	bestZone := ""
	var matchedZone *edge.ReverseZoneSpec
	for i := range zones {
		zName := normalizeSimDomain(zones[i].Zone)
		if zName == "" {
			continue
		}
		if domain == zName || strings.HasSuffix(domain, "."+zName) {
			if len(zName) > len(bestZone) {
				bestZone = zName
				matchedZone = &zones[i]
			}
		}
	}
	if matchedZone == nil {
		return "", "", false
	}
	if ptrTarget, ok := matchedZone.Overrides[domain]; ok {
		return bestZone, qtype + " -> " + ptrTarget, true
	}
	if matchedZone.AutoPTRTemplate != nil && strings.TrimSpace(*matchedZone.AutoPTRTemplate) != "" {
		return bestZone, "auto-ptr template: " + strings.TrimSpace(*matchedZone.AutoPTRTemplate), true
	}
	return bestZone, qtype + " authoritative zone", true
}

func matchSimSubnet(addr netip.Addr, policies []edge.SubnetPolicySpec) *edge.SubnetPolicySpec {
	var best *edge.SubnetPolicySpec
	bestBits := -1
	for i := range policies {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(policies[i].CIDR))
		if err != nil {
			continue
		}
		if pfx.Contains(addr) && pfx.Bits() > bestBits {
			bestBits = pfx.Bits()
			best = &policies[i]
		}
	}
	return best
}

func matchSimDomainSuffix(domain string, list []string) (string, bool) {
	if len(list) == 0 {
		return "", false
	}
	suffixes := domainAndParentSuffixes(domain)
	best := ""
	for _, entry := range list {
		norm := normalizeSimDomain(entry)
		if norm == "" {
			continue
		}
		if _, ok := suffixes[norm]; ok {
			if len(norm) > len(best) {
				best = norm
			}
		}
	}
	return best, best != ""
}

func matchSimCustomBlocklist(domain string, rules []edge.CustomBlockRuleSpec, fallback edge.BlockAction) (string, edge.BlockAction, bool) {
	if len(rules) == 0 {
		return "", fallback, false
	}
	suffixes := domainAndParentSuffixes(domain)
	bestRule := ""
	bestAction := fallback
	for _, r := range rules {
		norm := normalizeSimDomain(r.Domain)
		if norm == "" {
			continue
		}
		if _, ok := suffixes[norm]; ok {
			if len(norm) > len(bestRule) {
				bestRule = norm
				if r.Action != nil {
					bestAction = *r.Action
				} else {
					bestAction = fallback
				}
			}
		}
	}
	return bestRule, bestAction, bestRule != ""
}

func streamBundleContainsSuffix(ctx context.Context, bundlePath, domain string) (string, bool) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return "", false
	}
	defer f.Close()

	dec, err := zstd.NewReader(f)
	if err != nil {
		return "", false
	}
	defer dec.Close()

	suffixes := domainAndParentSuffixes(domain)
	scanner := bufio.NewScanner(dec)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	best := ""
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		norm := normalizeSimDomain(line)
		if _, ok := suffixes[norm]; ok {
			if len(norm) > len(best) {
				best = norm
			}
		}
	}
	return best, best != ""
}

func formatBlockAction(act edge.BlockAction) string {
	switch act.Kind {
	case edge.BlockActionCNAME:
		return "CNAME " + act.CNAME
	case "":
		return string(edge.BlockActionRedirect)
	default:
		return string(act.Kind)
	}
}

func firstNonEmptyPtr(ptrs ...*string) string {
	for _, p := range ptrs {
		if p != nil && strings.TrimSpace(*p) != "" {
			return strings.TrimSpace(*p)
		}
	}
	return ""
}

func escapePromLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

var _ = errors.Is
