package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/telemetry"
)

const (
	defaultEvalInterval      = 10 * time.Second
	maxActiveAlertQueryLimit = 1000
	policyKeyKomdigiConfig   = "komdigi_config"
)

// NodeState captures the cluster, service health, host metrics, and Komdigi sync state
// evaluated on each alert tick.
type NodeState struct {
	SelfNodeID      string
	Peers           []store.Peer
	Metrics         telemetry.CollectorSnapshot
	HasMetrics      bool
	KomdigiState    store.KomdigiSyncState
	HasKomdigiState bool
	// RPZSources holds the sync state of every enabled RPZ source on this node. When it is empty
	// the single KomdigiState above is evaluated instead, which keeps older callers working.
	RPZSources []RPZSourceState
	// CertExpiryDays holds remaining validity days of the node's active UI/DoT TLS certificate when known.
	CertExpiryDays *int
}

// RPZSourceState pairs one enabled RPZ source with its last recorded sync state.
type RPZSourceState struct {
	ID       string
	Name     string
	State    store.KomdigiSyncState
	HasState bool
}

// SourcesFunc returns the RPZ sources a node currently applies.
type SourcesFunc func(ctx context.Context) ([]rpz.Source, error)

// StateProvider supplies the current NodeState for alert evaluation.
type StateProvider interface {
	CurrentState(ctx context.Context) (NodeState, error)
}

// StoreStateProvider adapts store.Store and telemetry.Collector into a StateProvider.
type StoreStateProvider struct {
	selfNodeID string
	store      *store.Store
	collector  *telemetry.Collector
	sources    SourcesFunc
	certExpiry func() (int, bool)
}

// NewStoreStateProvider constructs a StateProvider backed by SQLite store and telemetry.Collector.
// sources supplies the enabled RPZ sources; a nil function means the node has none.
func NewStoreStateProvider(selfNodeID string, st *store.Store, collector *telemetry.Collector, sources SourcesFunc) *StoreStateProvider {
	return &StoreStateProvider{
		selfNodeID: strings.TrimSpace(selfNodeID),
		store:      st,
		collector:  collector,
		sources:    sources,
	}
}

// SetCertExpiryFunc sets a callback returning remaining days of the active UI/DoT TLS certificate.
func (p *StoreStateProvider) SetCertExpiryFunc(fn func() (int, bool)) {
	p.certExpiry = fn
}

// CurrentState gathers peers, latest collector snapshot, and Komdigi RPZ sync state.
func (p *StoreStateProvider) CurrentState(ctx context.Context) (NodeState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	out := NodeState{
		SelfNodeID: p.selfNodeID,
	}
	if p.collector != nil {
		out.Metrics, out.HasMetrics = p.collector.Latest()
	}
	if p.store != nil {
		peers, err := p.store.ListPeers(ctx, false)
		if err != nil {
			return NodeState{}, fmt.Errorf("list peers for alerts: %w", err)
		}
		out.Peers = peers

		if p.sources != nil {
			sources, err := p.sources(ctx)
			if err != nil {
				return NodeState{}, fmt.Errorf("load rpz sources for alerts: %w", err)
			}
			for _, src := range sources {
				if !src.Enabled {
					continue
				}
				entry := RPZSourceState{ID: src.ID, Name: src.DisplayName()}
				kd, err := p.store.GetKomdigiSyncState(ctx, src.ID)
				switch {
				case err == nil:
					entry.State, entry.HasState = kd, true
				case !errors.Is(err, store.ErrNotFound):
					return NodeState{}, fmt.Errorf("get rpz sync state %q: %w", src.ID, err)
				}
				out.RPZSources = append(out.RPZSources, entry)
			}
		}
	}
	if p.certExpiry != nil {
		if days, ok := p.certExpiry(); ok {
			out.CertExpiryDays = &days
		}
	}
	return out, nil
}

type alertKey struct {
	ruleType string
	nodeID   string
}

type evaluatedCondition struct {
	key        alertKey
	severity   string
	message    string
	detailJSON string
}

// Evaluator evaluates built-in alert rules against NodeState, persists alert lifecycle transitions
// in SQLite, enforces cooldown deduplication, and dispatches webhook notifications.
type Evaluator struct {
	store      *store.Store
	state      StateProvider
	dispatcher Dispatcher
	logf       func(format string, args ...any)

	evalMu       sync.Mutex
	lastNotified map[alertKey]time.Time
}

// NewEvaluator creates an Evaluator wired to st, state, and dispatcher.
func NewEvaluator(st *store.Store, state StateProvider, dispatcher Dispatcher) *Evaluator {
	return &Evaluator{
		store:        st,
		state:        state,
		dispatcher:   dispatcher,
		logf:         log.Printf,
		lastNotified: make(map[alertKey]time.Time),
	}
}

// SetLogger overrides the diagnostic logger used when webhook delivery or periodic ticks report errors.
func (e *Evaluator) SetLogger(fn func(format string, args ...any)) {
	e.evalMu.Lock()
	defer e.evalMu.Unlock()
	if fn != nil {
		e.logf = fn
	}
}

// Start runs an immediate EvaluateOnce and then evaluates periodically on interval until ctx is cancelled.
func (e *Evaluator) Start(ctx context.Context, interval time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if interval <= 0 {
		interval = defaultEvalInterval
	}

	if _, err := e.EvaluateOnce(ctx, time.Now()); err != nil && ctx.Err() == nil {
		e.logf("alerts: initial evaluation failed: %v", err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case tickAt := <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if _, err := e.EvaluateOnce(ctx, tickAt); err != nil && ctx.Err() == nil {
				e.logf("alerts: evaluation tick failed: %v", err)
			}
		}
	}
}

// EvaluateOnce runs one synchronized alert evaluation pass, updating SQLite alert_events and
// dispatching webhooks while honoring CooldownSeconds and acknowledgement suppression.
func (e *Evaluator) EvaluateOnce(ctx context.Context, now time.Time) ([]store.AlertEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	if e.store == nil {
		return nil, errors.New("alerts evaluator store is nil")
	}
	if e.state == nil {
		return nil, errors.New("alerts evaluator state provider is nil")
	}

	e.evalMu.Lock()

	rules, err := e.loadRulesConfig(ctx)
	if err != nil {
		e.evalMu.Unlock()
		return nil, err
	}
	if !rules.Enabled {
		e.evalMu.Unlock()
		return []store.AlertEvent{}, nil
	}

	targets, err := e.loadWebhookTargets(ctx)
	if err != nil {
		e.evalMu.Unlock()
		return nil, err
	}

	komdigiEnabled, err := e.isKomdigiEnabled(ctx)
	if err != nil {
		e.evalMu.Unlock()
		return nil, err
	}

	state, err := e.state.CurrentState(ctx)
	if err != nil {
		e.evalMu.Unlock()
		return nil, fmt.Errorf("fetch node state: %w", err)
	}

	activeByKey, err := e.loadActiveAlerts(ctx)
	if err != nil {
		e.evalMu.Unlock()
		return nil, err
	}

	conditions := evaluateRules(rules, state, komdigiEnabled, now)
	condMap := make(map[alertKey]evaluatedCondition, len(conditions))
	for _, c := range conditions {
		condMap[c.key] = c
	}

	touched := make([]store.AlertEvent, 0, len(conditions)+len(activeByKey))
	toNotify := make([]store.AlertEvent, 0, len(conditions)+len(activeByKey))

	// Phase 1 (fast, no network I/O): persist all state transitions and updates before dispatching webhooks
	// so slow HTTP calls never widen a stale read window that could clobber concurrent AckAlertEvent calls.
	for _, cond := range conditions {
		existing, exists := activeByKey[cond.key]
		if !exists {
			ev := store.AlertEvent{
				ID:          newAlertID(),
				RuleID:      cond.key.ruleType,
				RuleType:    cond.key.ruleType,
				NodeID:      cond.key.nodeID,
				Severity:    cond.severity,
				Status:      "firing",
				Message:     cond.message,
				DetailJSON:  cond.detailJSON,
				TriggeredAt: now.Unix(),
			}
			if err := e.store.UpsertAlertEvent(ctx, ev); err != nil {
				e.evalMu.Unlock()
				return nil, fmt.Errorf("persist new firing alert (%s,%s): %w", cond.key.ruleType, cond.key.nodeID, err)
			}
			if e.canNotifyLocked(cond.key, now, rules.CooldownSeconds) {
				toNotify = append(toNotify, ev)
				e.lastNotified[cond.key] = now
			}
			touched = append(touched, ev)
			continue
		}

		// Update diagnostic fields only when changed, preserving TriggeredAt, ID, Status, and Ack fields.
		if existing.Message != cond.message || existing.DetailJSON != cond.detailJSON || existing.Severity != cond.severity {
			existing.Message = cond.message
			existing.DetailJSON = cond.detailJSON
			existing.Severity = cond.severity
			if err := e.store.UpsertAlertEvent(ctx, existing); err != nil {
				e.evalMu.Unlock()
				return nil, fmt.Errorf("update active alert (%s,%s): %w", cond.key.ruleType, cond.key.nodeID, err)
			}
		}

		if !isAlertAcked(existing) && e.canNotifyLocked(cond.key, now, rules.CooldownSeconds) {
			toNotify = append(toNotify, existing)
			e.lastNotified[cond.key] = now
		}
		touched = append(touched, existing)
	}

	activeKeys := make([]alertKey, 0, len(activeByKey))
	for k := range activeByKey {
		activeKeys = append(activeKeys, k)
	}
	sortAlertKeys(activeKeys)

	for _, k := range activeKeys {
		if _, stillFiring := condMap[k]; stillFiring {
			continue
		}
		// Do not falsely resolve metric-dependent alerts before the first metrics sample exists.
		if !state.HasMetrics && isMetricRule(k.ruleType) {
			touched = append(touched, activeByKey[k])
			continue
		}

		resolved := activeByKey[k]
		resolved.Status = "resolved"
		resolved.ResolvedAt = now.Unix()
		if err := e.store.UpsertAlertEvent(ctx, resolved); err != nil {
			e.evalMu.Unlock()
			return nil, fmt.Errorf("persist resolved alert (%s,%s): %w", k.ruleType, k.nodeID, err)
		}
		delete(e.lastNotified, k)

		if rules.NotifyOnResolved {
			toNotify = append(toNotify, resolved)
		}
		touched = append(touched, resolved)
	}

	disp := e.dispatcher
	logf := e.logf
	e.evalMu.Unlock()

	// Phase 2 (outside evalMu & DB writes): deliver queued webhook notifications.
	if disp != nil {
		for _, alert := range toNotify {
			dispatchTargets(ctx, disp, logf, targets, alert)
		}
	}

	return touched, nil
}

func evaluateRules(rules RulesConfig, state NodeState, komdigiEnabled bool, now time.Time) []evaluatedCondition {
	selfNodeID := strings.TrimSpace(state.SelfNodeID)
	if selfNodeID == "" {
		selfNodeID = "local"
	}
	nowUnix := now.Unix()

	var out []evaluatedCondition

	// 1. peer_offline (evaluated per non-self, non-deleted peer).
	for _, p := range state.Peers {
		if p.Deleted || strings.TrimSpace(p.NodeID) == "" || p.NodeID == selfNodeID {
			continue
		}
		age := int64(0)
		if p.LastSeenAt > 0 && nowUnix > p.LastSeenAt {
			age = nowUnix - p.LastSeenAt
		}
		explicitOffline := strings.EqualFold(strings.TrimSpace(p.Status), "offline")
		unseenTimeout := p.LastSeenAt > 0 && (nowUnix-p.LastSeenAt) > rules.PeerOfflineSeconds
		if !unseenTimeout && !explicitOffline {
			continue
		}
		detail := mustJSON(map[string]any{
			"peer_name":       p.Name,
			"advertise_addr":  p.AdvertiseAddr,
			"last_seen_at":    p.LastSeenAt,
			"last_seen_age_s": age,
			"status":          p.Status,
			"threshold_s":     rules.PeerOfflineSeconds,
		})
		msg := fmt.Sprintf("peer %s is offline (last seen %ds ago)", p.NodeID, age)
		if p.LastSeenAt == 0 {
			msg = fmt.Sprintf("peer %s reported status offline", p.NodeID)
		}
		out = append(out, evaluatedCondition{
			key:        alertKey{ruleType: RulePeerOffline, nodeID: p.NodeID},
			severity:   DefaultRuleSeverity(RulePeerOffline),
			message:    msg,
			detailJSON: detail,
		})
	}

	// 2-5. Metric & local service rules (require at least one CollectorSnapshot).
	if state.HasMetrics {
		snap := state.Metrics
		if snap.EdgeConfigured && !snap.EdgeUp {
			out = append(out, evaluatedCondition{
				key:        alertKey{ruleType: RuleEdgeDown, nodeID: selfNodeID},
				severity:   DefaultRuleSeverity(RuleEdgeDown),
				message:    fmt.Sprintf("deka-edge data plane is down on %s", selfNodeID),
				detailJSON: mustJSON(map[string]any{"error": snap.LastEdgeError}),
			})
		}

		if snap.UnboundConfigured && !snap.UnboundUp {
			out = append(out, evaluatedCondition{
				key:        alertKey{ruleType: RuleUnboundDown, nodeID: selfNodeID},
				severity:   DefaultRuleSeverity(RuleUnboundDown),
				message:    fmt.Sprintf("unbound recursive resolver is down on %s", selfNodeID),
				detailJSON: mustJSON(map[string]any{"error": snap.LastUnboundError}),
			})
		}

		if snap.Metrics.ServfailCount >= rules.ServfailSpikeThreshold {
			out = append(out, evaluatedCondition{
				key:      alertKey{ruleType: RuleServfailSpike, nodeID: selfNodeID},
				severity: DefaultRuleSeverity(RuleServfailSpike),
				message: fmt.Sprintf(
					"SERVFAIL spike on %s: %d (threshold %d)",
					selfNodeID, snap.Metrics.ServfailCount, rules.ServfailSpikeThreshold,
				),
				detailJSON: mustJSON(map[string]any{
					"servfail_count": snap.Metrics.ServfailCount,
					"threshold":      rules.ServfailSpikeThreshold,
				}),
			})
		}

		if snap.Metrics.RRLDrops >= rules.RRLSpikeThreshold {
			out = append(out, evaluatedCondition{
				key:      alertKey{ruleType: RuleRRLSpike, nodeID: selfNodeID},
				severity: DefaultRuleSeverity(RuleRRLSpike),
				message: fmt.Sprintf(
					"RRL drop spike on %s: %d (threshold %d)",
					selfNodeID, snap.Metrics.RRLDrops, rules.RRLSpikeThreshold,
				),
				detailJSON: mustJSON(map[string]any{
					"rrl_drops": snap.Metrics.RRLDrops,
					"threshold": rules.RRLSpikeThreshold,
				}),
			})
		}

		if snap.Metrics.DiskUsedPct >= rules.DiskHighPct {
			out = append(out, evaluatedCondition{
				key:      alertKey{ruleType: RuleDiskHigh, nodeID: selfNodeID},
				severity: DefaultRuleSeverity(RuleDiskHigh),
				message: fmt.Sprintf(
					"disk usage high on %s: %.1f%% (threshold %.1f%%)",
					selfNodeID, snap.Metrics.DiskUsedPct, rules.DiskHighPct,
				),
				detailJSON: mustJSON(map[string]any{
					"disk_used_pct": snap.Metrics.DiskUsedPct,
					"threshold_pct": rules.DiskHighPct,
				}),
			})
		}
	}

	// 6-7. RPZ sync rules. A node can have several sources, so each rule type raises one alert per
	// node that names every affected source, instead of one alert per source.
	if len(state.RPZSources) > 0 {
		out = append(out, evaluateRPZSources(rules, state, nowUnix, selfNodeID)...)
	} else if state.HasKomdigiState && komdigiEnabled {
		out = append(out, evaluateRPZSources(rules, NodeState{
			SelfNodeID: state.SelfNodeID,
			RPZSources: []RPZSourceState{{
				ID: state.KomdigiState.Zone, Name: state.KomdigiState.Zone, State: state.KomdigiState, HasState: true,
			}},
		}, nowUnix, selfNodeID)...)
	}

	// 8. TLS certificate expiry warning/critical alert.
	if state.CertExpiryDays != nil && *state.CertExpiryDays <= 14 {
		days := *state.CertExpiryDays
		sev := SeverityWarning
		if days <= 3 {
			sev = SeverityCritical
		}
		out = append(out, evaluatedCondition{
			key:      alertKey{ruleType: RuleTLSCertExpiring, nodeID: selfNodeID},
			severity: sev,
			message: fmt.Sprintf(
				"TLS certificate on %s expires in %d day(s)",
				selfNodeID, days,
			),
			detailJSON: mustJSON(map[string]any{
				"days_remaining": days,
			}),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].key.ruleType != out[j].key.ruleType {
			return out[i].key.ruleType < out[j].key.ruleType
		}
		return out[i].key.nodeID < out[j].key.nodeID
	})
	return out
}

func (e *Evaluator) loadRulesConfig(ctx context.Context) (RulesConfig, error) {
	pol, err := e.store.GetClusterPolicy(ctx, PolicyKeyAlertRules)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DefaultRulesConfig(), nil
		}
		return RulesConfig{}, fmt.Errorf("load %s policy: %w", PolicyKeyAlertRules, err)
	}
	cfg, err := ParseRulesConfig(pol.PayloadJSON)
	if err != nil {
		e.logf("alerts: invalid %s policy JSON, falling back to defaults: %v", PolicyKeyAlertRules, err)
		return DefaultRulesConfig(), nil
	}
	return cfg, nil
}

func (e *Evaluator) loadWebhookTargets(ctx context.Context) ([]WebhookTarget, error) {
	pol, err := e.store.GetClusterPolicy(ctx, PolicyKeyWebhooks)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("load %s policy: %w", PolicyKeyWebhooks, err)
	}
	targets, err := ParseWebhookTargets(pol.PayloadJSON)
	if err != nil {
		e.logf("alerts: invalid %s policy JSON, skipping webhooks: %v", PolicyKeyWebhooks, err)
		return nil, nil
	}
	return targets, nil
}

// evaluateRPZSources turns per-source sync state into at most one failed and one stale condition.
func evaluateRPZSources(rules RulesConfig, state NodeState, nowUnix int64, selfNodeID string) []evaluatedCondition {
	type affected struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Zone      string `json:"zone"`
		SOASerial uint32 `json:"soa_serial"`
		LastError string `json:"last_error,omitempty"`
		LastSync  int64  `json:"last_sync_at,omitempty"`
		StaleSecs int64  `json:"stale_seconds,omitempty"`
	}
	var failed, stale []affected
	for _, src := range state.RPZSources {
		if !src.HasState {
			continue
		}
		kd := src.State
		if strings.TrimSpace(kd.LastError) != "" {
			failed = append(failed, affected{
				ID: src.ID, Name: src.Name, Zone: kd.Zone, SOASerial: kd.SOASerial, LastError: kd.LastError,
			})
		}
		if kd.LastSyncAt > 0 && (nowUnix-kd.LastSyncAt) > rules.KomdigiStaleSeconds {
			stale = append(stale, affected{
				ID: src.ID, Name: src.Name, Zone: kd.Zone, SOASerial: kd.SOASerial,
				LastSync: kd.LastSyncAt, StaleSecs: nowUnix - kd.LastSyncAt,
			})
		}
	}

	var out []evaluatedCondition
	if len(failed) > 0 {
		parts := make([]string, 0, len(failed))
		for _, f := range failed {
			parts = append(parts, fmt.Sprintf("%s (%s)", f.Name, f.LastError))
		}
		out = append(out, evaluatedCondition{
			key:      alertKey{ruleType: RuleKomdigiFailed, nodeID: selfNodeID},
			severity: DefaultRuleSeverity(RuleKomdigiFailed),
			message:  fmt.Sprintf("RPZ sync failed for %d source(s): %s", len(failed), strings.Join(parts, "; ")),
			detailJSON: mustJSON(map[string]any{
				"sources": failed,
			}),
		})
	}
	if len(stale) > 0 {
		parts := make([]string, 0, len(stale))
		for _, f := range stale {
			parts = append(parts, fmt.Sprintf("%s (%ds since last sync)", f.Name, f.StaleSecs))
		}
		out = append(out, evaluatedCondition{
			key:      alertKey{ruleType: RuleKomdigiStale, nodeID: selfNodeID},
			severity: DefaultRuleSeverity(RuleKomdigiStale),
			message:  fmt.Sprintf("RPZ list is stale for %d source(s): %s", len(stale), strings.Join(parts, "; ")),
			detailJSON: mustJSON(map[string]any{
				"sources":           stale,
				"threshold_seconds": rules.KomdigiStaleSeconds,
			}),
		})
	}
	return out
}

func (e *Evaluator) isKomdigiEnabled(ctx context.Context) (bool, error) {
	pol, err := e.store.GetClusterPolicy(ctx, policyKeyKomdigiConfig)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return true, nil
		}
		return true, fmt.Errorf("load %s policy: %w", policyKeyKomdigiConfig, err)
	}
	trimmed := strings.TrimSpace(pol.PayloadJSON)
	if trimmed == "" || trimmed == "null" {
		return true, nil
	}
	cfg := struct {
		Enabled *bool `json:"enabled"`
	}{}
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return true, nil
	}
	if cfg.Enabled != nil {
		return *cfg.Enabled, nil
	}
	return true, nil
}

func (e *Evaluator) loadActiveAlerts(ctx context.Context) (map[alertKey]store.AlertEvent, error) {
	firing, err := e.store.ListAlertEvents(ctx, "firing", maxActiveAlertQueryLimit)
	if err != nil {
		return nil, fmt.Errorf("list firing alerts: %w", err)
	}
	acked, err := e.store.ListAlertEvents(ctx, "acked", maxActiveAlertQueryLimit)
	if err != nil {
		return nil, fmt.Errorf("list acked alerts: %w", err)
	}

	active := make(map[alertKey]store.AlertEvent, len(firing)+len(acked))
	for _, ev := range append(firing, acked...) {
		k := alertKey{ruleType: ev.RuleType, nodeID: ev.NodeID}
		prev, exists := active[k]
		if !exists || ev.TriggeredAt > prev.TriggeredAt {
			active[k] = ev
		}
	}
	return active, nil
}

func (e *Evaluator) canNotifyLocked(key alertKey, now time.Time, cooldownSeconds int64) bool {
	if e.dispatcher == nil {
		return false
	}
	last, ok := e.lastNotified[key]
	if !ok {
		return true
	}
	return now.Sub(last) >= time.Duration(cooldownSeconds)*time.Second
}

func dispatchTargets(ctx context.Context, disp Dispatcher, logf func(string, ...any), targets []WebhookTarget, alert store.AlertEvent) {
	if disp == nil {
		return
	}
	for _, target := range targets {
		if !ShouldNotify(target, alert.Severity) {
			continue
		}
		if err := disp.Send(ctx, target, alert); err != nil && logf != nil {
			logf("alerts: webhook target %q (%s) failed for %s/%s: %v", target.ID, target.Type, alert.RuleType, alert.NodeID, err)
		}
	}
}

func isAlertAcked(ev store.AlertEvent) bool {
	return strings.EqualFold(strings.TrimSpace(ev.Status), "acked") ||
		ev.AckedAt > 0 ||
		strings.TrimSpace(ev.AckedBy) != ""
}

func isMetricRule(ruleType string) bool {
	switch ruleType {
	case RuleEdgeDown, RuleUnboundDown, RuleServfailSpike, RuleRRLSpike, RuleDiskHigh:
		return true
	default:
		return false
	}
}

func sortAlertKeys(keys []alertKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ruleType != keys[j].ruleType {
			return keys[i].ruleType < keys[j].ruleType
		}
		return keys[i].nodeID < keys[j].nodeID
	})
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func newAlertID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("al-%d", time.Now().UnixNano())
	}
	return "al-" + hex.EncodeToString(buf[:])
}
