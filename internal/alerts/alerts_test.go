package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/telemetry"
)

type mockStateProvider struct {
	mu    sync.Mutex
	state NodeState
	err   error
}

func (m *mockStateProvider) set(s NodeState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = s
}

func (m *mockStateProvider) CurrentState(ctx context.Context) (NodeState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return NodeState{}, m.err
	}
	return m.state, nil
}

type recordedDispatch struct {
	TargetID string
	Alert    store.AlertEvent
}

type mockDispatcher struct {
	mu         sync.Mutex
	dispatches []recordedDispatch
	failTarget string
}

func (d *mockDispatcher) Send(ctx context.Context, target WebhookTarget, alert store.AlertEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failTarget != "" && target.ID == d.failTarget {
		return errors.New("simulated target failure")
	}
	d.dispatches = append(d.dispatches, recordedDispatch{
		TargetID: target.ID,
		Alert:    alert,
	})
	return nil
}

func (d *mockDispatcher) snapshot() []recordedDispatch {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]recordedDispatch, len(d.dispatches))
	copy(out, d.dispatches)
	return out
}

func (d *mockDispatcher) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dispatches = nil
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestRulesConfigDefaultsAndNormalize(t *testing.T) {
	def := DefaultRulesConfig()
	if !def.Enabled || !def.NotifyOnResolved ||
		def.PeerOfflineSeconds != 30 ||
		def.KomdigiStaleSeconds != 86400 ||
		def.ServfailSpikeThreshold != 50 ||
		def.RRLSpikeThreshold != 100 ||
		def.DiskHighPct != 85 ||
		def.CooldownSeconds != 300 {
		t.Fatalf("unexpected DefaultRulesConfig: %+v", def)
	}

	// Partial JSON must preserve Enabled=true and NotifyOnResolved=true defaults.
	partial, err := ParseRulesConfig(`{"peer_offline_seconds":45,"disk_high_pct":90}`)
	if err != nil {
		t.Fatalf("ParseRulesConfig partial: %v", err)
	}
	if !partial.Enabled || !partial.NotifyOnResolved || partial.PeerOfflineSeconds != 45 || partial.DiskHighPct != 90 || partial.CooldownSeconds != 300 {
		t.Fatalf("unexpected partial RulesConfig: %+v", partial)
	}

	// Explicit enabled=false and notify_on_resolved=false must be preserved.
	disabled, err := ParseRulesConfig(`{"enabled":false,"notify_on_resolved":false,"servfail_spike_threshold":0}`)
	if err != nil {
		t.Fatalf("ParseRulesConfig disabled: %v", err)
	}
	if disabled.Enabled || disabled.NotifyOnResolved || disabled.ServfailSpikeThreshold != 50 {
		t.Fatalf("unexpected disabled RulesConfig: %+v", disabled)
	}

	// Webhook targets parsing supports both array and {"targets": [...]}.
	targetsArr, err := ParseWebhookTargets(`[{"id":"wh-1","name":"Ops","type":"discord","url":"https://example.com/hook","enabled":true,"min_severity":"warning"}]`)
	if err != nil || len(targetsArr) != 1 || targetsArr[0].ID != "wh-1" {
		t.Fatalf("ParseWebhookTargets array failed: %+v err=%v", targetsArr, err)
	}
	targetsObj, err := ParseWebhookTargets(`{"targets":[{"id":"wh-2","type":"slack","url":"https://example.com/slack","enabled":true,"min_severity":"critical"}]}`)
	if err != nil || len(targetsObj) != 1 || targetsObj[0].ID != "wh-2" {
		t.Fatalf("ParseWebhookTargets object failed: %+v err=%v", targetsObj, err)
	}

	if !ShouldNotify(targetsObj[0], SeverityCritical) {
		t.Fatal("expected critical to satisfy min_severity=critical")
	}
	if ShouldNotify(targetsObj[0], SeverityWarning) {
		t.Fatal("expected warning NOT to satisfy min_severity=critical")
	}
	if !ShouldNotify(targetsArr[0], SeverityCritical) || !ShouldNotify(targetsArr[0], SeverityWarning) || ShouldNotify(targetsArr[0], SeverityInfo) {
		t.Fatal("unexpected severity filtering for min_severity=warning")
	}
}

func TestEvaluatorAllRulesFireDeduplicateAndResolve(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Configure webhooks (wh-all receives warning+, wh-crit receives critical only).
	targets := []WebhookTarget{
		{
			ID:          "wh-all",
			Name:        "All Ops",
			Type:        WebhookGenericJSON,
			URL:         "https://hooks.example.test/all",
			Enabled:     true,
			MinSeverity: SeverityWarning,
		},
		{
			ID:          "wh-crit",
			Name:        "Pager",
			Type:        WebhookSlack,
			URL:         "https://hooks.example.test/crit",
			Enabled:     true,
			MinSeverity: SeverityCritical,
		},
		{
			ID:          "wh-off",
			Name:        "Disabled",
			Type:        WebhookDiscord,
			URL:         "https://hooks.example.test/off",
			Enabled:     false,
			MinSeverity: SeverityInfo,
		},
	}
	targetsJSON, _ := json.Marshal(targets)
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            PolicyKeyWebhooks,
		PayloadJSON:    string(targetsJSON),
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	base := time.Unix(1700000000, 0).UTC()
	state := &mockStateProvider{
		state: NodeState{
			SelfNodeID: "ns1",
			Peers: []store.Peer{
				{NodeID: "ns1", Name: "ns1", Status: "online", LastSeenAt: base.Unix() - 100}, // self must never fire peer_offline
				{NodeID: "ns2", Name: "ns2", Status: "online", LastSeenAt: base.Unix() - 45},  // >30s -> FIRES
				{NodeID: "ns3", Name: "ns3", Status: "online", LastSeenAt: base.Unix() - 10},  // healthy
				{NodeID: "ns4", Name: "ns4", Status: "online", LastSeenAt: 0},                 // never-seen -> must NOT fire
			},
			HasMetrics: true,
			Metrics: telemetry.CollectorSnapshot{
				EdgeConfigured:    true,
				UnboundConfigured: true,
				EdgeUp:            false, // -> FIRES edge_down
				UnboundUp:         false, // -> FIRES unbound_down
				LastEdgeError:     "edge.sock EOF",
				LastUnboundError:  "connection refused",
				Metrics: store.NodeMetricsRaw{
					TS:            base.Unix(),
					ServfailCount: 55,   // >=50 -> FIRES servfail_spike
					RRLDrops:      120,  // >=100 -> FIRES rrl_drop_spike
					DiskUsedPct:   88.5, // >=85 -> FIRES disk_high
				},
			},
			HasKomdigiState: true,
			KomdigiState: store.KomdigiSyncState{
				Zone:       "trustpositifkominfo",
				SOASerial:  2026120601,
				LastSyncAt: base.Unix() - 90000, // >86400s -> FIRES komdigi_stale
				LastError:  "AXFR timeout",      // non-empty -> FIRES komdigi_sync_failed
			},
		},
	}

	disp := &mockDispatcher{}
	ev := NewEvaluator(st, state, disp)

	// Tick 1: all 8 rules fire and persist.
	alerts1, err := ev.EvaluateOnce(ctx, base)
	if err != nil {
		t.Fatalf("EvaluateOnce tick 1: %v", err)
	}
	if len(alerts1) != 8 {
		t.Fatalf("expected 8 firing alerts on tick 1, got %d (%+v)", len(alerts1), alerts1)
	}

	wantRules := []string{
		RuleDiskHigh,
		RuleEdgeDown,
		RuleKomdigiStale,
		RuleKomdigiFailed,
		RulePeerOffline,
		RuleRRLSpike,
		RuleServfailSpike,
		RuleUnboundDown,
	}
	var gotRules []string
	for _, a := range alerts1 {
		if a.Status != "firing" || a.TriggeredAt != base.Unix() || a.ResolvedAt != 0 {
			t.Fatalf("unexpected firing alert state: %+v", a)
		}
		if a.RuleType == RulePeerOffline && a.NodeID != "ns2" {
			t.Fatalf("expected peer_offline NodeID=ns2, got %q", a.NodeID)
		}
		gotRules = append(gotRules, a.RuleType)
	}
	slices.Sort(gotRules)
	if !slices.Equal(gotRules, wantRules) {
		t.Fatalf("fired rules mismatch: got %v, want %v", gotRules, wantRules)
	}

	// Verify DB persistence.
	firingDB, err := st.ListAlertEvents(ctx, "firing", 50)
	if err != nil || len(firingDB) != 8 {
		t.Fatalf("expected 8 firing rows in DB, got %d err=%v", len(firingDB), err)
	}

	// Verify webhooks: wh-all gets all 8, wh-crit gets 5 critical rules, wh-off gets 0.
	dispatches1 := disp.snapshot()
	allCount, critCount := 0, 0
	for _, d := range dispatches1 {
		switch d.TargetID {
		case "wh-all":
			allCount++
		case "wh-crit":
			critCount++
		default:
			t.Fatalf("unexpected dispatch target %q", d.TargetID)
		}
	}
	if allCount != 8 || critCount != 5 {
		t.Fatalf("unexpected webhook counts on tick 1: wh-all=%d (want 8), wh-crit=%d (want 5)", allCount, critCount)
	}

	// Tick 2 (+60s, within 300s cooldown): keep ns3 alive, NO duplicate webhooks, TriggeredAt unchanged!
	disp.reset()
	tick2At := base.Add(60 * time.Second)
	state.mu.Lock()
	state.state.Peers[2].LastSeenAt = tick2At.Unix() - 5
	state.mu.Unlock()
	alerts2, err := ev.EvaluateOnce(ctx, tick2At)
	if err != nil {
		t.Fatalf("EvaluateOnce tick 2: %v", err)
	}
	if len(alerts2) != 8 {
		t.Fatalf("expected 8 active alerts on tick 2, got %d", len(alerts2))
	}
	for _, a := range alerts2 {
		if a.TriggeredAt != base.Unix() {
			t.Fatalf("expected TriggeredAt preserved (%d), got %d for %s", base.Unix(), a.TriggeredAt, a.RuleType)
		}
	}
	if got := disp.snapshot(); len(got) != 0 {
		t.Fatalf("expected 0 duplicate webhooks within cooldown, got %d", len(got))
	}

	// Ack disk_high alert before cooldown expires; verify acked alert stays quiet after cooldown!
	diskAlert, err := st.GetActiveAlertByKey(ctx, RuleDiskHigh, "ns1")
	if err != nil {
		t.Fatalf("GetActiveAlertByKey disk_high: %v", err)
	}
	if err := st.AckAlertEvent(ctx, diskAlert.ID, "admin", base.Unix()+100); err != nil {
		t.Fatalf("AckAlertEvent: %v", err)
	}

	// Tick 3 (+301s, after 300s cooldown): un-acked firing alerts re-notify, acked disk_high stays quiet!
	disp.reset()
	tick3At := base.Add(301 * time.Second)
	state.mu.Lock()
	state.state.Peers[2].LastSeenAt = tick3At.Unix() - 5
	state.mu.Unlock()
	_, err = ev.EvaluateOnce(ctx, tick3At)
	if err != nil {
		t.Fatalf("EvaluateOnce tick 3: %v", err)
	}
	dispatches3 := disp.snapshot()
	for _, d := range dispatches3 {
		if d.Alert.RuleType == RuleDiskHigh {
			t.Fatalf("expected acked disk_high alert NOT to re-notify, got %+v", d)
		}
	}
	if len(dispatches3) == 0 {
		t.Fatal("expected un-acked firing alerts to re-notify after cooldown expired")
	}

	// Tick 4 (+360s, all conditions healthy): all 8 auto-resolve with resolved_at and recovery webhooks!
	disp.reset()
	resolveAt := base.Add(360 * time.Second)
	state.set(NodeState{
		SelfNodeID: "ns1",
		Peers: []store.Peer{
			{NodeID: "ns1", Name: "ns1", Status: "online", LastSeenAt: resolveAt.Unix()},
			{NodeID: "ns2", Name: "ns2", Status: "online", LastSeenAt: resolveAt.Unix() - 5},
			{NodeID: "ns3", Name: "ns3", Status: "online", LastSeenAt: resolveAt.Unix() - 5},
		},
		HasMetrics: true,
		Metrics: telemetry.CollectorSnapshot{
			EdgeConfigured:    true,
			UnboundConfigured: true,
			EdgeUp:            true,
			UnboundUp:         true,
			Metrics: store.NodeMetricsRaw{
				TS:            resolveAt.Unix(),
				ServfailCount: 2,
				RRLDrops:      5,
				DiskUsedPct:   42.0,
			},
		},
		HasKomdigiState: true,
		KomdigiState: store.KomdigiSyncState{
			Zone:       "trustpositifkominfo",
			SOASerial:  2026120602,
			LastSyncAt: resolveAt.Unix() - 120,
			LastError:  "",
		},
	})

	alerts4, err := ev.EvaluateOnce(ctx, resolveAt)
	if err != nil {
		t.Fatalf("EvaluateOnce tick 4: %v", err)
	}
	if len(alerts4) != 8 {
		t.Fatalf("expected 8 resolved alerts returned on tick 4, got %d", len(alerts4))
	}
	for _, a := range alerts4 {
		if a.Status != "resolved" || a.ResolvedAt != resolveAt.Unix() {
			t.Fatalf("expected resolved alert with resolved_at=%d, got %+v", resolveAt.Unix(), a)
		}
	}

	firingAfter, err := st.ListAlertEvents(ctx, "firing", 50)
	if err != nil || len(firingAfter) != 0 {
		t.Fatalf("expected 0 firing alerts after resolve, got %d err=%v", len(firingAfter), err)
	}
	resolvedDB, err := st.ListAlertEvents(ctx, "resolved", 50)
	if err != nil || len(resolvedDB) != 8 {
		t.Fatalf("expected 8 resolved alerts in DB, got %d err=%v", len(resolvedDB), err)
	}

	// Verify recovery webhooks emitted for resolved alerts (8 on wh-all, 5 on wh-crit).
	dispatches4 := disp.snapshot()
	recAll, recCrit := 0, 0
	for _, d := range dispatches4 {
		if d.Alert.Status != "resolved" {
			t.Fatalf("expected resolved status in recovery webhook, got %+v", d.Alert)
		}
		switch d.TargetID {
		case "wh-all":
			recAll++
		case "wh-crit":
			recCrit++
		}
	}
	if recAll != 8 || recCrit != 5 {
		t.Fatalf("unexpected recovery webhook counts: wh-all=%d (want 8), wh-crit=%d (want 5)", recAll, recCrit)
	}
}

func TestEvaluatorDisabledKomdigiDisabledAndTargetFailureTolerance(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Target 1 fails, Target 2 succeeds.
	targetsJSON := `[
		{"id":"wh-fail","name":"Bad","type":"generic_json","url":"https://bad.example/hook","enabled":true,"min_severity":"info"},
		{"id":"wh-ok","name":"Good","type":"generic_json","url":"https://good.example/hook","enabled":true,"min_severity":"info"}
	]`
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: PolicyKeyWebhooks, PayloadJSON: targetsJSON, Version: 1, UpdatedLamport: 1, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	// Disable Komdigi in cluster_policies -> neither komdigi_stale nor komdigi_sync_failed fires.
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: "komdigi_config", PayloadJSON: `{"enabled":false}`, Version: 2, UpdatedLamport: 2, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1700001000, 0)
	state := &mockStateProvider{
		state: NodeState{
			SelfNodeID: "ns1",
			HasMetrics: true,
			Metrics: telemetry.CollectorSnapshot{
				EdgeConfigured: true,
				EdgeUp:         false,
			},
			HasKomdigiState: true,
			KomdigiState: store.KomdigiSyncState{
				Zone:       "trustpositifkominfo",
				LastSyncAt: now.Unix() - 200000,
				LastError:  "AXFR failed",
			},
		},
	}
	disp := &mockDispatcher{failTarget: "wh-fail"}
	ev := NewEvaluator(st, state, disp)

	alerts, err := ev.EvaluateOnce(ctx, now)
	if err != nil {
		t.Fatalf("EvaluateOnce failed despite partial target tolerance: %v", err)
	}
	if len(alerts) != 1 || alerts[0].RuleType != RuleEdgeDown {
		t.Fatalf("expected only edge_down (komdigi disabled), got %+v", alerts)
	}
	if got := disp.snapshot(); len(got) != 1 || got[0].TargetID != "wh-ok" {
		t.Fatalf("expected wh-ok to still receive webhook when wh-fail errored, got %+v", got)
	}

	// Re-enable Komdigi -> komdigi_sync_failed & komdigi_stale fire; then disable again -> both auto-resolve!
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: "komdigi_config", PayloadJSON: `{"enabled":true}`, Version: 3, UpdatedLamport: 3, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	alertsEnabled, err := ev.EvaluateOnce(ctx, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("EvaluateOnce komdigi enabled: %v", err)
	}
	if len(alertsEnabled) != 3 {
		t.Fatalf("expected 3 firing alerts when komdigi enabled, got %d (%+v)", len(alertsEnabled), alertsEnabled)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: "komdigi_config", PayloadJSON: `{"enabled":false}`, Version: 4, UpdatedLamport: 4, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	alertsReDisabled, err := ev.EvaluateOnce(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("EvaluateOnce komdigi re-disabled: %v", err)
	}
	resolvedKomdigi := 0
	for _, a := range alertsReDisabled {
		if (a.RuleType == RuleKomdigiFailed || a.RuleType == RuleKomdigiStale) && a.Status == "resolved" && a.ResolvedAt > 0 {
			resolvedKomdigi++
		}
	}
	if resolvedKomdigi != 2 {
		t.Fatalf("expected both komdigi_sync_failed and komdigi_stale to resolve when disabled, got %+v", alertsReDisabled)
	}

	// Now disable alert_rules globally -> EvaluateOnce must skip evaluation and dispatch nothing.
	disp.reset()
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key: PolicyKeyAlertRules, PayloadJSON: `{"enabled":false}`, Version: 3, UpdatedLamport: 3, UpdatedBy: "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	alertsDisabled, err := ev.EvaluateOnce(ctx, now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("EvaluateOnce when disabled: %v", err)
	}
	if len(alertsDisabled) != 0 || len(disp.snapshot()) != 0 {
		t.Fatalf("expected no alerts or webhooks when disabled, got alerts=%+v dispatches=%+v", alertsDisabled, disp.snapshot())
	}
}

func TestHTTPWebhookDispatcherFormatsRetriesAndSSRF(t *testing.T) {
	ctx := context.Background()

	type capturedReq struct {
		path string
		body map[string]any
	}
	var (
		mu       sync.Mutex
		captured []capturedReq
		attempts atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/retry" {
			if attempts.Add(1) == 1 {
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		if r.URL.Path == "/bad-request" {
			attempts.Add(1)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/always-500" {
			attempts.Add(1)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(raw, &payload)
		mu.Lock()
		captured = append(captured, capturedReq{path: r.URL.Path, body: payload})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	alert := store.AlertEvent{
		ID:          "al-100",
		RuleID:      RuleEdgeDown,
		RuleType:    RuleEdgeDown,
		NodeID:      "ns1",
		Severity:    SeverityCritical,
		Status:      "firing",
		Message:     "deka-edge is down on ns1",
		DetailJSON:  `{"error":"socket closed"}`,
		TriggeredAt: 1700000100,
	}

	disp := NewHTTPWebhookDispatcher(2*time.Second, true)

	// 1. generic_json
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-json", Type: WebhookGenericJSON, URL: srv.URL + "/generic", Enabled: true,
	}, alert); err != nil {
		t.Fatalf("generic_json Send failed: %v", err)
	}

	// 2. discord
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-disc", Type: WebhookDiscord, URL: srv.URL + "/discord", Enabled: true,
	}, alert); err != nil {
		t.Fatalf("discord Send failed: %v", err)
	}

	// 3. telegram (missing chat ID rejected, valid succeeds)
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-tg-bad", Type: WebhookTelegram, URL: srv.URL + "/telegram", Enabled: true,
	}, alert); err == nil {
		t.Fatal("expected error for telegram target without telegram_chat_id")
	}
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-tg", Type: WebhookTelegram, URL: srv.URL + "/telegram", TelegramChatID: "-100123456", Enabled: true,
	}, alert); err != nil {
		t.Fatalf("telegram Send failed: %v", err)
	}

	// 4. slack
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-slack", Type: WebhookSlack, URL: srv.URL + "/slack", Enabled: true,
	}, alert); err != nil {
		t.Fatalf("slack Send failed: %v", err)
	}

	// 5. retry 503 -> 200
	attempts.Store(0)
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-retry", Type: WebhookGenericJSON, URL: srv.URL + "/retry", Enabled: true,
	}, alert); err != nil {
		t.Fatalf("expected 503 -> 200 retry to succeed, got %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts for 503 -> 200, got %d", attempts.Load())
	}

	// 6. 400 must not retry
	attempts.Store(0)
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-400", Type: WebhookGenericJSON, URL: srv.URL + "/bad-request", Enabled: true,
	}, alert); err == nil {
		t.Fatal("expected 400 to fail")
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected 1 attempt for 400 (no retry), got %d", attempts.Load())
	}

	// Verify captured provider payload formats.
	mu.Lock()
	byPath := make(map[string]map[string]any)
	for _, c := range captured {
		byPath[c.path] = c.body
	}
	mu.Unlock()

	if gen := byPath["/generic"]; gen["event"] != "alert.firing" || gen["alert"] == nil {
		t.Fatalf("unexpected generic_json payload: %+v", gen)
	}
	if disc := byPath["/discord"]; disc["content"] == nil || disc["embeds"] == nil {
		t.Fatalf("unexpected discord payload: %+v", disc)
	}
	if tg := byPath["/telegram"]; tg["chat_id"] != "-100123456" || tg["text"] == nil || tg["parse_mode"] != "Markdown" {
		t.Fatalf("unexpected telegram payload: %+v", tg)
	}
	if sl := byPath["/slack"]; sl["text"] == nil || sl["attachments"] == nil {
		t.Fatalf("unexpected slack payload: %+v", sl)
	}

	// 7. Reject non-HTTP(S) schemes.
	for _, badURL := range []string{"file:///etc/passwd", "ftp://example.com/hook", "javascript:alert(1)", ""} {
		if err := disp.Send(ctx, WebhookTarget{
			ID: "t-bad-url", Type: WebhookGenericJSON, URL: badURL, Enabled: true,
		}, alert); err == nil {
			t.Fatalf("expected error for non-HTTP(S) URL %q", badURL)
		}
	}

	// 8. SSRF protection when allowPrivate == false.
	strictDisp := NewHTTPWebhookDispatcher(time.Second, false)
	for _, privURL := range []string{
		srv.URL + "/generic",
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.5/hook",
		"http://localhost/hook",
	} {
		err := strictDisp.Send(ctx, WebhookTarget{
			ID: "t-ssrf", Type: WebhookGenericJSON, URL: privURL, Enabled: true,
		}, alert)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "private") && !strings.Contains(strings.ToLower(err.Error()), "disallowed") && !strings.Contains(strings.ToLower(err.Error()), "loopback") {
			t.Fatalf("expected SSRF private/loopback rejection for %q, got %v", privURL, err)
		}
	}

	// 9. Persistent 500 exhausts 2 retries (3 attempts total).
	attempts.Store(0)
	if err := disp.Send(ctx, WebhookTarget{
		ID: "t-500", Type: WebhookGenericJSON, URL: srv.URL + "/always-500", Enabled: true,
	}, alert); err == nil {
		t.Fatal("expected persistent 500 to fail")
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts (1 + 2 retries) for 500, got %d", attempts.Load())
	}
}

func TestStoreStateProviderNotifyOnResolvedFalseAndStartLoop(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	now := time.Now().UTC()
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:         "ns1",
		Name:           "ns1",
		AdvertiseAddr:  "10.0.0.1:8443",
		Role:           "rpz_puller",
		Status:         "online",
		LastSeenAt:     now.Unix(),
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:         "ns2",
		Name:           "ns2",
		AdvertiseAddr:  "10.0.0.2:8443",
		Role:           "resolver",
		Status:         "online",
		LastSeenAt:     now.Unix() - 120,
		UpdatedLamport: 2,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            PolicyKeyAlertRules,
		PayloadJSON:    `{"enabled":true,"notify_on_resolved":false}`,
		Version:        1,
		UpdatedLamport: 3,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            PolicyKeyWebhooks,
		PayloadJSON:    `[{"id":"wh-1","type":"generic_json","url":"https://hooks.example.test/ops","enabled":true,"min_severity":"info"}]`,
		Version:        2,
		UpdatedLamport: 4,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	provider := NewStoreStateProvider("ns1", st, nil, nil)
	disp := &mockDispatcher{}
	ev := NewEvaluator(st, provider, disp)

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ev.Start(loopCtx, 25*time.Millisecond)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(disp.snapshot()) >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if got := disp.snapshot(); len(got) != 1 || got[0].Alert.RuleType != RulePeerOffline || got[0].Alert.NodeID != "ns2" {
		t.Fatalf("expected peer_offline webhook for ns2 from Start loop, got %+v", got)
	}

	// Bring ns2 back online -> alert resolves in DB, but NotifyOnResolved=false suppresses recovery webhook.
	disp.reset()
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID:         "ns2",
		Name:           "ns2",
		AdvertiseAddr:  "10.0.0.2:8443",
		Role:           "resolver",
		Status:         "online",
		LastSeenAt:     time.Now().Unix(),
		UpdatedLamport: 5,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}
	res, err := ev.EvaluateOnce(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("EvaluateOnce resolve: %v", err)
	}
	if len(res) != 1 || res[0].Status != "resolved" || res[0].ResolvedAt == 0 {
		t.Fatalf("expected resolved alert, got %+v", res)
	}
	if len(disp.snapshot()) != 0 {
		t.Fatalf("expected 0 recovery webhooks when notify_on_resolved=false, got %+v", disp.snapshot())
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestEvaluatorConcurrentAckNotClobberedDuringSlowWebhook(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            PolicyKeyWebhooks,
		PayloadJSON:    `[{"id":"wh-slow","type":"generic_json","url":"https://hooks.example.test/slow","enabled":true,"min_severity":"info"}]`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	base := time.Unix(1700005000, 0).UTC()
	state := &mockStateProvider{
		state: NodeState{
			SelfNodeID: "ns1",
			HasMetrics: true,
			Metrics: telemetry.CollectorSnapshot{
				EdgeConfigured:    true,
				UnboundConfigured: true,
				EdgeUp:            false, // rule 1: edge_down
				UnboundUp:         false, // rule 2: unbound_down
			},
		},
	}

	// Pre-seed unbound_down as an existing active alert that will be acked while edge_down's webhook is in flight.
	existingUnbound := store.AlertEvent{
		ID:          "al-unbound-1",
		RuleID:      RuleUnboundDown,
		RuleType:    RuleUnboundDown,
		NodeID:      "ns1",
		Severity:    SeverityCritical,
		Status:      "firing",
		Message:     "unbound recursive resolver is down on ns1",
		DetailJSON:  `{}`,
		TriggeredAt: base.Unix() - 10,
	}
	if err := st.UpsertAlertEvent(ctx, existingUnbound); err != nil {
		t.Fatal(err)
	}

	webhookEntered := make(chan struct{})
	releaseWebhook := make(chan struct{})
	var enteredOnce sync.Once
	var sent []string
	var sentMu sync.Mutex

	slowDisp := &blockingDispatcher{
		onSend: func(target WebhookTarget, alert store.AlertEvent) error {
			sentMu.Lock()
			sent = append(sent, alert.RuleType)
			sentMu.Unlock()
			if alert.RuleType == RuleEdgeDown {
				enteredOnce.Do(func() { close(webhookEntered) })
				<-releaseWebhook
			}
			return nil
		},
	}

	ev := NewEvaluator(st, state, slowDisp)
	evalDone := make(chan error, 1)
	go func() {
		_, err := ev.EvaluateOnce(ctx, base)
		evalDone <- err
	}()

	<-webhookEntered
	// While rule 1's slow webhook is in flight, operator acknowledges rule 2 (unbound_down).
	if err := st.AckAlertEvent(ctx, existingUnbound.ID, "oncall-op", base.Unix()+1); err != nil {
		t.Fatalf("concurrent AckAlertEvent: %v", err)
	}
	close(releaseWebhook)

	if err := <-evalDone; err != nil {
		t.Fatalf("EvaluateOnce returned error: %v", err)
	}

	// Rule 2 MUST retain AckedBy/AckedAt in SQLite (not clobbered by EvaluateOnce).
	gotUnbound, err := st.GetActiveAlertByKey(ctx, RuleUnboundDown, "ns1")
	if err != nil {
		t.Fatalf("GetActiveAlertByKey unbound_down: %v", err)
	}
	if gotUnbound.AckedBy != "oncall-op" || gotUnbound.AckedAt != base.Unix()+1 {
		t.Fatalf("AckAlertEvent was clobbered: got %+v", gotUnbound)
	}

	// Subsequent tick after cooldown expires MUST NOT re-notify the acked unbound_down alert.
	sentMu.Lock()
	sent = nil
	sentMu.Unlock()
	if _, err := ev.EvaluateOnce(ctx, base.Add(301*time.Second)); err != nil {
		t.Fatalf("EvaluateOnce post-cooldown: %v", err)
	}
	sentMu.Lock()
	for _, rt := range sent {
		if rt == RuleUnboundDown {
			t.Fatalf("expected acked unbound_down NOT to re-notify, sent=%v", sent)
		}
	}
	sentMu.Unlock()
}

type blockingDispatcher struct {
	onSend func(target WebhookTarget, alert store.AlertEvent) error
}

func (b *blockingDispatcher) Send(ctx context.Context, target WebhookTarget, alert store.AlertEvent) error {
	return b.onSend(target, alert)
}

func TestEvaluatorAckedStatusAndPeerOfflineExplicitStatus(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	if err := st.UpsertClusterPolicy(ctx, store.ClusterPolicy{
		Key:            PolicyKeyWebhooks,
		PayloadJSON:    `[{"id":"wh-1","type":"generic_json","url":"https://hooks.example.test/ops","enabled":true,"min_severity":"info"}]`,
		Version:        1,
		UpdatedLamport: 1,
		UpdatedBy:      "ns1",
	}); err != nil {
		t.Fatal(err)
	}

	base := time.Unix(1700008000, 0).UTC()
	// Seed a peer_offline alert with status="acked" directly.
	if err := st.UpsertAlertEvent(ctx, store.AlertEvent{
		ID:          "al-acked-status",
		RuleID:      RulePeerOffline,
		RuleType:    RulePeerOffline,
		NodeID:      "ns2",
		Severity:    SeverityCritical,
		Status:      "acked",
		Message:     "peer ns2 reported status offline",
		DetailJSON:  `{}`,
		TriggeredAt: base.Unix() - 600,
	}); err != nil {
		t.Fatal(err)
	}

	state := &mockStateProvider{
		state: NodeState{
			SelfNodeID: "ns1",
			Peers: []store.Peer{
				{NodeID: "ns2", Name: "ns2", Status: "offline", LastSeenAt: 0}, // explicit offline even with LastSeenAt=0
			},
		},
	}
	disp := &mockDispatcher{}
	ev := NewEvaluator(st, state, disp)

	alerts, err := ev.EvaluateOnce(ctx, base)
	if err != nil {
		t.Fatalf("EvaluateOnce: %v", err)
	}
	if len(alerts) != 1 || alerts[0].Status != "acked" {
		t.Fatalf("expected status=acked preserved, got %+v", alerts)
	}
	if got := disp.snapshot(); len(got) != 0 {
		t.Fatalf("expected 0 webhooks for status=acked alert, got %+v", got)
	}

	// When peer status returns to online (LastSeenAt=base.Unix()), acked alert resolves.
	state.set(NodeState{
		SelfNodeID: "ns1",
		Peers: []store.Peer{
			{NodeID: "ns2", Name: "ns2", Status: "online", LastSeenAt: base.Unix()},
		},
	})
	resolved, err := ev.EvaluateOnce(ctx, base.Add(10*time.Second))
	if err != nil {
		t.Fatalf("EvaluateOnce resolve: %v", err)
	}
	if len(resolved) != 1 || resolved[0].Status != "resolved" || resolved[0].ResolvedAt == 0 {
		t.Fatalf("expected acked alert to resolve, got %+v", resolved)
	}
}

func TestWebhookSecretRedactionRedirectSSRFAnd429Retry(t *testing.T) {
	ctx := context.Background()
	alert := store.AlertEvent{
		ID:          "al-sec",
		RuleID:      RuleEdgeDown,
		RuleType:    RuleEdgeDown,
		NodeID:      "ns1",
		Severity:    SeverityCritical,
		Status:      "firing",
		Message:     `test_msg with \backslash *star*`,
		TriggeredAt: 1700009000,
	}

	// 1. Secret token/query/userinfo must NEVER appear in returned error strings.
	var callCount atomic.Int32
	strictDisp := NewHTTPWebhookDispatcher(2*time.Second, false)
	strictDisp.retryDelay = time.Millisecond
	strictDisp.client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		callCount.Add(1)
		return nil, errors.New("dial tcp: connection refused")
	})

	secretURL := "https://user:superpass@api.telegram.org/botSECRET_TOKEN_123/sendMessage?token=abc_secret"
	err := strictDisp.Send(ctx, WebhookTarget{
		ID:             "wh-tg-secret",
		Type:           WebhookTelegram,
		URL:            secretURL,
		TelegramChatID: "-100123",
		Enabled:        true,
	}, alert)
	if err == nil {
		t.Fatal("expected error from failing transport")
	}
	errStr := err.Error()
	for _, secret := range []string{"SECRET_TOKEN_123", "token=abc_secret", "abc_secret", "superpass", "/bot"} {
		if strings.Contains(errStr, secret) {
			t.Fatalf("webhook error leaked secret %q in %q", secret, errStr)
		}
	}
	if !strings.Contains(errStr, "https://api.telegram.org") {
		t.Fatalf("expected sanitized host in error, got %q", errStr)
	}

	// 2. 302 redirect to 127.0.0.1 or file:// must be blocked by CheckRedirect WITHOUT retrying.
	for _, redirLoc := range []string{"http://127.0.0.1:8080/internal", "file:///etc/passwd", "http://169.254.169.254/latest/meta-data"} {
		callCount.Store(0)
		redirDisp := NewHTTPWebhookDispatcher(2*time.Second, false)
		redirDisp.retryDelay = time.Millisecond
		redirDisp.client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			callCount.Add(1)
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{redirLoc}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		})
		rErr := redirDisp.Send(ctx, WebhookTarget{
			ID: "wh-redir", Type: WebhookGenericJSON, URL: "https://hooks.example.test/secret_path?k=v", Enabled: true,
		}, alert)
		if rErr == nil {
			t.Fatalf("expected 302 redirect to %q to fail", redirLoc)
		}
		if callCount.Load() != 1 {
			t.Fatalf("expected 1 attempt (no retry on blocked redirect to %q), got %d", redirLoc, callCount.Load())
		}
		if strings.Contains(rErr.Error(), "secret_path") || strings.Contains(rErr.Error(), "k=v") {
			t.Fatalf("redirect error leaked path/query: %q", rErr.Error())
		}
	}

	// 3. HTTP 429 retries and succeeds on 200; also verify Telegram backslash-first escaping.
	var tgBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		if callCount.Add(1) == 1 {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &tgBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	callCount.Store(0)
	privDisp := NewHTTPWebhookDispatcher(2*time.Second, true)
	privDisp.retryDelay = time.Millisecond
	alert.Status = "pending_sync"
	if err := privDisp.Send(ctx, WebhookTarget{
		ID: "wh-429", Type: WebhookTelegram, URL: srv.URL + "/bot", TelegramChatID: "-100999", Enabled: true,
	}, alert); err != nil {
		t.Fatalf("expected 429 -> 200 retry to succeed, got %v", err)
	}
	if callCount.Load() != 2 {
		t.Fatalf("expected 2 attempts on 429 -> 200, got %d", callCount.Load())
	}
	txt, _ := tgBody["text"].(string)
	if !strings.Contains(txt, `\\backslash`) || !strings.Contains(txt, "`pending_sync`") {
		t.Fatalf("unexpected telegram markdown escaping in %q", txt)
	}
}

func TestEvaluatorTLSCertExpiryAlert(t *testing.T) {
	rules := DefaultRulesConfig()
	warnDays := 10
	critDays := 2
	okDays := 45

	condWarn := evaluateRules(rules, NodeState{SelfNodeID: "ns1", CertExpiryDays: &warnDays}, false, time.Now())
	if len(condWarn) != 1 || condWarn[0].key.ruleType != RuleTLSCertExpiring || condWarn[0].severity != SeverityWarning {
		t.Fatalf("expected warning tls_cert_expiring for 10 days, got %+v", condWarn)
	}

	condCrit := evaluateRules(rules, NodeState{SelfNodeID: "ns1", CertExpiryDays: &critDays}, false, time.Now())
	if len(condCrit) != 1 || condCrit[0].key.ruleType != RuleTLSCertExpiring || condCrit[0].severity != SeverityCritical {
		t.Fatalf("expected critical tls_cert_expiring for 2 days, got %+v", condCrit)
	}

	condOK := evaluateRules(rules, NodeState{SelfNodeID: "ns1", CertExpiryDays: &okDays}, false, time.Now())
	if len(condOK) != 0 {
		t.Fatalf("expected no tls_cert_expiring for 45 days, got %+v", condOK)
	}
}
