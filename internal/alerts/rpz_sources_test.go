package alerts

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

func rpzCondition(t *testing.T, conds []evaluatedCondition, rule string) (evaluatedCondition, bool) {
	t.Helper()
	for _, c := range conds {
		if c.key.ruleType == rule {
			return c, true
		}
	}
	return evaluatedCondition{}, false
}

func TestEvaluateRulesReportsEveryFailingRPZSourceInOneAlert(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	state := NodeState{
		SelfNodeID: "ns1",
		RPZSources: []RPZSourceState{
			{ID: "alpha", Name: "Alpha list", HasState: true, State: store.KomdigiSyncState{
				Zone: "alpha.block", LastSyncAt: now.Unix() - 60, LastError: "",
			}},
			{ID: "beta", Name: "Beta list", HasState: true, State: store.KomdigiSyncState{
				Zone: "beta.block", LastSyncAt: now.Unix() - 60, LastError: "AXFR timeout",
			}},
			{ID: "gamma", Name: "Gamma list", HasState: true, State: store.KomdigiSyncState{
				Zone: "gamma.block", LastSyncAt: now.Unix() - 90_000, LastError: "refused",
			}},
		},
	}
	conds := evaluateRules(DefaultRulesConfig(), state, true, now)

	failed, ok := rpzCondition(t, conds, RuleKomdigiFailed)
	if !ok {
		t.Fatal("expected a sync-failed alert")
	}
	if failed.key.nodeID != "ns1" {
		t.Fatalf("the alert stays keyed by the node, got %q", failed.key.nodeID)
	}
	if !strings.Contains(failed.message, "Beta list") || !strings.Contains(failed.message, "Gamma list") {
		t.Fatalf("both failing sources must be named, got %q", failed.message)
	}
	if strings.Contains(failed.message, "Alpha list") {
		t.Fatalf("a healthy source must not be named, got %q", failed.message)
	}
	var detail struct {
		Sources []struct {
			ID        string `json:"id"`
			LastError string `json:"last_error"`
		} `json:"sources"`
	}
	if err := json.Unmarshal([]byte(failed.detailJSON), &detail); err != nil || len(detail.Sources) != 2 {
		t.Fatalf("detail must list the failing sources, got %q err=%v", failed.detailJSON, err)
	}

	stale, ok := rpzCondition(t, conds, RuleKomdigiStale)
	if !ok || !strings.Contains(stale.message, "Gamma list") || strings.Contains(stale.message, "Beta list") {
		t.Fatalf("only the stale source may be named, got %+v ok=%v", stale, ok)
	}
}

func TestEvaluateRulesStaysQuietWhenRPZSourcesAreHealthyOrAbsent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)

	healthy := NodeState{SelfNodeID: "ns1", RPZSources: []RPZSourceState{
		{ID: "alpha", Name: "Alpha", HasState: true, State: store.KomdigiSyncState{LastSyncAt: now.Unix() - 30}},
	}}
	if conds := evaluateRules(DefaultRulesConfig(), healthy, true, now); len(conds) != 0 {
		t.Fatalf("a healthy source raises nothing, got %+v", conds)
	}

	neverSynced := NodeState{SelfNodeID: "ns1", RPZSources: []RPZSourceState{
		{ID: "alpha", Name: "Alpha", HasState: false},
	}}
	if conds := evaluateRules(DefaultRulesConfig(), neverSynced, true, now); len(conds) != 0 {
		t.Fatalf("a source that has not synced yet raises nothing, got %+v", conds)
	}

	none := NodeState{SelfNodeID: "ns1"}
	if conds := evaluateRules(DefaultRulesConfig(), none, true, now); len(conds) != 0 {
		t.Fatalf("no sources raises nothing, got %+v", conds)
	}
}
