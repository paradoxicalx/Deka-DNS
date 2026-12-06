package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/alerts"
	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	defaultAlertsLimit = 100
	maxAlertsLimit     = 1000
)

// LocalAlertsResponse lists alert events recorded on a single node.
type LocalAlertsResponse struct {
	NodeID string             `json:"node_id"`
	Alerts []store.AlertEvent `json:"alerts"`
}

// ClusterAlertEvent annotates an alert event with the cluster node that reported it.
type ClusterAlertEvent struct {
	SourceNodeID string `json:"source_node_id"`
	store.AlertEvent
}

// ClusterAlertsResponse aggregates alert events across all reachable cluster peers.
type ClusterAlertsResponse struct {
	Alerts      []ClusterAlertEvent `json:"alerts"`
	Unreachable []UnreachablePeer   `json:"unreachable"`
}

// ClusterAlertAckResponse summarizes cluster-wide alert acknowledgement fan-out.
type ClusterAlertAckResponse struct {
	OK            bool              `json:"ok"`
	ID            string            `json:"id"`
	AckedNodes    []string          `json:"acked_nodes"`
	NotFoundNodes []string          `json:"not_found_nodes"`
	Unreachable   []UnreachablePeer `json:"unreachable"`
}

// WebhookTestResult records delivery status for a single tested webhook target.
type WebhookTestResult struct {
	TargetID string             `json:"target_id"`
	Name     string             `json:"name"`
	Type     alerts.WebhookType `json:"type"`
	OK       bool               `json:"ok"`
	Error    string             `json:"error,omitempty"`
}

// WebhookTestResponse summarizes the results of testing one or more alert webhook targets.
type WebhookTestResponse struct {
	OK      bool                `json:"ok"`
	Results []WebhookTestResult `json:"results"`
}

func (s *Server) handleLocalAlerts(w http.ResponseWriter, r *http.Request) {
	status, limit, err := parseAlertsQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	list, err := s.store.ListAlertEvents(r.Context(), status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, LocalAlertsResponse{
		NodeID: s.mgr.SelfID(),
		Alerts: list,
	})
}

func (s *Server) handleClusterAlerts(w http.ResponseWriter, r *http.Request) {
	status, limit, err := parseAlertsQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	ctx := r.Context()
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)

	peerQuery := url.Values{}
	if status != "" {
		peerQuery.Set("status", status)
	}
	peerQuery.Set("limit", strconv.Itoa(limit))

	perNode, unreachable := fanoutPeers(ctx, s, peers, func(peerCtx context.Context, p store.Peer) (LocalAlertsResponse, error) {
		if p.NodeID == s.mgr.SelfID() {
			list, err := s.store.ListAlertEvents(peerCtx, status, limit)
			if err != nil {
				return LocalAlertsResponse{}, err
			}
			return LocalAlertsResponse{NodeID: p.NodeID, Alerts: list}, nil
		}
		var res LocalAlertsResponse
		if err := s.callPeerJSONWithQuery(peerCtx, p, claims, http.MethodGet, "/api/v1/local/alerts", peerQuery, nil, &res); err != nil {
			return LocalAlertsResponse{}, err
		}
		if res.NodeID == "" {
			res.NodeID = p.NodeID
		}
		return res, nil
	})

	seenIDs := make(map[string]struct{})
	merged := make([]ClusterAlertEvent, 0)
	for _, res := range perNode {
		for _, ev := range res.Alerts {
			if ev.ID != "" {
				if _, dup := seenIDs[ev.ID]; dup {
					continue
				}
				seenIDs[ev.ID] = struct{}{}
			}
			merged = append(merged, ClusterAlertEvent{
				SourceNodeID: res.NodeID,
				AlertEvent:   ev,
			})
		}
	}

	slices.SortFunc(merged, func(a, b ClusterAlertEvent) int {
		if c := cmp.Compare(b.TriggeredAt, a.TriggeredAt); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.SourceNodeID, b.SourceNodeID)
	})
	if len(merged) > limit {
		merged = merged[:limit]
	}

	writeJSON(w, http.StatusOK, ClusterAlertsResponse{
		Alerts:      merged,
		Unreachable: unreachable,
	})
}

func (s *Server) handleLocalAlertAck(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "alert id is required")
		return
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	actor := strings.TrimSpace(claims.Username)
	if actor == "" {
		actor = "operator"
	}
	ackedAt := time.Now().UTC().Unix()

	if err := s.store.AckAlertEvent(ctx, id, actor, ackedAt); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "alert event not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "alerts.ack", id, map[string]any{
		"alert_id": id,
		"acked_by": actor,
		"acked_at": ackedAt,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"node_id":  s.mgr.SelfID(),
		"id":       id,
		"acked_by": actor,
		"acked_at": ackedAt,
	})
}

func (s *Server) handleClusterAlertAck(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "alert id is required")
		return
	}

	ctx := r.Context()
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(ctx)
	actor := strings.TrimSpace(claims.Username)
	if actor == "" {
		actor = "operator"
	}
	ackedAt := time.Now().UTC().Unix()

	type ackOutcome struct {
		nodeID   string
		acked    bool
		notFound bool
	}

	outcomes, unreachable := fanoutPeers(ctx, s, peers, func(peerCtx context.Context, p store.Peer) (ackOutcome, error) {
		if p.NodeID == s.mgr.SelfID() {
			err := s.store.AckAlertEvent(peerCtx, id, actor, ackedAt)
			if err == nil {
				s.recordAudit(peerCtx, claims, p.NodeID, "alerts.ack", id, map[string]any{
					"alert_id": id,
					"acked_by": actor,
					"acked_at": ackedAt,
				})
				return ackOutcome{nodeID: p.NodeID, acked: true}, nil
			}
			if errors.Is(err, store.ErrNotFound) {
				return ackOutcome{nodeID: p.NodeID, notFound: true}, nil
			}
			return ackOutcome{}, err
		}

		apiPath := "/api/v1/local/alerts/ack/" + url.PathEscape(id)
		err := s.callPeerJSON(peerCtx, p, claims, http.MethodPost, apiPath, nil, nil)
		if err == nil {
			return ackOutcome{nodeID: p.NodeID, acked: true}, nil
		}
		var httpErr *peerHTTPError
		if errors.As(err, &httpErr) && httpErr.Status == http.StatusNotFound {
			return ackOutcome{nodeID: p.NodeID, notFound: true}, nil
		}
		return ackOutcome{}, err
	})

	ackedNodes := make([]string, 0)
	notFoundNodes := make([]string, 0)
	for _, out := range outcomes {
		if out.acked {
			ackedNodes = append(ackedNodes, out.nodeID)
		} else if out.notFound {
			notFoundNodes = append(notFoundNodes, out.nodeID)
		}
	}
	slices.Sort(ackedNodes)
	slices.Sort(notFoundNodes)

	if len(ackedNodes) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"code":            "NOT_FOUND",
			"error":           "alert event not found on any reachable peer",
			"id":              id,
			"not_found_nodes": notFoundNodes,
			"unreachable":     unreachable,
		})
		return
	}

	writeJSON(w, http.StatusOK, ClusterAlertAckResponse{
		OK:            true,
		ID:            id,
		AckedNodes:    ackedNodes,
		NotFoundNodes: notFoundNodes,
		Unreachable:   unreachable,
	})
}

type testWebhookRequest struct {
	TargetID       string                `json:"target_id"`
	Target         *alerts.WebhookTarget `json:"target"`
	Name           string                `json:"name"`
	Type           alerts.WebhookType    `json:"type"`
	URL            string                `json:"url"`
	TelegramChatID string                `json:"telegram_chat_id"`
}

func (s *Server) handleClusterAlertTestWebhook(w http.ResponseWriter, r *http.Request) {
	svc := s.getTelemetryServices()
	if svc == nil || svc.Dispatcher == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "alert webhook dispatcher is not configured")
		return
	}

	var req testWebhookRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	ctx := r.Context()
	targets, err := s.resolveWebhookTestTargets(ctx, req)
	if err != nil {
		var statusErr *quickActionStatusError
		if errors.As(err, &statusErr) {
			writeError(w, statusErr.status, statusErr.code, statusErr.msg)
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	claims, _ := auth.ClaimsFromContext(ctx)
	uid, _ := newUUIDv4()
	if len(uid) > 12 {
		uid = uid[:12]
	}
	detailBytes, _ := json.Marshal(map[string]any{
		"test":         true,
		"triggered_by": claims.Username,
		"cluster_id":   s.mgr.ClusterID(),
	})

	testAlert := store.AlertEvent{
		ID:          "test-" + uid,
		RuleID:      "test_webhook",
		RuleType:    "test_webhook",
		NodeID:      s.mgr.SelfID(),
		Severity:    alerts.SeverityInfo,
		Status:      "firing",
		Message:     fmt.Sprintf("Deka-DNS test webhook notification from %s (%s)", s.mgr.NodeName(), s.mgr.SelfID()),
		DetailJSON:  string(detailBytes),
		TriggeredAt: time.Now().UTC().Unix(),
	}

	results := make([]WebhookTestResult, 0, len(targets))
	succeeded := 0
	for _, target := range targets {
		res := WebhookTestResult{
			TargetID: target.ID,
			Name:     target.Name,
			Type:     target.Type,
		}
		if sendErr := svc.Dispatcher.Send(ctx, target, testAlert); sendErr != nil {
			res.OK = false
			res.Error = sendErr.Error()
		} else {
			res.OK = true
			succeeded++
		}
		results = append(results, res)
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "alerts.test_webhook", s.mgr.SelfID(), map[string]any{
		"target_count": len(targets),
		"succeeded":    succeeded,
	})

	if succeeded == 0 {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"code":    "WEBHOOK_DELIVERY_FAILED",
			"error":   results[0].Error,
			"ok":      false,
			"results": results,
		})
		return
	}

	writeJSON(w, http.StatusOK, WebhookTestResponse{
		OK:      succeeded == len(results),
		Results: results,
	})
}

func (s *Server) resolveWebhookTestTargets(ctx context.Context, req testWebhookRequest) ([]alerts.WebhookTarget, error) {
	if req.Target != nil && strings.TrimSpace(req.Target.URL) != "" {
		t := *req.Target
		t.Type = normalizeWebhookType(t.Type)
		t.Enabled = true
		if t.ID == "" {
			t.ID = "inline-test"
		}
		return []alerts.WebhookTarget{t}, nil
	}
	if strings.TrimSpace(req.URL) != "" {
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "Test Webhook"
		}
		return []alerts.WebhookTarget{{
			ID:             "inline-test",
			Name:           name,
			Type:           normalizeWebhookType(req.Type),
			URL:            strings.TrimSpace(req.URL),
			TelegramChatID: strings.TrimSpace(req.TelegramChatID),
			Enabled:        true,
			MinSeverity:    alerts.SeverityInfo,
		}}, nil
	}

	pol, err := s.store.GetClusterPolicy(ctx, alerts.PolicyKeyWebhooks)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, &quickActionStatusError{
				status: http.StatusBadRequest,
				code:   "NO_WEBHOOK_TARGETS",
				msg:    "no webhook targets configured",
			}
		}
		return nil, err
	}

	allTargets, err := alerts.ParseWebhookTargets(pol.PayloadJSON)
	if err != nil {
		return nil, &quickActionStatusError{
			status: http.StatusBadRequest,
			code:   "INVALID_WEBHOOK_CONFIG",
			msg:    err.Error(),
		}
	}

	if targetID := strings.TrimSpace(req.TargetID); targetID != "" {
		for _, t := range allTargets {
			if t.ID == targetID {
				return []alerts.WebhookTarget{t}, nil
			}
		}
		return nil, &quickActionStatusError{
			status: http.StatusNotFound,
			code:   "NOT_FOUND",
			msg:    fmt.Sprintf("webhook target %q not found", targetID),
		}
	}

	enabled := make([]alerts.WebhookTarget, 0, len(allTargets))
	for _, t := range allTargets {
		if t.Enabled {
			enabled = append(enabled, t)
		}
	}
	if len(enabled) == 0 {
		return nil, &quickActionStatusError{
			status: http.StatusBadRequest,
			code:   "NO_WEBHOOK_TARGETS",
			msg:    "no enabled webhook targets configured",
		}
	}
	return enabled, nil
}

func normalizeWebhookType(t alerts.WebhookType) alerts.WebhookType {
	norm := alerts.WebhookType(strings.ToLower(strings.TrimSpace(string(t))))
	if norm == "" {
		return alerts.WebhookGenericJSON
	}
	return norm
}

func parseAlertsQuery(q url.Values) (status string, limit int, err error) {
	status = strings.ToLower(strings.TrimSpace(q.Get("status")))
	switch status {
	case "", "firing", "resolved", "acked":
	default:
		return "", 0, errors.New("status must be firing, resolved, or acked")
	}
	limit, err = parseBoundedInt(q.Get("limit"), defaultAlertsLimit, maxAlertsLimit, "limit")
	if err != nil {
		return "", 0, err
	}
	return status, limit, nil
}
