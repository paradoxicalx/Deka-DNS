package api

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/deka-dns/deka-dns/internal/alerts"
	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/deka-dns/deka-dns/internal/telemetry"
	"github.com/gorilla/websocket"
)

const (
	defaultMetricsLimit      = 1000
	maxMetricsLimit          = 10000
	defaultSummaryTopLimit   = 20
	maxSummaryTopLimit       = 500
	defaultTelemetryLimit    = 100
	maxTelemetryLimit        = 1000
	defaultDrilldownRawLimit = 50
	maxDrilldownRawLimit     = 500
	defaultExportLimit       = 5000
	maxExportLimit           = 50000
	exportChunkSize          = 500
	maxClusterFetchLimit     = 5000
	maxWSControlMessageBytes = 64 * 1024
	wsPingInterval           = 30 * time.Second
	wsWriteTimeout           = 5 * time.Second
)

// TelemetryServices holds Milestone 4 telemetry collector, aggregator, raw query writer,
// live WebSocket hub, alert evaluator, and webhook dispatcher dependencies attached via SetTelemetryServices.
type TelemetryServices struct {
	Collector  *telemetry.Collector
	Aggregator *telemetry.Aggregator
	Writer     *telemetry.QueryWriter
	StreamHub  *telemetry.StreamHub
	Evaluator  *alerts.Evaluator
	Dispatcher alerts.Dispatcher
}

// SetTelemetryServices attaches (or clears when nil) Milestone 4 telemetry and alerting services.
func (s *Server) SetTelemetryServices(svc *TelemetryServices) {
	s.telemetrySvc.Store(svc)
}

func (s *Server) getTelemetryServices() *TelemetryServices {
	return s.telemetrySvc.Load()
}

// LocalMetricsResponse wraps time-series node metrics alongside the latest collector snapshot.
type LocalMetricsResponse struct {
	NodeID            string                       `json:"node_id"`
	Resolution        string                       `json:"resolution"`
	Raw               []store.NodeMetricsRaw       `json:"raw"`
	Rollup5m          []store.NodeMetrics5m        `json:"rollup_5m"`
	Latest            *telemetry.CollectorSnapshot `json:"latest,omitempty"`
	EdgeDroppedEvents uint64                       `json:"edge_dropped_events"`
}

// ClusterTelemetrySummaryResponse merges telemetry summaries across reachable peers.
type ClusterTelemetrySummaryResponse struct {
	store.TelemetrySummary
	Unreachable []UnreachablePeer `json:"unreachable"`
}

// DomainRollupsResponse wraps paginated local domain rollups.
type DomainRollupsResponse struct {
	FromTS  int64                    `json:"from_ts"`
	ToTS    int64                    `json:"to_ts"`
	Domains []store.DomainHourlyStat `json:"domains"`
	Limit   int                      `json:"limit"`
	Offset  int                      `json:"offset"`
}

// ClusterDomainRollupsResponse wraps merged domain rollups across reachable peers.
type ClusterDomainRollupsResponse struct {
	FromTS      int64                    `json:"from_ts"`
	ToTS        int64                    `json:"to_ts"`
	Domains     []store.DomainHourlyStat `json:"domains"`
	Limit       int                      `json:"limit"`
	Offset      int                      `json:"offset"`
	Total       int                      `json:"total"`
	Unreachable []UnreachablePeer        `json:"unreachable"`
}

// LocalRefusedClientsResponse wraps paginated local refused client IPs.
type LocalRefusedClientsResponse struct {
	FromTS  int64                     `json:"from_ts"`
	ToTS    int64                     `json:"to_ts"`
	Clients []store.RefusedClientStat `json:"clients"`
	Limit   int                       `json:"limit"`
	Offset  int                       `json:"offset"`
}

// ClusterRefusedClientsResponse wraps merged refused client IPs across reachable peers.
type ClusterRefusedClientsResponse struct {
	FromTS      int64                     `json:"from_ts"`
	ToTS        int64                     `json:"to_ts"`
	Clients     []store.RefusedClientStat `json:"clients"`
	Limit       int                       `json:"limit"`
	Offset      int                       `json:"offset"`
	Total       int                       `json:"total"`
	Unreachable []UnreachablePeer         `json:"unreachable"`
}

// NodeQueryEventRow annotates a sampled raw query event with its originating node ID.
type NodeQueryEventRow struct {
	NodeID string `json:"node_id"`
	store.QueryEventRow
}

// LocalQueriesResponse wraps paginated local raw query events.
type LocalQueriesResponse struct {
	NodeID  string              `json:"node_id"`
	Total   int                 `json:"total"`
	Limit   int                 `json:"limit"`
	Offset  int                 `json:"offset"`
	Queries []NodeQueryEventRow `json:"queries"`
}

// ClusterQueriesResponse wraps merged raw query events across reachable peers.
type ClusterQueriesResponse struct {
	Total       int                 `json:"total"`
	Limit       int                 `json:"limit"`
	Offset      int                 `json:"offset"`
	Queries     []NodeQueryEventRow `json:"queries"`
	Unreachable []UnreachablePeer   `json:"unreachable"`
}

// ClusterExportQueriesResponse represents JSON-formatted cluster query export output.
type ClusterExportQueriesResponse struct {
	Scope       string              `json:"scope"`
	Rows        []NodeQueryEventRow `json:"rows"`
	Unreachable []UnreachablePeer   `json:"unreachable"`
}

// ClusterExportDomainsResponse represents JSON-formatted cluster domain export output.
type ClusterExportDomainsResponse struct {
	Scope       string                   `json:"scope"`
	Rows        []store.DomainHourlyStat `json:"rows"`
	Unreachable []UnreachablePeer        `json:"unreachable"`
}

// QuickActionResponse summarizes a 1-click blocklist/whitelist cluster policy update.
type QuickActionResponse struct {
	OK                  bool                `json:"ok"`
	Domain              string              `json:"domain"`
	Action              string              `json:"action"`
	PolicyKey           string              `json:"policy_key"`
	Added               bool                `json:"added"`
	TargetPolicyVersion int64               `json:"target_policy_version"`
	SyncStatus          string              `json:"sync_status"`
	Policy              store.ClusterPolicy `json:"policy"`
}

func (s *Server) handleLocalMetrics(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	resolution := strings.ToLower(strings.TrimSpace(q.Get("resolution")))
	if resolution == "" {
		resolution = "raw"
	}
	if resolution != "raw" && resolution != "5m" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "resolution must be raw or 5m")
		return
	}
	limit, err := parseBoundedInt(q.Get("limit"), defaultMetricsLimit, maxMetricsLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	series, err := s.store.ListNodeMetrics(r.Context(), fromTS, toTS, resolution, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	resp := LocalMetricsResponse{
		NodeID:     s.mgr.SelfID(),
		Resolution: series.Resolution,
		Raw:        series.Raw,
		Rollup5m:   series.Rollup5m,
	}
	if svc := s.getTelemetryServices(); svc != nil && svc.Collector != nil {
		if snap, ok := svc.Collector.Latest(); ok {
			resp.Latest = &snap
		}
		resp.EdgeDroppedEvents = svc.Collector.EdgeDroppedEvents()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLocalTelemetrySummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	topLimit, err := parseSummaryTopLimit(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	summary, err := s.store.QueryTelemetrySummary(r.Context(), fromTS, toTS, topLimit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleClusterTelemetrySummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	topLimit, err := parseSummaryTopLimit(q)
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
	if fromTS > 0 {
		peerQuery.Set("from", strconv.FormatInt(fromTS, 10))
	}
	if toTS > 0 {
		peerQuery.Set("to", strconv.FormatInt(toTS, 10))
	}
	peerQuery.Set("top", strconv.Itoa(topLimit))

	summaries, unreachable := fanoutPeersWithTimeout(ctx, clusterTelemetryBudget(s.peerTimeout(), topLimit, fromTS, toTS), peers, func(peerCtx context.Context, p store.Peer) (store.TelemetrySummary, error) {
		if p.NodeID == s.mgr.SelfID() {
			return s.store.QueryTelemetrySummary(peerCtx, fromTS, toTS, topLimit)
		}
		var sum store.TelemetrySummary
		if err := s.callPeerJSONWithQuery(peerCtx, p, claims, http.MethodGet, "/api/v1/local/telemetry/summary", peerQuery, nil, &sum); err != nil {
			return store.TelemetrySummary{}, err
		}
		return sum, nil
	})

	merged := mergeTelemetrySummaries(fromTS, toTS, topLimit, summaries)
	writeJSON(w, http.StatusOK, ClusterTelemetrySummaryResponse{
		TelemetrySummary: merged,
		Unreachable:      unreachable,
	})
}

func (s *Server) handleLocalTelemetryDomains(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	search := firstNonEmpty(q.Get("search"), q.Get("q"), q.Get("domain"))
	onlyBlocked, err := parseOptionalBool(q.Get("only_blocked"), "only_blocked")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	limit, err := parseBoundedInt(q.Get("limit"), defaultTelemetryLimit, maxTelemetryLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	offset, err := parseNonNegativeInt(q.Get("offset"), "offset")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	domains, err := s.store.ListDomainRollups(r.Context(), fromTS, toTS, search, onlyBlocked, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, DomainRollupsResponse{
		FromTS:  fromTS,
		ToTS:    toTS,
		Domains: domains,
		Limit:   limit,
		Offset:  offset,
	})
}

func (s *Server) handleClusterTelemetryDomains(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	search := firstNonEmpty(q.Get("search"), q.Get("q"), q.Get("domain"))
	onlyBlocked, err := parseOptionalBool(q.Get("only_blocked"), "only_blocked")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	limit, err := parseBoundedInt(q.Get("limit"), defaultTelemetryLimit, maxTelemetryLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	offset, err := parseNonNegativeInt(q.Get("offset"), "offset")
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

	fetchLimit := min(offset+limit, maxClusterFetchLimit)
	if fetchLimit <= 0 {
		fetchLimit = limit
	}
	peerQuery := url.Values{}
	if fromTS > 0 {
		peerQuery.Set("from", strconv.FormatInt(fromTS, 10))
	}
	if toTS > 0 {
		peerQuery.Set("to", strconv.FormatInt(toTS, 10))
	}
	if strings.TrimSpace(search) != "" {
		peerQuery.Set("search", search)
	}
	if onlyBlocked {
		peerQuery.Set("only_blocked", "true")
	}
	peerQuery.Set("limit", strconv.Itoa(fetchLimit))
	peerQuery.Set("offset", "0")

	perNode, unreachable := fanoutPeersWithTimeout(ctx, clusterTelemetryBudget(s.peerTimeout(), fetchLimit, fromTS, toTS), peers, func(peerCtx context.Context, p store.Peer) ([]store.DomainHourlyStat, error) {
		if p.NodeID == s.mgr.SelfID() {
			if fetchLimit > maxTelemetryLimit {
				return s.fetchLocalDomainsChunked(peerCtx, fromTS, toTS, search, onlyBlocked, fetchLimit)
			}
			return s.store.ListDomainRollups(peerCtx, fromTS, toTS, search, onlyBlocked, fetchLimit, 0)
		}
		if fetchLimit > maxTelemetryLimit {
			return s.fetchRemoteDomainsChunked(peerCtx, p, claims, fromTS, toTS, search, onlyBlocked, fetchLimit)
		}
		var res DomainRollupsResponse
		if err := s.callPeerJSONWithQuery(peerCtx, p, claims, http.MethodGet, "/api/v1/local/telemetry/domains", peerQuery, nil, &res); err != nil {
			return nil, err
		}
		return res.Domains, nil
	})

	merged := mergeDomainRollups(perNode, onlyBlocked)
	total := len(merged)
	paged := slicePage(merged, offset, limit)
	writeJSON(w, http.StatusOK, ClusterDomainRollupsResponse{
		FromTS:      fromTS,
		ToTS:        toTS,
		Domains:     paged,
		Limit:       limit,
		Offset:      offset,
		Total:       total,
		Unreachable: unreachable,
	})
}

func (s *Server) handleLocalTelemetryRefusedClients(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	if fromTS == 0 && toTS == 0 {
		now := time.Now().UTC().Unix()
		fromTS = now - 24*3600
		toTS = now
	}
	search := firstNonEmpty(q.Get("search"), q.Get("q"), q.Get("client_ip"))
	limit, err := parseBoundedInt(q.Get("limit"), defaultTelemetryLimit, maxTelemetryLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	offset, err := parseNonNegativeInt(q.Get("offset"), "offset")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	clients, err := s.store.ListRefusedClients(r.Context(), fromTS, toTS, search, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, LocalRefusedClientsResponse{
		FromTS:  fromTS,
		ToTS:    toTS,
		Clients: clients,
		Limit:   limit,
		Offset:  offset,
	})
}

func (s *Server) handleClusterTelemetryRefusedClients(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	if fromTS == 0 && toTS == 0 {
		now := time.Now().UTC().Unix()
		fromTS = now - 24*3600
		toTS = now
	}
	search := firstNonEmpty(q.Get("search"), q.Get("q"), q.Get("client_ip"))
	limit, err := parseBoundedInt(q.Get("limit"), defaultTelemetryLimit, maxTelemetryLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	offset, err := parseNonNegativeInt(q.Get("offset"), "offset")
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

	fetchLimit := min(offset+limit, maxClusterFetchLimit)
	if fetchLimit <= 0 {
		fetchLimit = limit
	}
	peerQuery := url.Values{}
	if fromTS > 0 {
		peerQuery.Set("from", strconv.FormatInt(fromTS, 10))
	}
	if toTS > 0 {
		peerQuery.Set("to", strconv.FormatInt(toTS, 10))
	}
	if strings.TrimSpace(search) != "" {
		peerQuery.Set("search", search)
	}
	peerQuery.Set("limit", strconv.Itoa(fetchLimit))
	peerQuery.Set("offset", "0")

	perNode, unreachable := fanoutPeersWithTimeout(ctx, clusterTelemetryBudget(s.peerTimeout(), fetchLimit, fromTS, toTS), peers, func(peerCtx context.Context, p store.Peer) ([]store.RefusedClientStat, error) {
		if p.NodeID == s.mgr.SelfID() {
			return s.store.ListRefusedClients(peerCtx, fromTS, toTS, search, fetchLimit, 0)
		}
		var res LocalRefusedClientsResponse
		if err := s.callPeerJSONWithQuery(peerCtx, p, claims, http.MethodGet, "/api/v1/local/telemetry/refused-clients", peerQuery, nil, &res); err != nil {
			return nil, err
		}
		return res.Clients, nil
	})

	merged := mergeRefusedClients(perNode)
	total := len(merged)
	paged := slicePage(merged, offset, limit)
	writeJSON(w, http.StatusOK, ClusterRefusedClientsResponse{
		FromTS:      fromTS,
		ToTS:        toTS,
		Clients:     paged,
		Limit:       limit,
		Offset:      offset,
		Total:       total,
		Unreachable: unreachable,
	})
}

func mergeRefusedClients(perNode [][]store.RefusedClientStat) []store.RefusedClientStat {
	byIP := make(map[string]*store.RefusedClientStat)
	for _, list := range perNode {
		for _, item := range list {
			cur, ok := byIP[item.ClientIP]
			if !ok {
				cp := item
				byIP[item.ClientIP] = &cp
				continue
			}
			cur.RefusedCount += item.RefusedCount
			cur.TotalCount += item.TotalCount
			if item.LastSeenTS >= cur.LastSeenTS {
				cur.LastSeenTS = item.LastSeenTS
				if item.SampleDomain != "" {
					cur.SampleDomain = item.SampleDomain
				}
			} else if cur.SampleDomain == "" && item.SampleDomain != "" {
				cur.SampleDomain = item.SampleDomain
			}
			if cur.SubnetGroup == "" && item.SubnetGroup != "" {
				cur.SubnetGroup = item.SubnetGroup
			}
		}
	}
	out := make([]store.RefusedClientStat, 0, len(byIP))
	for _, item := range byIP {
		out = append(out, *item)
	}
	slices.SortFunc(out, func(a, b store.RefusedClientStat) int {
		if a.RefusedCount != b.RefusedCount {
			return cmp.Compare(b.RefusedCount, a.RefusedCount)
		}
		if a.LastSeenTS != b.LastSeenTS {
			return cmp.Compare(b.LastSeenTS, a.LastSeenTS)
		}
		return strings.Compare(a.ClientIP, b.ClientIP)
	})
	return out
}

func (s *Server) handleLocalTelemetryDomainDetail(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.PathValue("domain"))
	if domain == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "domain is required")
		return
	}
	q := r.URL.Query()
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	rawLimit, err := parseBoundedInt(firstNonEmpty(q.Get("limit"), q.Get("raw_limit")), defaultDrilldownRawLimit, maxDrilldownRawLimit, "limit")
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	dd, err := s.store.GetDomainDrilldown(r.Context(), domain, fromTS, toTS, rawLimit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dd)
}

func (s *Server) handleLocalTelemetryQueries(w http.ResponseWriter, r *http.Request) {
	filter, err := parseTelemetryQueryFilter(r.URL.Query(), defaultTelemetryLimit, maxTelemetryLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	rows, total, err := s.store.QueryRawEvents(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	selfID := s.mgr.SelfID()
	out := make([]NodeQueryEventRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, NodeQueryEventRow{NodeID: selfID, QueryEventRow: row})
	}
	writeJSON(w, http.StatusOK, LocalQueriesResponse{
		NodeID:  selfID,
		Total:   total,
		Limit:   filter.Limit,
		Offset:  filter.Offset,
		Queries: out,
	})
}

func (s *Server) handleClusterTelemetryQueries(w http.ResponseWriter, r *http.Request) {
	filter, err := parseTelemetryQueryFilter(r.URL.Query(), defaultTelemetryLimit, maxTelemetryLimit)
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

	fetchLimit := min(filter.Offset+filter.Limit, maxClusterFetchLimit)
	if fetchLimit <= 0 {
		fetchLimit = filter.Limit
	}
	localFilter := filter
	localFilter.Limit = fetchLimit
	localFilter.Offset = 0

	peerQuery := buildTelemetryFilterQuery(localFilter)
	perNode, unreachable := fanoutPeersWithTimeout(ctx, clusterTelemetryBudget(s.peerTimeout(), fetchLimit, filter.FromTS, filter.ToTS), peers, func(peerCtx context.Context, p store.Peer) (LocalQueriesResponse, error) {
		if p.NodeID == s.mgr.SelfID() {
			rows, total, err := s.store.QueryRawEvents(peerCtx, localFilter)
			if err != nil {
				return LocalQueriesResponse{}, err
			}
			annotated := make([]NodeQueryEventRow, 0, len(rows))
			for _, row := range rows {
				annotated = append(annotated, NodeQueryEventRow{NodeID: p.NodeID, QueryEventRow: row})
			}
			return LocalQueriesResponse{
				NodeID:  p.NodeID,
				Total:   total,
				Limit:   localFilter.Limit,
				Offset:  0,
				Queries: annotated,
			}, nil
		}
		if fetchLimit > maxTelemetryLimit {
			rows, total, err := s.fetchRemoteQueriesChunked(peerCtx, p, claims, localFilter)
			if err != nil {
				return LocalQueriesResponse{}, err
			}
			return LocalQueriesResponse{
				NodeID:  p.NodeID,
				Total:   total,
				Limit:   localFilter.Limit,
				Offset:  0,
				Queries: rows,
			}, nil
		}
		var res LocalQueriesResponse
		if err := s.callPeerJSONWithQuery(peerCtx, p, claims, http.MethodGet, "/api/v1/local/telemetry/queries", peerQuery, nil, &res); err != nil {
			return LocalQueriesResponse{}, err
		}
		for i := range res.Queries {
			if res.Queries[i].NodeID == "" {
				res.Queries[i].NodeID = p.NodeID
			}
		}
		return res, nil
	})

	totalSum := 0
	allRows := make([]NodeQueryEventRow, 0)
	for _, res := range perNode {
		totalSum += res.Total
		allRows = append(allRows, res.Queries...)
	}
	sortNodeQueryEvents(allRows)

	paged := slicePage(allRows, filter.Offset, filter.Limit)
	writeJSON(w, http.StatusOK, ClusterQueriesResponse{
		Total:       totalSum,
		Limit:       filter.Limit,
		Offset:      filter.Offset,
		Queries:     paged,
		Unreachable: unreachable,
	})
}

func (s *Server) handleLocalTelemetryExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format, scope, err := parseExportFormatAndScope(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	if !allowRawQueryScope(w, r, scope) {
		return
	}
	filter, err := parseTelemetryQueryFilter(q, defaultExportLimit, maxExportLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}

	ctx := r.Context()
	selfID := s.mgr.SelfID()
	search := firstNonEmpty(q.Get("search"), q.Get("q"), filter.Domain)

	if scope == "domains" {
		firstSize := min(exportChunkSize, filter.Limit)
		firstChunk, err := s.store.ListDomainRollups(ctx, filter.FromTS, filter.ToTS, search, filter.OnlyBlocked, firstSize, filter.Offset)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
			return
		}
		if format == "csv" {
			streamLocalDomainsCSV(ctx, w, s.store, filter, search, firstChunk)
			return
		}
		streamLocalDomainsJSON(ctx, w, selfID, s.store, filter, search, firstChunk)
		return
	}

	firstFilter := filter
	firstFilter.Limit = min(exportChunkSize, filter.Limit)
	firstChunk, _, err := s.store.QueryRawEvents(ctx, firstFilter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if format == "csv" {
		streamLocalQueriesCSV(ctx, w, selfID, s.store, filter, firstChunk)
		return
	}
	streamLocalQueriesJSON(ctx, w, selfID, s.store, filter, firstChunk)
}

func (s *Server) handleClusterTelemetryExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format, scope, err := parseExportFormatAndScope(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	if !allowRawQueryScope(w, r, scope) {
		return
	}
	filter, err := parseTelemetryQueryFilter(q, defaultExportLimit, maxExportLimit)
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

	exportBudget := max(s.peerTimeout()*10, 30*time.Second)

	if scope == "domains" {
		search := firstNonEmpty(q.Get("search"), q.Get("q"), filter.Domain)
		fetchLimit := min(filter.Offset+filter.Limit, maxExportLimit)

		perNode, unreachable := fanoutPeersWithTimeout(ctx, exportBudget, peers, func(peerCtx context.Context, p store.Peer) ([]store.DomainHourlyStat, error) {
			if p.NodeID == s.mgr.SelfID() {
				return s.fetchLocalDomainsChunked(peerCtx, filter.FromTS, filter.ToTS, search, filter.OnlyBlocked, fetchLimit)
			}
			return s.fetchRemoteDomainsChunked(peerCtx, p, claims, filter.FromTS, filter.ToTS, search, filter.OnlyBlocked, fetchLimit)
		})

		merged := mergeDomainRollups(perNode, filter.OnlyBlocked)
		rows := slicePage(merged, filter.Offset, filter.Limit)
		if format == "csv" {
			writeDomainsCSVHeaders(w, "deka-dns-cluster-domains.csv", unreachable)
			streamDomainRowsCSV(w, rows)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="deka-dns-cluster-domains.json"`)
		writeJSON(w, http.StatusOK, ClusterExportDomainsResponse{
			Scope:       "domains",
			Rows:        rows,
			Unreachable: unreachable,
		})
		return
	}

	fetchLimit := min(filter.Offset+filter.Limit, maxExportLimit)
	localFilter := filter
	localFilter.Limit = fetchLimit
	localFilter.Offset = 0

	perNode, unreachable := fanoutPeersWithTimeout(ctx, exportBudget, peers, func(peerCtx context.Context, p store.Peer) ([]NodeQueryEventRow, error) {
		if p.NodeID == s.mgr.SelfID() {
			return s.fetchLocalQueriesChunked(peerCtx, localFilter)
		}
		rows, _, err := s.fetchRemoteQueriesChunked(peerCtx, p, claims, localFilter)
		return rows, err
	})

	allRows := make([]NodeQueryEventRow, 0)
	for _, rows := range perNode {
		allRows = append(allRows, rows...)
	}
	sortNodeQueryEvents(allRows)
	rows := slicePage(allRows, filter.Offset, filter.Limit)

	if format == "csv" {
		writeQueriesCSVHeaders(w, "deka-dns-cluster-queries.csv", unreachable)
		streamQueryRowsCSV(w, rows)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="deka-dns-cluster-queries.json"`)
	writeJSON(w, http.StatusOK, ClusterExportQueriesResponse{
		Scope:       "queries",
		Rows:        rows,
		Unreachable: unreachable,
	})
}

var wsQueriesUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		if isPeerMTLS(r) {
			return true
		}
		return checkWebSocketOrigin(r)
	},
}

type wsFilterPatch struct {
	Domain      *string `json:"domain"`
	ClientIP    *string `json:"client_ip"`
	SubnetGroup *string `json:"subnet_group"`
	QType       *string `json:"qtype"`
	Rcode       *string `json:"rcode"`
	Action      *string `json:"action"`
	OnlyBlocked *bool   `json:"only_blocked"`
	MaxPerSec   *int    `json:"max_per_sec"`
	Paused      *bool   `json:"paused"`
}

func (s *Server) handleLocalWSQueries(w http.ResponseWriter, r *http.Request) {
	if !isPeerMTLS(r) && !checkWebSocketOrigin(r) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "cross-origin WebSocket upgrade rejected")
		return
	}

	svc := s.getTelemetryServices()
	if svc == nil || svc.StreamHub == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "live telemetry stream hub is not configured")
		return
	}

	initialFilter, err := parseStreamFilterQuery(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILTER", err.Error())
		return
	}
	if _, err := telemetry.CompileFilter(initialFilter); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILTER", err.Error())
		return
	}

	sub, err := svc.StreamHub.Subscribe(initialFilter)
	if err != nil {
		if errors.Is(err, telemetry.ErrTooManySubscribers) {
			writeError(w, http.StatusTooManyRequests, "TOO_MANY_STREAMS", "too many live streams are open on this node; close one and retry")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", err.Error())
		return
	}

	conn, err := wsQueriesUpgrader.Upgrade(w, r, nil)
	if err != nil {
		svc.StreamHub.Unsubscribe(sub)
		return
	}
	conn.SetReadLimit(maxWSControlMessageBytes)

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		current := initialFilter
		for {
			msgType, payload, readErr := conn.ReadMessage()
			if readErr != nil {
				return
			}
			if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
				continue
			}
			trimmed := bytes.TrimSpace(payload)
			if len(trimmed) == 0 {
				continue
			}
			var patch wsFilterPatch
			if err := json.Unmarshal(trimmed, &patch); err != nil {
				continue
			}
			next := applyWSFilterPatch(current, patch)
			if err := sub.UpdateFilter(next); err != nil {
				continue
			}
			current = next
		}
	}()

	defer func() {
		_ = conn.Close()
		<-readDone
		svc.StreamHub.Unsubscribe(sub)
	}()

	pingTicker := time.NewTicker(wsPingInterval)
	defer pingTicker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-readDone:
			return
		case msg, ok := <-sub.C():
			if !ok {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := conn.WriteJSON(msg); err != nil {
				return
			}
		case <-pingTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

type quickActionRequest struct {
	Domain string `json:"domain"`
	Action string `json:"action"`
}

func (s *Server) handleClusterTelemetryQuickAction(w http.ResponseWriter, r *http.Request) {
	var req quickActionRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	domain, ok := normalizeQuickActionDomain(req.Domain)
	if !ok {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "domain must be a valid hostname")
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	var policyKey string
	switch action {
	case "block":
		policyKey = syncer.KeyCustomBlocklist
	case "whitelist":
		policyKey = syncer.KeyWhitelist
	default:
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "action must be block or whitelist")
		return
	}

	ctx := r.Context()
	pol, added, targetVer, err := s.applyQuickActionPolicy(ctx, policyKey, domain)
	if err != nil {
		var statusErr *quickActionStatusError
		if errors.As(err, &statusErr) {
			writeError(w, statusErr.status, statusErr.code, statusErr.msg)
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	var appliedVer int64
	if raw, hasApplied, metaErr := s.store.GetMeta(ctx, "applied_policy_version"); metaErr == nil && hasApplied {
		appliedVer, _ = strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	}
	syncStatus := cluster.ComputePolicySyncStatus(appliedVer, targetVer)

	claims, _ := auth.ClaimsFromContext(ctx)
	if added {
		s.recordAudit(ctx, claims, s.mgr.SelfID(), "telemetry.quick_action", domain, map[string]any{
			"domain":                domain,
			"action":                action,
			"policy_key":            policyKey,
			"target_policy_version": targetVer,
		})
	}

	writeJSON(w, http.StatusOK, QuickActionResponse{
		OK:                  true,
		Domain:              domain,
		Action:              action,
		PolicyKey:           policyKey,
		Added:               added,
		TargetPolicyVersion: targetVer,
		SyncStatus:          string(syncStatus),
		Policy:              pol,
	})
}

type quickActionStatusError struct {
	status int
	code   string
	msg    string
}

func (e *quickActionStatusError) Error() string {
	return e.msg
}

func (s *Server) applyQuickActionPolicy(ctx context.Context, policyKey, domain string) (store.ClusterPolicy, bool, int64, error) {
	added := false
	pol, err := s.store.ApplyPolicyTransform(ctx, policyKey, s.mgr.SelfID(), func(existing *store.ClusterPolicy) (string, error) {
		added = false
		if policyKey == syncer.KeyWhitelist {
			var domains []string
			if existing != nil {
				trimmed := strings.TrimSpace(existing.PayloadJSON)
				if trimmed != "" && trimmed != "null" {
					if err := json.Unmarshal([]byte(trimmed), &domains); err != nil {
						return "", &quickActionStatusError{
							status: http.StatusConflict,
							code:   "INVALID_EXISTING_POLICY",
							msg:    fmt.Sprintf("existing %s policy is not a JSON string array: %v", policyKey, err),
						}
					}
				}
			}
			for _, item := range domains {
				if norm, ok := normalizeQuickActionDomain(item); ok && norm == domain {
					return "", store.ErrPolicyUnchanged
				}
			}
			domains = append(domains, domain)
			nextPayload, err := json.Marshal(domains)
			if err != nil {
				return "", err
			}
			added = true
			return string(nextPayload), nil
		}

		var rules []edge.CustomBlockRuleSpec
		if existing != nil {
			trimmed := strings.TrimSpace(existing.PayloadJSON)
			if trimmed != "" && trimmed != "null" {
				if err := json.Unmarshal([]byte(trimmed), &rules); err != nil {
					return "", &quickActionStatusError{
						status: http.StatusConflict,
						code:   "INVALID_EXISTING_POLICY",
						msg:    fmt.Sprintf("existing %s policy is not a JSON rule array: %v", policyKey, err),
					}
				}
			}
		}
		for _, item := range rules {
			if norm, ok := normalizeQuickActionDomain(item.Domain); ok && norm == domain {
				return "", store.ErrPolicyUnchanged
			}
		}
		rules = append(rules, edge.CustomBlockRuleSpec{Domain: domain})
		nextPayload, err := json.Marshal(rules)
		if err != nil {
			return "", err
		}
		added = true
		return string(nextPayload), nil
	})
	if err != nil {
		return store.ClusterPolicy{}, false, 0, err
	}
	if !added {
		maxVer, err := s.store.MaxTargetPolicyVersion(ctx)
		if err != nil {
			return store.ClusterPolicy{}, false, 0, err
		}
		return pol, false, maxVer, nil
	}
	return pol, true, pol.Version, nil
}

func (s *Server) callPeerJSONWithQuery(
	ctx context.Context,
	peer store.Peer,
	claims auth.Claims,
	method string,
	apiPath string,
	query url.Values,
	body []byte,
	out any,
) error {
	return s.callPeerJSONWithLimit(ctx, peer, claims, method, apiPath, query, body, out, 16<<20)
}

func (s *Server) callPeerJSONWithLimit(
	ctx context.Context,
	peer store.Peer,
	claims auth.Claims,
	method string,
	apiPath string,
	query url.Values,
	body []byte,
	out any,
	maxRespBytes int64,
) error {
	if maxRespBytes <= 0 {
		maxRespBytes = 16 << 20
	}
	host := cleanPeerHost(peer.AdvertiseAddr)
	if host == "" {
		return fmt.Errorf("peer %q has empty advertise_addr", peer.NodeID)
	}

	tr, err := s.peerTransport(peer.NodeID)
	if err != nil {
		return err
	}

	u := &url.URL{
		Scheme: "https",
		Host:   host,
		Path:   apiPath,
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	auth.SignActorHeaders(req.Header, s.tm.Secret(), claims, time.Now())

	client := &http.Client{Transport: tr}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &peerHTTPError{
			Status: resp.StatusCode,
			Body:   strings.TrimSpace(string(errBody)),
		}
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxRespBytes)).Decode(out); err != nil {
			return fmt.Errorf("decode peer response %s: %w", apiPath, err)
		}
	}
	return nil
}

// maxTelemetryBudget bounds how long an interactive telemetry view waits for its slowest peer.
const maxTelemetryBudget = 60 * time.Second

// clusterFetchBudget returns the per-peer time budget for a paginated cluster read. Pages deeper
// than maxTelemetryLimit are pulled from each peer in sequential exportChunkSize requests, so a
// single peerTimeout would drop a perfectly healthy peer (and silently shrink Total) as soon as
// the page needs more than one round trip. The budget grows with the number of chunks and is
// capped at the export budget.
func clusterFetchBudget(peerTimeout time.Duration, fetchLimit int) time.Duration {
	if fetchLimit <= maxTelemetryLimit {
		return peerTimeout
	}
	chunks := (fetchLimit + exportChunkSize - 1) / exportChunkSize
	return min(peerTimeout*time.Duration(chunks), max(peerTimeout*10, 30*time.Second))
}

// clusterTelemetryBudget extends clusterFetchBudget for SQLite telemetry aggregation queries
// across peers so busy nodes do not trip the short heartbeat peerTimeout. The result is capped so a
// raised peerTimeout does not let one dead peer hold a dashboard page for minutes.
func clusterTelemetryBudget(peerTimeout time.Duration, fetchLimit int, fromTS, toTS int64) time.Duration {
	budget := max(clusterFetchBudget(peerTimeout, fetchLimit), max(peerTimeout*4, 10*time.Second))
	if fromTS == 0 || (toTS > fromTS && toTS-fromTS > 24*3600) {
		multiDay := max(peerTimeout*5, 15*time.Second)
		if multiDay > budget {
			budget = multiDay
		}
	}
	return min(budget, maxTelemetryBudget)
}

func fanoutPeers[T any](
	ctx context.Context,
	s *Server,
	peers []store.Peer,
	fn func(peerCtx context.Context, peer store.Peer) (T, error),
) ([]T, []UnreachablePeer) {
	return fanoutPeersWithTimeout(ctx, s.peerTimeout(), peers, fn)
}

func fanoutPeersWithTimeout[T any](
	ctx context.Context,
	timeout time.Duration,
	peers []store.Peer,
	fn func(peerCtx context.Context, peer store.Peer) (T, error),
) ([]T, []UnreachablePeer) {
	type item struct {
		val         T
		unreachable *UnreachablePeer
	}
	results := make([]item, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func(idx int, p store.Peer) {
			defer wg.Done()
			peerCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			val, err := fn(peerCtx, p)
			if err != nil {
				results[idx] = item{
					unreachable: &UnreachablePeer{
						NodeID:        p.NodeID,
						Name:          p.Name,
						AdvertiseAddr: p.AdvertiseAddr,
						Error:         err.Error(),
					},
				}
				return
			}
			results[idx] = item{val: val}
		}(i, peer)
	}
	wg.Wait()

	out := make([]T, 0, len(peers))
	unreachable := make([]UnreachablePeer, 0)
	for _, res := range results {
		if res.unreachable != nil {
			unreachable = append(unreachable, *res.unreachable)
		} else {
			out = append(out, res.val)
		}
	}
	slices.SortFunc(unreachable, func(a, b UnreachablePeer) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})
	return out, unreachable
}

func (s *Server) fetchLocalDomainsChunked(ctx context.Context, fromTS, toTS int64, search string, onlyBlocked bool, maxRows int) ([]store.DomainHourlyStat, error) {
	out := make([]store.DomainHourlyStat, 0)
	offset := 0
	for len(out) < maxRows {
		chunkLim := min(exportChunkSize, maxRows-len(out))
		chunk, err := s.store.ListDomainRollups(ctx, fromTS, toTS, search, onlyBlocked, chunkLim, offset)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		if len(chunk) < chunkLim {
			break
		}
		offset += len(chunk)
	}
	return out, nil
}

func (s *Server) fetchRemoteDomainsChunked(
	ctx context.Context,
	peer store.Peer,
	claims auth.Claims,
	fromTS, toTS int64,
	search string,
	onlyBlocked bool,
	maxRows int,
) ([]store.DomainHourlyStat, error) {
	out := make([]store.DomainHourlyStat, 0)
	offset := 0
	for len(out) < maxRows {
		chunkLim := min(exportChunkSize, maxRows-len(out))
		peerQuery := url.Values{}
		if fromTS > 0 {
			peerQuery.Set("from", strconv.FormatInt(fromTS, 10))
		}
		if toTS > 0 {
			peerQuery.Set("to", strconv.FormatInt(toTS, 10))
		}
		if strings.TrimSpace(search) != "" {
			peerQuery.Set("search", search)
		}
		if onlyBlocked {
			peerQuery.Set("only_blocked", "true")
		}
		peerQuery.Set("limit", strconv.Itoa(chunkLim))
		peerQuery.Set("offset", strconv.Itoa(offset))

		var res DomainRollupsResponse
		if err := s.callPeerJSONWithQuery(ctx, peer, claims, http.MethodGet, "/api/v1/local/telemetry/domains", peerQuery, nil, &res); err != nil {
			return nil, err
		}
		out = append(out, res.Domains...)
		if len(res.Domains) < chunkLim {
			break
		}
		offset += len(res.Domains)
	}
	return out, nil
}

func (s *Server) fetchLocalQueriesChunked(ctx context.Context, filter store.TelemetryQueryFilter) ([]NodeQueryEventRow, error) {
	selfID := s.mgr.SelfID()
	out := make([]NodeQueryEventRow, 0)
	remaining := filter.Limit
	chunkFilter := filter
	for remaining > 0 {
		chunkFilter.Limit = min(exportChunkSize, remaining)
		chunk, _, err := s.store.QueryRawEvents(ctx, chunkFilter)
		if err != nil {
			return nil, err
		}
		for _, row := range chunk {
			out = append(out, NodeQueryEventRow{NodeID: selfID, QueryEventRow: row})
		}
		if len(chunk) < chunkFilter.Limit || len(chunk) == 0 {
			break
		}
		last := chunk[len(chunk)-1]
		chunkFilter = filter
		chunkFilter.Offset = 0
		chunkFilter.BeforeTS = last.TS
		chunkFilter.BeforeID = last.ID
		remaining -= len(chunk)
	}
	return out, nil
}

func (s *Server) fetchRemoteQueriesChunked(ctx context.Context, peer store.Peer, claims auth.Claims, filter store.TelemetryQueryFilter) ([]NodeQueryEventRow, int, error) {
	out := make([]NodeQueryEventRow, 0)
	total := 0
	first := true
	remaining := filter.Limit
	chunkFilter := filter
	for remaining > 0 {
		chunkFilter.Limit = min(exportChunkSize, remaining)
		var res LocalQueriesResponse
		if err := s.callPeerJSONWithQuery(ctx, peer, claims, http.MethodGet, "/api/v1/local/telemetry/queries", buildTelemetryFilterQuery(chunkFilter), nil, &res); err != nil {
			return nil, 0, err
		}
		if first {
			total = res.Total
			first = false
		}
		for i := range res.Queries {
			if res.Queries[i].NodeID == "" {
				res.Queries[i].NodeID = peer.NodeID
			}
		}
		out = append(out, res.Queries...)
		if len(res.Queries) < chunkFilter.Limit || len(res.Queries) == 0 {
			break
		}
		last := res.Queries[len(res.Queries)-1]
		chunkFilter = filter
		chunkFilter.Offset = 0
		chunkFilter.BeforeTS = last.TS
		chunkFilter.BeforeID = last.ID
		remaining -= len(res.Queries)
	}
	return out, total, nil
}

func streamLocalQueriesCSV(
	ctx context.Context,
	w http.ResponseWriter,
	selfID string,
	st *store.Store,
	filter store.TelemetryQueryFilter,
	firstChunk []store.QueryEventRow,
) {
	writeQueriesCSVHeaders(w, "deka-dns-queries.csv", nil)
	cw := csv.NewWriter(w)
	_ = cw.Write(queryCSVHeader())

	writeQueryChunkCSV(cw, selfID, firstChunk)
	cw.Flush()

	written := len(firstChunk)
	chunkSize := min(exportChunkSize, filter.Limit)
	var lastRow store.QueryEventRow
	if written > 0 {
		lastRow = firstChunk[written-1]
	}
	for written < filter.Limit && len(firstChunk) >= chunkSize && len(firstChunk) > 0 {
		nextFilter := filter
		nextFilter.Limit = min(exportChunkSize, filter.Limit-written)
		nextFilter.Offset = 0
		nextFilter.BeforeTS = lastRow.TS
		nextFilter.BeforeID = lastRow.ID
		chunk, _, err := st.QueryRawEvents(ctx, nextFilter)
		if err != nil || len(chunk) == 0 {
			break
		}
		writeQueryChunkCSV(cw, selfID, chunk)
		cw.Flush()
		written += len(chunk)
		lastRow = chunk[len(chunk)-1]
		if len(chunk) < nextFilter.Limit {
			break
		}
	}
}

func streamLocalDomainsCSV(
	ctx context.Context,
	w http.ResponseWriter,
	st *store.Store,
	filter store.TelemetryQueryFilter,
	search string,
	firstChunk []store.DomainHourlyStat,
) {
	writeDomainsCSVHeaders(w, "deka-dns-domains.csv", nil)
	cw := csv.NewWriter(w)
	_ = cw.Write(domainCSVHeader())

	writeDomainChunkCSV(cw, firstChunk)
	cw.Flush()

	written := len(firstChunk)
	offset := filter.Offset + written
	chunkSize := min(exportChunkSize, filter.Limit)
	for written < filter.Limit && len(firstChunk) >= chunkSize {
		nextLimit := min(exportChunkSize, filter.Limit-written)
		chunk, err := st.ListDomainRollups(ctx, filter.FromTS, filter.ToTS, search, filter.OnlyBlocked, nextLimit, offset)
		if err != nil || len(chunk) == 0 {
			break
		}
		writeDomainChunkCSV(cw, chunk)
		cw.Flush()
		written += len(chunk)
		offset += len(chunk)
		if len(chunk) < nextLimit {
			break
		}
	}
}

func streamLocalQueriesJSON(
	ctx context.Context,
	w http.ResponseWriter,
	selfID string,
	st *store.Store,
	filter store.TelemetryQueryFilter,
	firstChunk []store.QueryEventRow,
) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="deka-dns-queries.json"`)
	w.WriteHeader(http.StatusOK)

	bw := bufio.NewWriter(w)
	prefix, _ := json.Marshal(selfID)
	_, _ = bw.WriteString(`{"node_id":` + string(prefix) + `,"scope":"queries","rows":[`)

	first := true
	writeChunk := func(rows []store.QueryEventRow) {
		for _, row := range rows {
			if !first {
				_ = bw.WriteByte(',')
			}
			first = false
			b, _ := json.Marshal(NodeQueryEventRow{NodeID: selfID, QueryEventRow: row})
			_, _ = bw.Write(b)
		}
	}

	writeChunk(firstChunk)
	_ = bw.Flush()

	written := len(firstChunk)
	chunkSize := min(exportChunkSize, filter.Limit)
	var lastRow store.QueryEventRow
	if written > 0 {
		lastRow = firstChunk[written-1]
	}
	for written < filter.Limit && len(firstChunk) >= chunkSize && len(firstChunk) > 0 {
		nextFilter := filter
		nextFilter.Limit = min(exportChunkSize, filter.Limit-written)
		nextFilter.Offset = 0
		nextFilter.BeforeTS = lastRow.TS
		nextFilter.BeforeID = lastRow.ID
		chunk, _, err := st.QueryRawEvents(ctx, nextFilter)
		if err != nil || len(chunk) == 0 {
			break
		}
		writeChunk(chunk)
		_ = bw.Flush()
		written += len(chunk)
		lastRow = chunk[len(chunk)-1]
		if len(chunk) < nextFilter.Limit {
			break
		}
	}
	_, _ = bw.WriteString("]}\n")
	_ = bw.Flush()
}

func streamLocalDomainsJSON(
	ctx context.Context,
	w http.ResponseWriter,
	selfID string,
	st *store.Store,
	filter store.TelemetryQueryFilter,
	search string,
	firstChunk []store.DomainHourlyStat,
) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="deka-dns-domains.json"`)
	w.WriteHeader(http.StatusOK)

	bw := bufio.NewWriter(w)
	prefix, _ := json.Marshal(selfID)
	_, _ = bw.WriteString(`{"node_id":` + string(prefix) + `,"scope":"domains","rows":[`)

	first := true
	writeChunk := func(rows []store.DomainHourlyStat) {
		for _, row := range rows {
			if !first {
				_ = bw.WriteByte(',')
			}
			first = false
			b, _ := json.Marshal(row)
			_, _ = bw.Write(b)
		}
	}

	writeChunk(firstChunk)
	_ = bw.Flush()

	written := len(firstChunk)
	offset := filter.Offset + written
	chunkSize := min(exportChunkSize, filter.Limit)
	for written < filter.Limit && len(firstChunk) >= chunkSize {
		nextLimit := min(exportChunkSize, filter.Limit-written)
		chunk, err := st.ListDomainRollups(ctx, filter.FromTS, filter.ToTS, search, filter.OnlyBlocked, nextLimit, offset)
		if err != nil || len(chunk) == 0 {
			break
		}
		writeChunk(chunk)
		_ = bw.Flush()
		written += len(chunk)
		offset += len(chunk)
		if len(chunk) < nextLimit {
			break
		}
	}
	_, _ = bw.WriteString("]}\n")
	_ = bw.Flush()
}

func writeQueriesCSVHeaders(w http.ResponseWriter, filename string, unreachable []UnreachablePeer) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	setUnreachableHeader(w, unreachable)
	w.WriteHeader(http.StatusOK)
}

func writeDomainsCSVHeaders(w http.ResponseWriter, filename string, unreachable []UnreachablePeer) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	setUnreachableHeader(w, unreachable)
	w.WriteHeader(http.StatusOK)
}

func setUnreachableHeader(w http.ResponseWriter, unreachable []UnreachablePeer) {
	if len(unreachable) == 0 {
		return
	}
	ids := make([]string, 0, len(unreachable))
	for _, u := range unreachable {
		ids = append(ids, u.NodeID)
	}
	w.Header().Set("X-Deka-Unreachable-Nodes", strings.Join(ids, ","))
}

func queryCSVHeader() []string {
	return []string{"node_id", "id", "ts", "client_ip", "subnet_group", "domain", "qtype", "rcode", "action", "rule_source", "latency_us", "cache_hit"}
}

func domainCSVHeader() []string {
	return []string{"domain", "total_count", "blocked_count", "cache_hit_count", "error_count", "latency_sum_us"}
}

func streamQueryRowsCSV(w http.ResponseWriter, rows []NodeQueryEventRow) {
	cw := csv.NewWriter(w)
	_ = cw.Write(queryCSVHeader())
	for i, row := range rows {
		_ = cw.Write(formatQueryCSVRow(row))
		if (i+1)%exportChunkSize == 0 {
			cw.Flush()
		}
	}
	cw.Flush()
}

func writeQueryChunkCSV(cw *csv.Writer, selfID string, rows []store.QueryEventRow) {
	for _, row := range rows {
		_ = cw.Write(formatQueryCSVRow(NodeQueryEventRow{NodeID: selfID, QueryEventRow: row}))
	}
}

func formatQueryCSVRow(row NodeQueryEventRow) []string {
	return []string{
		sanitizeCSVCell(row.NodeID),
		strconv.FormatInt(row.ID, 10),
		strconv.FormatInt(row.TS, 10),
		sanitizeCSVCell(row.ClientIP),
		sanitizeCSVCell(row.SubnetGroup),
		sanitizeCSVCell(row.Domain),
		sanitizeCSVCell(row.QType),
		sanitizeCSVCell(row.Rcode),
		sanitizeCSVCell(row.Action),
		sanitizeCSVCell(row.RuleSource),
		strconv.FormatInt(row.LatencyUs, 10),
		strconv.FormatBool(row.CacheHit),
	}
}

func streamDomainRowsCSV(w http.ResponseWriter, rows []store.DomainHourlyStat) {
	cw := csv.NewWriter(w)
	_ = cw.Write(domainCSVHeader())
	writeDomainChunkCSV(cw, rows)
	cw.Flush()
}

func writeDomainChunkCSV(cw *csv.Writer, rows []store.DomainHourlyStat) {
	for _, row := range rows {
		_ = cw.Write([]string{
			sanitizeCSVCell(row.Domain),
			strconv.FormatInt(row.TotalCount, 10),
			strconv.FormatInt(row.BlockedCount, 10),
			strconv.FormatInt(row.CacheHitCount, 10),
			strconv.FormatInt(row.ErrorCount, 10),
			strconv.FormatInt(row.LatencySumUs, 10),
		})
	}
}

// sanitizeCSVCell neutralizes spreadsheet formula injection by prefixing cells whose
// raw or left-trimmed value starts with '=', '+', '-', '@', '\t', '\r', or '\n'.
func sanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	}
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

func mergeTelemetrySummaries(fromTS, toTS int64, topLimit int, summaries []store.TelemetrySummary) store.TelemetrySummary {
	out := store.TelemetrySummary{
		FromTS:            fromTS,
		ToTS:              toTS,
		TopDomains:        make([]store.DomainHourlyStat, 0),
		TopBlockedDomains: make([]store.DomainHourlyStat, 0),
		TopClients:        make([]store.ClientHourlyStat, 0),
		TopSubnets:        make([]store.SubnetHourlyStat, 0),
		QTypeBreakdown:    make([]store.QTypeHourlyStat, 0),
		HourlySeries:      make([]store.TelemetryHourlyPoint, 0),
	}
	if len(summaries) == 0 {
		return out
	}

	domainMap := make(map[string]*store.DomainHourlyStat)
	blockedMap := make(map[string]*store.DomainHourlyStat)
	clientMap := make(map[string]*store.ClientHourlyStat)
	subnetMap := make(map[string]*store.SubnetHourlyStat)
	type qtKey struct{ qtype, rcode string }
	qtMap := make(map[qtKey]*store.QTypeHourlyStat)
	hourMap := make(map[int64]*store.TelemetryHourlyPoint)

	var weightedLatencyUs float64
	var maxUniqueDomains, maxUniqueClients int64
	allDomainsComplete := true
	allClientsComplete := true

	for _, sm := range summaries {
		out.TotalQueries += sm.TotalQueries
		out.BlockedQueries += sm.BlockedQueries
		out.CacheHitQueries += sm.CacheHitQueries
		out.ErrorQueries += sm.ErrorQueries
		weightedLatencyUs += sm.AvgLatencyMs * 1000.0 * float64(sm.TotalQueries)

		if sm.UniqueDomains > maxUniqueDomains {
			maxUniqueDomains = sm.UniqueDomains
		}
		if sm.UniqueClients > maxUniqueClients {
			maxUniqueClients = sm.UniqueClients
		}
		if int64(len(sm.TopDomains)) < sm.UniqueDomains {
			allDomainsComplete = false
		}
		if int64(len(sm.TopClients)) < sm.UniqueClients {
			allClientsComplete = false
		}

		for _, d := range sm.TopDomains {
			cur := domainMap[d.Domain]
			if cur == nil {
				cp := d
				cp.HourTS = 0
				domainMap[d.Domain] = &cp
			} else {
				cur.TotalCount += d.TotalCount
				cur.BlockedCount += d.BlockedCount
				cur.CacheHitCount += d.CacheHitCount
				cur.ErrorCount += d.ErrorCount
				cur.LatencySumUs += d.LatencySumUs
			}
		}
		for _, d := range sm.TopBlockedDomains {
			cur := blockedMap[d.Domain]
			if cur == nil {
				cp := d
				cp.HourTS = 0
				blockedMap[d.Domain] = &cp
			} else {
				cur.TotalCount += d.TotalCount
				cur.BlockedCount += d.BlockedCount
				cur.CacheHitCount += d.CacheHitCount
				cur.ErrorCount += d.ErrorCount
				cur.LatencySumUs += d.LatencySumUs
			}
		}
		for _, c := range sm.TopClients {
			cur := clientMap[c.ClientIP]
			if cur == nil {
				cp := c
				cp.HourTS = 0
				clientMap[c.ClientIP] = &cp
			} else {
				if cur.SubnetGroup == "" && c.SubnetGroup != "" {
					cur.SubnetGroup = c.SubnetGroup
				}
				cur.TotalCount += c.TotalCount
				cur.BlockedCount += c.BlockedCount
				cur.ErrorCount += c.ErrorCount
			}
		}
		for _, sn := range sm.TopSubnets {
			cur := subnetMap[sn.SubnetGroup]
			if cur == nil {
				cp := sn
				cp.HourTS = 0
				subnetMap[sn.SubnetGroup] = &cp
			} else {
				cur.TotalCount += sn.TotalCount
				cur.BlockedCount += sn.BlockedCount
				cur.ErrorCount += sn.ErrorCount
			}
		}
		for _, q := range sm.QTypeBreakdown {
			k := qtKey{qtype: q.QType, rcode: q.Rcode}
			cur := qtMap[k]
			if cur == nil {
				cp := q
				cp.HourTS = 0
				qtMap[k] = &cp
			} else {
				cur.TotalCount += q.TotalCount
			}
		}
		for _, pt := range sm.HourlySeries {
			cur := hourMap[pt.HourTS]
			if cur == nil {
				cp := pt
				hourMap[pt.HourTS] = &cp
			} else {
				cur.TotalCount += pt.TotalCount
				cur.BlockedCount += pt.BlockedCount
				cur.CacheHitCount += pt.CacheHitCount
				cur.ErrorCount += pt.ErrorCount
				cur.LatencySumUs += pt.LatencySumUs
			}
		}
	}

	var seriesLatencyUs, seriesTotal int64
	for _, pt := range hourMap {
		seriesLatencyUs += pt.LatencySumUs
		seriesTotal += pt.TotalCount
		out.HourlySeries = append(out.HourlySeries, *pt)
	}
	slices.SortFunc(out.HourlySeries, func(a, b store.TelemetryHourlyPoint) int {
		return cmp.Compare(a.HourTS, b.HourTS)
	})

	if seriesTotal > 0 {
		out.AvgLatencyMs = float64(seriesLatencyUs) / float64(seriesTotal) / 1000.0
	} else if out.TotalQueries > 0 {
		out.AvgLatencyMs = weightedLatencyUs / float64(out.TotalQueries) / 1000.0
	}

	if allDomainsComplete {
		out.UniqueDomains = int64(len(domainMap))
	} else {
		out.UniqueDomains = max(int64(len(domainMap)), maxUniqueDomains)
	}
	if allClientsComplete {
		out.UniqueClients = int64(len(clientMap))
	} else {
		out.UniqueClients = max(int64(len(clientMap)), maxUniqueClients)
	}

	for _, d := range domainMap {
		out.TopDomains = append(out.TopDomains, *d)
	}
	slices.SortFunc(out.TopDomains, func(a, b store.DomainHourlyStat) int {
		if c := cmp.Compare(b.TotalCount, a.TotalCount); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	if len(out.TopDomains) > topLimit {
		out.TopDomains = out.TopDomains[:topLimit]
	}

	for _, d := range blockedMap {
		if d.BlockedCount > 0 {
			out.TopBlockedDomains = append(out.TopBlockedDomains, *d)
		}
	}
	slices.SortFunc(out.TopBlockedDomains, func(a, b store.DomainHourlyStat) int {
		if c := cmp.Compare(b.BlockedCount, a.BlockedCount); c != 0 {
			return c
		}
		if c := cmp.Compare(b.TotalCount, a.TotalCount); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	if len(out.TopBlockedDomains) > topLimit {
		out.TopBlockedDomains = out.TopBlockedDomains[:topLimit]
	}

	for _, c := range clientMap {
		out.TopClients = append(out.TopClients, *c)
	}
	slices.SortFunc(out.TopClients, func(a, b store.ClientHourlyStat) int {
		if c := cmp.Compare(b.TotalCount, a.TotalCount); c != 0 {
			return c
		}
		return cmp.Compare(a.ClientIP, b.ClientIP)
	})
	if len(out.TopClients) > topLimit {
		out.TopClients = out.TopClients[:topLimit]
	}

	for _, sn := range subnetMap {
		out.TopSubnets = append(out.TopSubnets, *sn)
	}
	slices.SortFunc(out.TopSubnets, func(a, b store.SubnetHourlyStat) int {
		if c := cmp.Compare(b.TotalCount, a.TotalCount); c != 0 {
			return c
		}
		return cmp.Compare(a.SubnetGroup, b.SubnetGroup)
	})
	if len(out.TopSubnets) > topLimit {
		out.TopSubnets = out.TopSubnets[:topLimit]
	}

	for _, q := range qtMap {
		out.QTypeBreakdown = append(out.QTypeBreakdown, *q)
	}
	slices.SortFunc(out.QTypeBreakdown, func(a, b store.QTypeHourlyStat) int {
		if c := cmp.Compare(b.TotalCount, a.TotalCount); c != 0 {
			return c
		}
		if c := cmp.Compare(a.QType, b.QType); c != 0 {
			return c
		}
		return cmp.Compare(a.Rcode, b.Rcode)
	})

	return out
}

func mergeDomainRollups(perNode [][]store.DomainHourlyStat, onlyBlocked bool) []store.DomainHourlyStat {
	byDomain := make(map[string]*store.DomainHourlyStat)
	for _, list := range perNode {
		for _, d := range list {
			cur := byDomain[d.Domain]
			if cur == nil {
				cp := d
				cp.HourTS = 0
				byDomain[d.Domain] = &cp
			} else {
				cur.TotalCount += d.TotalCount
				cur.BlockedCount += d.BlockedCount
				cur.CacheHitCount += d.CacheHitCount
				cur.ErrorCount += d.ErrorCount
				cur.LatencySumUs += d.LatencySumUs
			}
		}
	}

	out := make([]store.DomainHourlyStat, 0, len(byDomain))
	for _, d := range byDomain {
		if onlyBlocked && d.BlockedCount <= 0 {
			continue
		}
		out = append(out, *d)
	}
	slices.SortFunc(out, func(a, b store.DomainHourlyStat) int {
		if onlyBlocked {
			if c := cmp.Compare(b.BlockedCount, a.BlockedCount); c != 0 {
				return c
			}
		}
		if c := cmp.Compare(b.TotalCount, a.TotalCount); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	return out
}

func sortNodeQueryEvents(rows []NodeQueryEventRow) {
	slices.SortFunc(rows, func(a, b NodeQueryEventRow) int {
		if c := cmp.Compare(b.TS, a.TS); c != 0 {
			return c
		}
		if c := cmp.Compare(b.ID, a.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.NodeID, b.NodeID)
	})
}

func parseTimeRange(q url.Values) (int64, int64, error) {
	fromTS, err := parseOptionalInt64(firstNonEmpty(q.Get("from"), q.Get("from_ts")), "from")
	if err != nil {
		return 0, 0, err
	}
	toTS, err := parseOptionalInt64(firstNonEmpty(q.Get("to"), q.Get("to_ts")), "to")
	if err != nil {
		return 0, 0, err
	}
	if fromTS > 0 && toTS > 0 && fromTS > toTS {
		return 0, 0, errors.New("from must be <= to")
	}
	return fromTS, toTS, nil
}

func parseSummaryTopLimit(q url.Values) (int, error) {
	raw := firstNonEmpty(q.Get("top"), q.Get("top_limit"), q.Get("limit"))
	return parseBoundedInt(raw, defaultSummaryTopLimit, maxSummaryTopLimit, "top")
}

func parseTelemetryQueryFilter(q url.Values, defaultLimit, maxLimit int) (store.TelemetryQueryFilter, error) {
	fromTS, toTS, err := parseTimeRange(q)
	if err != nil {
		return store.TelemetryQueryFilter{}, err
	}
	onlyBlocked, err := parseOptionalBool(q.Get("only_blocked"), "only_blocked")
	if err != nil {
		return store.TelemetryQueryFilter{}, err
	}
	limit, err := parseBoundedInt(q.Get("limit"), defaultLimit, maxLimit, "limit")
	if err != nil {
		return store.TelemetryQueryFilter{}, err
	}
	offset, err := parseNonNegativeInt(q.Get("offset"), "offset")
	if err != nil {
		return store.TelemetryQueryFilter{}, err
	}
	beforeTS, err := parseOptionalInt64(q.Get("before_ts"), "before_ts")
	if err != nil {
		return store.TelemetryQueryFilter{}, err
	}
	beforeID, err := parseOptionalInt64(q.Get("before_id"), "before_id")
	if err != nil {
		return store.TelemetryQueryFilter{}, err
	}
	if beforeID > 0 && beforeTS == 0 {
		return store.TelemetryQueryFilter{}, errors.New("before_id requires before_ts")
	}
	return store.TelemetryQueryFilter{
		FromTS:      fromTS,
		ToTS:        toTS,
		Domain:      strings.TrimSpace(q.Get("domain")),
		ClientIP:    strings.TrimSpace(q.Get("client_ip")),
		SubnetGroup: strings.TrimSpace(q.Get("subnet_group")),
		QType:       strings.TrimSpace(q.Get("qtype")),
		Rcode:       strings.TrimSpace(q.Get("rcode")),
		Action:      strings.TrimSpace(q.Get("action")),
		RuleSource:  strings.TrimSpace(q.Get("rule_source")),
		OnlyBlocked: onlyBlocked,
		BeforeTS:    beforeTS,
		BeforeID:    beforeID,
		Limit:       limit,
		Offset:      offset,
	}, nil
}

func buildTelemetryFilterQuery(f store.TelemetryQueryFilter) url.Values {
	v := url.Values{}
	if f.FromTS > 0 {
		v.Set("from", strconv.FormatInt(f.FromTS, 10))
	}
	if f.ToTS > 0 {
		v.Set("to", strconv.FormatInt(f.ToTS, 10))
	}
	if f.Domain != "" {
		v.Set("domain", f.Domain)
	}
	if f.ClientIP != "" {
		v.Set("client_ip", f.ClientIP)
	}
	if f.SubnetGroup != "" {
		v.Set("subnet_group", f.SubnetGroup)
	}
	if f.QType != "" {
		v.Set("qtype", f.QType)
	}
	if f.Rcode != "" {
		v.Set("rcode", f.Rcode)
	}
	if f.Action != "" {
		v.Set("action", f.Action)
	}
	if f.RuleSource != "" {
		v.Set("rule_source", f.RuleSource)
	}
	if f.OnlyBlocked {
		v.Set("only_blocked", "true")
	}
	if f.BeforeTS > 0 {
		v.Set("before_ts", strconv.FormatInt(f.BeforeTS, 10))
		if f.BeforeID > 0 {
			v.Set("before_id", strconv.FormatInt(f.BeforeID, 10))
		}
	}
	if f.Limit > 0 {
		v.Set("limit", strconv.Itoa(f.Limit))
	}
	if f.Offset > 0 {
		v.Set("offset", strconv.Itoa(f.Offset))
	}
	return v
}

func parseExportFormatAndScope(q url.Values) (format, scope string, err error) {
	format = strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		return "", "", errors.New("format must be json or csv")
	}

	scope = strings.ToLower(strings.TrimSpace(q.Get("scope")))
	if scope == "" {
		scope = "queries"
	}
	if scope != "queries" && scope != "domains" {
		return "", "", errors.New("scope must be queries or domains")
	}
	return format, scope, nil
}

func parseStreamFilterQuery(q url.Values) (telemetry.StreamFilter, error) {
	onlyBlocked, err := parseOptionalBool(q.Get("only_blocked"), "only_blocked")
	if err != nil {
		return telemetry.StreamFilter{}, err
	}
	paused, err := parseOptionalBool(q.Get("paused"), "paused")
	if err != nil {
		return telemetry.StreamFilter{}, err
	}
	maxPerSec := 0
	if raw := strings.TrimSpace(q.Get("max_per_sec")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return telemetry.StreamFilter{}, errors.New("max_per_sec must be a positive integer")
		}
		maxPerSec = v
	}
	return telemetry.StreamFilter{
		Domain:      strings.TrimSpace(q.Get("domain")),
		ClientIP:    strings.TrimSpace(q.Get("client_ip")),
		SubnetGroup: strings.TrimSpace(q.Get("subnet_group")),
		QType:       strings.TrimSpace(q.Get("qtype")),
		Rcode:       strings.TrimSpace(q.Get("rcode")),
		Action:      strings.TrimSpace(q.Get("action")),
		OnlyBlocked: onlyBlocked,
		MaxPerSec:   maxPerSec,
		Paused:      paused,
	}, nil
}

func applyWSFilterPatch(cur telemetry.StreamFilter, p wsFilterPatch) telemetry.StreamFilter {
	if p.Domain != nil {
		cur.Domain = strings.TrimSpace(*p.Domain)
	}
	if p.ClientIP != nil {
		cur.ClientIP = strings.TrimSpace(*p.ClientIP)
	}
	if p.SubnetGroup != nil {
		cur.SubnetGroup = strings.TrimSpace(*p.SubnetGroup)
	}
	if p.QType != nil {
		cur.QType = strings.TrimSpace(*p.QType)
	}
	if p.Rcode != nil {
		cur.Rcode = strings.TrimSpace(*p.Rcode)
	}
	if p.Action != nil {
		cur.Action = strings.TrimSpace(*p.Action)
	}
	if p.OnlyBlocked != nil {
		cur.OnlyBlocked = *p.OnlyBlocked
	}
	if p.MaxPerSec != nil {
		cur.MaxPerSec = *p.MaxPerSec
	}
	if p.Paused != nil {
		cur.Paused = *p.Paused
	}
	return cur
}

func parseOptionalInt64(raw, field string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", field)
	}
	return v, nil
}

func parseBoundedInt(raw string, def, maxVal int, field string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", field)
	}
	if v > maxVal {
		return maxVal, nil
	}
	return v, nil
}

func parseNonNegativeInt(raw, field string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", field)
	}
	return v, nil
}

func parseOptionalBool(raw, field string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean", field)
	}
	return v, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func slicePage[T any](items []T, offset, limit int) []T {
	if offset >= len(items) || limit <= 0 {
		return []T{}
	}
	end := min(offset+limit, len(items))
	out := make([]T, end-offset)
	copy(out, items[offset:end])
	return out
}

func normalizeQuickActionDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", false
	}
	if strings.ContainsAny(d, "*?/\\:@=+ \t\r\n") {
		return "", false
	}
	labels := strings.Split(d, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
				return "", false
			}
		}
	}
	return d, true
}

// allowRawQueryScope lets an export through unless it asks for per-query rows (scope "queries",
// which is also the default) and the caller is below operator. The domains scope is an aggregate
// without client addresses, so viewers may export it. The route itself only requires viewer.
func allowRawQueryScope(w http.ResponseWriter, r *http.Request, scope string) bool {
	if scope != "queries" {
		return true
	}
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok || !claims.Role.Allows(auth.RoleOperator) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}
