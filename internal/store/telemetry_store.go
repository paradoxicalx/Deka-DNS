package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

type queryExecutor interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// InsertNodeMetricsRaw inserts or replaces a 5-second point-in-time node metrics sample.
func (s *Store) InsertNodeMetricsRaw(ctx context.Context, m NodeMetricsRaw) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO node_metrics_raw (
			ts, qps, l1_hit_ratio, unbound_hit_ratio, avg_latency_ms,
			p50_latency_ms, p95_latency_ms, p99_latency_ms,
			blocked_count, rrl_drops, rrl_slips, refused_count, servfail_count, dropped_events,
			cpu_pct, mem_used_mb, mem_total_mb, disk_used_pct
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts) DO UPDATE SET
			qps = excluded.qps,
			l1_hit_ratio = excluded.l1_hit_ratio,
			unbound_hit_ratio = excluded.unbound_hit_ratio,
			avg_latency_ms = excluded.avg_latency_ms,
			p50_latency_ms = excluded.p50_latency_ms,
			p95_latency_ms = excluded.p95_latency_ms,
			p99_latency_ms = excluded.p99_latency_ms,
			blocked_count = excluded.blocked_count,
			rrl_drops = excluded.rrl_drops,
			rrl_slips = excluded.rrl_slips,
			refused_count = excluded.refused_count,
			servfail_count = excluded.servfail_count,
			dropped_events = excluded.dropped_events,
			cpu_pct = excluded.cpu_pct,
			mem_used_mb = excluded.mem_used_mb,
			mem_total_mb = excluded.mem_total_mb,
			disk_used_pct = excluded.disk_used_pct`,
		m.TS, m.QPS, m.L1HitRatio, m.UnboundHitRatio, m.AvgLatencyMs,
		m.P50LatencyMs, m.P95LatencyMs, m.P99LatencyMs,
		m.BlockedCount, m.RRLDrops, m.RRLSlips, m.RefusedCount, m.ServfailCount, m.DroppedEvents,
		m.CPUPct, m.MemUsedMB, m.MemTotalMB, m.DiskUsedPct,
	)
	if err != nil {
		return fmt.Errorf("insert node_metrics_raw ts=%d: %w", m.TS, err)
	}
	return nil
}

// UpsertNodeMetrics5m inserts or updates a 5-minute node metrics rollup bucket.
func (s *Store) UpsertNodeMetrics5m(ctx context.Context, m NodeMetrics5m) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO node_metrics_5m (
			bucket_ts, qps_avg, qps_max, l1_hit_ratio, unbound_hit_ratio, avg_latency_ms,
			p50_latency_ms, p95_latency_ms, p99_latency_ms,
			blocked_count, rrl_drops, rrl_slips, refused_count, servfail_count,
			cpu_pct, mem_used_mb, disk_used_pct
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bucket_ts) DO UPDATE SET
			qps_avg = excluded.qps_avg,
			qps_max = excluded.qps_max,
			l1_hit_ratio = excluded.l1_hit_ratio,
			unbound_hit_ratio = excluded.unbound_hit_ratio,
			avg_latency_ms = excluded.avg_latency_ms,
			p50_latency_ms = excluded.p50_latency_ms,
			p95_latency_ms = excluded.p95_latency_ms,
			p99_latency_ms = excluded.p99_latency_ms,
			blocked_count = excluded.blocked_count,
			rrl_drops = excluded.rrl_drops,
			rrl_slips = excluded.rrl_slips,
			refused_count = excluded.refused_count,
			servfail_count = excluded.servfail_count,
			cpu_pct = excluded.cpu_pct,
			mem_used_mb = excluded.mem_used_mb,
			disk_used_pct = excluded.disk_used_pct`,
		m.BucketTS, m.QPSAvg, m.QPSMax, m.L1HitRatio, m.UnboundHitRatio, m.AvgLatencyMs,
		m.P50LatencyMs, m.P95LatencyMs, m.P99LatencyMs,
		m.BlockedCount, m.RRLDrops, m.RRLSlips, m.RefusedCount, m.ServfailCount,
		m.CPUPct, m.MemUsedMB, m.DiskUsedPct,
	)
	if err != nil {
		return fmt.Errorf("upsert node_metrics_5m bucket=%d: %w", m.BucketTS, err)
	}
	return nil
}

// ListNodeMetricsRaw returns the newest raw 5-second node metrics (up to limit) ordered chronologically.
func (s *Store) ListNodeMetricsRaw(ctx context.Context, fromTS, toTS int64, limit int) ([]NodeMetricsRaw, error) {
	if limit <= 0 {
		limit = 1000
	}
	where, args := buildRangeWhere("ts", fromTS, toTS)
	args = append(args, limit)

	rows, err := s.telemetryRead.QueryContext(ctx,
		`SELECT ts, qps, l1_hit_ratio, unbound_hit_ratio, avg_latency_ms,
			p50_latency_ms, p95_latency_ms, p99_latency_ms,
			blocked_count, rrl_drops, rrl_slips, refused_count, servfail_count, dropped_events,
			cpu_pct, mem_used_mb, mem_total_mb, disk_used_pct
		 FROM node_metrics_raw`+where+` ORDER BY ts DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("list node_metrics_raw: %w", err)
	}
	defer rows.Close()

	out := make([]NodeMetricsRaw, 0)
	for rows.Next() {
		var m NodeMetricsRaw
		if err := rows.Scan(
			&m.TS, &m.QPS, &m.L1HitRatio, &m.UnboundHitRatio, &m.AvgLatencyMs,
			&m.P50LatencyMs, &m.P95LatencyMs, &m.P99LatencyMs,
			&m.BlockedCount, &m.RRLDrops, &m.RRLSlips, &m.RefusedCount, &m.ServfailCount, &m.DroppedEvents,
			&m.CPUPct, &m.MemUsedMB, &m.MemTotalMB, &m.DiskUsedPct,
		); err != nil {
			return nil, fmt.Errorf("scan node_metrics_raw: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate node_metrics_raw: %w", err)
	}
	slices.Reverse(out)
	return out, nil
}

// ListNodeMetrics5m returns the newest 5-minute node metric buckets (up to limit) ordered chronologically.
func (s *Store) ListNodeMetrics5m(ctx context.Context, fromTS, toTS int64, limit int) ([]NodeMetrics5m, error) {
	if limit <= 0 {
		limit = 1000
	}
	where, args := buildRangeWhere("bucket_ts", fromTS, toTS)
	args = append(args, limit)

	rows, err := s.telemetryRead.QueryContext(ctx,
		`SELECT bucket_ts, qps_avg, qps_max, l1_hit_ratio, unbound_hit_ratio, avg_latency_ms,
			p50_latency_ms, p95_latency_ms, p99_latency_ms,
			blocked_count, rrl_drops, rrl_slips, refused_count, servfail_count,
			cpu_pct, mem_used_mb, disk_used_pct
		 FROM node_metrics_5m`+where+` ORDER BY bucket_ts DESC LIMIT ?`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("list node_metrics_5m: %w", err)
	}
	defer rows.Close()

	out := make([]NodeMetrics5m, 0)
	for rows.Next() {
		var m NodeMetrics5m
		if err := rows.Scan(
			&m.BucketTS, &m.QPSAvg, &m.QPSMax, &m.L1HitRatio, &m.UnboundHitRatio, &m.AvgLatencyMs,
			&m.P50LatencyMs, &m.P95LatencyMs, &m.P99LatencyMs,
			&m.BlockedCount, &m.RRLDrops, &m.RRLSlips, &m.RefusedCount, &m.ServfailCount,
			&m.CPUPct, &m.MemUsedMB, &m.DiskUsedPct,
		); err != nil {
			return nil, fmt.Errorf("scan node_metrics_5m: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate node_metrics_5m: %w", err)
	}
	slices.Reverse(out)
	return out, nil
}

// ListNodeMetrics queries either "raw" (5s) or "5m" node metrics series.
func (s *Store) ListNodeMetrics(ctx context.Context, fromTS, toTS int64, resolution string, limit int) (NodeMetricsSeries, error) {
	res := strings.ToLower(strings.TrimSpace(resolution))
	if res == "5m" {
		m5, err := s.ListNodeMetrics5m(ctx, fromTS, toTS, limit)
		if err != nil {
			return NodeMetricsSeries{}, err
		}
		return NodeMetricsSeries{
			Resolution: "5m",
			Raw:        make([]NodeMetricsRaw, 0),
			Rollup5m:   m5,
		}, nil
	}
	raw, err := s.ListNodeMetricsRaw(ctx, fromTS, toTS, limit)
	if err != nil {
		return NodeMetricsSeries{}, err
	}
	return NodeMetricsSeries{
		Resolution: "raw",
		Raw:        raw,
		Rollup5m:   make([]NodeMetrics5m, 0),
	}, nil
}

// UpsertHourlyRollups atomically adds hourly domain, client, subnet, and qtype/rcode deltas in one transaction.
func (s *Store) UpsertHourlyRollups(
	ctx context.Context,
	domains []DomainHourlyStat,
	clients []ClientHourlyStat,
	subnets []SubnetHourlyStat,
	qtypes []QTypeHourlyStat,
) error {
	if len(domains) == 0 && len(clients) == 0 && len(subnets) == 0 && len(qtypes) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin upsert hourly rollups tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if len(domains) > 0 {
		if err := execPreparedTx(ctx, tx,
			`INSERT INTO domain_hourly_stats (
				hour_ts, domain, total_count, blocked_count, cache_hit_count, error_count, latency_sum_us
			) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(hour_ts, domain) DO UPDATE SET
				total_count = total_count + excluded.total_count,
				blocked_count = blocked_count + excluded.blocked_count,
				cache_hit_count = cache_hit_count + excluded.cache_hit_count,
				error_count = error_count + excluded.error_count,
				latency_sum_us = latency_sum_us + excluded.latency_sum_us`,
			"domain_hourly_stats",
			func(stmt *sql.Stmt) error {
				for _, d := range domains {
					if _, err := stmt.ExecContext(ctx,
						d.HourTS, d.Domain, d.TotalCount, d.BlockedCount, d.CacheHitCount, d.ErrorCount, d.LatencySumUs,
					); err != nil {
						return fmt.Errorf("upsert domain_hourly_stats (%d,%s): %w", d.HourTS, d.Domain, err)
					}
				}
				return nil
			},
		); err != nil {
			return err
		}
	}

	if len(clients) > 0 {
		if err := execPreparedTx(ctx, tx,
			`INSERT INTO client_hourly_stats (
				hour_ts, client_ip, subnet_group, total_count, blocked_count, error_count, refused_count, last_seen_ts
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(hour_ts, client_ip) DO UPDATE SET
				subnet_group = CASE WHEN excluded.subnet_group != '' THEN excluded.subnet_group ELSE client_hourly_stats.subnet_group END,
				total_count = total_count + excluded.total_count,
				blocked_count = blocked_count + excluded.blocked_count,
				error_count = error_count + excluded.error_count,
				refused_count = refused_count + excluded.refused_count,
				last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts)`,
			"client_hourly_stats",
			func(stmt *sql.Stmt) error {
				for _, c := range clients {
					if _, err := stmt.ExecContext(ctx,
						c.HourTS, c.ClientIP, c.SubnetGroup, c.TotalCount, c.BlockedCount, c.ErrorCount, c.RefusedCount, c.LastSeenTS,
					); err != nil {
						return fmt.Errorf("upsert client_hourly_stats (%d,%s): %w", c.HourTS, c.ClientIP, err)
					}
				}
				return nil
			},
		); err != nil {
			return err
		}
	}

	if len(subnets) > 0 {
		if err := execPreparedTx(ctx, tx,
			`INSERT INTO subnet_hourly_stats (
				hour_ts, subnet_group, total_count, blocked_count, error_count
			) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(hour_ts, subnet_group) DO UPDATE SET
				total_count = total_count + excluded.total_count,
				blocked_count = blocked_count + excluded.blocked_count,
				error_count = error_count + excluded.error_count`,
			"subnet_hourly_stats",
			func(stmt *sql.Stmt) error {
				for _, sn := range subnets {
					if _, err := stmt.ExecContext(ctx,
						sn.HourTS, sn.SubnetGroup, sn.TotalCount, sn.BlockedCount, sn.ErrorCount,
					); err != nil {
						return fmt.Errorf("upsert subnet_hourly_stats (%d,%s): %w", sn.HourTS, sn.SubnetGroup, err)
					}
				}
				return nil
			},
		); err != nil {
			return err
		}
	}

	if len(qtypes) > 0 {
		if err := execPreparedTx(ctx, tx,
			`INSERT INTO qtype_hourly_stats (
				hour_ts, qtype, rcode, total_count
			) VALUES (?, ?, ?, ?)
			ON CONFLICT(hour_ts, qtype, rcode) DO UPDATE SET
				total_count = total_count + excluded.total_count`,
			"qtype_hourly_stats",
			func(stmt *sql.Stmt) error {
				for _, q := range qtypes {
					if _, err := stmt.ExecContext(ctx,
						q.HourTS, q.QType, q.Rcode, q.TotalCount,
					); err != nil {
						return fmt.Errorf("upsert qtype_hourly_stats (%d,%s,%s): %w", q.HourTS, q.QType, q.Rcode, err)
					}
				}
				return nil
			},
		); err != nil {
			return err
		}
	}

	touched := make(map[int64]struct{})
	for _, d := range domains {
		touched[dayStart(d.HourTS)] = struct{}{}
	}
	for _, c := range clients {
		touched[dayStart(c.HourTS)] = struct{}{}
	}
	if err := invalidateDailyRollups(ctx, tx, touched); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit hourly rollups: %w", err)
	}
	return nil
}

// InsertQueryEventsBatch inserts sampled raw query events inside a single prepared SQLite transaction.
func (s *Store) InsertQueryEventsBatch(ctx context.Context, events []QueryEventRow) error {
	if len(events) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin insert query_events tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO query_events (
			ts, client_ip, subnet_group, domain, qtype, rcode, action, rule_source, latency_us, cache_hit
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
	)
	if err != nil {
		return fmt.Errorf("prepare query_events insert: %w", err)
	}
	defer stmt.Close()

	for _, ev := range events {
		if _, err := stmt.ExecContext(ctx,
			ev.TS, ev.ClientIP, ev.SubnetGroup, ev.Domain, ev.QType, ev.Rcode,
			ev.Action, ev.RuleSource, ev.LatencyUs, boolToInt(ev.CacheHit),
		); err != nil {
			return fmt.Errorf("insert query_event domain=%q: %w", ev.Domain, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit query_events batch: %w", err)
	}
	return nil
}

// QueryTelemetrySummary aggregates KPIs, top breakdowns, and hourly time-series over [floorHour(fromTS), toTS].
func (s *Store) QueryTelemetrySummary(ctx context.Context, fromTS, toTS int64, topLimit int) (TelemetrySummary, error) {
	if topLimit <= 0 {
		topLimit = 20
	}

	summary := TelemetrySummary{
		FromTS:            fromTS,
		ToTS:              toTS,
		TopDomains:        make([]DomainHourlyStat, 0),
		TopBlockedDomains: make([]DomainHourlyStat, 0),
		TopClients:        make([]ClientHourlyStat, 0),
		TopSubnets:        make([]SubnetHourlyStat, 0),
		QTypeBreakdown:    make([]QTypeHourlyStat, 0),
		HourlySeries:      make([]TelemetryHourlyPoint, 0),
	}

	tx, err := s.telemetryRead.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("begin summary read tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	where, args := buildHourRangeWhere("hour_ts", fromTS, toTS)

	plan, err := s.planRollups(ctx, tx, fromTS, toTS)
	if err != nil {
		return TelemetrySummary{}, err
	}
	topDomainArgs := append(append([]any(nil), args...), topLimit)

	// Grouping by domain is the expensive part, so all three domain figures share one pass.
	domainSrc, domainArgs := plan.domains("")
	domainRows, err := tx.QueryContext(ctx,
		`WITH g AS MATERIALIZED (
			SELECT domain, SUM(total_count) AS total, SUM(blocked_count) AS blocked, SUM(cache_hit_count) AS hits,
			       SUM(error_count) AS errors, SUM(latency_sum_us) AS latency
			FROM `+domainSrc+` GROUP BY domain
		 )
		 SELECT 0, '', COUNT(*), 0, 0, 0, 0 FROM g
		 UNION ALL SELECT * FROM (SELECT 1, * FROM g ORDER BY total DESC, domain ASC LIMIT ?)
		 UNION ALL SELECT * FROM (SELECT 2, * FROM g WHERE blocked > 0 ORDER BY blocked DESC, domain ASC LIMIT ?)`,
		append(domainArgs, topLimit, topLimit)...,
	)
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("query top domains: %w", err)
	}
	defer domainRows.Close()
	for domainRows.Next() {
		var kind int
		var d DomainHourlyStat
		if err := domainRows.Scan(&kind, &d.Domain, &d.TotalCount, &d.BlockedCount, &d.CacheHitCount, &d.ErrorCount, &d.LatencySumUs); err != nil {
			return TelemetrySummary{}, fmt.Errorf("scan top domain: %w", err)
		}
		switch kind {
		case 0:
			summary.UniqueDomains = d.TotalCount
		case 1:
			summary.TopDomains = append(summary.TopDomains, d)
		default:
			summary.TopBlockedDomains = append(summary.TopBlockedDomains, d)
		}
	}
	if err := domainRows.Err(); err != nil {
		return TelemetrySummary{}, fmt.Errorf("iterate top domains: %w", err)
	}

	clientSrc, clientArgs := plan.clients()
	clientRows, err := tx.QueryContext(ctx,
		`WITH g AS MATERIALIZED (
			SELECT client_ip, MAX(subnet_group) AS subnet, SUM(total_count) AS total, SUM(blocked_count) AS blocked, SUM(error_count) AS errors
			FROM `+clientSrc+` GROUP BY client_ip
		 )
		 SELECT 0, '', '', COUNT(*), 0, 0 FROM g
		 UNION ALL SELECT * FROM (SELECT 1, * FROM g ORDER BY total DESC, client_ip ASC LIMIT ?)`,
		append(clientArgs, topLimit)...,
	)
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("query top clients: %w", err)
	}
	defer clientRows.Close()
	for clientRows.Next() {
		var kind int
		var c ClientHourlyStat
		if err := clientRows.Scan(&kind, &c.ClientIP, &c.SubnetGroup, &c.TotalCount, &c.BlockedCount, &c.ErrorCount); err != nil {
			return TelemetrySummary{}, fmt.Errorf("scan top client: %w", err)
		}
		if kind == 0 {
			summary.UniqueClients = c.TotalCount
			continue
		}
		summary.TopClients = append(summary.TopClients, c)
	}
	if err := clientRows.Err(); err != nil {
		return TelemetrySummary{}, fmt.Errorf("iterate top clients: %w", err)
	}

	subnetRows, err := tx.QueryContext(ctx,
		`SELECT 0, subnet_group, SUM(total_count), SUM(blocked_count), SUM(error_count)
		 FROM subnet_hourly_stats`+where+` GROUP BY subnet_group ORDER BY SUM(total_count) DESC, subnet_group ASC LIMIT ?`,
		topDomainArgs...,
	)
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("query top subnets: %w", err)
	}
	defer subnetRows.Close()
	for subnetRows.Next() {
		var sn SubnetHourlyStat
		if err := subnetRows.Scan(&sn.HourTS, &sn.SubnetGroup, &sn.TotalCount, &sn.BlockedCount, &sn.ErrorCount); err != nil {
			return TelemetrySummary{}, fmt.Errorf("scan top subnet: %w", err)
		}
		summary.TopSubnets = append(summary.TopSubnets, sn)
	}
	if err := subnetRows.Err(); err != nil {
		return TelemetrySummary{}, fmt.Errorf("iterate top subnets: %w", err)
	}

	qtypeRows, err := tx.QueryContext(ctx,
		`SELECT 0, qtype, rcode, SUM(total_count)
		 FROM qtype_hourly_stats`+where+` GROUP BY qtype, rcode ORDER BY SUM(total_count) DESC, qtype ASC, rcode ASC`,
		args...,
	)
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("query qtype breakdown: %w", err)
	}
	defer qtypeRows.Close()
	for qtypeRows.Next() {
		var q QTypeHourlyStat
		if err := qtypeRows.Scan(&q.HourTS, &q.QType, &q.Rcode, &q.TotalCount); err != nil {
			return TelemetrySummary{}, fmt.Errorf("scan qtype breakdown: %w", err)
		}
		summary.QTypeBreakdown = append(summary.QTypeBreakdown, q)
	}
	if err := qtypeRows.Err(); err != nil {
		return TelemetrySummary{}, fmt.Errorf("iterate qtype breakdown: %w", err)
	}

	seriesSrc, seriesArgs := plan.hourlyTotals()
	seriesRows, err := tx.QueryContext(ctx,
		`SELECT hour_ts, SUM(total_count), SUM(blocked_count), SUM(cache_hit_count), SUM(error_count), SUM(latency_sum_us)
		 FROM `+seriesSrc+` GROUP BY hour_ts ORDER BY hour_ts ASC`,
		seriesArgs...,
	)
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("query hourly series: %w", err)
	}
	defer seriesRows.Close()
	for seriesRows.Next() {
		var pt TelemetryHourlyPoint
		if err := seriesRows.Scan(&pt.HourTS, &pt.TotalCount, &pt.BlockedCount, &pt.CacheHitCount, &pt.ErrorCount, &pt.LatencySumUs); err != nil {
			return TelemetrySummary{}, fmt.Errorf("scan hourly series: %w", err)
		}
		summary.HourlySeries = append(summary.HourlySeries, pt)
	}
	if err := seriesRows.Err(); err != nil {
		return TelemetrySummary{}, fmt.Errorf("iterate hourly series: %w", err)
	}

	var latencySumUs int64
	for _, pt := range summary.HourlySeries {
		summary.TotalQueries += pt.TotalCount
		summary.BlockedQueries += pt.BlockedCount
		summary.CacheHitQueries += pt.CacheHitCount
		summary.ErrorQueries += pt.ErrorCount
		latencySumUs += pt.LatencySumUs
	}
	if summary.TotalQueries > 0 {
		summary.AvgLatencyMs = float64(latencySumUs) / float64(summary.TotalQueries) / 1000.0
	}

	return summary, nil
}

// ListDomainRollups returns grouped domain statistics over [floorHour(fromTS), toTS] with optional search and blocked filter.
func (s *Store) ListDomainRollups(
	ctx context.Context,
	fromTS, toTS int64,
	search string,
	onlyBlocked bool,
	limit, offset int,
) ([]DomainHourlyStat, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	filter := ""
	var filterArgs []any
	if trimmed := normalizeDomainName(search); trimmed == "." {
		filter, filterArgs = "domain = ?", []any{"."}
	} else if trimmed != "" {
		filter, filterArgs = `domain LIKE ? ESCAPE '\'`, []any{domainLikePattern(trimmed)}
	}

	tx, err := s.telemetryRead.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin list domain rollups tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	plan, err := s.planRollups(ctx, tx, fromTS, toTS)
	if err != nil {
		return nil, err
	}

	src, args := plan.domains(filter, filterArgs...)
	having, orderBy := "", " ORDER BY SUM(total_count) DESC, domain ASC"
	if onlyBlocked {
		having = " HAVING SUM(blocked_count) > 0"
		orderBy = " ORDER BY SUM(blocked_count) DESC, SUM(total_count) DESC, domain ASC"
	}
	return queryGroupedDomainStats(ctx, tx,
		`SELECT 0, domain, SUM(total_count), SUM(blocked_count), SUM(cache_hit_count), SUM(error_count), SUM(latency_sum_us)
		 FROM `+src+` GROUP BY domain`+having+orderBy+` LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
}

// ListRefusedClients returns client IPs that received REFUSED responses over [fromTS, toTS],
// merging hourly client rollups with raw query_events for latest sample_domain and exact timestamps.
func (s *Store) ListRefusedClients(
	ctx context.Context,
	fromTS, toTS int64,
	search string,
	limit, offset int,
) ([]RefusedClientStat, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	tx, err := s.telemetryRead.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin list refused clients tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	merged := make(map[string]*RefusedClientStat)

	hourClauses, hourArgs := buildHourRangeClauses("hour_ts", fromTS, toTS)
	hourClauses = append(hourClauses, "refused_count > 0", "client_ip != '__other__'")
	hourWhere := " WHERE " + strings.Join(hourClauses, " AND ")

	rollupRows, err := tx.QueryContext(ctx,
		`SELECT client_ip, MAX(subnet_group), SUM(refused_count), SUM(total_count), MAX(last_seen_ts)
		 FROM client_hourly_stats`+hourWhere+` GROUP BY client_ip`,
		hourArgs...,
	)
	if err != nil {
		return nil, fmt.Errorf("query refused client rollups: %w", err)
	}
	for rollupRows.Next() {
		var item RefusedClientStat
		if err := rollupRows.Scan(&item.ClientIP, &item.SubnetGroup, &item.RefusedCount, &item.TotalCount, &item.LastSeenTS); err != nil {
			rollupRows.Close()
			return nil, fmt.Errorf("scan refused client rollup: %w", err)
		}
		cp := item
		merged[item.ClientIP] = &cp
	}
	if err := rollupRows.Err(); err != nil {
		rollupRows.Close()
		return nil, fmt.Errorf("iterate refused client rollups: %w", err)
	}
	rollupRows.Close()

	rawClauses, rawArgs := buildRangeClauses("ts", fromTS, toTS)
	rawClauses = append(rawClauses, "(LOWER(action) = 'refuse' OR UPPER(rcode) = 'REFUSED')", "client_ip != ''", "client_ip != '__other__'")
	rawWhere := " WHERE " + strings.Join(rawClauses, " AND ")

	rawRows, err := tx.QueryContext(ctx,
		`SELECT
			client_ip,
			MAX(subnet_group),
			COUNT(*),
			MAX(ts),
			COALESCE((
				SELECT qe2.domain
				FROM query_events qe2
				`+strings.ReplaceAll(rawWhere, "ts", "qe2.ts")+` AND qe2.client_ip = qe.client_ip
				ORDER BY qe2.ts DESC, qe2.id DESC
				LIMIT 1
			), '')
		 FROM query_events qe`+strings.ReplaceAll(rawWhere, "ts", "qe.ts")+`
		 GROUP BY qe.client_ip`,
		append(append([]any(nil), rawArgs...), rawArgs...)...,
	)
	if err != nil {
		return nil, fmt.Errorf("query refused raw events: %w", err)
	}
	for rawRows.Next() {
		var (
			ip           string
			subnetGroup  string
			rawCount     int64
			rawLastTS    int64
			sampleDomain string
		)
		if err := rawRows.Scan(&ip, &subnetGroup, &rawCount, &rawLastTS, &sampleDomain); err != nil {
			rawRows.Close()
			return nil, fmt.Errorf("scan refused raw event: %w", err)
		}
		cur, exists := merged[ip]
		if !exists {
			merged[ip] = &RefusedClientStat{
				ClientIP:     ip,
				SubnetGroup:  subnetGroup,
				RefusedCount: rawCount,
				TotalCount:   rawCount,
				LastSeenTS:   rawLastTS,
				SampleDomain: sampleDomain,
			}
			continue
		}
		if rawCount > cur.RefusedCount {
			cur.RefusedCount = rawCount
		}
		if rawCount > cur.TotalCount {
			cur.TotalCount = rawCount
		}
		if rawLastTS > cur.LastSeenTS {
			cur.LastSeenTS = rawLastTS
		}
		if cur.SubnetGroup == "" && subnetGroup != "" {
			cur.SubnetGroup = subnetGroup
		}
		if sampleDomain != "" {
			cur.SampleDomain = sampleDomain
		}
	}
	if err := rawRows.Err(); err != nil {
		rawRows.Close()
		return nil, fmt.Errorf("iterate refused raw events: %w", err)
	}
	rawRows.Close()

	needle := strings.ToLower(strings.TrimSpace(search))
	out := make([]RefusedClientStat, 0, len(merged))
	for _, item := range merged {
		if needle != "" &&
			!strings.Contains(strings.ToLower(item.ClientIP), needle) &&
			!strings.Contains(strings.ToLower(item.SubnetGroup), needle) &&
			!strings.Contains(strings.ToLower(item.SampleDomain), needle) {
			continue
		}
		out = append(out, *item)
	}

	sortRefusedClients(out)
	if offset >= len(out) {
		return make([]RefusedClientStat, 0), nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], nil
}

func sortRefusedClients(items []RefusedClientStat) {
	slices.SortFunc(items, func(a, b RefusedClientStat) int {
		if a.RefusedCount != b.RefusedCount {
			return cmp.Compare(b.RefusedCount, a.RefusedCount)
		}
		if a.LastSeenTS != b.LastSeenTS {
			return cmp.Compare(b.LastSeenTS, a.LastSeenTS)
		}
		return strings.Compare(a.ClientIP, b.ClientIP)
	})
}

// GetDomainDrilldown returns hourly history, top clients, qtype breakdown, and recent raw hits for a single domain.
func (s *Store) GetDomainDrilldown(ctx context.Context, domain string, fromTS, toTS int64, rawLimit int) (DomainDrilldown, error) {
	norm := normalizeDomainName(domain)
	if rawLimit <= 0 {
		rawLimit = 50
	}

	dd := DomainDrilldown{
		Domain:       norm,
		Hourly:       make([]DomainHourlyStat, 0),
		TopClients:   make([]ClientHourlyStat, 0),
		QTypes:       make([]QTypeHourlyStat, 0),
		RecentEvents: make([]QueryEventRow, 0),
	}

	tx, err := s.telemetryRead.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return DomainDrilldown{}, fmt.Errorf("begin drilldown read tx %q: %w", norm, err)
	}
	defer func() { _ = tx.Rollback() }()

	hClauses := []string{"domain = ?"}
	hArgs := []any{norm}
	rangeClauses, rangeArgs := buildHourRangeClauses("hour_ts", fromTS, toTS)
	hClauses = append(hClauses, rangeClauses...)
	hArgs = append(hArgs, rangeArgs...)
	hWhere := " WHERE " + strings.Join(hClauses, " AND ")

	hourly, err := queryGroupedDomainStats(ctx, tx,
		`SELECT hour_ts, domain, total_count, blocked_count, cache_hit_count, error_count, latency_sum_us
		 FROM domain_hourly_stats`+hWhere+` ORDER BY hour_ts ASC`,
		hArgs...,
	)
	if err != nil {
		return DomainDrilldown{}, fmt.Errorf("drilldown hourly %q: %w", norm, err)
	}
	dd.Hourly = hourly

	var latencySumUs int64
	for _, h := range hourly {
		dd.TotalCount += h.TotalCount
		dd.BlockedCount += h.BlockedCount
		dd.CacheHitCount += h.CacheHitCount
		dd.ErrorCount += h.ErrorCount
		latencySumUs += h.LatencySumUs
	}
	if dd.TotalCount > 0 {
		dd.AvgLatencyMs = float64(latencySumUs) / float64(dd.TotalCount) / 1000.0
	}

	rClauses := []string{"domain = ?"}
	rArgs := []any{norm}
	tsClauses, tsArgs := buildRangeClauses("ts", fromTS, toTS)
	rClauses = append(rClauses, tsClauses...)
	rArgs = append(rArgs, tsArgs...)
	rWhere := " WHERE " + strings.Join(rClauses, " AND ")

	clientRows, err := tx.QueryContext(ctx,
		`SELECT 0, client_ip, MAX(subnet_group), COUNT(*),
			SUM(CASE WHEN `+blockedActionSQL()+` THEN 1 ELSE 0 END),
			SUM(CASE WHEN rcode IN ('SERVFAIL', 'REFUSED') THEN 1 ELSE 0 END)
		 FROM query_events`+rWhere+` GROUP BY client_ip ORDER BY COUNT(*) DESC, client_ip ASC LIMIT 20`,
		rArgs...,
	)
	if err != nil {
		return DomainDrilldown{}, fmt.Errorf("drilldown top clients %q: %w", norm, err)
	}
	defer clientRows.Close()
	for clientRows.Next() {
		var c ClientHourlyStat
		if err := clientRows.Scan(&c.HourTS, &c.ClientIP, &c.SubnetGroup, &c.TotalCount, &c.BlockedCount, &c.ErrorCount); err != nil {
			return DomainDrilldown{}, fmt.Errorf("scan drilldown client: %w", err)
		}
		dd.TopClients = append(dd.TopClients, c)
	}
	if err := clientRows.Err(); err != nil {
		return DomainDrilldown{}, fmt.Errorf("iterate drilldown clients: %w", err)
	}

	qtypeRows, err := tx.QueryContext(ctx,
		`SELECT 0, qtype, rcode, COUNT(*)
		 FROM query_events`+rWhere+` GROUP BY qtype, rcode ORDER BY COUNT(*) DESC, qtype ASC, rcode ASC`,
		rArgs...,
	)
	if err != nil {
		return DomainDrilldown{}, fmt.Errorf("drilldown qtypes %q: %w", norm, err)
	}
	defer qtypeRows.Close()
	for qtypeRows.Next() {
		var q QTypeHourlyStat
		if err := qtypeRows.Scan(&q.HourTS, &q.QType, &q.Rcode, &q.TotalCount); err != nil {
			return DomainDrilldown{}, fmt.Errorf("scan drilldown qtype: %w", err)
		}
		dd.QTypes = append(dd.QTypes, q)
	}
	if err := qtypeRows.Err(); err != nil {
		return DomainDrilldown{}, fmt.Errorf("iterate drilldown qtypes: %w", err)
	}

	recentArgs := append(append([]any(nil), rArgs...), rawLimit)
	recent, err := scanQueryEvents(ctx, tx,
		`SELECT id, ts, client_ip, subnet_group, domain, qtype, rcode, action, rule_source, latency_us, cache_hit
		 FROM query_events`+rWhere+` ORDER BY ts DESC, id DESC LIMIT ?`,
		recentArgs...,
	)
	if err != nil {
		return DomainDrilldown{}, fmt.Errorf("drilldown recent events %q: %w", norm, err)
	}
	dd.RecentEvents = recent

	return dd, nil
}

const rawEventsCountCap = 10000

// QueryRawEvents returns paginated sampled raw query events matching filter plus the total match count.
// When filter.BeforeTS is set (keyset cursor pagination), COUNT(*) is skipped; otherwise counting is
// capped at rawEventsCountCap+1 so multi-million-row tables never stall on full COUNT(*) scans.
func (s *Store) QueryRawEvents(ctx context.Context, filter TelemetryQueryFilter) ([]QueryEventRow, int, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	clauses, args := buildRangeClauses("ts", filter.FromTS, filter.ToTS)
	if d := normalizeDomainName(filter.Domain); d != "" {
		if d == "." {
			clauses = append(clauses, "domain = ?")
			args = append(args, ".")
		} else {
			clauses = append(clauses, `domain LIKE ? ESCAPE '\'`)
			args = append(args, domainLikePattern(d))
		}
	}
	if filter.BeforeTS > 0 {
		if filter.BeforeID > 0 {
			clauses = append(clauses, "(ts < ? OR (ts = ? AND id < ?))")
			args = append(args, filter.BeforeTS, filter.BeforeTS, filter.BeforeID)
		} else {
			clauses = append(clauses, "ts < ?")
			args = append(args, filter.BeforeTS)
		}
	}
	if ip := strings.TrimSpace(filter.ClientIP); ip != "" {
		if strings.Contains(ip, "*") {
			clauses = append(clauses, `client_ip LIKE ? ESCAPE '\'`)
			args = append(args, wildcardToLike(ip))
		} else {
			clauses = append(clauses, "client_ip = ?")
			args = append(args, ip)
		}
	}
	if sg := strings.TrimSpace(filter.SubnetGroup); sg != "" {
		clauses = append(clauses, "subnet_group = ?")
		args = append(args, sg)
	}
	if qt := strings.ToUpper(strings.TrimSpace(filter.QType)); qt != "" {
		clauses = append(clauses, "qtype = ?")
		args = append(args, qt)
	}
	if rc := strings.ToUpper(strings.TrimSpace(filter.Rcode)); rc != "" {
		clauses = append(clauses, "rcode = ?")
		args = append(args, rc)
	}
	if act := strings.ToLower(strings.TrimSpace(filter.Action)); act != "" {
		clauses = append(clauses, "action = ?")
		args = append(args, act)
	}
	if rs := strings.ToLower(strings.TrimSpace(filter.RuleSource)); rs != "" {
		clauses = append(clauses, "rule_source = ?")
		args = append(args, rs)
	}
	if filter.OnlyBlocked {
		clauses = append(clauses, blockedActionSQL())
	}

	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	tx, err := s.telemetryRead.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("begin query raw events read tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var total int
	if filter.BeforeTS == 0 {
		countArgs := append(append([]any(nil), args...), rawEventsCountCap+1)
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM (SELECT 1 FROM query_events"+where+" LIMIT ?)", countArgs...).Scan(&total); err != nil {
			return nil, 0, fmt.Errorf("count raw query_events: %w", err)
		}
	}

	qArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := scanQueryEvents(ctx, tx,
		`SELECT id, ts, client_ip, subnet_group, domain, qtype, rcode, action, rule_source, latency_us, cache_hit
		 FROM query_events`+where+` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`,
		qArgs...,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("query raw query_events: %w", err)
	}
	if filter.BeforeTS > 0 {
		total = len(rows)
	}
	return rows, total, nil
}

// PruneTelemetryBefore deletes rows older than the supplied Unix timestamp cutoffs (any cutoff <= 0 is skipped).
func (s *Store) PruneTelemetryBefore(
	ctx context.Context,
	rawBeforeTS, metricsRawBeforeTS, metrics5mBeforeTS, rollupsBeforeTS int64,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin prune telemetry tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if rawBeforeTS > 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM query_events WHERE ts < ?", rawBeforeTS); err != nil {
			return fmt.Errorf("prune query_events: %w", err)
		}
	}
	if metricsRawBeforeTS > 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_metrics_raw WHERE ts < ?", metricsRawBeforeTS); err != nil {
			return fmt.Errorf("prune node_metrics_raw: %w", err)
		}
	}
	if metrics5mBeforeTS > 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_metrics_5m WHERE bucket_ts < ?", metrics5mBeforeTS); err != nil {
			return fmt.Errorf("prune node_metrics_5m: %w", err)
		}
	}
	if rollupsBeforeTS > 0 {
		for _, tbl := range []string{
			"domain_hourly_stats",
			"client_hourly_stats",
			"subnet_hourly_stats",
			"qtype_hourly_stats",
		} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl+" WHERE hour_ts < ?", rollupsBeforeTS); err != nil {
				return fmt.Errorf("prune %s: %w", tbl, err)
			}
		}
		for _, tbl := range []string{"telemetry_daily_days", "domain_daily_stats", "client_daily_stats"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl+" WHERE day_ts <= ?", rollupsBeforeTS-secondsPerDay); err != nil {
				return fmt.Errorf("prune %s: %w", tbl, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM telemetry_hourly_totals WHERE hour_ts < ?", dayStart(rollupsBeforeTS)); err != nil {
			return fmt.Errorf("prune telemetry_hourly_totals: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit prune telemetry: %w", err)
	}
	return nil
}

// DatabaseSizeBytes returns the total on-disk bytes across .db, -wal, and -shm files,
// or SQLite page_count * page_size when running in-memory.
func (s *Store) DatabaseSizeBytes(ctx context.Context) (int64, error) {
	if p, ok := fileBackedPath(s.dbPath); ok {
		var total int64
		for _, path := range []string{p, p + "-wal", p + "-shm"} {
			info, err := os.Stat(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return 0, fmt.Errorf("stat %q: %w", path, err)
			}
			total += info.Size()
		}
		return total, nil
	}

	var pageCount, pageSize int64
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		return 0, fmt.Errorf("pragma page_count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("pragma page_size: %w", err)
	}
	return pageCount * pageSize, nil
}

// LogicalUsedBytes returns SQLite active page bytes excluding freelist pages.
func (s *Store) LogicalUsedBytes(ctx context.Context) (int64, error) {
	var pageCount, freelistCount, pageSize int64
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		return 0, fmt.Errorf("pragma page_count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freelistCount); err != nil {
		return 0, fmt.Errorf("pragma freelist_count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("pragma page_size: %w", err)
	}
	active := pageCount - freelistCount
	if active < 0 {
		active = 0
	}
	return active * pageSize, nil
}

// CheckpointWAL truncates the SQLite WAL file back into the main database file. It returns
// ErrCheckpointBusy when an active reader prevents that; the WAL then still counts towards the size.
func (s *Store) CheckpointWAL(ctx context.Context) error {
	var busy, logFrames, checkpointed int64
	if err := s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("wal_checkpoint truncate: %w", err)
	}
	if busy != 0 {
		return ErrCheckpointBusy
	}
	return nil
}

// Compact reclaims deleted SQLite freelist pages via VACUUM and truncates the WAL file.
func (s *Store) Compact(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("vacuum db: %w", err)
	}
	if _, ok := fileBackedPath(s.dbPath); ok {
		return s.CheckpointWAL(ctx)
	}
	return nil
}

// PruneOldestQueryEvents deletes up to batchSize oldest query_events rows and checkpoints WAL if rows were removed.
// The checkpoint is passive: a truncating one would hold the write connection until every reader is done.
func (s *Store) PruneOldestQueryEvents(ctx context.Context, batchSize int) (int64, error) {
	if batchSize <= 0 {
		return 0, nil
	}

	res, err := s.db.ExecContext(ctx,
		`DELETE FROM query_events
		 WHERE id IN (
			SELECT id FROM query_events
			ORDER BY ts ASC, id ASC
			LIMIT ?
		 )`,
		batchSize,
	)
	if err != nil {
		return 0, fmt.Errorf("prune oldest query_events: %w", err)
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune oldest query_events rows affected: %w", err)
	}
	if deleted > 0 {
		if _, ok := fileBackedPath(s.dbPath); ok {
			if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
				return deleted, fmt.Errorf("wal_checkpoint passive: %w", err)
			}
		}
	}
	return deleted, nil
}

// UpsertAlertEvent inserts or updates an alert lifecycle record.
func (s *Store) UpsertAlertEvent(ctx context.Context, ev AlertEvent) error {
	detail := ev.DetailJSON
	if detail == "" {
		detail = "{}"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_events (
			id, rule_id, rule_type, node_id, severity, status, message,
			detail_json, triggered_at, resolved_at, acked_by, acked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			rule_id = excluded.rule_id,
			rule_type = excluded.rule_type,
			node_id = excluded.node_id,
			severity = excluded.severity,
			status = excluded.status,
			message = excluded.message,
			detail_json = excluded.detail_json,
			triggered_at = excluded.triggered_at,
			resolved_at = excluded.resolved_at,
			acked_by = excluded.acked_by,
			acked_at = excluded.acked_at`,
		ev.ID, ev.RuleID, ev.RuleType, ev.NodeID, ev.Severity, ev.Status, ev.Message,
		detail, ev.TriggeredAt, ev.ResolvedAt, ev.AckedBy, ev.AckedAt,
	)
	if err != nil {
		return fmt.Errorf("upsert alert_event %q: %w", ev.ID, err)
	}
	return nil
}

// GetActiveAlertByKey fetches the currently firing alert for (ruleType, nodeID), or ErrNotFound.
func (s *Store) GetActiveAlertByKey(ctx context.Context, ruleType, nodeID string) (AlertEvent, error) {
	ev, err := scanAlertEvent(s.read.QueryRowContext(ctx,
		`SELECT id, rule_id, rule_type, node_id, severity, status, message,
			detail_json, triggered_at, resolved_at, acked_by, acked_at
		 FROM alert_events
		 WHERE rule_type = ? AND node_id = ? AND status = 'firing'
		 ORDER BY triggered_at DESC, id ASC
		 LIMIT 1`,
		ruleType, nodeID,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AlertEvent{}, ErrNotFound
		}
		return AlertEvent{}, fmt.Errorf("get active alert (%s,%s): %w", ruleType, nodeID, err)
	}
	return ev, nil
}

// ListAlertEvents lists alerts optionally filtered by status, ordered newest triggered first.
func (s *Store) ListAlertEvents(ctx context.Context, status string, limit int) ([]AlertEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT id, rule_id, rule_type, node_id, severity, status, message,
		detail_json, triggered_at, resolved_at, acked_by, acked_at
		FROM alert_events`
	var args []any
	if st := strings.TrimSpace(status); st != "" {
		query += " WHERE status = ?"
		args = append(args, st)
	}
	query += " ORDER BY triggered_at DESC, id ASC LIMIT ?"
	args = append(args, limit)

	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list alert_events: %w", err)
	}
	defer rows.Close()

	out := make([]AlertEvent, 0)
	for rows.Next() {
		ev, err := scanAlertEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("scan alert_event: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate alert_events: %w", err)
	}
	return out, nil
}

// AckAlertEvent records acknowledgement metadata on an alert event.
func (s *Store) AckAlertEvent(ctx context.Context, id, actor string, ackedAt int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE alert_events SET acked_by = ?, acked_at = ? WHERE id = ?`,
		actor, ackedAt, id,
	)
	if err != nil {
		return fmt.Errorf("ack alert_event %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("ack alert_event rows affected %q: %w", id, err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func execPreparedTx(ctx context.Context, tx *sql.Tx, query, table string, fn func(*sql.Stmt) error) error {
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return fmt.Errorf("prepare %s upsert: %w", table, err)
	}
	defer stmt.Close()
	return fn(stmt)
}

func queryGroupedDomainStats(ctx context.Context, q queryExecutor, query string, args ...any) ([]DomainHourlyStat, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DomainHourlyStat, 0)
	for rows.Next() {
		var d DomainHourlyStat
		if err := rows.Scan(
			&d.HourTS, &d.Domain, &d.TotalCount, &d.BlockedCount,
			&d.CacheHitCount, &d.ErrorCount, &d.LatencySumUs,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func scanQueryEvents(ctx context.Context, q queryExecutor, query string, args ...any) ([]QueryEventRow, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]QueryEventRow, 0)
	for rows.Next() {
		var ev QueryEventRow
		var cacheHitInt int
		if err := rows.Scan(
			&ev.ID, &ev.TS, &ev.ClientIP, &ev.SubnetGroup, &ev.Domain,
			&ev.QType, &ev.Rcode, &ev.Action, &ev.RuleSource, &ev.LatencyUs, &cacheHitInt,
		); err != nil {
			return nil, err
		}
		ev.CacheHit = cacheHitInt != 0
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func scanAlertEvent(sc rowScanner) (AlertEvent, error) {
	var ev AlertEvent
	err := sc.Scan(
		&ev.ID, &ev.RuleID, &ev.RuleType, &ev.NodeID, &ev.Severity, &ev.Status, &ev.Message,
		&ev.DetailJSON, &ev.TriggeredAt, &ev.ResolvedAt, &ev.AckedBy, &ev.AckedAt,
	)
	if err != nil {
		return AlertEvent{}, err
	}
	return ev, nil
}

func fileBackedPath(dbPath string) (string, bool) {
	if dbPath == "" || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") || strings.Contains(dbPath, "mode=memory") {
		return "", false
	}
	p := dbPath
	if strings.HasPrefix(p, "file:") {
		p = strings.TrimPrefix(p, "file:")
		if idx := strings.IndexByte(p, '?'); idx >= 0 {
			p = p[:idx]
		}
	}
	if p == "" || p == ":memory:" {
		return "", false
	}
	return p, true
}

func buildRangeWhere(col string, fromTS, toTS int64) (string, []any) {
	clauses, args := buildRangeClauses(col, fromTS, toTS)
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func buildRangeClauses(col string, fromTS, toTS int64) ([]string, []any) {
	var clauses []string
	var args []any
	if fromTS > 0 {
		clauses = append(clauses, col+" >= ?")
		args = append(args, fromTS)
	}
	if toTS > 0 {
		clauses = append(clauses, col+" <= ?")
		args = append(args, toTS)
	}
	return clauses, args
}

func buildHourRangeWhere(col string, fromTS, toTS int64) (string, []any) {
	clauses, args := buildHourRangeClauses(col, fromTS, toTS)
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func buildHourRangeClauses(col string, fromTS, toTS int64) ([]string, []any) {
	var floored int64
	if fromTS > 0 {
		floored = fromTS - (fromTS % 3600)
		if floored == 0 {
			// Preserve lower-bound semantics when fromTS falls within hour 0 (1..3599).
			return buildRangeClauses(col, 0, toTS)
		}
	}
	return buildRangeClauses(col, floored, toTS)
}

func normalizeDomainName(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "." {
		return "."
	}
	return strings.TrimSuffix(d, ".")
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func wildcardToLike(pattern string) string {
	escaped := escapeLike(pattern)
	return strings.ReplaceAll(escaped, `*`, `%`)
}

func domainLikePattern(pattern string) string {
	if strings.Contains(pattern, "*") {
		return wildcardToLike(pattern)
	}
	return "%" + escapeLike(pattern) + "%"
}

func blockedActionSQL() string {
	return `(action IN ('block', 'blocked', 'block_page_redirect', 'nx_domain', 'no_data', 'cname_block', 'cname') OR rule_source IN ('komdigi', 'komdigi_rpz', 'custom_blocklist', 'custom'))`
}
