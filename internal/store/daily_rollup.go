package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	secondsPerDay = int64(86400)
	// dailyCloseGrace is how long after midnight UTC a day is considered closed. Rows that still
	// arrive later invalidate the day, so this only avoids needless rebuilds.
	dailyCloseGrace     = 3 * time.Hour
	dailyLookbackDays   = 400
	dailyWriteBatchRows = 2000
)

// BuildDailyRollups condenses up to maxDays closed days of hourly rows, newest first, and returns how
// many it finished. It reads on the telemetry pool and writes in small batches, so the write
// connection stays available to the rest of the node.
func (s *Store) BuildDailyRollups(ctx context.Context, now time.Time, maxDays int) (int, error) {
	var oldest sql.NullInt64
	if err := s.telemetryRead.QueryRowContext(ctx,
		`SELECT MIN(ts) FROM (SELECT MIN(hour_ts) AS ts FROM domain_hourly_stats UNION ALL SELECT MIN(hour_ts) FROM client_hourly_stats)`,
	).Scan(&oldest); err != nil {
		return 0, fmt.Errorf("find oldest hourly rollup: %w", err)
	}
	if !oldest.Valid {
		return 0, nil
	}

	done, err := s.builtDays(ctx, s.telemetryRead, 0, 0)
	if err != nil {
		return 0, err
	}
	isBuilt := make(map[int64]bool, len(done))
	for _, d := range done {
		isBuilt[d] = true
	}

	newest := dayStart(now.Add(-dailyCloseGrace).Unix()) - secondsPerDay
	first := max(dayStart(oldest.Int64), newest-dailyLookbackDays*secondsPerDay)
	finished := 0
	for day := newest; day >= first && finished < maxDays; day -= secondsPerDay {
		if isBuilt[day] {
			continue
		}
		ok, err := s.buildDay(ctx, day)
		if err != nil {
			return finished, fmt.Errorf("build daily rollup %d: %w", day, err)
		}
		if ok {
			finished++
		}
	}
	return finished, nil
}

// buildDay reports false if hourly rows of the day changed meanwhile; the next run tries again.
func (s *Store) buildDay(ctx context.Context, day int64) (bool, error) {
	// Announce the build before reading. UpsertHourlyRollups removes this row when it touches the day,
	// so anything committed after our read snapshot makes the final UPDATE below match nothing.
	if err := s.inWriteTx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM domain_daily_stats WHERE day_ts = ?`,
			`DELETE FROM client_daily_stats WHERE day_ts = ?`,
			`INSERT INTO telemetry_daily_days (day_ts, built) VALUES (?, 0) ON CONFLICT(day_ts) DO UPDATE SET built = 0`,
		} {
			if _, err := tx.ExecContext(ctx, q, day); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return false, err
	}

	for _, c := range []struct {
		query, insert string
		cols          int
	}{
		{
			`SELECT ?1, domain, SUM(total_count), SUM(blocked_count), SUM(cache_hit_count), SUM(error_count), SUM(latency_sum_us)
			 FROM domain_hourly_stats WHERE hour_ts >= ?1 AND hour_ts < ?1 + 86400 GROUP BY domain`,
			`INSERT OR REPLACE INTO domain_daily_stats VALUES (?, ?, ?, ?, ?, ?, ?)`, 7,
		},
		{
			`SELECT ?1, client_ip, MAX(subnet_group), SUM(total_count), SUM(blocked_count), SUM(error_count)
			 FROM client_hourly_stats WHERE hour_ts >= ?1 AND hour_ts < ?1 + 86400 GROUP BY client_ip`,
			`INSERT OR REPLACE INTO client_daily_stats VALUES (?, ?, ?, ?, ?, ?)`, 6,
		},
		{
			`SELECT hour_ts, SUM(total_count), SUM(blocked_count), SUM(cache_hit_count), SUM(error_count), SUM(latency_sum_us)
			 FROM domain_hourly_stats WHERE hour_ts >= ?1 AND hour_ts < ?1 + 86400 GROUP BY hour_ts`,
			`INSERT OR REPLACE INTO telemetry_hourly_totals VALUES (?, ?, ?, ?, ?, ?)`, 6,
		},
	} {
		if err := s.copyInBatches(ctx, c.query, day, c.insert, c.cols); err != nil {
			return false, err
		}
	}

	res, err := s.db.ExecContext(ctx, `UPDATE telemetry_daily_days SET built = 1 WHERE day_ts = ? AND built = 0`, day)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) copyInBatches(ctx context.Context, query string, day int64, insert string, cols int) error {
	rows, err := s.telemetryRead.QueryContext(ctx, query, day)
	if err != nil {
		return err
	}
	defer rows.Close()

	batch := make([][]any, 0, dailyWriteBatchRows)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := s.inWriteTx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, insert)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, vals := range batch {
				if _, err := stmt.ExecContext(ctx, vals...); err != nil {
					return err
				}
			}
			return nil
		})
		batch = batch[:0]
		return err
	}
	for rows.Next() {
		vals := make([]any, cols)
		ptrs := make([]any, cols)
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		if batch = append(batch, vals); len(batch) == dailyWriteBatchRows {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return errors.Join(rows.Err(), flush())
}

func (s *Store) inWriteTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// invalidateDailyRollups makes queries fall back to hourly rows for every day touched by hours.
func invalidateDailyRollups(ctx context.Context, tx *sql.Tx, days map[int64]struct{}) error {
	for day := range days {
		if _, err := tx.ExecContext(ctx, `DELETE FROM telemetry_daily_days WHERE day_ts = ?`, day); err != nil {
			return fmt.Errorf("invalidate daily rollup %d: %w", day, err)
		}
	}
	return nil
}

func dayStart(ts int64) int64 { return ts - ts%secondsPerDay }

// builtDays lists the built days lying completely inside [fromTS, toTS]; 0 leaves a side open.
func (s *Store) builtDays(ctx context.Context, q queryExecutor, fromTS, toTS int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT day_ts FROM telemetry_daily_days
		 WHERE built = 1 AND (?1 <= 0 OR day_ts >= ?1) AND (?2 <= 0 OR day_ts + 86399 <= ?2) ORDER BY day_ts`,
		fromTS, toTS)
	if err != nil {
		return nil, fmt.Errorf("list built days: %w", err)
	}
	defer rows.Close()
	var days []int64
	for rows.Next() {
		var d int64
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		days = append(days, d)
	}
	return days, rows.Err()
}

// rollupPlan splits an hour range into built days and the hour ranges between them.
type rollupPlan struct {
	days  []int64
	hours [][2]int64 // inclusive; 0 leaves a side open
}

func (s *Store) planRollups(ctx context.Context, q queryExecutor, fromTS, toTS int64) (rollupPlan, error) {
	// Hour buckets start on the hour, so a range starting mid-hour includes that whole hour.
	if fromTS > 0 {
		fromTS -= fromTS % 3600
	}
	fromTS, toTS = max(fromTS, 0), max(toTS, 0)
	days, err := s.builtDays(ctx, q, fromTS, toTS)
	if err != nil {
		return rollupPlan{}, err
	}
	p := rollupPlan{days: days}
	lower := fromTS
	for _, d := range days {
		if d > lower {
			p.hours = append(p.hours, [2]int64{lower, d - 1})
		}
		lower = d + secondsPerDay
	}
	if toTS == 0 || lower <= toTS {
		p.hours = append(p.hours, [2]int64{lower, toTS})
	}
	return p, nil
}

// source returns a subquery yielding cols from the daily table for built days and from the hourly
// table for the rest. filter ("" for none) applies to every part.
func (p rollupPlan) source(cols, daily, dailyKey, hourly, filter string, filterArgs ...any) (string, []any) {
	var parts []string
	var args []any
	add := func(table string, clauses []string, partArgs []any) {
		if filter != "" {
			clauses = append(clauses, filter)
			partArgs = append(partArgs, filterArgs...)
		}
		sel := "SELECT " + cols + " FROM " + table
		if len(clauses) > 0 {
			sel += " WHERE " + strings.Join(clauses, " AND ")
		}
		parts = append(parts, sel)
		args = append(args, partArgs...)
	}
	for start := 0; start < len(p.days); {
		// Adjacent days become one range, which SQLite reads in a single pass.
		end := start
		for end+1 < len(p.days) && p.days[end+1] == p.days[end]+secondsPerDay {
			end++
		}
		clauses, a := buildRangeClauses(dailyKey, p.days[start], p.days[end]+secondsPerDay-1)
		add(daily, clauses, a)
		start = end + 1
	}
	for _, h := range p.hours {
		clauses, a := buildRangeClauses("hour_ts", h[0], h[1])
		add(hourly, clauses, a)
	}
	if len(parts) == 0 {
		add(hourly, []string{"0"}, nil)
	}
	return "(" + strings.Join(parts, " UNION ALL ") + ")", args
}

const domainRollupCols = "domain, total_count, blocked_count, cache_hit_count, error_count, latency_sum_us"

func (p rollupPlan) domains(filter string, filterArgs ...any) (string, []any) {
	return p.source(domainRollupCols, "domain_daily_stats", "day_ts", "domain_hourly_stats", filter, filterArgs...)
}

func (p rollupPlan) clients() (string, []any) {
	return p.source("client_ip, subnet_group, total_count, blocked_count, error_count", "client_daily_stats", "day_ts", "client_hourly_stats", "")
}

func (p rollupPlan) hourlyTotals() (string, []any) {
	return p.source("hour_ts, total_count, blocked_count, cache_hit_count, error_count, latency_sum_us", "telemetry_hourly_totals", "hour_ts", "domain_hourly_stats", "")
}
