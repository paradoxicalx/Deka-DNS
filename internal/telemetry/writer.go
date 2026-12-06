package telemetry

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	defaultWriterBatchSize       = 500
	defaultWriterFlushInterval   = time.Second
	defaultWriterGuardInterval   = 5 * time.Minute
	minWriterQueueCap            = 4096
	defaultWriterShutdownTimeout = 2 * time.Second

	secondsPerDay          int64 = 86400
	metrics5mRetentionDays int64 = 90

	guardPruneBatch    = 250
	guardMaxIterations = 2048
	guardMaxCompacts   = 4
)

// QueryWriter asynchronously samples, batches, and persists raw query_events to SQLite
// and enforces time-based retention plus the maximum database size guard.
type QueryWriter struct {
	store         *store.Store
	sampler       *Sampler
	batchSize     int
	flushInterval time.Duration
	guardInterval time.Duration

	queue       chan store.QueryEventRow
	batchNotify chan struct{}
	dropped     atomic.Uint64
	flushMu     sync.Mutex
}

// NewQueryWriter constructs a non-blocking batched writer for sampled query_events.
func NewQueryWriter(
	st *store.Store,
	sampler *Sampler,
	batchSize int,
	flushInterval time.Duration,
	guardInterval time.Duration,
) *QueryWriter {
	if sampler == nil {
		sampler = NewSampler(DefaultConfig())
	}
	if batchSize <= 0 {
		batchSize = defaultWriterBatchSize
	}
	if flushInterval <= 0 {
		flushInterval = defaultWriterFlushInterval
	}
	if guardInterval <= 0 {
		guardInterval = defaultWriterGuardInterval
	}

	queueCap := batchSize * 8
	if queueCap < minWriterQueueCap {
		queueCap = minWriterQueueCap
	}

	return &QueryWriter{
		store:         st,
		sampler:       sampler,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		guardInterval: guardInterval,
		queue:         make(chan store.QueryEventRow, queueCap),
		batchNotify:   make(chan struct{}, 1),
	}
}

// Dropped returns the cumulative count of sampled raw events dropped because the write queue was full.
func (w *QueryWriter) Dropped() uint64 {
	return w.dropped.Load()
}

// Enqueue filters events through the sampler and pushes accepted rows into the bounded queue
// without blocking DNS telemetry ingestion.
func (w *QueryWriter) Enqueue(events []edge.QueryEvent) {
	if len(events) == 0 {
		return
	}

	now := time.Now()
	nowUnix := now.Unix()

	for _, ev := range events {
		if !w.sampler.ShouldStoreRaw(ev, now) {
			continue
		}
		row := toQueryEventRow(ev, nowUnix)
		select {
		case w.queue <- row:
		default:
			w.dropped.Add(1)
		}
	}

	if len(w.queue) >= w.batchSize {
		select {
		case w.batchNotify <- struct{}{}:
		default:
		}
	}
}

// FlushNow drains queued query_events in batchSize transactions into SQLite.
func (w *QueryWriter) FlushNow(ctx context.Context) error {
	if w.store == nil {
		return errors.New("telemetry writer: store is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	w.flushMu.Lock()
	defer w.flushMu.Unlock()

	remaining := cap(w.queue)
	batch := make([]store.QueryEventRow, 0, w.batchSize)

	for remaining > 0 {
		batch = batch[:0]
		for len(batch) < w.batchSize && remaining > 0 {
			select {
			case row := <-w.queue:
				batch = append(batch, row)
				remaining--
			default:
				remaining = 0
			}
		}
		if len(batch) == 0 {
			break
		}
		if err := w.store.InsertQueryEventsBatch(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

// RunRetention deletes raw events, node metrics, and hourly rollups older than the configured retention windows.
func (w *QueryWriter) RunRetention(ctx context.Context) error {
	if w.store == nil {
		return errors.New("telemetry writer: store is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := w.sampler.Config()
	now := time.Now().Unix()

	rawBeforeTS := now - int64(cfg.RawRetentionHours)*secondsPerHour
	metricsRawBeforeTS := now - int64(cfg.MetricsRawHours)*secondsPerHour
	metrics5mBeforeTS := now - metrics5mRetentionDays*secondsPerDay
	rollupsBeforeTS := now - int64(cfg.RollupRetentionDays)*secondsPerDay

	return w.store.PruneTelemetryBefore(ctx, rawBeforeTS, metricsRawBeforeTS, metrics5mBeforeTS, rollupsBeforeTS)
}

// EnforceDBSizeGuard prunes oldest query_events batches and compacts SQLite when on-disk size exceeds MaxDBBytes.
func (w *QueryWriter) EnforceDBSizeGuard(ctx context.Context) (int64, error) {
	if w.store == nil {
		return 0, errors.New("telemetry writer: store is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	maxBytes := w.sampler.Config().MaxDBBytes
	if maxBytes <= 0 {
		return 0, nil
	}

	size, err := w.store.DatabaseSizeBytes(ctx)
	if err != nil {
		return 0, err
	}
	if size <= maxBytes {
		return 0, nil
	}

	used, err := w.store.LogicalUsedBytes(ctx)
	if err != nil {
		return 0, err
	}
	if used <= maxBytes {
		if err := w.store.Compact(ctx); err != nil {
			return 0, err
		}
		size, err = w.store.DatabaseSizeBytes(ctx)
		if err != nil || size <= maxBytes {
			return 0, err
		}
	}

	var prunedRows int64
	iterations := 0

	for round := 0; round < guardMaxCompacts && iterations < guardMaxIterations; round++ {
		targetLogical := maxBytes
		if round > 0 && size > maxBytes {
			overhead := size - used
			if overhead < 0 {
				overhead = 0
			}
			if maxBytes > overhead {
				targetLogical = maxBytes - overhead
			} else {
				targetLogical = 0
			}
		}

		var roundPruned int64
		exhausted := false
		for iterations < guardMaxIterations && (used > targetLogical || (round > 0 && roundPruned == 0)) {
			iterations++
			deleted, err := w.store.PruneOldestQueryEvents(ctx, guardPruneBatch)
			if err != nil {
				return prunedRows, err
			}
			if deleted == 0 {
				exhausted = true
				break
			}
			prunedRows += deleted
			roundPruned += deleted

			used, err = w.store.LogicalUsedBytes(ctx)
			if err != nil {
				return prunedRows, err
			}
		}

		if prunedRows > 0 {
			size, err = w.store.DatabaseSizeBytes(ctx)
			if err != nil {
				return prunedRows, err
			}
			if size > maxBytes {
				if err := w.store.Compact(ctx); err != nil {
					return prunedRows, err
				}
				size, err = w.store.DatabaseSizeBytes(ctx)
				if err != nil {
					return prunedRows, err
				}
			}
			if size <= maxBytes {
				return prunedRows, nil
			}
			used, err = w.store.LogicalUsedBytes(ctx)
			if err != nil {
				return prunedRows, err
			}
		}

		if exhausted {
			break
		}
	}

	return prunedRows, nil
}

// Start runs the periodic flush, batch-threshold flush, retention, and DB size guard loop until ctx is cancelled,
// draining and flushing remaining queued events before returning.
func (w *QueryWriter) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	flushTicker := time.NewTicker(w.flushInterval)
	defer flushTicker.Stop()

	guardTicker := time.NewTicker(w.guardInterval)
	defer guardTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultWriterShutdownTimeout)
			_ = w.FlushNow(shutdownCtx)
			cancel()
			return
		case <-w.batchNotify:
			if len(w.queue) >= w.batchSize {
				_ = w.FlushNow(ctx)
			}
		case <-flushTicker.C:
			_ = w.FlushNow(ctx)
		case <-guardTicker.C:
			_ = w.RunRetention(ctx)
			_, _ = w.EnforceDBSizeGuard(ctx)
		}
	}
}

func toQueryEventRow(ev edge.QueryEvent, fallbackTS int64) store.QueryEventRow {
	ts := ev.Ts
	if ts <= 0 {
		ts = fallbackTS
	}
	return store.QueryEventRow{
		TS:          ts,
		ClientIP:    strings.TrimSpace(ev.ClientIP),
		SubnetGroup: strings.TrimSpace(ev.SubnetGroup),
		Domain:      normalizeDomain(ev.Domain),
		QType:       normalizeToken(ev.QType),
		Rcode:       normalizeToken(ev.Rcode),
		Action:      strings.ToLower(strings.TrimSpace(ev.Action)),
		RuleSource:  strings.ToLower(strings.TrimSpace(ev.RuleSource)),
		LatencyUs:   clampInt64(ev.LatencyUs),
		CacheHit:    ev.CacheHit,
	}
}
