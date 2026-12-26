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

	guardSmallPruneBatch       = 250
	guardLargePruneBatch       = 4096
	guardLargeDBThresholdBytes = int64(1 << 20)
	guardMaxIterations         = 512
	guardMaxCompacts           = 4
	guardHighWaterPct          = 95
	guardLowWaterPct           = 90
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
	guardBusy   atomic.Bool

	flushMu sync.Mutex
	pending []store.QueryEventRow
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

// FlushNow drains pending and queued query_events in batchSize transactions into SQLite.
// If ctx is cancelled or InsertQueryEventsBatch fails, unsaved rows are preserved in FIFO order
// in an internal pending buffer for the next FlushNow call.
func (w *QueryWriter) FlushNow(ctx context.Context) error {
	if w.store == nil {
		return errors.New("telemetry writer: store is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	w.flushMu.Lock()
	defer w.flushMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	remaining := cap(w.queue)
	batch := make([]store.QueryEventRow, 0, w.batchSize)

	for len(w.pending) > 0 || remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}

		batch = batch[:0]
		if len(w.pending) > 0 {
			n := len(w.pending)
			if n > w.batchSize {
				n = w.batchSize
			}
			batch = append(batch, w.pending[:n]...)
			w.pending = w.pending[n:]
			if len(w.pending) == 0 {
				w.pending = nil
			}
		}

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

		if err := ctx.Err(); err != nil {
			w.prependPendingLocked(batch)
			return err
		}
		if err := w.store.InsertQueryEventsBatch(ctx, batch); err != nil {
			w.prependPendingLocked(batch)
			return err
		}
	}
	return nil
}

func (w *QueryWriter) prependPendingLocked(batch []store.QueryEventRow) {
	if len(batch) == 0 {
		return
	}
	restored := make([]store.QueryEventRow, 0, len(batch)+len(w.pending))
	restored = append(restored, batch...)
	restored = append(restored, w.pending...)
	w.pending = restored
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

// EnforceDBSizeGuard keeps the SQLite database within MaxDBBytes. In normal operation it prunes the
// oldest query_events shortly before the cap; SQLite reuses the freed pages, so the file stops growing.
// VACUUM rewrites the whole database and is left for a file that is already over the cap (for example
// after the cap was lowered) and can actually be brought back under it.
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

	used, err := w.store.LogicalUsedBytes(ctx)
	if err != nil {
		return 0, err
	}

	pruneBatch := guardSmallPruneBatch
	if maxBytes > guardLargeDBThresholdBytes {
		pruneBatch = guardLargePruneBatch
	}

	var prunedRows int64
	highWater := maxBytes / 100 * guardHighWaterPct
	if used > highWater {
		for i := 0; i < guardMaxIterations && used > maxBytes/100*guardLowWaterPct; i++ {
			deleted, err := w.store.PruneOldestQueryEvents(ctx, pruneBatch)
			if err != nil {
				return prunedRows, err
			}
			if deleted == 0 {
				break
			}
			prunedRows += deleted
			if used, err = w.store.LogicalUsedBytes(ctx); err != nil {
				return prunedRows, err
			}
		}
	}

	size, err := w.store.DatabaseSizeBytes(ctx)
	if err != nil {
		return prunedRows, err
	}
	if size <= maxBytes {
		return prunedRows, nil
	}
	// The WAL counts towards the size; it may be all that is over the cap.
	if err := w.store.CheckpointWAL(ctx); err != nil {
		return prunedRows, ignoreCheckpointBusy(err)
	}
	if size, err = w.store.DatabaseSizeBytes(ctx); err != nil || size <= maxBytes {
		return prunedRows, err
	}
	if used > highWater {
		// Only rollups and metrics are left (or more raw rows than one tick may prune): a VACUUM now
		// would leave no headroom and run again on almost every tick.
		return prunedRows, nil
	}

	if err := w.store.Compact(ctx); err != nil {
		return prunedRows, ignoreCheckpointBusy(err)
	}
	size, err = w.store.DatabaseSizeBytes(ctx)
	if err != nil || size <= maxBytes {
		return prunedRows, err
	}
	used, err = w.store.LogicalUsedBytes(ctx)
	if err != nil {
		return prunedRows, err
	}
	targetLogical := adjustedLogicalTarget(maxBytes, size, used)

	iterations := 0

	for round := 0; round < guardMaxCompacts && iterations < guardMaxIterations; round++ {
		if round > 0 {
			targetLogical = adjustedLogicalTarget(maxBytes, size, used)
		}

		var roundPruned int64
		exhausted := false
		for iterations < guardMaxIterations && (used > targetLogical || (round > 0 && roundPruned == 0)) {
			iterations++
			deleted, err := w.store.PruneOldestQueryEvents(ctx, pruneBatch)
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

		if roundPruned > 0 {
			size, err = w.store.DatabaseSizeBytes(ctx)
			if err != nil {
				return prunedRows, err
			}
			if size > maxBytes {
				if err := w.store.Compact(ctx); err != nil {
					return prunedRows, ignoreCheckpointBusy(err)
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

// ignoreCheckpointBusy ends a guard tick quietly when a reader pins the WAL. The file size then includes
// a WAL that may be as large as the database, so it must not decide how many rows to delete. The next
// tick tries again.
func ignoreCheckpointBusy(err error) error {
	if errors.Is(err, store.ErrCheckpointBusy) {
		return nil
	}
	return err
}

func adjustedLogicalTarget(maxBytes, physicalSize, logicalUsed int64) int64 {
	overhead := physicalSize - logicalUsed
	if overhead < 0 {
		overhead = 0
	}
	if maxBytes > overhead {
		return maxBytes - overhead
	}
	return 0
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

	var wg sync.WaitGroup

	for {
		if ctx.Err() != nil {
			w.shutdownFlush(&wg)
			return
		}
		select {
		case <-ctx.Done():
			w.shutdownFlush(&wg)
			return
		case <-w.batchNotify:
			if ctx.Err() != nil {
				w.shutdownFlush(&wg)
				return
			}
			if len(w.queue) >= w.batchSize {
				_ = w.FlushNow(ctx)
			}
		case <-flushTicker.C:
			if ctx.Err() != nil {
				w.shutdownFlush(&wg)
				return
			}
			_ = w.FlushNow(ctx)
		case <-guardTicker.C:
			if ctx.Err() != nil {
				w.shutdownFlush(&wg)
				return
			}
			if w.guardBusy.CompareAndSwap(false, true) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer w.guardBusy.Store(false)
					_ = w.RunRetention(ctx)
					// One day per tick spreads the backfill after an upgrade over time.
					_, _ = w.store.BuildDailyRollups(ctx, time.Now(), 1)
					_, _ = w.EnforceDBSizeGuard(ctx)
				}()
			}
		}
	}
}

func (w *QueryWriter) shutdownFlush(wg *sync.WaitGroup) {
	wg.Wait()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultWriterShutdownTimeout)
	defer cancel()
	_ = w.FlushNow(shutdownCtx)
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
