package telemetry

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
)

const (
	defaultPipelineMaxBatch        = 2048
	defaultPipelineDrainInterval   = 250 * time.Millisecond
	defaultPipelineShutdownTimeout = 2 * time.Second
	maxTickDrainBatches            = 8
	maxShutdownDrainBatches        = 64
)

// EdgeTelemetryProvider drains batches of query events from deka-edge's ring buffer.
type EdgeTelemetryProvider interface {
	DrainTelemetry(ctx context.Context, max int) (edge.DrainTelemetryResponse, error)
}

// EventPublisher broadcasts drained query events to live subscribers without blocking.
type EventPublisher interface {
	Publish(events []edge.QueryEvent)
}

// Pipeline continuously drains telemetry batches from deka-edge over IPC and fans them out
// non-blockingly to the live stream publisher, hourly aggregator, and sampled raw query writer.
type Pipeline struct {
	edgeClient    EdgeTelemetryProvider
	agg           *Aggregator
	writer        *QueryWriter
	maxBatch      int
	drainInterval time.Duration

	pubMu sync.RWMutex
	pub   EventPublisher

	edgeDropped atomic.Uint64

	errMu        sync.RWMutex
	lastDrainErr string
}

// NewPipeline constructs a DRAIN_TELEMETRY fan-out pipeline.
// maxBatch <= 0 defaults to 2048; drainInterval <= 0 defaults to 250ms.
func NewPipeline(
	edgeClient EdgeTelemetryProvider,
	agg *Aggregator,
	writer *QueryWriter,
	stream EventPublisher,
	maxBatch int,
	drainInterval time.Duration,
) *Pipeline {
	if maxBatch <= 0 {
		maxBatch = defaultPipelineMaxBatch
	}
	if drainInterval <= 0 {
		drainInterval = defaultPipelineDrainInterval
	}
	return &Pipeline{
		edgeClient:    edgeClient,
		agg:           agg,
		writer:        writer,
		pub:           stream,
		maxBatch:      maxBatch,
		drainInterval: drainInterval,
	}
}

// SetPublisher swaps the live EventPublisher atomically.
func (p *Pipeline) SetPublisher(stream EventPublisher) {
	p.pubMu.Lock()
	p.pub = stream
	p.pubMu.Unlock()
}

func (p *Pipeline) publisher() EventPublisher {
	p.pubMu.RLock()
	pub := p.pub
	p.pubMu.RUnlock()
	return pub
}

// EdgeDroppedEvents returns the latest cumulative dropped_events count reported by deka-edge.
func (p *Pipeline) EdgeDroppedEvents() uint64 {
	return p.edgeDropped.Load()
}

// LastDrainError returns the most recent DRAIN_TELEMETRY error, or "" when healthy.
func (p *Pipeline) LastDrainError() string {
	p.errMu.RLock()
	defer p.errMu.RUnlock()
	return p.lastDrainErr
}

func (p *Pipeline) setLastDrainError(msg string) {
	p.errMu.Lock()
	p.lastDrainErr = msg
	p.errMu.Unlock()
}

// DrainOnce executes a single DRAIN_TELEMETRY IPC call and dispatches drained events
// non-blockingly to stream, aggregator, and query writer.
func (p *Pipeline) DrainOnce(ctx context.Context) (int, uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.edgeClient == nil {
		err := errors.New("telemetry pipeline: edge client is nil")
		p.setLastDrainError(err.Error())
		return 0, p.edgeDropped.Load(), err
	}

	resp, err := p.edgeClient.DrainTelemetry(ctx, p.maxBatch)
	if err != nil {
		p.setLastDrainError(err.Error())
		return 0, p.edgeDropped.Load(), err
	}

	p.setLastDrainError("")
	p.edgeDropped.Store(resp.DroppedEvents)

	if len(resp.Events) > 0 {
		if pub := p.publisher(); pub != nil {
			pub.Publish(resp.Events)
		}
		if p.agg != nil {
			p.agg.Ingest(resp.Events)
		}
		if p.writer != nil {
			p.writer.Enqueue(resp.Events)
		}
	}

	return len(resp.Events), resp.DroppedEvents, nil
}

// Start runs the periodic DRAIN_TELEMETRY loop until ctx is cancelled, then performs
// a bounded final drain of any queued deka-edge events before returning.
func (p *Pipeline) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	ticker := time.NewTicker(p.drainInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			p.shutdownDrain()
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				p.shutdownDrain()
				return
			}
			for i := 0; i < maxTickDrainBatches; i++ {
				n, _, err := p.DrainOnce(ctx)
				if err != nil || n < p.maxBatch || ctx.Err() != nil {
					break
				}
			}
		}
	}
}

func (p *Pipeline) shutdownDrain() {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultPipelineShutdownTimeout)
	defer cancel()

	for i := 0; i < maxShutdownDrainBatches; i++ {
		if shutdownCtx.Err() != nil {
			break
		}
		n, _, err := p.DrainOnce(shutdownCtx)
		if err != nil || n == 0 || n < p.maxBatch {
			break
		}
	}
}
