package control

import (
	"context"
	"math"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func clampSpeedUint64(v float64) uint64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v >= float64(math.MaxUint64) {
		return math.MaxUint64
	}
	return uint64(v)
}

type eventSub struct {
	id     uint64
	topics map[model.EventType]bool
	ch     chan model.Event
}

// eventBroker provides lightweight non-blocking pub/sub for SSE / Go UI clients.
// Periodic metrics/tunnel sampling runs only while at least one subscriber is active.
type eventBroker struct {
	mu          sync.RWMutex
	closed      bool
	subs        map[uint64]*eventSub
	nextSubID   uint64
	seq         atomic.Uint64
	samplerStop context.CancelFunc
	samplerWg   sync.WaitGroup
}

func newEventBroker() *eventBroker {
	return &eventBroker{
		subs: make(map[uint64]*eventSub),
	}
}

func (b *eventBroker) publish(typ model.EventType, data any) {
	ev := model.Event{
		ID:        b.seq.Add(1),
		Type:      typ,
		Timestamp: time.Now().UTC(),
		Data:      data,
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, sub := range b.subs {
		if len(sub.topics) > 0 && !sub.topics[typ] {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop oldest queued item if slow subscriber falls behind, never block Manager.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
}

func (b *eventBroker) close() {
	b.mu.Lock()
	b.closed = true
	if b.samplerStop != nil {
		b.samplerStop()
		b.samplerStop = nil
	}
	for id, sub := range b.subs {
		close(sub.ch)
		delete(b.subs, id)
	}
	b.mu.Unlock()
	b.samplerWg.Wait()
}

// SubscribeEvents subscribes to real-time manager events filtered by topics.
// If topics is empty, all topics (metrics, instance, tunnel) are delivered.
func (m *Manager) SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error) {
	if m.events == nil {
		return nil, model.ErrManagerClosed
	}
	topicSet := make(map[model.EventType]bool, len(topics))
	if len(topics) == 0 {
		topicSet[model.EventMetrics] = true
		topicSet[model.EventInstance] = true
		topicSet[model.EventTunnel] = true
		topicSet[model.EventGraph] = true
		topicSet[model.EventCluster] = true
	} else {
		for _, t := range topics {
			topicSet[t] = true
		}
	}

	sub := &eventSub{
		topics: topicSet,
		ch:     make(chan model.Event, 64),
	}

	// Pre-populate the initial metrics snapshot into the private buffered channel before
	// registering sub in m.events.subs so broker.close() can never race with this send.
	if topicSet[model.EventMetrics] {
		sub.ch <- model.Event{
			ID:        m.events.seq.Add(1),
			Type:      model.EventMetrics,
			Timestamp: time.Now().UTC(),
			Data:      m.buildMetricsSnapshot(),
		}
	}

	m.events.mu.Lock()
	if m.events.closed {
		m.events.mu.Unlock()
		return nil, model.ErrManagerClosed
	}
	m.events.nextSubID++
	sub.id = m.events.nextSubID
	m.events.subs[sub.id] = sub
	needSampler := m.events.samplerStop == nil && (topicSet[model.EventMetrics] || topicSet[model.EventTunnel] || topicSet[model.EventGraph])
	if needSampler {
		sCtx, sCancel := context.WithCancel(m.ctx)
		m.events.samplerStop = sCancel
		m.events.samplerWg.Add(1)
		go m.runEventSampler(sCtx)
	}
	m.events.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
		case <-m.ctx.Done():
		}
		m.events.mu.Lock()
		if existing, ok := m.events.subs[sub.id]; ok {
			delete(m.events.subs, sub.id)
			close(existing.ch)
		}
		hasPeriodic := false
		for _, s := range m.events.subs {
			if s.topics[model.EventMetrics] || s.topics[model.EventTunnel] || s.topics[model.EventGraph] {
				hasPeriodic = true
				break
			}
		}
		if !hasPeriodic && m.events.samplerStop != nil {
			m.events.samplerStop()
			m.events.samplerStop = nil
		}
		m.events.mu.Unlock()
	}()

	return sub.ch, nil
}

func (m *Manager) runEventSampler(ctx context.Context) {
	defer m.events.samplerWg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := m.buildMetricsSnapshot()
			m.events.publish(model.EventMetrics, snap)
			m.events.publish(model.EventGraph, map[string]any{
				"metrics": snap,
			})
		}
	}
}

func readHeapAllocNoSTW() uint64 {
	samples := [1]metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(samples[:])
	if samples[0].Value.Kind() == metrics.KindUint64 {
		return samples[0].Value.Uint64()
	}
	return 0
}

func (m *Manager) buildMetricsSnapshot() model.MetricsSnapshot {
	uptime := int64(0)
	if m.inMonitor != nil {
		uptime = int64(m.inMonitor.LifeDuration().Seconds())
	}
	return model.MetricsSnapshot{
		Timestamp:  time.Now().UTC(),
		UptimeSec:  uptime,
		Goroutines: runtime.NumGoroutine(),
		MemAlloc:   readHeapAllocNoSTW(),
		Instances:  m.collectInstanceMetricsSamples(),
	}
}

// PublishEvent broadcasts an extension-produced event onto the manager SSE event broker.
func (m *Manager) PublishEvent(ev model.Event) {
	if m == nil || m.events == nil || ev.Type == "" {
		return
	}
	m.events.publish(ev.Type, ev.Data)
}

// CallLinkRestart stops and restarts one managed instance by config path.
func (m *Manager) CallLinkRestart(p string) error {
	_ = m.CallLinkStop(p)
	return m.CallLinkStart(p)
}

func (m *Manager) emitInstanceEvent(id, path, state, event, errMsg string) {
	if m == nil || m.events == nil {
		return
	}
	m.events.publish(model.EventInstance, model.InstanceEventData{
		ID:    id,
		Path:  path,
		State: state,
		Event: event,
		Error: errMsg,
	})
}
