package logger

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRingBufferCapacity is the default number of structured log entries retained in memory.
	DefaultRingBufferCapacity = 1000
	minRingBufferCapacity     = 64
	maxRingBufferCapacity     = 50000
)

// Entry represents one structured log record captured by RingBuffer.
type Entry struct {
	Seq       uint64            `json:"seq"`
	Time      time.Time         `json:"time"`
	Level     string            `json:"level"`
	Component string            `json:"component,omitempty"`
	Message   string            `json:"msg"`
	Attrs     map[string]string `json:"attrs,omitempty"`
}

// Query filters structured log entries stored in or streamed from a RingBuffer.
type Query struct {
	Tail      int
	AfterSeq  uint64
	Level     string
	Component string
	Search    string
	Since     time.Time
}

// Snapshot is a point-in-time structured log query result.
type Snapshot struct {
	Entries       []Entry `json:"entries"`
	TotalBuffered int     `json:"totalBuffered"`
	Capacity      int     `json:"capacity"`
	Dropped       uint64  `json:"dropped"`
	NextSeq       uint64  `json:"nextSeq"`
	Truncated     bool    `json:"truncated,omitempty"`
}

// FormatText formats a structured log entry as a single human-readable key=value line.
func (e Entry) FormatText() string {
	var b strings.Builder
	b.Grow(128)
	b.WriteString("time=")
	b.WriteString(e.Time.Format(time.RFC3339Nano))
	b.WriteString(" level=")
	b.WriteString(e.Level)
	if e.Component != "" {
		b.WriteString(" component=")
		writeLogValue(&b, e.Component)
	}
	b.WriteString(" msg=")
	writeLogValue(&b, e.Message)
	if len(e.Attrs) > 0 {
		keys := make([]string, 0, len(e.Attrs))
		for k := range e.Attrs {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			b.WriteByte(' ')
			b.WriteString(k)
			b.WriteByte('=')
			writeLogValue(&b, e.Attrs[k])
		}
	}
	b.WriteByte('\n')
	return b.String()
}

func writeLogValue(b *strings.Builder, s string) {
	if s == "" || strings.ContainsAny(s, " \t\n\r\"=") {
		b.WriteString(strconv.Quote(s))
		return
	}
	b.WriteString(s)
}

func clampRingCapacity(n int) int {
	if n <= 0 {
		return DefaultRingBufferCapacity
	}
	if n < minRingBufferCapacity {
		return minRingBufferCapacity
	}
	if n > maxRingBufferCapacity {
		return maxRingBufferCapacity
	}
	return n
}

func levelSeverity(lvl string) int {
	switch strings.ToUpper(strings.TrimSpace(lvl)) {
	case LogLevelStrALL:
		return 0
	case LogLevelStrDEBUG:
		return 1
	case LogLevelStrINFO:
		return 2
	case LogLevelStrWARN, "WARNING":
		return 3
	case "LOG":
		return 4
	case LogLevelStrERROR:
		return 5
	case LogLevelStrFATAL:
		return 6
	default:
		return 0
	}
}

func slogLevelName(lvl slog.Level) string {
	switch {
	case lvl >= slogLevelFatal:
		return LogLevelStrFATAL
	case lvl >= slog.LevelError:
		return LogLevelStrERROR
	case lvl == slogLevelLog:
		return "LOG"
	case lvl >= slog.LevelWarn:
		return LogLevelStrWARN
	case lvl >= slog.LevelInfo:
		return LogLevelStrINFO
	default:
		return LogLevelStrDEBUG
	}
}

func normalizeQuery(q Query) (minSev int, compLower, searchLower string, tail int) {
	if strings.TrimSpace(q.Level) != "" {
		minSev = levelSeverity(q.Level)
	}
	compLower = strings.ToLower(strings.TrimSpace(q.Component))
	searchLower = strings.ToLower(strings.TrimSpace(q.Search))
	tail = q.Tail
	if tail <= 0 {
		tail = 200
	}
	if tail > 5000 {
		tail = 5000
	}
	return minSev, compLower, searchLower, tail
}

func entryMatches(e Entry, afterSeq uint64, minSev int, compLower, searchLower string, since time.Time) bool {
	if afterSeq > 0 && e.Seq <= afterSeq {
		return false
	}
	if minSev > 0 && levelSeverity(e.Level) < minSev {
		return false
	}
	if !since.IsZero() && e.Time.Before(since) {
		return false
	}
	if compLower != "" && !strings.Contains(strings.ToLower(e.Component), compLower) {
		return false
	}
	if searchLower != "" {
		if strings.Contains(strings.ToLower(e.Message), searchLower) ||
			strings.Contains(strings.ToLower(e.Component), searchLower) {
			return true
		}
		for k, v := range e.Attrs {
			if strings.Contains(strings.ToLower(k), searchLower) ||
				strings.Contains(strings.ToLower(v), searchLower) {
				return true
			}
		}
		return false
	}
	return true
}

type ringSubscriber struct {
	ch          chan Entry
	minSev      int
	compLower   string
	searchLower string
	since       time.Time
}

// RingBuffer stores bounded structured log entries in memory and fans out live entries
// to non-blocking streaming subscribers without ever stalling the logger hot path.
type RingBuffer struct {
	mu      sync.RWMutex
	entries []Entry
	head    int
	count   int
	nextSeq uint64
	dropped uint64

	nextSubID uint64
	subs      map[uint64]*ringSubscriber
}

// NewRingBuffer creates a bounded in-memory structured log ring buffer.
func NewRingBuffer(capacity int) *RingBuffer {
	capClamped := clampRingCapacity(capacity)
	return &RingBuffer{
		entries: make([]Entry, capClamped),
		subs:    make(map[uint64]*ringSubscriber),
	}
}

// Resize adjusts the buffer capacity while preserving the most recent entries.
func (rb *RingBuffer) Resize(capacity int) {
	if rb == nil {
		return
	}
	newCap := clampRingCapacity(capacity)
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if newCap == len(rb.entries) {
		return
	}
	ordered := rb.orderedLocked()
	if len(ordered) > newCap {
		rb.dropped += uint64(len(ordered) - newCap)
		ordered = ordered[len(ordered)-newCap:]
	}
	next := make([]Entry, newCap)
	copy(next, ordered)
	rb.entries = next
	rb.count = len(ordered)
	rb.head = rb.count % newCap
}

// Append records a structured entry into the ring buffer and notifies live subscribers.
func (rb *RingBuffer) Append(e Entry) {
	if rb == nil {
		return
	}
	rb.mu.Lock()
	rb.nextSeq++
	e.Seq = rb.nextSeq
	if len(rb.entries) > 0 {
		if rb.count == len(rb.entries) {
			rb.dropped++
		} else {
			rb.count++
		}
		rb.entries[rb.head] = e
		rb.head = (rb.head + 1) % len(rb.entries)
	}
	for _, sub := range rb.subs {
		if entryMatches(e, 0, sub.minSev, sub.compLower, sub.searchLower, sub.since) {
			select {
			case sub.ch <- e:
			default:
				// Never block logger writers when a slow stream consumer falls behind.
			}
		}
	}
	rb.mu.Unlock()
}

func (rb *RingBuffer) orderedLocked() []Entry {
	if rb.count == 0 {
		return nil
	}
	out := make([]Entry, rb.count)
	start := (rb.head - rb.count + len(rb.entries)) % len(rb.entries)
	if start+rb.count <= len(rb.entries) {
		copy(out, rb.entries[start:start+rb.count])
	} else {
		first := copy(out, rb.entries[start:])
		copy(out[first:], rb.entries[:rb.count-first])
	}
	return out
}

// Snapshot returns matching entries ordered oldest-to-newest, bounded by q.Tail.
func (rb *RingBuffer) Snapshot(q Query) Snapshot {
	if rb == nil {
		return Snapshot{Entries: []Entry{}}
	}
	minSev, compLower, searchLower, tail := normalizeQuery(q)

	rb.mu.RLock()
	total := rb.count
	capN := len(rb.entries)
	dropped := rb.dropped
	nextSeq := rb.nextSeq
	if total == 0 {
		rb.mu.RUnlock()
		return Snapshot{
			Entries:       []Entry{},
			TotalBuffered: 0,
			Capacity:      capN,
			Dropped:       dropped,
			NextSeq:       nextSeq,
		}
	}
	// Scan backward from newest to oldest so tail queries only copy the last N matching records.
	rev := make([]Entry, 0, min(tail, total))
	truncated := false
	for i := 0; i < total; i++ {
		idx := (rb.head - 1 - i + capN) % capN
		e := rb.entries[idx]
		if q.AfterSeq > 0 && e.Seq <= q.AfterSeq {
			break
		}
		if entryMatches(e, q.AfterSeq, minSev, compLower, searchLower, q.Since) {
			if len(rev) >= tail {
				truncated = true
				break
			}
			rev = append(rev, cloneEntry(e))
		}
	}
	rb.mu.RUnlock()

	slices.Reverse(rev)
	return Snapshot{
		Entries:       rev,
		TotalBuffered: total,
		Capacity:      capN,
		Dropped:       dropped,
		NextSeq:       nextSeq,
		Truncated:     truncated,
	}
}

// Subscribe atomically replays matching buffered history and returns a live channel of
// subsequent matching entries with zero gap and zero duplicates.
func (rb *RingBuffer) Subscribe(ctx context.Context, q Query) ([]Entry, <-chan Entry, func()) {
	if rb == nil {
		ch := make(chan Entry)
		close(ch)
		return nil, ch, func() {}
	}
	minSev, compLower, searchLower, tail := normalizeQuery(q)
	sub := &ringSubscriber{
		ch:          make(chan Entry, 128),
		minSev:      minSev,
		compLower:   compLower,
		searchLower: searchLower,
		since:       q.Since,
	}

	rb.mu.Lock()
	rb.nextSubID++
	subID := rb.nextSubID
	rb.subs[subID] = sub

	total := rb.count
	capN := len(rb.entries)
	rev := make([]Entry, 0, min(tail, total))
	for i := 0; i < total; i++ {
		idx := (rb.head - 1 - i + capN) % capN
		e := rb.entries[idx]
		if q.AfterSeq > 0 && e.Seq <= q.AfterSeq {
			break
		}
		if entryMatches(e, q.AfterSeq, minSev, compLower, searchLower, q.Since) {
			if len(rev) >= tail {
				break
			}
			rev = append(rev, cloneEntry(e))
		}
	}
	rb.mu.Unlock()

	slices.Reverse(rev)

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			rb.mu.Lock()
			delete(rb.subs, subID)
			rb.mu.Unlock()
			close(sub.ch)
		})
	}
	if ctx != nil {
		stop := context.AfterFunc(ctx, unsub)
		origUnsub := unsub
		unsub = func() {
			stop()
			origUnsub()
		}
	}
	return rev, sub.ch, unsub
}

func cloneEntry(e Entry) Entry {
	if len(e.Attrs) == 0 {
		return e
	}
	cp := make(map[string]string, len(e.Attrs))
	for k, v := range e.Attrs {
		cp[k] = v
	}
	e.Attrs = cp
	return e
}

// teeRingHandler mirrors every handled slog.Record directly into an attached RingBuffer
// without reparsing formatted text or allocating when no RingBuffer is attached.
type teeRingHandler struct {
	inner     slog.Handler
	ring      *RingBuffer
	component string
	group     string
	preAttrs  []slog.Attr
}

func (h *teeRingHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	return h.inner.Enabled(ctx, lvl)
}

func (h *teeRingHandler) Handle(ctx context.Context, r slog.Record) error {
	err := h.inner.Handle(ctx, r)
	if h.ring == nil {
		return err
	}
	ts := r.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	comp := h.component
	var attrs map[string]string
	addAttr := func(prefix string, a slog.Attr) {
		a.Value = a.Value.Resolve()
		if a.Equal(slog.Attr{}) {
			return
		}
		k := a.Key
		if prefix != "" {
			k = prefix + "." + k
		}
		if a.Value.Kind() == slog.KindGroup {
			for _, ga := range a.Value.Group() {
				ga.Value = ga.Value.Resolve()
				if ga.Equal(slog.Attr{}) {
					continue
				}
				gk := ga.Key
				if k != "" {
					gk = k + "." + gk
				}
				if attrs == nil {
					attrs = make(map[string]string, 4)
				}
				attrs[gk] = ga.Value.String()
			}
			return
		}
		if k == "component" {
			comp = a.Value.String()
			return
		}
		if attrs == nil {
			attrs = make(map[string]string, 4)
		}
		attrs[k] = a.Value.String()
	}
	for _, a := range h.preAttrs {
		addAttr("", a)
	}
	r.Attrs(func(a slog.Attr) bool {
		addAttr(h.group, a)
		return true
	})
	h.ring.Append(Entry{
		Time:      ts.UTC(),
		Level:     slogLevelName(r.Level),
		Component: comp,
		Message:   r.Message,
		Attrs:     attrs,
	})
	return err
}

func (h *teeRingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := &teeRingHandler{
		inner:     h.inner.WithAttrs(attrs),
		ring:      h.ring,
		component: h.component,
		group:     h.group,
		preAttrs:  make([]slog.Attr, 0, len(h.preAttrs)+len(attrs)),
	}
	next.preAttrs = append(next.preAttrs, h.preAttrs...)
	for _, a := range attrs {
		if h.group != "" && a.Key != "" {
			a.Key = h.group + "." + a.Key
		}
		if a.Key == "component" {
			next.component = a.Value.Resolve().String()
			continue
		}
		next.preAttrs = append(next.preAttrs, a)
	}
	return next
}

func (h *teeRingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	g := name
	if h.group != "" {
		g = h.group + "." + name
	}
	return &teeRingHandler{
		inner:     h.inner.WithGroup(name),
		ring:      h.ring,
		component: h.component,
		group:     g,
		preAttrs:  slices.Clone(h.preAttrs),
	}
}
