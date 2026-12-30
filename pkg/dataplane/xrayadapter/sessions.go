package xrayadapter

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// LocalSessionRecord aliases model.LocalSessionRecord so Layer 2 control plane can aggregate
// linkMode=1 subprocess servant sessions without importing pkg/dataplane/xrayadapter.
type LocalSessionRecord = model.LocalSessionRecord

const maxRecentSessions = 256

type dispatchedSessionCtxKey struct{}

func contextWithDispatchedSession(ctx context.Context, entry *trackedActiveSession) context.Context {
	if entry == nil {
		return ctx
	}
	return context.WithValue(ctx, dispatchedSessionCtxKey{}, entry)
}

func dispatchedSessionFromContext(ctx context.Context) *trackedActiveSession {
	if ctx == nil {
		return nil
	}
	entry, _ := ctx.Value(dispatchedSessionCtxKey{}).(*trackedActiveSession)
	return entry
}

// SessionTracker maintains bounded active + recent local session/5-tuple records
// using an O(1) circular ring buffer for recent history.
type SessionTracker struct {
	mu          sync.RWMutex
	active      map[uint64]*trackedActiveSession
	recent      [maxRecentSessions]LocalSessionRecord
	recentHead  int // next write slot
	recentCount int
}

type trackedActiveSession struct {
	// Separate rx/tx hot counters onto distinct 64-byte cache lines to avoid false sharing
	// between concurrent bidirectional Read/Write goroutines.
	rxBytes atomic.Uint64
	_       [56]byte
	txBytes atomic.Uint64
	_       [56]byte

	rate           model.SessionRateMeter
	mu             sync.RWMutex // protects mutable fields enriched by bindTransportConn and finished flag
	rec            LocalSessionRecord
	finished       bool
	transportBound atomic.Bool // ensures at most one nexxara dial enriches a dispatched session
	finishOnce     sync.Once
}

var globalSessionTracker = &SessionTracker{
	active: make(map[uint64]*trackedActiveSession),
}

// GlobalSessionTracker returns the process-wide bounded local session tracker.
func GlobalSessionTracker() *SessionTracker {
	return globalSessionTracker
}

func (t *SessionTracker) startDispatchedSession(rec LocalSessionRecord) *trackedActiveSession {
	id := model.NextLocalSessionID()
	now := time.Now()
	rec.ID = id
	if rec.StartedAt.IsZero() {
		rec.StartedAt = now.UTC()
	}
	entry := &trackedActiveSession{rec: rec}
	entry.rate.Init(now)
	t.mu.Lock()
	if len(t.active) < maxRecentSessions {
		t.active[id] = entry
	}
	t.mu.Unlock()
	return entry
}

func (t *SessionTracker) finishDispatchedSession(entry *trackedActiveSession) {
	if entry == nil {
		return
	}
	entry.finishOnce.Do(func() {
		t.mu.Lock()
		delete(t.active, entry.rec.ID)
		entry.mu.Lock()
		entry.finished = true
		entry.transportBound.Store(true)
		rec := entry.rec
		entry.mu.Unlock()
		rec.Active = false
		rec.Status = "closed"
		rec.RxBytes = entry.rxBytes.Load()
		rec.TxBytes = entry.txBytes.Load()
		rec.EndedAt = time.Now().UTC()
		t.recent[t.recentHead] = rec
		t.recentHead = (t.recentHead + 1) % maxRecentSessions
		if t.recentCount < maxRecentSessions {
			t.recentCount++
		}
		t.mu.Unlock()
	})
}

// bindTransportConn correlates an outbound nexxara connection with the active dispatched
// session in ctx so /api/v1/sessions emits one unified record with both L7 routing fields
// and L4 path/byte counters. Returns nil if entry has already finished so the caller can
// fall back to standalone trackConn.
func (t *SessionTracker) bindTransportConn(entry *trackedActiveSession, conn stat.Connection, peerID string, meta nxtransport.StreamPathMeta) stat.Connection {
	effectivePeerID := peerID
	if effectivePeerID == "" {
		effectivePeerID = meta.RemotePeerID
	}
	entry.mu.Lock()
	if entry.finished {
		entry.mu.Unlock()
		return nil
	}
	if effectivePeerID != "" {
		entry.rec.PeerID = effectivePeerID
	}
	if meta.PathType != "" {
		entry.rec.PathType = meta.PathType
	}
	if meta.PathTransport != "" {
		entry.rec.PathTransport = meta.PathTransport
	}
	if meta.PeerAddr != "" {
		entry.rec.PeerAddr = meta.PeerAddr
	}
	if meta.RemotePeerID != "" {
		entry.rec.RemotePeerID = meta.RemotePeerID
	}
	if meta.RelayPeerID != "" {
		entry.rec.RelayPeerID = meta.RelayPeerID
	}
	entry.mu.Unlock()

	return wrapCountedStatConn(conn, t, entry, false)
}

func (t *SessionTracker) trackConn(conn stat.Connection, instanceID, peerID, dstAddr string, meta nxtransport.StreamPathMeta) stat.Connection {
	effectivePeerID := peerID
	if effectivePeerID == "" {
		effectivePeerID = meta.RemotePeerID
	}
	entry := t.startDispatchedSession(LocalSessionRecord{
		InstanceID:    instanceID,
		Network:       "nexxara",
		SrcAddr:       conn.LocalAddr().String(),
		DstAddr:       dstAddr,
		PeerID:        effectivePeerID,
		PathType:      meta.PathType,
		PathTransport: meta.PathTransport,
		PeerAddr:      meta.PeerAddr,
		RemotePeerID:  meta.RemotePeerID,
		RelayPeerID:   meta.RelayPeerID,
		Status:        "active",
		Active:        true,
		StartedAt:     time.Now().UTC(),
	})
	return wrapCountedStatConn(conn, t, entry, true)
}

func wrapCountedStatConn(conn stat.Connection, tracker *SessionTracker, entry *trackedActiveSession, ownsLifecycle bool) stat.Connection {
	base := &countedStatConn{
		Connection:    conn,
		tracker:       tracker,
		entry:         entry,
		ownsLifecycle: ownsLifecycle,
	}
	if cw, ok := conn.(nxtransport.CloseWriter); ok {
		return &countedHalfCloseStatConn{countedStatConn: base, cw: cw}
	}
	return base
}

// Snapshot returns active and recent local session records (optionally filtered by instanceID).
func (t *SessionTracker) Snapshot(instanceID string) []LocalSessionRecord {
	now := time.Now()
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]LocalSessionRecord, 0, len(t.active)+t.recentCount)
	for _, a := range t.active {
		a.mu.RLock()
		rec := a.rec
		a.mu.RUnlock()
		if instanceID != "" && rec.InstanceID != instanceID {
			continue
		}
		rec.RxBytes = a.rxBytes.Load()
		rec.TxBytes = a.txBytes.Load()
		rec.RxBps, rec.TxBps = a.rate.Sample(now, rec.RxBytes, rec.TxBytes)
		out = append(out, rec)
	}
	for i := 0; i < t.recentCount; i++ {
		idx := (t.recentHead - 1 - i + maxRecentSessions) % maxRecentSessions
		r := t.recent[idx]
		if instanceID != "" && r.InstanceID != instanceID {
			continue
		}
		out = append(out, r)
	}
	return out
}

type countedStatConn struct {
	stat.Connection
	tracker       *SessionTracker
	entry         *trackedActiveSession
	ownsLifecycle bool
	closeOnce     sync.Once
}

func (c *countedStatConn) Read(p []byte) (int, error) {
	n, err := c.Connection.Read(p)
	if n > 0 {
		c.entry.rxBytes.Add(uint64(n))
	}
	return n, err
}

func (c *countedStatConn) Write(p []byte) (int, error) {
	n, err := c.Connection.Write(p)
	if n > 0 {
		c.entry.txBytes.Add(uint64(n))
	}
	return n, err
}

func (c *countedStatConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.ownsLifecycle {
			c.tracker.finishDispatchedSession(c.entry)
		}
		err = c.Connection.Close()
	})
	return err
}

type countedHalfCloseStatConn struct {
	*countedStatConn
	cw nxtransport.CloseWriter
}

func (c *countedHalfCloseStatConn) CloseWrite() error {
	return c.cw.CloseWrite()
}

var _ net.Conn = (*countedStatConn)(nil)
