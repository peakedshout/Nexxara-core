package model

import (
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sessionRateMinWindow   = time.Second
	sessionRateMinInitSpan = 250 * time.Millisecond
)

var globalLocalSessionSeq atomic.Uint64

func init() {
	// Prefix with a 15-bit PID tag shifted by 32 bits so IDs stay strictly unique across all
	// engines in this process AND across linkMode=1 servant subprocesses while remaining well
	// below JavaScript's Number.MAX_SAFE_INTEGER (2^53 - 1).
	globalLocalSessionSeq.Store(uint64(os.Getpid()&0x7FFF) << 32)
}

// NextLocalSessionID returns a process-wide (and subprocess-safe) unique monotonic session ID
// shared across all data-plane engines (forward, proxy, xray).
func NextLocalSessionID() uint64 {
	return globalLocalSessionSeq.Add(1)
}

// LocalSessionRecord captures one local connection/5-tuple event observed on a node or servant.
// Strictly for local authenticated node inspection (GET /api/v1/sessions) — never telemetered off-node.
type LocalSessionRecord struct {
	ID            uint64    `json:"id"`
	InstanceID    string    `json:"instanceId,omitempty"`
	Network       string    `json:"network,omitempty"`
	SrcAddr       string    `json:"srcAddr,omitempty"`
	DstAddr       string    `json:"dstAddr,omitempty"`
	InboundTag    string    `json:"inboundTag,omitempty"`
	OutboundTag   string    `json:"outboundTag,omitempty"`
	Status        string    `json:"status,omitempty"`
	PeerID        string    `json:"peerId,omitempty"`
	PathType      string    `json:"pathType,omitempty"`
	PathTransport string    `json:"pathTransport,omitempty"`
	PeerAddr      string    `json:"peerAddr,omitempty"`
	RemotePeerID  string    `json:"remotePeerId,omitempty"`
	RelayPeerID   string    `json:"relayPeerId,omitempty"`
	Active        bool      `json:"active"`
	RxBytes       uint64    `json:"rxBytes,omitempty"`
	TxBytes       uint64    `json:"txBytes,omitempty"`
	RxBps         uint64    `json:"rxBps,omitempty"`
	TxBps         uint64    `json:"txBps,omitempty"`
	StartedAt     time.Time `json:"startedAt"`
	EndedAt       time.Time `json:"endedAt,omitempty"`
}

// SessionRateMeter computes jitter-immune per-session transfer rates (bytes/sec) from cumulative
// atomic counters using the server's monotonic clock. It is never touched on data-plane Read/Write
// hot paths (only invoked during /api/v1/sessions snapshots), adding zero hot-path overhead.
type SessionRateMeter struct {
	mu        sync.Mutex
	startedAt time.Time
	prevTime  time.Time
	prevRx    uint64
	prevTx    uint64
	curTime   time.Time
	curRx     uint64
	curTx     uint64
	hasWindow bool
}

// Init seeds the meter with the session start timestamp (preserving monotonic clock reading).
func (m *SessionRateMeter) Init(now time.Time) {
	m.startedAt = now
	m.prevTime = now
	m.curTime = now
}

// Sample updates the 2-checkpoint monotonic sliding window (minimum 1s checkpoint advance) and
// returns smoothed bytes/sec rates immune to HTTP polling jitter, multi-tab refreshes, and
// client/server clock skew.
func (m *SessionRateMeter) Sample(now time.Time, rx, tx uint64) (rxBps, txBps uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.startedAt.IsZero() {
		m.startedAt = now
		m.prevTime = now
		m.curTime = now
	}
	if now.Sub(m.curTime) >= sessionRateMinWindow {
		m.prevTime = m.curTime
		m.prevRx = m.curRx
		m.prevTx = m.curTx
		m.curTime = now
		m.curRx = rx
		m.curTx = tx
		m.hasWindow = true
	}
	if m.hasWindow {
		dt := now.Sub(m.prevTime).Seconds()
		if dt <= 0 {
			return 0, 0
		}
		return calcRateBps(rx, m.prevRx, dt), calcRateBps(tx, m.prevTx, dt)
	}
	dt := now.Sub(m.startedAt)
	if dt < sessionRateMinInitSpan {
		dt = sessionRateMinInitSpan
	}
	sec := dt.Seconds()
	return calcRateBps(rx, 0, sec), calcRateBps(tx, 0, sec)
}

func calcRateBps(cur, prev uint64, sec float64) uint64 {
	if cur <= prev || sec <= 0 {
		return 0
	}
	v := float64(cur-prev) / sec
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return uint64(math.Round(v))
}
