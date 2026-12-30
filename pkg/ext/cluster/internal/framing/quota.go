package framing

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const rateLimitBurstWindow = 100 * time.Millisecond

// ParseQuotaBytesPerSec parses human-readable quota strings ("10Mbps", "5MB/s", "512kbps",
// "100KB/s", "1048576") into bytes per second. Non-numeric labels (e.g. "vip") return 0.
func ParseQuotaBytesPerSec(quota string) int64 {
	q := strings.ToLower(strings.TrimSpace(quota))
	if q == "" {
		return 0
	}
	type suffixSpec struct {
		suffix string
		mult   float64
	}
	specs := []suffixSpec{
		{"gbps", 1_000_000_000.0 / 8.0},
		{"mbps", 1_000_000.0 / 8.0},
		{"kbps", 1_000.0 / 8.0},
		{"bps", 1.0 / 8.0},
		{"gb/s", 1_000_000_000.0},
		{"mb/s", 1_000_000.0},
		{"kb/s", 1_000.0},
		{"b/s", 1.0},
	}
	for _, s := range specs {
		if strings.HasSuffix(q, s.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(q, s.suffix))
			val, err := strconv.ParseFloat(numStr, 64)
			if err != nil || val <= 0 {
				return 0
			}
			bps := int64(val * s.mult)
			if bps < 1 {
				bps = 1
			}
			return bps
		}
	}
	if v, err := strconv.ParseInt(q, 10, 64); err == nil && v > 0 {
		return v
	}
	return 0
}

// EffectiveRateLimitBps returns the strictest non-zero byte rate limit between a and b.
func EffectiveRateLimitBps(a, b int64) int64 {
	switch {
	case a > 0 && b > 0:
		if a < b {
			return a
		}
		return b
	case a > 0:
		return a
	case b > 0:
		return b
	default:
		return 0
	}
}

// QuotaLimitedConn enforces bidirectional bytes-per-second pacing on a net.Conn.
type QuotaLimitedConn struct {
	net.Conn
	limitBps  int64
	rMu       sync.Mutex
	wMu       sync.Mutex
	rStart    time.Time
	rBytes    int64
	rTimer    *time.Timer
	wStart    time.Time
	wBytes    int64
	wTimer    *time.Timer
	closeOnce sync.Once
	closedCh  chan struct{}
}

// NewQuotaLimitedConn wraps conn with a per-direction bytes-per-second limiter,
// preserving nxtransport.CloseWriter only when the underlying conn supports it.
func NewQuotaLimitedConn(conn net.Conn, limitBps int64) net.Conn {
	now := time.Now()
	q := &QuotaLimitedConn{
		Conn:     conn,
		limitBps: limitBps,
		rStart:   now,
		wStart:   now,
		closedCh: make(chan struct{}),
	}
	if cw, ok := conn.(nxtransport.CloseWriter); ok {
		return &quotaHalfCloseConn{
			QuotaLimitedConn: q,
			cw:               cw,
		}
	}
	return q
}

func (q *QuotaLimitedConn) Close() error {
	q.closeOnce.Do(func() {
		close(q.closedCh)
	})
	return q.Conn.Close()
}

func (q *QuotaLimitedConn) pace(mu *sync.Mutex, start *time.Time, bytes *int64, timerPtr **time.Timer, n int) {
	if n <= 0 || q.limitBps <= 0 {
		return
	}
	mu.Lock()
	*bytes += int64(n)
	elapsed := time.Since(*start)
	expected := time.Duration(float64(*bytes) / float64(q.limitBps) * float64(time.Second))
	if expected > elapsed+rateLimitBurstWindow {
		sleepDur := expected - elapsed
		// Detach the cached timer under mu so concurrent callers in the same direction
		// can never race on t.Reset / <-t.C while mu is unlocked.
		t := *timerPtr
		*timerPtr = nil
		mu.Unlock()
		if t == nil {
			t = time.NewTimer(sleepDur)
		} else {
			t.Reset(sleepDur)
		}
		select {
		case <-t.C:
			mu.Lock()
			if *timerPtr == nil {
				*timerPtr = t
			}
		case <-q.closedCh:
			t.Stop()
			return
		}
	}
	if time.Since(*start) > time.Second {
		*start = time.Now()
		*bytes = 0
	}
	mu.Unlock()
}

func (q *QuotaLimitedConn) Read(p []byte) (int, error) {
	n, err := q.Conn.Read(p)
	if n > 0 {
		q.pace(&q.rMu, &q.rStart, &q.rBytes, &q.rTimer, n)
	}
	return n, err
}

func (q *QuotaLimitedConn) Write(p []byte) (int, error) {
	n, err := q.Conn.Write(p)
	if n > 0 {
		q.pace(&q.wMu, &q.wStart, &q.wBytes, &q.wTimer, n)
	}
	return n, err
}

type quotaHalfCloseConn struct {
	*QuotaLimitedConn
	cw nxtransport.CloseWriter
}

func (q *quotaHalfCloseConn) CloseWrite() error {
	return q.cw.CloseWrite()
}
