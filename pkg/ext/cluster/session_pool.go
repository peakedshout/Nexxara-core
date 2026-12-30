package cluster

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

const (
	rpcPing = "cluster.ping"

	defaultControlDialTimeout  = 15 * time.Second
	defaultControlKeepLive     = 15 * time.Second
	defaultControlRPCTimeout   = 10 * time.Second
	maxPooledPeerSessions      = 64
	pooledSessionIdleTTL       = 3 * time.Minute
	seedAbsentFailureThreshold = 3
	maxSyncConcurrency         = 4
	minDialBackoff             = 1 * time.Second
	maxDialBackoff             = 15 * time.Second
)

var errPeerDialBackoff = errors.New("cluster: peer dial in exponential backoff")

type pingReq struct {
	FromPeerID string `json:"fromPeerId"`
}

type pingResp struct {
	PeerID     string    `json:"peerId"`
	ServerTime time.Time `json:"serverTime,omitempty"`
}

type sessionHandle struct {
	cli  *nxrpc.Client
	sess *nxrpc.ClientSession
}

func closeSessionHandles(handles []sessionHandle) {
	for _, h := range handles {
		if h.sess != nil {
			_ = h.sess.Close()
		}
		if h.cli != nil {
			_ = h.cli.Close()
		}
	}
}

type peerSessionEntry struct {
	addr         string
	peerID       string
	cli          *nxrpc.Client
	sess         *nxrpc.ClientSession
	lastUsed     time.Time
	pinned       int
	consecFails  int
	backoffUntil time.Time
}

type inFlightDial struct {
	done   chan struct{}
	sess   *nxrpc.ClientSession
	peerID string
	err    error
}

// peerSessionPool maintains bounded, long-lived multiplexed mTLS nxrpc ClientSessions keyed by
// peer control address so periodic sync, Ping probes, Query/Proxy RPCs, and ReverseRpc streams
// reuse persistent control connections instead of cold-dialing TLS 1.3 on every sync interval.
type peerSessionPool struct {
	driver *FederationDriver

	mu        sync.Mutex
	closed    bool
	entries   map[string]*peerSessionEntry
	dialing   map[string]*inFlightDial
	dialCount atomic.Uint64
}

func newPeerSessionPool(driver *FederationDriver) *peerSessionPool {
	return &peerSessionPool{
		driver:  driver,
		entries: make(map[string]*peerSessionEntry),
		dialing: make(map[string]*inFlightDial),
	}
}

func (p *peerSessionPool) DialCount() uint64 {
	return p.dialCount.Load()
}

func (p *peerSessionPool) ActiveSessionCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, e := range p.entries {
		if e.sess != nil && e.sess.Context().Err() == nil {
			count++
		}
	}
	return count
}

func (p *peerSessionPool) consecFailures(addr string) int {
	addr = canonicalPeerAddr(addr)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.entries[addr]; ok && e != nil {
		return e.consecFails
	}
	return 0
}

// orderAddrsByHealth stably reorders candidate peer addresses by live session pool health:
//  1. Addresses with an already-established, healthy pooled session (0ms reuse).
//  2. Fresh addresses with zero consecutive failures.
//  3. Degraded addresses with consecutive failures (ascending failure count; active backoff last).
func (p *peerSessionPool) orderAddrsByHealth(addrs []string) []string {
	if p == nil || len(addrs) <= 1 {
		return addrs
	}
	now := time.Now()
	type rankedAddr struct {
		addr      string
		tier      int
		inBackoff int
		fails     int
		origIdx   int
	}
	ranked := make([]rankedAddr, len(addrs))
	p.mu.Lock()
	for i, raw := range addrs {
		ca := canonicalPeerAddr(raw)
		r := rankedAddr{addr: raw, tier: 1, origIdx: i}
		if e := p.entries[ca]; e != nil {
			if e.sess != nil && e.sess.Context().Err() == nil && e.consecFails == 0 {
				r.tier = 0
			} else if e.consecFails > 0 {
				r.tier = 2
				r.fails = e.consecFails
				if !e.backoffUntil.IsZero() && now.Before(e.backoffUntil) {
					r.inBackoff = 1
				}
			}
		}
		ranked[i] = r
	}
	p.mu.Unlock()

	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].tier != ranked[j].tier {
			return ranked[i].tier < ranked[j].tier
		}
		if ranked[i].inBackoff != ranked[j].inBackoff {
			return ranked[i].inBackoff < ranked[j].inBackoff
		}
		if ranked[i].fails != ranked[j].fails {
			return ranked[i].fails < ranked[j].fails
		}
		return ranked[i].origIdx < ranked[j].origIdx
	})
	out := make([]string, len(ranked))
	for i, r := range ranked {
		out[i] = r.addr
	}
	return out
}

// failbackProbeAddrs scans priority-ordered candidate addresses and returns higher-priority
// addresses that do not currently hold an active healthy session (either degraded with expired
// backoff or previously evicted/idle) while a lower-priority fallback currently holds an active
// session, so background failback probing can restore priority order without blocking live calls.
func (p *peerSessionPool) failbackProbeAddrs(priorityAddrs []string) []string {
	if p == nil || len(priorityAddrs) <= 1 {
		return nil
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	var probeDue []string
	hasActiveLowerFallback := false
	for i := len(priorityAddrs) - 1; i >= 0; i-- {
		ca := canonicalPeerAddr(priorityAddrs[i])
		e := p.entries[ca]
		activeHealthy := e != nil && e.sess != nil && e.sess.Context().Err() == nil && e.consecFails == 0
		if activeHealthy {
			hasActiveLowerFallback = true
			continue
		}
		if !hasActiveLowerFallback {
			continue
		}
		if e == nil || e.consecFails == 0 || e.backoffUntil.IsZero() || !now.Before(e.backoffUntil) {
			probeDue = append(probeDue, priorityAddrs[i])
		}
	}
	// Restore original priority order (highest priority first).
	for i, j := 0, len(probeDue)-1; i < j; i, j = i+1, j-1 {
		probeDue[i], probeDue[j] = probeDue[j], probeDue[i]
	}
	return probeDue
}

// evictDisallowedScheme closes and removes pooled control sessions whose URL scheme does not
// match allowedScheme (used when controlLink.transport hot-reloads to tcp_only or udp_only).
func (p *peerSessionPool) evictDisallowedScheme(allowedScheme string) {
	if p == nil || allowedScheme == "" {
		return
	}
	prefix := strings.ToLower(strings.TrimSpace(allowedScheme)) + "://"
	var toClose []sessionHandle
	p.mu.Lock()
	for addr, e := range p.entries {
		if !strings.HasPrefix(strings.ToLower(addr), prefix) {
			delete(p.entries, addr)
			if e != nil && (e.cli != nil || e.sess != nil) {
				toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
			}
		}
	}
	p.mu.Unlock()
	closeSessionHandles(toClose)
}

// multiAttemptTimeout computes a bounded per-attempt timeout when iterating multiple candidate
// addresses so a blackholed primary address cannot consume the caller's entire context deadline
// before healthy fallback addresses (e.g. QUIC/UDP or a secondary Seed/Signal) are tried.
func multiAttemptTimeout(ctx context.Context, baseTimeout time.Duration, idx, total, consecFails int) time.Duration {
	if baseTimeout <= 0 {
		baseTimeout = defaultControlRPCTimeout
	}
	t := baseTimeout
	if idx < total-1 {
		capDur := 3 * time.Second
		if consecFails > 0 {
			capDur = 2 * time.Second
		}
		if t > capDur {
			t = capDur
		}
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 {
				half := rem / 2
				if half < 500*time.Millisecond {
					half = min(rem, 500*time.Millisecond)
				}
				if t > half {
					t = half
				}
			}
		}
	}
	return t
}

func (p *peerSessionPool) backoffDuration(fails int) time.Duration {
	if fails <= 0 {
		return 0
	}
	maxB := maxDialBackoff
	if p.driver != nil && p.driver.currentSyncIntervalSec() <= 1 {
		maxB = time.Second
	}
	shift := fails - 1
	if shift > 4 {
		shift = 4
	}
	d := minDialBackoff << shift
	if d > maxB {
		d = maxB
	}
	return jitterDuration(d)
}

func (p *peerSessionPool) getSession(ctx context.Context, addr string, bypassBackoff bool) (*nxrpc.ClientSession, string, bool, error) {
	addr = canonicalPeerAddr(addr)
	if err := p.driver.checkDialFilter(addr); err != nil {
		p.evictAddr(addr)
		return nil, "", false, err
	}

	var stale []sessionHandle
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, "", false, context.Canceled
	}
	now := time.Now()
	if e := p.entries[addr]; e != nil {
		if e.sess != nil {
			revoked := e.peerID != "" && p.driver.routes.IsRevoked(e.peerID)
			if !revoked && e.sess.Context().Err() == nil {
				e.lastUsed = now
				sess, pid := e.sess, e.peerID
				p.mu.Unlock()
				return sess, pid, true, nil
			}
			stale = append(stale, sessionHandle{cli: e.cli, sess: e.sess})
			e.cli = nil
			e.sess = nil
			e.pinned = 0
		}
		if !bypassBackoff && !e.backoffUntil.IsZero() && now.Before(e.backoffUntil) {
			p.mu.Unlock()
			closeSessionHandles(stale)
			return nil, "", false, errPeerDialBackoff
		}
	}

	if flight, ok := p.dialing[addr]; ok {
		p.mu.Unlock()
		closeSessionHandles(stale)
		select {
		case <-flight.done:
			if flight.err != nil {
				return nil, "", false, flight.err
			}
			if err := p.driver.checkDialFilter(addr); err != nil {
				p.evictAddr(addr)
				return nil, "", false, err
			}
			return flight.sess, flight.peerID, true, nil
		case <-ctx.Done():
			return nil, "", false, ctx.Err()
		}
	}

	flight := &inFlightDial{done: make(chan struct{})}
	p.dialing[addr] = flight
	p.mu.Unlock()
	closeSessionHandles(stale)

	p.dialCount.Add(1)
	cli, sess, peerID, err := p.driver.dialPeerSession(ctx, addr)
	if err == nil {
		if ferr := p.driver.checkDialFilter(addr); ferr != nil {
			closeSessionHandles([]sessionHandle{{cli: cli, sess: sess}})
			cli, sess, err = nil, nil, ferr
		}
	}

	var toClose []sessionHandle
	p.mu.Lock()
	delete(p.dialing, addr)
	if p.closed {
		flight.err = context.Canceled
		close(flight.done)
		p.mu.Unlock()
		if sess != nil || cli != nil {
			closeSessionHandles([]sessionHandle{{cli: cli, sess: sess}})
		}
		return nil, "", false, context.Canceled
	}
	if err != nil {
		e := p.entries[addr]
		if e == nil {
			e = &peerSessionEntry{addr: addr}
			p.entries[addr] = e
		}
		e.consecFails++
		e.lastUsed = time.Now()
		e.backoffUntil = time.Now().Add(p.backoffDuration(e.consecFails))
		if len(p.entries) > maxPooledPeerSessions {
			toClose = append(toClose, p.evictOldestLocked(addr)...)
		}
		flight.err = err
		close(flight.done)
		p.mu.Unlock()
		closeSessionHandles(toClose)
		return nil, "", false, err
	}

	if peerID != "" && p.driver.routes.IsRevoked(peerID) {
		flight.err = ErrNodeRevoked
		close(flight.done)
		p.mu.Unlock()
		closeSessionHandles([]sessionHandle{{cli: cli, sess: sess}})
		return nil, "", false, ErrNodeRevoked
	}

	e := p.entries[addr]
	if e == nil {
		e = &peerSessionEntry{addr: addr}
		p.entries[addr] = e
	}
	if e.sess != nil || e.cli != nil {
		toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
	}
	e.cli = cli
	e.sess = sess
	e.peerID = peerID
	e.lastUsed = time.Now()
	e.pinned = 0
	e.consecFails = 0
	e.backoffUntil = time.Time{}

	if len(p.entries) > maxPooledPeerSessions {
		toClose = append(toClose, p.evictOldestLocked(addr)...)
	}

	flight.sess = sess
	flight.peerID = peerID
	close(flight.done)
	p.mu.Unlock()

	closeSessionHandles(toClose)
	return sess, peerID, false, nil
}

func (p *peerSessionPool) evictOldestLocked(keepAddr string) []sessionHandle {
	var oldestAddr string
	var oldestTime time.Time
	for addr, e := range p.entries {
		if addr == keepAddr || e == nil || e.pinned > 0 {
			continue
		}
		if oldestAddr == "" || e.lastUsed.Before(oldestTime) {
			oldestAddr = addr
			oldestTime = e.lastUsed
		}
	}
	if oldestAddr == "" {
		return nil
	}
	e := p.entries[oldestAddr]
	delete(p.entries, oldestAddr)
	if e != nil && (e.cli != nil || e.sess != nil) {
		return []sessionHandle{{cli: e.cli, sess: e.sess}}
	}
	return nil
}

func (p *peerSessionPool) acquireForReverseRPC(ctx context.Context, addr string, bypassBackoff bool) (*nxrpc.ClientSession, string, func(), error) {
	addr = canonicalPeerAddr(addr)
	sess, peerID, _, err := p.getSession(ctx, addr, bypassBackoff)
	if err != nil {
		return nil, "", nil, err
	}
	p.mu.Lock()
	e := p.entries[addr]
	if p.closed || e == nil || e.sess != sess {
		p.mu.Unlock()
		return nil, "", nil, nxrpc.ErrClientSessionClosed
	}
	e.pinned++
	e.lastUsed = time.Now()
	p.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			p.mu.Lock()
			if cur := p.entries[addr]; cur != nil && cur.sess == sess {
				if cur.pinned > 0 {
					cur.pinned--
				}
				cur.lastUsed = time.Now()
			}
			p.mu.Unlock()
		})
	}
	return sess, peerID, release, nil
}

func (p *peerSessionPool) callRPC(ctx context.Context, addr, header string, req, resp any, bypassBackoff bool) (string, int64, error) {
	addr = canonicalPeerAddr(addr)
	for attempt := 0; attempt < 2; attempt++ {
		sess, pid, reused, err := p.getSession(ctx, addr, bypassBackoff || attempt > 0)
		if err != nil {
			return pid, 0, err
		}

		attemptCtx := ctx
		var attemptCancel context.CancelFunc
		if reused && attempt == 0 && (header == rpcSync || header == rpcPing || header == rpcConnectRequest || header == rpcPunchReady || header == rpcTempExport) {
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem >= 1500*time.Millisecond {
					capDur := min(rem/2, 3*time.Second)
					attemptCtx, attemptCancel = context.WithTimeout(ctx, capDur)
				}
			}
		}
		t0 := time.Now()
		rpcErr := sess.Rpc(attemptCtx, header, req, resp)
		if attemptCancel != nil {
			attemptCancel()
		}
		rttMs := time.Since(t0).Milliseconds()
		if rttMs <= 0 {
			rttMs = 1
		}

		if rpcErr == nil {
			peerID := resolveRPCPeerID(pid, resp)
			p.recordSuccess(addr, peerID)
			if peerID != "" {
				p.driver.routes.RecordRTT(peerID, rttMs)
				p.driver.routes.TouchDirectPulse(peerID, time.Now())
			}
			return peerID, rttMs, nil
		}

		transportBroken := sess.Context().Err() != nil ||
			errors.Is(rpcErr, nxrpc.ErrClientSessionClosed) ||
			errors.Is(rpcErr, context.DeadlineExceeded) ||
			isAuthRevocationErr(rpcErr)

		if transportBroken {
			p.invalidateSession(addr, sess)
			if reused && attempt == 0 && ctx.Err() == nil && !isAuthRevocationErr(rpcErr) && p.driver.checkDialFilter(addr) == nil {
				continue
			}
			p.recordFailure(addr)
			return pid, 0, rpcErr
		}
		return pid, rttMs, rpcErr
	}
	return "", 0, context.DeadlineExceeded
}

func resolveRPCPeerID(fallback string, resp any) string {
	switch v := resp.(type) {
	case *syncResp:
		if v != nil && v.PeerID != "" {
			return v.PeerID
		}
	case *pingResp:
		if v != nil && v.PeerID != "" {
			return v.PeerID
		}
	}
	return fallback
}

func isAuthRevocationErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, ErrNodeRevoked.Error()) ||
		strings.Contains(msg, ErrPeerAdmissionDenied.Error())
}

func (p *peerSessionPool) recordSuccess(addr, peerID string) {
	p.mu.Lock()
	if e := p.entries[addr]; e != nil {
		e.consecFails = 0
		e.backoffUntil = time.Time{}
		e.lastUsed = time.Now()
		if peerID != "" && e.peerID == "" {
			e.peerID = peerID
		}
	}
	p.mu.Unlock()
}

func (p *peerSessionPool) recordFailure(addr string) {
	p.mu.Lock()
	e := p.entries[addr]
	if e == nil {
		e = &peerSessionEntry{addr: addr}
		p.entries[addr] = e
	}
	e.consecFails++
	e.backoffUntil = time.Now().Add(p.backoffDuration(e.consecFails))
	p.mu.Unlock()
}

func (p *peerSessionPool) invalidateSession(addr string, sess *nxrpc.ClientSession) {
	addr = canonicalPeerAddr(addr)
	var toClose []sessionHandle
	p.mu.Lock()
	if e := p.entries[addr]; e != nil && e.sess == sess {
		toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
		e.cli = nil
		e.sess = nil
		e.pinned = 0
	}
	p.mu.Unlock()
	closeSessionHandles(toClose)
}

func (p *peerSessionPool) sweepIdle(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	var toClose []sessionHandle
	p.mu.Lock()
	for addr, e := range p.entries {
		if e == nil {
			delete(p.entries, addr)
			continue
		}
		if e.sess == nil {
			if e.consecFails == 0 || now.Sub(e.backoffUntil) > pooledSessionIdleTTL {
				delete(p.entries, addr)
			}
			continue
		}
		dead := e.sess.Context().Err() != nil
		idle := e.pinned == 0 && now.Sub(e.lastUsed) > pooledSessionIdleTTL
		if dead || idle {
			toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
			e.cli = nil
			e.sess = nil
			e.pinned = 0
			if idle && e.consecFails == 0 {
				delete(p.entries, addr)
			}
		}
	}
	p.mu.Unlock()
	closeSessionHandles(toClose)
}

func (p *peerSessionPool) evictAddr(addr string) {
	addr = canonicalPeerAddr(addr)
	var toClose []sessionHandle
	p.mu.Lock()
	if e, ok := p.entries[addr]; ok {
		delete(p.entries, addr)
		if e != nil && (e.cli != nil || e.sess != nil) {
			toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
		}
	}
	p.mu.Unlock()
	closeSessionHandles(toClose)
}

func (p *peerSessionPool) evictPeer(peerID string) bool {
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return false
	}
	var toClose []sessionHandle
	p.mu.Lock()
	for addr, e := range p.entries {
		if e != nil && e.peerID == peerID {
			delete(p.entries, addr)
			if e.cli != nil || e.sess != nil {
				toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
			}
		}
	}
	p.mu.Unlock()
	closeSessionHandles(toClose)
	return len(toClose) > 0
}

func (p *peerSessionPool) evictFiltered() {
	p.mu.Lock()
	addrs := make([]string, 0, len(p.entries))
	for addr := range p.entries {
		addrs = append(addrs, addr)
	}
	p.mu.Unlock()

	for _, addr := range addrs {
		if err := p.driver.checkDialFilter(addr); err != nil {
			p.evictAddr(addr)
		}
	}
}

func (p *peerSessionPool) closeAll() {
	var toClose []sessionHandle
	p.mu.Lock()
	p.closed = true
	for addr, e := range p.entries {
		delete(p.entries, addr)
		if e != nil && (e.cli != nil || e.sess != nil) {
			toClose = append(toClose, sessionHandle{cli: e.cli, sess: e.sess})
		}
	}
	p.mu.Unlock()
	closeSessionHandles(toClose)
}
