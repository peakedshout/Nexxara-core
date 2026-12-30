package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultRelayPairTTL   = 15 * time.Second
	defaultMaxRelaySess   = 256
	usedSessionRetainTime = 2 * time.Minute
)

var (
	ErrRelayDisabled = errors.New("cluster: relay capability is disabled on this peer")
	ErrRelayBusy     = errors.New("cluster: relay peer at maximum concurrent session capacity")
)

type relayJoinReq struct {
	Ticket string `json:"ticket"`
}

type relayJoinResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type pendingRelayWaiter struct {
	peerID   string
	conn     net.Conn
	pairedCh chan relayPairResult
}

type relayPairResult struct {
	peerConn net.Conn
	err      error
	handled  bool // true when the sender already wrote/closed waiter.conn
}

type activeRelayPair struct {
	sessionID string
	peerA     string
	peerB     string
	connA     net.Conn
	connB     net.Conn
}

// relayBridge manages independent-connection E2EE relay pairing and forwarding.
// It is strictly isolated from the cluster control-plane nxrpc connections and NEVER
// issues redirects to another relay peer.
type relayBridge struct {
	driver         *FederationDriver
	maxSessions    int
	maxBytesPerSec atomic.Int64

	mu           sync.Mutex
	waiting      map[string]*pendingRelayWaiter
	usedSessions map[string]time.Time
	active       map[string]*activeRelayPair
	activeCount  atomic.Int64
	totalPaired  atomic.Uint64
	totalBytes   atomic.Uint64
}

func newRelayBridge(driver *FederationDriver, maxSessions int, maxBytesPerSec int64) *relayBridge {
	if maxSessions <= 0 {
		maxSessions = defaultMaxRelaySess
	}
	rb := &relayBridge{
		driver:       driver,
		maxSessions:  maxSessions,
		waiting:      make(map[string]*pendingRelayWaiter),
		usedSessions: make(map[string]time.Time),
		active:       make(map[string]*activeRelayPair),
	}
	rb.maxBytesPerSec.Store(maxBytesPerSec)
	return rb
}

// UpdateLimits hot-updates relay session and bandwidth limits from runtime config.
func (rb *relayBridge) UpdateLimits(maxSessions int, maxBytesPerSec int64) {
	if rb == nil {
		return
	}
	if maxSessions <= 0 {
		maxSessions = defaultMaxRelaySess
	}
	rb.mu.Lock()
	rb.maxSessions = maxSessions
	rb.mu.Unlock()
	rb.maxBytesPerSec.Store(maxBytesPerSec)
}

func (rb *relayBridge) handleConn(conn net.Conn, callerPeerID, transportProto string) {
	_ = conn.SetDeadline(time.Now().Add(defaultRelayPairTTL))
	var req relayJoinReq
	if err := readFramedJSON(conn, &req); err != nil {
		_ = conn.Close()
		return
	}

	if rb.driver.IsDegraded() {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "CLUSTER_DEGRADED: control anchor lost"})
		closeAfterResponse(conn)
		return
	}

	if transportProto != "" && !ruleAllowsProto(rb.driver.currentRelayTransportPolicy(), transportProto) {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "POLICY_DENIED: relay server forbids " + transportProto})
		closeAfterResponse(conn)
		return
	}

	ticket, err := DecodeSessionTicket(req.Ticket)
	if err != nil {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "TICKET_INVALID: " + err.Error()})
		closeAfterResponse(conn)
		return
	}
	if err := ticket.VerifyForRelay(rb.driver.id.PeerID, callerPeerID, rb.driver.trustedSignalKeys(), rb.driver.adjustedNowForIssuer(ticket.IssuerPeerID, time.Now())); err != nil {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "TICKET_UNAUTHORIZED: " + err.Error()})
		closeAfterResponse(conn)
		return
	}
	if callerPeerID == "" || rb.driver.routes.IsRevoked(callerPeerID) {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "PEER_REVOKED"})
		closeAfterResponse(conn)
		return
	}
	otherPeer := ticket.PeerC
	if callerPeerID == ticket.PeerC {
		otherPeer = ticket.PeerA
	}
	if otherPeer != "" && rb.driver.routes.IsRevoked(otherPeer) {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "PEER_REVOKED"})
		closeAfterResponse(conn)
		return
	}
	issuerIsSeed := rb.driver.isTrustedSeed(ticket.IssuerPeerID)
	if kerr := rb.driver.checkSeedKickAdmission(callerPeerID, ticket.IssuerPeerID, ticket.IssuedAt, issuerIsSeed); kerr != nil {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: kerr.Error()})
		closeAfterResponse(conn)
		return
	}
	if otherPeer != "" && otherPeer != callerPeerID {
		if kerr := rb.driver.checkSeedKickAdmission(otherPeer, ticket.IssuerPeerID, ticket.IssuedAt, issuerIsSeed); kerr != nil {
			_ = writeFramedJSON(conn, &relayJoinResp{Error: kerr.Error()})
			closeAfterResponse(conn)
			return
		}
	}

	rb.mu.Lock()
	now := time.Now()
	for sid, ts := range rb.usedSessions {
		if now.Sub(ts) > usedSessionRetainTime {
			delete(rb.usedSessions, sid)
		}
	}
	if _, consumed := rb.usedSessions[ticket.SessionID]; consumed {
		rb.mu.Unlock()
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "TICKET_REPLAYED"})
		closeAfterResponse(conn)
		return
	}

	if waiter, ok := rb.waiting[ticket.SessionID]; ok {
		if waiter.peerID == callerPeerID && ticket.PeerA != ticket.PeerC {
			rb.mu.Unlock()
			_ = writeFramedJSON(conn, &relayJoinResp{Error: "DUPLICATE_PARTICIPANT"})
			closeAfterResponse(conn)
			return
		}
		delete(rb.waiting, ticket.SessionID)
		rb.usedSessions[ticket.SessionID] = now
		if len(rb.active) >= rb.maxSessions {
			rb.mu.Unlock()
			waiter.pairedCh <- relayPairResult{err: ErrRelayBusy}
			_ = writeFramedJSON(conn, &relayJoinResp{Error: "RELAY_BUSY"})
			closeAfterResponse(conn)
			return
		}
		pair := &activeRelayPair{
			sessionID: ticket.SessionID,
			peerA:     waiter.peerID,
			peerB:     callerPeerID,
			connA:     waiter.conn,
			connB:     conn,
		}
		rb.active[ticket.SessionID] = pair
		rb.mu.Unlock()

		// Signal both independent connections that pairing succeeded BEFORE launching bridgePair
		// so peer traffic can never interleave with Peer A's framed JSON confirmation response.
		_ = waiter.conn.SetDeadline(time.Time{})
		_ = conn.SetDeadline(time.Time{})
		if err := writeFramedJSON(waiter.conn, &relayJoinResp{OK: true}); err != nil {
			rb.removeActive(ticket.SessionID)
			_ = waiter.conn.Close()
			select {
			case waiter.pairedCh <- relayPairResult{err: err, handled: true}:
			default:
			}
			_ = writeFramedJSON(conn, &relayJoinResp{Error: "PEER_PAIR_FAILED"})
			closeAfterResponse(conn)
			return
		}
		if err := writeFramedJSON(conn, &relayJoinResp{OK: true}); err != nil {
			rb.removeActive(ticket.SessionID)
			_ = waiter.conn.Close()
			select {
			case waiter.pairedCh <- relayPairResult{err: err, handled: true}:
			default:
			}
			_ = conn.Close()
			return
		}
		// Wake Peer A's waiter goroutine (confirmation already written above) and drive bridging.
		select {
		case waiter.pairedCh <- relayPairResult{peerConn: conn}:
		default:
		}
		rb.bridgePair(pair)
		return
	}

	if len(rb.active)+len(rb.waiting) >= rb.maxSessions {
		rb.mu.Unlock()
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "RELAY_BUSY"})
		closeAfterResponse(conn)
		return
	}
	waiter := &pendingRelayWaiter{
		peerID:   callerPeerID,
		conn:     conn,
		pairedCh: make(chan relayPairResult, 1),
	}
	rb.waiting[ticket.SessionID] = waiter
	rb.mu.Unlock()

	timer := time.NewTimer(defaultRelayPairTTL)
	defer timer.Stop()
	select {
	case res := <-waiter.pairedCh:
		if res.err != nil {
			if !res.handled {
				_ = writeFramedJSON(conn, &relayJoinResp{Error: res.err.Error()})
				closeAfterResponse(conn)
			}
			return
		}
		// Pairing confirmation was already written by the second arrival goroutine before bridging.
	case <-timer.C:
		rb.mu.Lock()
		removed := false
		if cur, ok := rb.waiting[ticket.SessionID]; ok && cur == waiter {
			delete(rb.waiting, ticket.SessionID)
			removed = true
		}
		rb.mu.Unlock()
		if !removed {
			// Another goroutine already paired or evicted this waiter; do not touch conn.
			return
		}
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "PAIR_TIMEOUT"})
		closeAfterResponse(conn)
	case <-rb.driver.lifecycleCtx().Done():
		rb.mu.Lock()
		removed := false
		if cur, ok := rb.waiting[ticket.SessionID]; ok && cur == waiter {
			delete(rb.waiting, ticket.SessionID)
			removed = true
		}
		rb.mu.Unlock()
		if !removed {
			return
		}
		_ = conn.Close()
	}
}

func (rb *relayBridge) bridgePair(pair *activeRelayPair) {
	rb.activeCount.Add(1)
	rb.totalPaired.Add(1)
	defer func() {
		rb.activeCount.Add(-1)
		rb.removeActive(pair.sessionID)
		_ = pair.connA.Close()
		_ = pair.connB.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		n, err := rb.copyWithLimit(dst, src)
		if n > 0 {
			rb.totalBytes.Add(uint64(n))
		}
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		_ = dst.Close()
	}
	go copyOne(pair.connA, pair.connB)
	go copyOne(pair.connB, pair.connA)
	wg.Wait()
}

var relayCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

func (rb *relayBridge) copyWithLimit(dst, src net.Conn) (int64, error) {
	bufPtr := relayCopyBufPool.Get().(*[]byte)
	defer relayCopyBufPool.Put(bufPtr)
	buf := *bufPtr
	maxBps := rb.maxBytesPerSec.Load()
	if maxBps <= 0 {
		return io.CopyBuffer(dst, src, buf)
	}
	var total int64
	windowStart := time.Now()
	var windowBytes int64
	lCtx := rb.driver.lifecycleCtx()
	var sleepTimer *time.Timer
	defer func() {
		if sleepTimer != nil {
			sleepTimer.Stop()
		}
	}()
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			windowBytes += int64(wn)
			if werr != nil {
				return total, werr
			}
			if cur := rb.maxBytesPerSec.Load(); cur > 0 {
				elapsed := time.Since(windowStart)
				expected := time.Duration(float64(windowBytes) / float64(cur) * float64(time.Second))
				if expected > elapsed {
					wait := expected - elapsed
					if sleepTimer == nil {
						sleepTimer = time.NewTimer(wait)
					} else {
						sleepTimer.Reset(wait)
					}
					select {
					case <-sleepTimer.C:
					case <-lCtx.Done():
						sleepTimer.Stop()
						return total, lCtx.Err()
					}
				}
			}
			if time.Since(windowStart) > time.Second {
				windowStart = time.Now()
				windowBytes = 0
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func (rb *relayBridge) removeActive(sessionID string) {
	rb.mu.Lock()
	delete(rb.active, sessionID)
	rb.mu.Unlock()
}

func (rb *relayBridge) kickPeer(peerID string) bool {
	if rb == nil || peerID == "" {
		return false
	}
	var toClose []net.Conn
	var waiters []*pendingRelayWaiter
	rb.mu.Lock()
	for sid, w := range rb.waiting {
		if w.peerID == peerID {
			delete(rb.waiting, sid)
			waiters = append(waiters, w)
			toClose = append(toClose, w.conn)
		}
	}
	for sid, p := range rb.active {
		if p.peerA == peerID || p.peerB == peerID {
			delete(rb.active, sid)
			toClose = append(toClose, p.connA, p.connB)
		}
	}
	rb.mu.Unlock()
	for _, w := range waiters {
		select {
		case w.pairedCh <- relayPairResult{err: ErrPeerAdmissionDenied, handled: true}:
		default:
		}
	}
	for _, c := range toClose {
		_ = c.Close()
	}
	if len(toClose) > 0 {
		slog.Info("cluster relay sessions closed for peer", "component", "cluster", "peerId", peerID, "conns", len(toClose))
	}
	return len(toClose) > 0
}

func (rb *relayBridge) closeAll() {
	if rb == nil {
		return
	}
	var toClose []net.Conn
	var waiters []*pendingRelayWaiter
	rb.mu.Lock()
	for sid, w := range rb.waiting {
		delete(rb.waiting, sid)
		waiters = append(waiters, w)
		toClose = append(toClose, w.conn)
	}
	for sid, p := range rb.active {
		delete(rb.active, sid)
		toClose = append(toClose, p.connA, p.connB)
	}
	rb.mu.Unlock()
	for _, w := range waiters {
		select {
		case w.pairedCh <- relayPairResult{err: ErrClusterDegraded, handled: true}:
		default:
		}
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}

// DialRelayBridge opens an independent ALPN nexxara-relay/1 connection to relayURL, authenticates
// with ticket, waits for counterpart pairing, and returns the bridged transparent net.Conn.
func (f *FederationDriver) DialRelayBridge(ctx context.Context, relayURL string, ticket *SessionTicket) (net.Conn, error) {
	return f.dialRelayBridgeWithDialTimeout(ctx, 0, relayURL, ticket)
}

// dialRelayBridgeWithDialTimeout bounds only the transport dial phase to dialTimeout (when > 0)
// while keeping the full ctx deadline for counterpart relay pairing so a healthy relay connection
// waiting on a slow peer's P2P fallback is not prematurely aborted.
func (f *FederationDriver) dialRelayBridgeWithDialTimeout(ctx context.Context, dialTimeout time.Duration, relayURL string, ticket *SessionTicket) (net.Conn, error) {
	encoded, err := EncodeSessionTicket(ticket)
	if err != nil {
		return nil, err
	}
	dialCtx := ctx
	var dialCancel context.CancelFunc
	if dialTimeout > 0 {
		dialCtx, dialCancel = context.WithTimeout(ctx, dialTimeout)
	}
	conn, _, err := f.dialEndpointConn(dialCtx, relayURL, alpnRelay, "", false)
	if dialCancel != nil {
		dialCancel()
	}
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultRelayPairTTL + 5*time.Second))
	}
	if err := writeFramedJSON(conn, &relayJoinReq{Ticket: encoded}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var resp relayJoinResp
	if err := readFramedJSON(conn, &resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !resp.OK {
		_ = conn.Close()
		if resp.Error == "RELAY_BUSY" {
			return nil, ErrRelayBusy
		}
		if resp.Error != "" {
			return nil, fmt.Errorf("cluster relay rejected: %s", resp.Error)
		}
		return nil, fmt.Errorf("cluster relay pairing failed")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// dialRelayBridgeURLs iterates candidate Relay URLs with per-attempt bounded transport dial
// timeouts so a blackholed primary relay URL (e.g. tcp://) cannot starve a healthy fallback
// relay URL (e.g. udp://), while preserving full ctx pairing time once connected.
func (f *FederationDriver) dialRelayBridgeURLs(ctx context.Context, urls []string, ticket *SessionTicket) (net.Conn, string, error) {
	var lastErr error
	for idx, rURL := range urls {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		dialTO := multiAttemptTimeout(ctx, dataOpenTimeout, idx, len(urls), 0)
		rc, err := f.dialRelayBridgeWithDialTimeout(ctx, dialTO, rURL, ticket)
		if err == nil {
			transport := "tcp"
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rURL)), "udp://") {
				transport = "quic"
			}
			return rc, transport, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrRelayUnavailable
	}
	return nil, "", lastErr
}
