package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

const (
	p2pProbeTimeout            = 3 * time.Second
	p2pRendezvousTimeout       = 6 * time.Second
	p2pPunchWindow             = 5 * time.Second
	p2pPunchSessionTTL         = 25 * time.Second
	p2pSyncLeadDelay           = 40 * time.Millisecond
	p2pUDPPunchInterval        = 60 * time.Millisecond
	p2pAutoHeadStartDelay      = 150 * time.Millisecond
	p2pPreferUDPHeadStartDelay = 1000 * time.Millisecond
	p2pPreferTCPHeadStartDelay = 1500 * time.Millisecond
	p2pRelayFallbackWait       = 8 * time.Second
)

var (
	errPunchSymmetricSkip = errors.New("cluster: p2p skipped due to double-symmetric NAT")
	errPunchNoCandidates  = errors.New("cluster: no usable p2p candidates gathered")
)

// ClusterDataMetricsSnapshot captures point-in-time counters for cluster data-plane paths and P2P punching.
type ClusterDataMetricsSnapshot struct {
	DirectStreams         uint64
	P2PStreams            uint64
	RelayStreams          uint64
	PunchOK               uint64
	PunchTimeout          uint64
	PunchSymmetricSkip    uint64
	PunchOKUDP            uint64
	PunchOKTCP            uint64
	PunchTimeoutUDP       uint64
	PunchTimeoutTCP       uint64
	PunchSymmetricSkipUDP uint64
	PunchSymmetricSkipTCP uint64
}

type clusterDataMetrics struct {
	directStreams         atomic.Uint64
	p2pStreams            atomic.Uint64
	relayStreams          atomic.Uint64
	punchOK               atomic.Uint64
	punchTimeout          atomic.Uint64
	punchSymmetricSkip    atomic.Uint64
	punchOKUDP            atomic.Uint64
	punchOKTCP            atomic.Uint64
	punchTimeoutUDP       atomic.Uint64
	punchTimeoutTCP       atomic.Uint64
	punchSymmetricSkipUDP atomic.Uint64
	punchSymmetricSkipTCP atomic.Uint64
}

func (m *clusterDataMetrics) recordSymmetricSkip(protos []string) {
	m.punchSymmetricSkip.Add(1)
	matched := false
	for _, p := range protos {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "udp":
			m.punchSymmetricSkipUDP.Add(1)
			matched = true
		case "tcp":
			m.punchSymmetricSkipTCP.Add(1)
			matched = true
		}
	}
	if !matched {
		m.punchSymmetricSkipUDP.Add(1)
	}
}

// DataMetricsSnapshot returns current cluster data-plane path and hole-punching counters.
func (f *FederationDriver) DataMetricsSnapshot() ClusterDataMetricsSnapshot {
	if f == nil {
		return ClusterDataMetricsSnapshot{}
	}
	return ClusterDataMetricsSnapshot{
		DirectStreams:         f.dataMetrics.directStreams.Load(),
		P2PStreams:            f.dataMetrics.p2pStreams.Load(),
		RelayStreams:          f.dataMetrics.relayStreams.Load(),
		PunchOK:               f.dataMetrics.punchOK.Load(),
		PunchTimeout:          f.dataMetrics.punchTimeout.Load(),
		PunchSymmetricSkip:    f.dataMetrics.punchSymmetricSkip.Load(),
		PunchOKUDP:            f.dataMetrics.punchOKUDP.Load(),
		PunchOKTCP:            f.dataMetrics.punchOKTCP.Load(),
		PunchTimeoutUDP:       f.dataMetrics.punchTimeoutUDP.Load(),
		PunchTimeoutTCP:       f.dataMetrics.punchTimeoutTCP.Load(),
		PunchSymmetricSkipUDP: f.dataMetrics.punchSymmetricSkipUDP.Load(),
		PunchSymmetricSkipTCP: f.dataMetrics.punchSymmetricSkipTCP.Load(),
	}
}

// RelayStats returns current active relay sessions, total paired sessions, and total relayed bytes.
func (f *FederationDriver) RelayStats() (active int64, totalPaired, totalBytes uint64) {
	if f == nil || f.relay == nil {
		return 0, 0, 0
	}
	return f.relay.activeCount.Load(), f.relay.totalPaired.Load(), f.relay.totalBytes.Load()
}

// LocalNATType returns this node's classified NAT type ("public", "cone", "symmetric", or "unknown").
func (f *FederationDriver) LocalNATType() string {
	if f == nil {
		return "unknown"
	}
	if strings.EqualFold(strings.TrimSpace(f.currentReachability()), "public") {
		return "public"
	}
	f.natHintsMu.RLock()
	nt := f.localNATType
	f.natHintsMu.RUnlock()
	if nt == "" {
		return "unknown"
	}
	return nt
}

func (f *FederationDriver) setLocalNATHints(hints map[string]string) {
	if f == nil || len(hints) == 0 {
		return
	}
	f.natHintsMu.Lock()
	if f.localNATHints == nil {
		f.localNATHints = make(map[string]string)
	}
	for k, v := range hints {
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))
		if k != "" && v != "" {
			f.localNATHints[k] = v
		}
	}
	prev := f.localNATType
	f.localNATType = deriveSummaryNATType(f.currentReachability(), f.localNATHints)
	changed := f.localNATType != prev
	f.natHintsMu.Unlock()

	if changed && f.routes != nil && f.id != nil {
		if rec, err := f.buildSignedSelfRecord(model.ClusterNodeOnline); err == nil {
			_, _ = f.routes.Merge(rec, time.Now())
		}
	}
}

func (f *FederationDriver) getLocalNATHints() map[string]string {
	if f == nil {
		return nil
	}
	f.natHintsMu.RLock()
	defer f.natHintsMu.RUnlock()
	if len(f.localNATHints) == 0 {
		return nil
	}
	cp := make(map[string]string, len(f.localNATHints))
	for k, v := range f.localNATHints {
		cp[k] = v
	}
	return cp
}

func deriveSummaryNATType(reachability string, hints map[string]string) string {
	if strings.EqualFold(strings.TrimSpace(reachability), "public") {
		return "public"
	}
	if hints["udp"] == "cone" || hints["tcp"] == "cone" {
		return "cone"
	}
	if hints["udp"] == "symmetric" || hints["tcp"] == "symmetric" {
		return "symmetric"
	}
	for _, v := range hints {
		switch v {
		case "public", "cone", "symmetric":
			return v
		}
	}
	return "unknown"
}

type punchCandidate struct {
	Proto string `json:"proto"` // "udp" | "tcp"
	Addr  string `json:"addr"`  // host:port
	Kind  string `json:"kind"`  // "srflx" | "host"
}

type punchReadyReq struct {
	PeerID     string            `json:"peerId"`
	Role       string            `json:"role,omitempty"` // "initiator" | "responder" (disambiguates PeerA == PeerC)
	SessionID  string            `json:"sessionId"`
	Ticket     string            `json:"ticket"`
	Candidates []punchCandidate  `json:"candidates"`
	NATHints   map[string]string `json:"natHints,omitempty"`
}

type punchReadyResp struct {
	PeerCandidates []punchCandidate `json:"peerCandidates,omitempty"`
	StartAfterMs   int64            `json:"startAfterMs,omitempty"`
	SkipP2P        bool             `json:"skipP2p,omitempty"`
	Reason         string           `json:"reason,omitempty"`
}

type punchSession struct {
	sessionID          string
	peerA              string
	peerC              string
	protos             []string
	allowRelayFallback bool
	createdAt          time.Time

	candA    []punchCandidate
	candC    []punchCandidate
	arrivedA bool
	arrivedC bool
	readyCh  chan struct{}
	skipP2P  bool
	reason   string
}

type punchBroker struct {
	mu       sync.Mutex
	sessions map[string]*punchSession
}

func newPunchBroker() *punchBroker {
	return &punchBroker{
		sessions: make(map[string]*punchSession),
	}
}

func (pb *punchBroker) registerSession(sessionID, peerA, peerC string, protos []string, allowRelayFallback bool) {
	if pb == nil || sessionID == "" {
		return
	}
	pb.mu.Lock()
	defer pb.mu.Unlock()
	now := time.Now()
	for id, s := range pb.sessions {
		if now.Sub(s.createdAt) > p2pPunchSessionTTL {
			delete(pb.sessions, id)
		}
	}
	pb.sessions[sessionID] = &punchSession{
		sessionID:          sessionID,
		peerA:              peerA,
		peerC:              peerC,
		protos:             append([]string(nil), protos...),
		allowRelayFallback: allowRelayFallback,
		createdAt:          now,
		readyCh:            make(chan struct{}),
	}
}

func (pb *punchBroker) deleteSession(sessionID string) {
	if pb == nil || sessionID == "" {
		return
	}
	pb.mu.Lock()
	delete(pb.sessions, sessionID)
	pb.mu.Unlock()
}

// handleRPCPunchReady coordinates candidate exchange and synchronized hole-punch start between
// Peer A and Peer C on Signal/Seed Peer B.
func (f *FederationDriver) handleRPCPunchReady(ctx nxrpc.Rpc) (any, error) {
	if !f.hasSignalCapability() || f.punchBroker == nil {
		return nil, ErrSignalDisabled
	}
	var req punchReadyReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerPeerID, authErr := f.authenticatedCallerPeerID(ctx.Context(), strings.TrimSpace(req.PeerID))
	if authErr != nil {
		return nil, authErr
	}
	return f.coordinatePunchReady(ctx.Context(), callerPeerID, &req)
}

func (f *FederationDriver) coordinatePunchReady(ctx context.Context, callerPeerID string, req *punchReadyReq) (*punchReadyResp, error) {
	if !f.hasSignalCapability() || f.punchBroker == nil {
		return nil, ErrSignalDisabled
	}
	if f.IsDegraded() {
		return nil, ErrClusterDegraded
	}
	if req == nil || callerPeerID == "" || strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.Ticket) == "" {
		return nil, ErrTicketInvalid
	}
	if f.routes.IsRevoked(callerPeerID) {
		return nil, ErrNodeRevoked
	}
	if err := f.checkPeerAdmission(callerPeerID, "", "", nil); err != nil {
		return nil, err
	}
	ticket, err := DecodeSessionTicket(req.Ticket)
	if err != nil {
		return nil, err
	}
	if err := VerifySessionTicket(ticket, f.trustedSignalKeys(), f.adjustedNowForIssuer(ticket.IssuerPeerID, time.Now())); err != nil {
		return nil, err
	}
	if ticket.SessionID != req.SessionID || (callerPeerID != ticket.PeerA && callerPeerID != ticket.PeerC) {
		return nil, ErrTicketUnauthorized
	}
	otherPeer := ticket.PeerC
	if callerPeerID == ticket.PeerC {
		otherPeer = ticket.PeerA
	}
	if otherPeer != "" && f.routes.IsRevoked(otherPeer) {
		return nil, ErrNodeRevoked
	}
	issuerIsSeed := f.isTrustedSeed(ticket.IssuerPeerID)
	if kerr := f.checkSeedKickAdmission(callerPeerID, ticket.IssuerPeerID, ticket.IssuedAt, issuerIsSeed); kerr != nil {
		return nil, kerr
	}
	if otherPeer != "" && otherPeer != callerPeerID {
		if kerr := f.checkSeedKickAdmission(otherPeer, ticket.IssuerPeerID, ticket.IssuedAt, issuerIsSeed); kerr != nil {
			return nil, kerr
		}
	}

	if len(req.NATHints) > 0 {
		f.recordPeerNATHints(callerPeerID, req.NATHints)
	}

	pb := f.punchBroker
	pb.mu.Lock()
	now := time.Now()
	if len(pb.sessions) > 512 {
		cutoff := now.Add(-2 * p2pRendezvousTimeout)
		for sid, s := range pb.sessions {
			if s.createdAt.Before(cutoff) {
				delete(pb.sessions, sid)
			}
		}
	}
	sess, ok := pb.sessions[req.SessionID]
	if !ok {
		if len(pb.sessions) >= 2048 {
			pb.mu.Unlock()
			return nil, fmt.Errorf("%w: punch broker capacity reached", ErrP2PFailed)
		}
		sess = &punchSession{
			sessionID: req.SessionID,
			peerA:     ticket.PeerA,
			peerC:     ticket.PeerC,
			protos:    append([]string(nil), ticket.Protos...),
			createdAt: now,
			readyCh:   make(chan struct{}),
		}
		pb.sessions[req.SessionID] = sess
	}
	var isA bool
	if sess.peerA == sess.peerC {
		switch strings.ToLower(strings.TrimSpace(req.Role)) {
		case "initiator":
			isA = true
		case "responder":
			isA = false
		default:
			isA = !sess.arrivedA
		}
	} else {
		isA = callerPeerID == sess.peerA
	}
	if isA {
		sess.candA = append([]punchCandidate(nil), req.Candidates...)
		sess.arrivedA = true
	} else {
		sess.candC = append([]punchCandidate(nil), req.Candidates...)
		sess.arrivedC = true
	}
	bothReady := sess.arrivedA && sess.arrivedC
	readyCh := sess.readyCh
	if bothReady {
		hintsA := f.getPeerNATHints(sess.peerA)
		hintsC := f.getPeerNATHints(sess.peerC)
		if allProtosDoubleSymmetric(sess.protos, hintsA, hintsC) {
			sess.skipP2P = true
			sess.reason = "double_symmetric_nat"
			f.dataMetrics.recordSymmetricSkip(sess.protos)
		}
		select {
		case <-readyCh:
		default:
			close(readyCh)
		}
	}
	pb.mu.Unlock()

	if !bothReady {
		timer := time.NewTimer(p2pRendezvousTimeout)
		defer timer.Stop()
		select {
		case <-readyCh:
		case <-ctx.Done():
			pb.deleteSession(req.SessionID)
			return nil, ctx.Err()
		case <-timer.C:
			pb.deleteSession(req.SessionID)
			return nil, fmt.Errorf("%w: timed out waiting for peer punch candidates", ErrP2PFailed)
		}
	}

	pb.mu.Lock()
	resp := &punchReadyResp{
		StartAfterMs: p2pSyncLeadDelay.Milliseconds(),
		SkipP2P:      sess.skipP2P,
		Reason:       sess.reason,
	}
	if !sess.skipP2P {
		if isA {
			resp.PeerCandidates = append([]punchCandidate(nil), sess.candC...)
		} else {
			resp.PeerCandidates = append([]punchCandidate(nil), sess.candA...)
		}
	}
	pb.mu.Unlock()
	return resp, nil
}

func (f *FederationDriver) callPunchReady(ctx context.Context, signalPeerID string, probeURLs []string, req *punchReadyReq) (*punchReadyResp, error) {
	if signalPeerID == f.id.PeerID && f.hasSignalCapability() && f.punchBroker != nil {
		dCtx, cancel := context.WithTimeout(ctx, p2pRendezvousTimeout+2*time.Second)
		defer cancel()
		return f.coordinatePunchReady(dCtx, f.id.PeerID, req)
	}
	addrs := f.pool.orderAddrsByHealth(f.applyControlLinkPolicy(f.signalAddrsForSession(signalPeerID, probeURLs)))
	var lastErr error
	for idx, addr := range addrs {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		attemptTO := multiAttemptTimeout(ctx, p2pRendezvousTimeout+2*time.Second, idx, len(addrs), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		var resp punchReadyResp
		err := f.callPeerRPC(dCtx, addr, rpcPunchReady, req, &resp)
		cancel()
		if err == nil {
			return &resp, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrSignalDisabled
}

func (f *FederationDriver) signalAddrsForSession(signalPeerID string, probeURLs []string) []string {
	seen := f.selfAddrSet()
	var out []string
	add := func(a string) {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	if signalPeerID != "" && f.routes != nil {
		if rec, ok := f.routes.Get(signalPeerID); ok && rec != nil {
			for _, u := range rec.ControlAddrs {
				add(u)
			}
			add(rec.ControlAddr)
		}
	}
	for _, u := range probeURLs {
		add(u)
	}
	for _, a := range f.candidateSignalAddrs() {
		add(a)
	}
	return out
}

func (f *FederationDriver) buildPooledP2PReusePlan(sessionID, fromPeerID, targetPeerID, endpoint, quota string, protos []string) (*ConnectPlan, error) {
	ticket := &SessionTicket{
		SessionID:   sessionID,
		ClusterName: f.cfg.ClusterName,
		PeerA:       fromPeerID,
		PeerC:       targetPeerID,
		Endpoint:    endpoint,
		Quota:       quota,
		Protos:      protos,
		IssuedAt:    time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(defaultTicketTTL),
	}
	if err := SignSessionTicket(f.id, ticket); err != nil {
		return nil, err
	}
	return &ConnectPlan{
		Mode:         "p2p_reuse",
		SessionID:    sessionID,
		TargetPeerID: targetPeerID,
		Endpoint:     endpoint,
		Protos:       protos,
		Ticket:       ticket,
	}, nil
}
