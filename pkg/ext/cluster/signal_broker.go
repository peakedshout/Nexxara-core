package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

const (
	rpcConnectRequest = "cluster.connect_req"
	rpcSessionOffer   = "cluster.session_offer"
	rpcPunchReady     = "cluster.punch_ready"
	rpcUpdateNATHint  = "cluster.nat_hint"

	defaultTicketTTL = 45 * time.Second
)

var (
	ErrSignalDisabled    = errors.New("cluster: signal capability is disabled on this peer")
	ErrDirectUnreachable = errors.New("DIRECT_UNREACHABLE")
	ErrP2PFailed         = errors.New("P2P_FAILED")
	ErrRelayUnavailable  = errors.New("RELAY_UNAVAILABLE")
	ErrHopNotEnabled     = errors.New("HOP_NOT_ENABLED")
)

type probeReq struct {
	Ticket string `json:"ticket,omitempty"`
}

type probeResp struct {
	ObservedAddr string `json:"observedAddr"`
	Proto        string `json:"proto"`
}

// ConnectRequest is sent by Peer A to Signal/Seed Peer B over the authenticated cluster control
// connection when A wants to establish an independent data connection to target (Peer C / export).
type ConnectRequest struct {
	FromPeerID      string                        `json:"fromPeerId"`
	Target          string                        `json:"target"`
	Endpoint        string                        `json:"endpoint,omitempty"`
	Mode            string                        `json:"mode,omitempty"` // auto | hybrid | direct | p2p | p2p_only | relay | relay_only
	ReusePooledP2P  bool                          `json:"reusePooledP2p,omitempty"`
	Protos          []string                      `json:"protos,omitempty"`
	NATHints        map[string]string             `json:"natHints,omitempty"`
	ExcludeRelays   []string                      `json:"excludeRelays,omitempty"`
	Mux             *model.ClusterMuxLimits       `json:"mux,omitempty"`
	TransportPolicy *model.ClusterTransportPolicy `json:"transportPolicy,omitempty"`
}

// ConnectPlan is returned by Peer B to Peer A over the cluster control connection.
type ConnectPlan struct {
	Mode               string         `json:"mode"` // "direct" | "p2p" | "relay"
	AllowRelayFallback bool           `json:"allowRelayFallback,omitempty"`
	RelayDeniedReason  string         `json:"relayDeniedReason,omitempty"`
	NATReason          string         `json:"natReason,omitempty"`
	SessionID          string         `json:"sessionId"`
	TargetPeerID       string         `json:"targetPeerId"`
	Endpoint           string         `json:"endpoint,omitempty"`
	Protos             []string       `json:"protos"`
	PreferredProto     string         `json:"preferredProto,omitempty"`
	TargetURLs         []string       `json:"targetUrls,omitempty"`
	ProbeURLs          []string       `json:"probeUrls,omitempty"`
	AuxProbeURLs       []string       `json:"auxProbeUrls,omitempty"`
	RelayPeerID        string         `json:"relayPeerId,omitempty"`
	RelayURLs          []string       `json:"relayUrls,omitempty"`
	Ticket             *SessionTicket `json:"ticket"`
}

// SessionIncoming is pushed by Peer B to Peer C over C's existing control/ReverseRpc connection
// when Peer A requests a P2P or Relay session to C.
type SessionIncoming struct {
	Mode               string         `json:"mode"` // "p2p" | "relay"
	AllowRelayFallback bool           `json:"allowRelayFallback,omitempty"`
	SessionID          string         `json:"sessionId"`
	PeerA              string         `json:"peerA"`
	Endpoint           string         `json:"endpoint,omitempty"`
	Protos             []string       `json:"protos"`
	ProbeURLs          []string       `json:"probeUrls,omitempty"`
	AuxProbeURLs       []string       `json:"auxProbeUrls,omitempty"`
	RelayPeerID        string         `json:"relayPeerId,omitempty"`
	RelayURLs          []string       `json:"relayUrls,omitempty"`
	Ticket             *SessionTicket `json:"ticket"`
}

type natHintUpdateReq struct {
	PeerID   string            `json:"peerId"`
	NATHints map[string]string `json:"natHints"`
}

// IncomingSessionHandler is notified on Peer C when a Signal/Seed node dispatches an authorized
// incoming P2P or Relay session offer over the control plane.
type IncomingSessionHandler func(offer *SessionIncoming)

func (f *FederationDriver) hasSignalCapability() bool {
	if f.cfg == nil || f.cfg.Tier == model.ClusterTierLeaf {
		return false
	}
	return f.cfg.Capabilities != nil && f.cfg.Capabilities.Signal != nil && f.cfg.Capabilities.Signal.Enable
}

func (f *FederationDriver) hasRelayCapability() bool {
	if f.cfg == nil || f.cfg.Tier == model.ClusterTierLeaf {
		return false
	}
	return f.cfg.Capabilities != nil && f.cfg.Capabilities.Relay != nil && f.cfg.Capabilities.Relay.Enable
}

func (f *FederationDriver) trustedSignalKeys() map[string]ed25519.PublicKey {
	keys := f.routes.SignalPublicKeys()
	for pid, pub := range f.trustedSeedKeys() {
		if _, exists := keys[pid]; !exists {
			keys[pid] = pub
		}
	}
	if f.hasSignalCapability() && f.id != nil && len(f.id.PublicKey) == ed25519.PublicKeySize {
		keys[f.id.PeerID] = append(ed25519.PublicKey(nil), f.id.PublicKey...)
	}
	return keys
}

// SetIncomingSessionHandler registers a handler invoked on Peer C when Peer B pushes a
// SessionIncoming offer over the control plane.
func (f *FederationDriver) SetIncomingSessionHandler(fn IncomingSessionHandler) {
	f.sessionHandlerMu.Lock()
	f.incomingSessionHandler = fn
	f.sessionHandlerMu.Unlock()
}

// SetDataConnHandler registers a handler for incoming independent ALPN nexxara-data/1 connections.
func (f *FederationDriver) SetDataConnHandler(fn DataConnHandler) {
	f.dataHandlerMu.Lock()
	f.dataConnHandler = fn
	f.dataHandlerMu.Unlock()
}

func (f *FederationDriver) handleRelayConn(conn net.Conn, callerPeerID, transportProto string) {
	if f.relay == nil || !f.hasRelayCapability() {
		_ = writeFramedJSON(conn, &relayJoinResp{Error: "RELAY_DISABLED"})
		_ = conn.Close()
		return
	}
	f.relay.handleConn(conn, callerPeerID, transportProto)
}

func (f *FederationDriver) handleRPCUpdateNATHint(ctx nxrpc.Rpc) (any, error) {
	var req natHintUpdateReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.PeerID)
	if err != nil {
		return nil, err
	}
	req.PeerID = callerID
	if req.PeerID == "" || f.routes.IsRevoked(req.PeerID) {
		return nil, ErrNodeRevoked
	}
	if f.cfg.Tier != model.ClusterTierSeed {
		if kerr := f.checkSeedKickAdmission(req.PeerID, "", time.Time{}, false); kerr != nil {
			return nil, kerr
		}
	}
	if err := f.checkPeerAdmission(req.PeerID, "", "", nil); err != nil {
		return nil, err
	}
	f.recordPeerNATHints(req.PeerID, req.NATHints)
	return map[string]bool{"ok": true}, nil
}

func (f *FederationDriver) recordPeerNATHints(peerID string, hints map[string]string) {
	if peerID == "" || len(hints) == 0 {
		return
	}
	f.natHintsMu.Lock()
	cur := f.peerNATHints[peerID]
	for k, v := range hints {
		ck := strings.ToLower(strings.TrimSpace(k))
		cv := strings.ToLower(strings.TrimSpace(v))
		if ck != "udp" && ck != "tcp" {
			continue
		}
		switch cv {
		case "public", "cone", "symmetric", "unknown":
		default:
			continue
		}
		if cur == nil {
			cur = make(map[string]string, 2)
			f.peerNATHints[peerID] = cur
		}
		cur[ck] = cv
	}
	f.natHintsMu.Unlock()
}

func (f *FederationDriver) getPeerNATHints(peerID string) map[string]string {
	f.natHintsMu.RLock()
	defer f.natHintsMu.RUnlock()
	src := f.peerNATHints[peerID]
	if len(src) == 0 {
		return nil
	}
	cp := make(map[string]string, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

func (f *FederationDriver) handleRPCConnectRequest(ctx nxrpc.Rpc) (any, error) {
	if !f.hasSignalCapability() {
		return nil, ErrSignalDisabled
	}
	var req ConnectRequest
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.FromPeerID)
	if err != nil {
		return nil, err
	}
	return f.processConnectRequest(ctx.Context(), callerID, &req)
}

func (f *FederationDriver) processConnectRequest(ctx context.Context, callerID string, req *ConnectRequest) (*ConnectPlan, error) {
	if !f.hasSignalCapability() {
		return nil, ErrSignalDisabled
	}
	if f.IsDegraded() {
		return nil, ErrClusterDegraded
	}
	if req == nil {
		return nil, fmt.Errorf("cluster: connect request is nil")
	}
	req.FromPeerID = callerID
	if req.FromPeerID == "" || req.Target == "" {
		return nil, fmt.Errorf("cluster: connect request requires fromPeerId and target")
	}
	if f.routes.IsRevoked(req.FromPeerID) {
		return nil, ErrNodeRevoked
	}
	if f.cfg.Tier != model.ClusterTierSeed {
		if kerr := f.checkSeedKickAdmission(req.FromPeerID, "", time.Time{}, false); kerr != nil {
			return nil, kerr
		}
	}
	if err := f.checkPeerAdmission(req.FromPeerID, "", "", nil); err != nil {
		return nil, err
	}
	if len(req.NATHints) > 0 {
		f.recordPeerNATHints(req.FromPeerID, req.NATHints)
	}

	targetRec, resolvedEndpoint, err := f.resolveConnectTarget(req.Target, req.Endpoint)
	if err != nil {
		return nil, err
	}
	if f.routes.IsRevoked(targetRec.PeerID) {
		return nil, ErrNodeRevoked
	}
	if f.cfg.Tier != model.ClusterTierSeed {
		if kerr := f.checkSeedKickAdmission(targetRec.PeerID, "", time.Time{}, false); kerr != nil {
			return nil, kerr
		}
	}
	if err := f.CheckPairwiseDialEndpoint(req.FromPeerID, targetRec.PeerID, resolvedEndpoint); err != nil {
		return nil, err
	}

	if req.TransportPolicy != nil {
		normTP, err := req.TransportPolicy.Normalize()
		if err != nil {
			return nil, fmt.Errorf("cluster: invalid connect request %w", err)
		}
		req.TransportPolicy = normTP
	}

	// Resolve effective data-plane TransportPolicy for caller (A) and receiver (C + matched export).
	polA := model.EffectiveTransportPolicy(f.peerTransportPolicy(req.FromPeerID), req.TransportPolicy)
	polC := effectiveTargetTransportPolicy(targetRec, resolvedEndpoint)

	clusterAddrs := f.ControlAddrs()
	clusterProtos := normalizeSupportedProtocols(clusterAddrs)
	reqProtoFilter := req.Protos
	sigProtos := intersectProtos(clusterProtos, reqProtoFilter)

	quota := f.lookupLeafQuota(req.FromPeerID)
	sessionID := newRandomSessionID()
	reqMode := normalizeDialMode(req.Mode)
	if req.ReusePooledP2P {
		reuseProtos := sigProtos
		if len(reuseProtos) == 0 {
			reuseProtos = clusterProtos
		}
		return f.buildPooledP2PReusePlan(sessionID, req.FromPeerID, targetRec.PeerID, resolvedEndpoint, quota, reuseProtos)
	}

	// Negotiate 2-party Direct/P2P mux limits min(A, C) — Signal B never caps direct/P2P scale.
	muxA := req.Mux
	if muxA == nil {
		muxA = f.peerMuxLimits(req.FromPeerID)
	}
	directMux := model.NegotiateClusterMux(muxA, targetRec.Mux)

	// Stage 1: Direct path evaluation (allowed for auto, direct, and p2p; skipped for explicit relay).
	if reqMode != "relay" && targetRec.Reachability == "public" {
		targetProtos := intersectProtos(normalizeSupportedProtocols(targetRec.ControlAddrs), reqProtoFilter)
		directRes := NegotiateTransportStage(polA.Direct, polC.Direct, targetProtos, defaultDirectProtoOrder)
		if directRes.Allowed {
			directURLs := orderURLsByProtos(targetRec.ControlAddrs, directRes.Protos)
			if len(directURLs) > 0 {
				ticket := &SessionTicket{
					SessionID:   sessionID,
					ClusterName: f.cfg.ClusterName,
					PeerA:       req.FromPeerID,
					PeerC:       targetRec.PeerID,
					Endpoint:    resolvedEndpoint,
					Quota:       quota,
					Protos:      append([]string(nil), directRes.Protos...),
					Mux:         &directMux,
					IssuedAt:    time.Now().UTC(),
					ExpiresAt:   time.Now().UTC().Add(defaultTicketTTL),
				}
				if err := SignSessionTicket(f.id, ticket); err != nil {
					return nil, err
				}
				return &ConnectPlan{
					Mode:           "direct",
					SessionID:      sessionID,
					TargetPeerID:   targetRec.PeerID,
					Endpoint:       resolvedEndpoint,
					Protos:         ticket.Protos,
					PreferredProto: directRes.Preferred,
					TargetURLs:     directURLs,
					Ticket:         ticket,
				}, nil
			}
		} else if reqMode == "direct" {
			if directRes.Reason == "caller_denied" || directRes.Reason == "receiver_denied" || directRes.Reason == "proto_conflict" {
				return nil, fmt.Errorf("%w: direct stage blocked (%s)", ErrPolicyDenied, directRes.Reason)
			}
			return nil, fmt.Errorf("%w: target peer %s has no matching direct protocol (%s)", ErrDirectUnreachable, targetRec.PeerID, directRes.Reason)
		}
	}
	if reqMode == "direct" {
		if polA.Direct == model.TransportRuleDeny {
			return nil, fmt.Errorf("%w: direct stage blocked (caller_denied)", ErrPolicyDenied)
		}
		if polC.Direct == model.TransportRuleDeny {
			return nil, fmt.Errorf("%w: direct stage blocked (receiver_denied)", ErrPolicyDenied)
		}
		return nil, fmt.Errorf("%w: target peer %s is not directly reachable (reachability=%s)", ErrDirectUnreachable, targetRec.PeerID, targetRec.Reachability)
	}

	// Stage 2 & 3: Evaluate P2P and Relay independently so cross-stage policy combinations never interfere.
	dec, derr := f.planNonDirectStages(reqMode, polA, polC, sigProtos, reqProtoFilter, req.ExcludeRelays, req.NATHints, f.getPeerNATHints(targetRec.PeerID))
	if derr != nil {
		return nil, derr
	}
	mode := dec.mode
	allowFallback := dec.allowFallback
	natReason := dec.natReason
	stageProtos := dec.stageProtos
	relayPeerID := dec.relayPeerID
	relayURLsA := dec.relayURLsA
	relayURLsC := dec.relayURLsC

	var probeURLs, auxProbeURLs []string
	if mode == "p2p" {
		probeURLs = orderURLsByProtos(clusterAddrs, stageProtos)
		auxProbeURLs = orderURLsByProtos(f.AuxProbeURLs(), stageProtos)
	}

	// Negotiate 3-party Relay mux limits min(A, Relay, C) when a relay peer is allocated.
	var relayMuxPtr *model.ClusterMuxLimits
	if relayPeerID != "" {
		rm := model.NegotiateClusterMux(muxA, f.peerRelayMuxLimits(relayPeerID), targetRec.Mux)
		relayMuxPtr = &rm
	}

	ticket := &SessionTicket{
		SessionID:       sessionID,
		ClusterName:     f.cfg.ClusterName,
		PeerA:           req.FromPeerID,
		PeerC:           targetRec.PeerID,
		Endpoint:        resolvedEndpoint,
		Quota:           quota,
		RelayPeerID:     relayPeerID,
		RelayURLs:       relayURLsA,
		TargetRelayURLs: relayURLsC,
		ProbeURLs:       probeURLs,
		AuxProbeURLs:    auxProbeURLs,
		Protos:          stageProtos,
		Mux:             &directMux,
		RelayMux:        relayMuxPtr,
		IssuedAt:        time.Now().UTC(),
		ExpiresAt:       time.Now().UTC().Add(defaultTicketTTL),
	}
	if err := SignSessionTicket(f.id, ticket); err != nil {
		return nil, err
	}

	if mode == "p2p" && f.punchBroker != nil {
		f.punchBroker.registerSession(sessionID, req.FromPeerID, targetRec.PeerID, stageProtos, allowFallback)
	}

	offer := &SessionIncoming{
		Mode:               mode,
		AllowRelayFallback: allowFallback,
		SessionID:          sessionID,
		PeerA:              req.FromPeerID,
		Endpoint:           resolvedEndpoint,
		Protos:             stageProtos,
		ProbeURLs:          probeURLs,
		AuxProbeURLs:       auxProbeURLs,
		RelayPeerID:        relayPeerID,
		RelayURLs:          relayURLsC,
		Ticket:             ticket,
	}
	if err := f.notifyTargetPeerOffer(ctx, targetRec, offer); err != nil {
		if mode == "p2p" && f.punchBroker != nil {
			f.punchBroker.deleteSession(sessionID)
		}
		return nil, fmt.Errorf("cluster: notify target peer %s: %w", targetRec.PeerID, err)
	}

	return &ConnectPlan{
		Mode:               mode,
		AllowRelayFallback: allowFallback,
		RelayDeniedReason:  dec.relayDeniedReason,
		NATReason:          natReason,
		SessionID:          sessionID,
		TargetPeerID:       targetRec.PeerID,
		Endpoint:           resolvedEndpoint,
		Protos:             stageProtos,
		PreferredProto:     dec.preferredProto,
		ProbeURLs:          probeURLs,
		AuxProbeURLs:       auxProbeURLs,
		RelayPeerID:        relayPeerID,
		RelayURLs:          relayURLsA,
		Ticket:             ticket,
	}, nil
}

func normalizeDialMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "hybrid":
		return "auto"
	case "direct":
		return "direct"
	case "p2p", "p2p_only":
		return "p2p"
	case "relay", "relay_only":
		return "relay"
	default:
		return "auto"
	}
}

func (f *FederationDriver) resolveConnectTarget(target, explicitEndpoint string) (*model.ClusterRouteRecord, string, error) {
	target = strings.TrimSpace(target)
	if strings.HasPrefix(strings.ToLower(target), "chain:") {
		return f.resolveChainConnectTarget(target, explicitEndpoint)
	}
	if !strings.Contains(target, ":") {
		if rec, ok := f.routes.Get(target); ok {
			ep := resolveConcreteEndpointForRecord(rec, target, explicitEndpoint)
			return rec, ep, nil
		}
		target = "peer:" + target
	}
	base, sel := splitTargetAndSelector(target, "lowest_rtt")
	rec, err := f.routes.Resolve(base, sel)
	if err != nil {
		if tempRec := f.resolveActiveTempExport(base); tempRec != nil {
			rec = tempRec
		} else {
			return nil, "", err
		}
	}
	ep := resolveConcreteEndpointForRecord(rec, base, explicitEndpoint)
	return rec, ep, nil
}

func (f *FederationDriver) resolveChainConnectTarget(target, explicitEndpoint string) (*model.ClusterRouteRecord, string, error) {
	raw := strings.TrimSpace(target[len("chain:"):])
	if raw == "" {
		return nil, "", ErrTargetNotFound
	}
	var segs []string
	if strings.Contains(raw, "->") {
		segs = strings.Split(raw, "->")
	} else {
		segs = strings.Split(raw, ",")
	}
	clean := make([]string, 0, len(segs))
	for _, s := range segs {
		if t := strings.TrimSpace(s); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return nil, "", ErrTargetNotFound
	}
	// Validate every intermediate hop advertises hop capability.
	for i := 0; i < len(clean)-1; i++ {
		hopExpr := clean[i]
		hopBase, hopSel := splitTargetAndSelector(hopExpr, "lowest_rtt")
		if !strings.Contains(hopBase, ":") {
			hopBase = "peer:" + hopBase
		}
		hopRec, err := f.routes.Resolve(hopBase, hopSel)
		if err != nil {
			return nil, "", fmt.Errorf("%w: intermediate hop %q not found (%v)", ErrHopNotEnabled, hopExpr, err)
		}
		if !hasStrFold(hopRec.Infra, model.ClusterInfraHop) {
			return nil, "", fmt.Errorf("%w: intermediate peer %s (%s) does not enable hop (runtime/cluster.yaml hop.enable)", ErrHopNotEnabled, hopRec.PeerID, hopRec.NodeName)
		}
	}
	last := clean[len(clean)-1]
	lastBase, lastSel := splitTargetAndSelector(last, "lowest_rtt")
	if !strings.Contains(lastBase, ":") {
		lastBase = "peer:" + lastBase
	}
	rec, err := f.routes.Resolve(lastBase, lastSel)
	if err != nil {
		return nil, "", err
	}
	ep := resolveConcreteEndpointForRecord(rec, lastBase, explicitEndpoint)
	return rec, ep, nil
}

func (f *FederationDriver) lookupLeafQuota(peerID string) string {
	f.leafMu.RLock()
	defer f.leafMu.RUnlock()
	if lm := f.leafPeers[peerID]; lm != nil {
		return lm.Quota
	}
	return ""
}

func (f *FederationDriver) notifyTargetPeerOffer(ctx context.Context, targetRec *model.ClusterRouteRecord, offer *SessionIncoming) error {
	if targetRec.PeerID == f.id.PeerID {
		f.dispatchIncomingSession(offer)
		return nil
	}
	if handled, err := f.callReversePeerRPC(ctx, targetRec.PeerID, rpcSessionOffer, offer, nil); handled {
		return err
	}
	// Outbound-only and leaf peers never accept inbound control connections; fail fast so the
	// caller can immediately try another Signal/Seed anchor hosting the target's ReverseRpc.
	if targetRec.Reachability == "outbound_only" || targetRec.Tier == model.ClusterTierLeaf {
		return fmt.Errorf("target peer %s has no active control connection on this anchor", targetRec.PeerID)
	}
	var directAddrs []string
	seen := make(map[string]bool, len(targetRec.ControlAddrs)+1)
	for _, addr := range targetRec.ControlAddrs {
		if ca := canonicalPeerAddr(addr); ca != "" && !seen[ca] {
			seen[ca] = true
			directAddrs = append(directAddrs, ca)
		}
	}
	if ca := canonicalPeerAddr(targetRec.ControlAddr); ca != "" && !seen[ca] {
		directAddrs = append(directAddrs, ca)
	}
	directAddrs = f.pool.orderAddrsByHealth(f.applyControlLinkPolicy(directAddrs))
	for idx, addr := range directAddrs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attemptTO := multiAttemptTimeout(ctx, 2*time.Second, idx, len(directAddrs), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		err := f.callPeerRPC(dCtx, addr, rpcSessionOffer, offer, nil)
		cancel()
		if err == nil {
			return nil
		}
	}
	return fmt.Errorf("target peer %s has no active control connection on this anchor", targetRec.PeerID)
}

func (f *FederationDriver) handleRPCSessionOffer(ctx nxrpc.Rpc) (any, error) {
	var offer SessionIncoming
	if err := ctx.Bind(&offer); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), "")
	if err != nil {
		return nil, err
	}
	if err := f.validateAndSanitizeIncomingOffer(callerID, &offer); err != nil {
		return nil, err
	}
	f.dispatchIncomingSession(&offer)
	return map[string]bool{"ok": true}, nil
}

// validateAndSanitizeIncomingOffer authenticates the Signal/Seed sender, validates the signed
// SessionTicket against this node and PeerA's revocation/admission state, enforces anti-replay,
// and overwrites all untrusted outer SessionIncoming fields from the cryptographically signed ticket.
func (f *FederationDriver) validateAndSanitizeIncomingOffer(callerPeerID string, offer *SessionIncoming) error {
	if offer == nil || offer.Ticket == nil {
		return ErrTicketInvalid
	}
	if f.IsDegraded() {
		return ErrClusterDegraded
	}
	trusted := f.trustedSignalKeys()
	if callerPeerID != "" {
		if f.routes.IsRevoked(callerPeerID) {
			return ErrNodeRevoked
		}
		if _, isTrustedSignal := trusted[callerPeerID]; !isTrustedSignal {
			return fmt.Errorf("%w: session offer sender %s is not a trusted signal peer", ErrTicketUnauthorized, callerPeerID)
		}
		if err := f.checkPeerAdmission(callerPeerID, "", "", nil); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	evalNow := f.adjustedNowForIssuer(offer.Ticket.IssuerPeerID, now)
	if err := VerifySessionTicket(offer.Ticket, trusted, evalNow); err != nil {
		return err
	}
	if offer.Ticket.PeerC != f.id.PeerID {
		return fmt.Errorf("%w: session offer target %s != local peer %s", ErrTicketUnauthorized, offer.Ticket.PeerC, f.id.PeerID)
	}
	if offer.Ticket.PeerA == "" || f.routes.IsRevoked(offer.Ticket.PeerA) {
		return ErrNodeRevoked
	}
	if err := f.checkPeerAdmission(offer.Ticket.PeerA, "", "", nil); err != nil {
		return err
	}
	if kerr := f.checkSeedKickAdmission(offer.Ticket.PeerA, offer.Ticket.IssuerPeerID, offer.Ticket.IssuedAt, f.isTrustedSeed(offer.Ticket.IssuerPeerID)); kerr != nil {
		return kerr
	}
	offerTTL := offer.Ticket.ExpiresAt.Sub(offer.Ticket.IssuedAt)
	if offerTTL < time.Second || offerTTL > 5*time.Minute {
		offerTTL = defaultTicketTTL
	}
	if !f.recordOfferOnce(offer.Ticket.SessionID, now.Add(offerTTL), now) {
		return fmt.Errorf("%w: duplicate session offer %s", ErrTicketUnauthorized, offer.Ticket.SessionID)
	}

	// Bind all operational fields strictly to the cryptographically signed SessionTicket.
	offer.SessionID = offer.Ticket.SessionID
	offer.PeerA = offer.Ticket.PeerA
	offer.Endpoint = offer.Ticket.Endpoint
	offer.Protos = append([]string(nil), offer.Ticket.Protos...)
	offer.ProbeURLs = append([]string(nil), offer.Ticket.ProbeURLs...)
	offer.AuxProbeURLs = append([]string(nil), offer.Ticket.AuxProbeURLs...)
	offer.RelayPeerID = offer.Ticket.RelayPeerID
	if len(offer.Ticket.TargetRelayURLs) > 0 {
		offer.RelayURLs = append([]string(nil), offer.Ticket.TargetRelayURLs...)
	} else {
		offer.RelayURLs = append([]string(nil), offer.Ticket.RelayURLs...)
	}
	if offer.Mode == "relay" && (offer.RelayPeerID == "" || len(offer.RelayURLs) == 0) {
		return fmt.Errorf("%w: relay offer missing signed relay binding", ErrTicketUnauthorized)
	}
	if len(offer.RelayURLs) == 0 {
		offer.AllowRelayFallback = false
	}
	return nil
}

func (f *FederationDriver) recordOfferOnce(sessionID string, exp, now time.Time) bool {
	if sessionID == "" {
		return false
	}
	f.replayMu.Lock()
	defer f.replayMu.Unlock()
	if len(f.seenOffers) > 2048 {
		for k, e := range f.seenOffers {
			if !now.Before(e) {
				delete(f.seenOffers, k)
			}
		}
		if len(f.seenOffers) >= 4096 {
			for k := range f.seenOffers {
				delete(f.seenOffers, k)
				break
			}
		}
	}
	if prevExp, exists := f.seenOffers[sessionID]; exists && now.Before(prevExp) {
		return false
	}
	if exp.IsZero() || !exp.After(now) {
		exp = now.Add(2 * time.Minute)
	}
	f.seenOffers[sessionID] = exp
	return true
}

func (f *FederationDriver) recordAdminSigOnce(sig []byte, now time.Time) bool {
	digest := sha256.Sum256(sig)
	f.replayMu.Lock()
	defer f.replayMu.Unlock()
	if len(f.seenAdminSigs) > 1024 {
		for k, e := range f.seenAdminSigs {
			if !now.Before(e) {
				delete(f.seenAdminSigs, k)
			}
		}
	}
	if prevExp, exists := f.seenAdminSigs[digest]; exists && now.Before(prevExp) {
		return false
	}
	f.seenAdminSigs[digest] = now.Add(2 * time.Minute)
	return true
}

func (f *FederationDriver) sweepStaleState(now time.Time) {
	ttl := time.Duration(f.currentLeaseTTLSeconds()) * time.Second
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	leafCutoff := now.Add(-2 * ttl)
	f.revMu.RLock()
	hasRev := make(map[string]bool, len(f.reversePeers))
	for pid, slots := range f.reversePeers {
		if len(slots) > 0 {
			hasRev[pid] = true
		}
	}
	f.revMu.RUnlock()

	f.leafMu.Lock()
	for pid, lm := range f.leafPeers {
		if lm.LastSeen.Before(leafCutoff) || f.routes.IsRevoked(pid) {
			delete(f.leafPeers, pid)
			if !hasRev[pid] {
				delete(f.tempExports, pid)
			}
		}
	}
	for pid, te := range f.tempExports {
		if te == nil || now.After(te.ExpiresAt) || f.routes.IsRevoked(pid) {
			delete(f.tempExports, pid)
			continue
		}
		if !hasRev[pid] {
			if _, stillKnown := f.leafPeers[pid]; !stillKnown && te.Record != nil && te.Record.UpdatedAt.Before(leafCutoff) {
				delete(f.tempExports, pid)
			}
		}
	}
	f.leafMu.Unlock()

	f.natHintsMu.Lock()
	for pid := range f.peerNATHints {
		if pid == f.id.PeerID {
			continue
		}
		if _, ok := f.routes.Get(pid); ok {
			continue
		}
		if f.isKnownLeaf(pid) {
			continue
		}
		delete(f.peerNATHints, pid)
	}
	f.natHintsMu.Unlock()

	f.replayMu.Lock()
	for k, e := range f.seenOffers {
		if !now.Before(e) {
			delete(f.seenOffers, k)
		}
	}
	for k, e := range f.seenAdminSigs {
		if !now.Before(e) {
			delete(f.seenAdminSigs, k)
		}
	}
	f.replayMu.Unlock()
	f.sweepSeedKickState(now)
}

func (f *FederationDriver) dispatchIncomingSession(offer *SessionIncoming) {
	f.sessionHandlerMu.RLock()
	h := f.incomingSessionHandler
	f.sessionHandlerMu.RUnlock()
	if h != nil {
		go h(offer)
	}
}
