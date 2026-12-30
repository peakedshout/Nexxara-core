package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const (
	defaultDataEndpoint = "default"
	dataOpenTimeout     = 10 * time.Second
	alpnRelayE2EE       = "nexxara-e2ee/1"
	relayAcceptBacklog  = 64
)

var (
	ErrDataEndpointNotFound = errors.New("cluster data: target endpoint listener is not active")
	ErrLeafDataAuthRequired = errors.New("cluster data: leaf peer requires a valid SessionTicket or CapabilityGrant")
	errDataStreamRejected   = errors.New("cluster data rejected")
)

type muxDialFlight struct {
	done         chan struct{}
	err          error
	leaderCtxErr bool
}

type dataStreamOpenReq struct {
	Endpoint     string `json:"endpoint"`
	SessionToken string `json:"sessionToken,omitempty"`
	GrantToken   string `json:"grantToken,omitempty"`
}

type dataStreamOpenResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// clusterDataBus is the node-shared nxtransport.Transport backed by a FederationDriver.
// All Xray instances on the node share this bus without duplicating keys, certs, or signaling:
//   - Outbound dials negotiate a signed SessionTicket over the control plane and open an
//     independent data connection (direct ALPN nexxara-data/1 or E2EE TLS over ALPN nexxara-relay/1).
//   - Inbound connections enforce live CRL + PeerAdmissionHook + offline SessionTicket/Grant
//     verification + Quota rate-limiting before handing the stream to the matching Xray inbound.
//   - Inbound ListenStream("egress:<name>"|"service:<name>") automatically synchronizes Live Exports.
type clusterDataBus struct {
	driver *FederationDriver

	mu        sync.RWMutex
	closed    bool
	listeners map[string]*endpointListener

	connsMu     sync.Mutex
	connsClosed bool
	conns       map[string]map[net.Conn]struct{} // peerID -> active data streams for instant KickPeer/CRL teardown

	p2pMu          sync.RWMutex
	muxClosed      bool
	muxPool        map[muxPoolKey][]dataMuxSession        // (peerID, pathType) -> reusable outbound QUIC/smux sessions
	muxServerConns map[string]map[dataMuxSession]struct{} // callerPeerID -> active inbound QUIC/smux server sessions
	prefFallback   map[muxPrefFallbackKey]time.Time       // (peerID, pathType, prefBit) -> cooldown allowing non-preferred reuse

	dialFlightMu sync.Mutex
	dialFlights  map[string]*muxDialFlight // (peerID|target, mode) -> in-flight session establishment
}

func newClusterDataBus(driver *FederationDriver) *clusterDataBus {
	return &clusterDataBus{
		driver:         driver,
		listeners:      make(map[string]*endpointListener),
		conns:          make(map[string]map[net.Conn]struct{}),
		muxPool:        make(map[muxPoolKey][]dataMuxSession),
		muxServerConns: make(map[string]map[dataMuxSession]struct{}),
		dialFlights:    make(map[string]*muxDialFlight),
	}
}

// HandlesLogicalTargets signals nxtransport.Registry that clusterDataBus resolves logical
// cluster targets ("egress:*", "service:*", "peer:*") directly via its bound FederationDriver.
func (b *clusterDataBus) HandlesLogicalTargets() bool {
	return true
}

// DialStream opens an independent, end-to-end encrypted data stream to opts.Target.
func (b *clusterDataBus) DialStream(ctx context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	if b.driver == nil {
		return nil, errors.New("cluster data: driver is nil")
	}
	target := strings.TrimSpace(opts.Target)
	if opts.Metadata != nil && strings.TrimSpace(opts.Metadata["originalTarget"]) != "" {
		target = strings.TrimSpace(opts.Metadata["originalTarget"])
	}
	if target == "" {
		return nil, errors.New("cluster data: target is required")
	}

	endpoint := resolveOutboundDataEndpoint(target, opts)
	reqMode := normalizeDialMode(string(opts.Mode))
	protos := preferredDialProtos(opts.Mode)

	// Strict control-tethered fail-closed gate: when all Seed anchors are lost past SeedLostTTL,
	// refuse all outbound cluster data-plane dials (including local loopback) until re-anchored.
	if b.driver.IsDegraded() {
		return nil, ErrClusterDegraded
	}

	// 0. Local memory loopback for auto/direct dials targeting this same node (0ms, zero network hops).
	// Explicit mode=p2p or mode=relay intentionally bypasses this shortcut so operators can self-test
	// real Signal/NAT hole-punching or Relay bridging end-to-end on a single node.
	if (reqMode == "auto" || reqMode == "direct") && !strings.HasPrefix(strings.ToLower(target), "chain:") {
		if sc, ok, lerr := b.tryDialLocalLoopback(target, endpoint, reqMode, opts); ok {
			return sc, nil
		} else if lerr != nil {
			return nil, lerr
		}
	}

	// 0.1. Reuse an already-established multiplexed data session (QUIC or smux across Direct, P2P, or Relay) in 0ms.
	if sc, ok, perr := b.tryDialPooledMux(ctx, target, endpoint, reqMode, protos, opts); ok {
		return sc, nil
	} else if perr != nil {
		return nil, perr
	}

	// 0.5. Coalesce concurrent cold dials to the same peer+mode so a burst of connections
	// (e.g. a browser opening 20 sockets) triggers one P2P/Direct/Relay establishment instead
	// of a punch storm, and followers immediately reuse the newly pooled mux session in 0ms.
	flightKey := b.dialFlightKey(target, reqMode, opts)
	var flight *muxDialFlight
	for {
		f, leader := b.acquireDialFlight(flightKey)
		if leader {
			flight = f
			break
		}
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if sc, ok, perr := b.tryDialPooledMux(ctx, target, endpoint, reqMode, protos, opts); ok {
			return sc, nil
		} else if perr != nil {
			return nil, perr
		}
		if f.err != nil {
			if f.leaderCtxErr && ctx.Err() == nil {
				// Leader failed only because its own context expired; retry as leader.
				continue
			}
			if errors.Is(f.err, errDataStreamRejected) || errors.Is(f.err, ErrDataEndpointNotFound) ||
				errors.Is(f.err, ErrPairwiseACLDenied) || errors.Is(f.err, ErrGrantUnauthorized) || errors.Is(f.err, ErrTicketUnauthorized) || errors.Is(f.err, ErrPolicyDenied) {
				// Endpoint/ACL-level rejection is specific to the leader's endpoint; dial independently.
				break
			}
			return nil, f.err
		}
		// Leader succeeded (e.g. non-mux legacy stream or session already saturated); establish independently.
		break
	}
	var dialErr error
	if flight != nil {
		defer func() {
			flight.err = dialErr
			flight.leaderCtxErr = ctx.Err() != nil
			b.releaseDialFlight(flightKey, flight)
		}()
		// Re-check pool once after winning leadership in case a peer session was just stored.
		if sc, ok, perr := b.tryDialPooledMux(ctx, target, endpoint, reqMode, protos, opts); ok {
			return sc, nil
		} else if perr != nil {
			dialErr = perr
			return nil, perr
		}
	}

	sc, err := b.dialStreamCold(ctx, target, endpoint, reqMode, protos, opts)
	dialErr = err
	return sc, err
}

func (b *clusterDataBus) tryDialLocalLoopback(target, endpoint, reqMode string, opts nxtransport.DialOptions) (nxtransport.StreamConn, bool, error) {
	if b.driver == nil || b.driver.id == nil {
		return nil, false, nil
	}
	peerID, resolvedEP, err := b.resolveLocalDirectSummary(target, endpoint, opts)
	if err != nil || peerID == "" || peerID != b.driver.id.PeerID {
		return nil, false, nil //nolint:nilerr // non-self or local route miss falls through to remote dial
	}
	ep := strings.TrimSpace(resolvedEP)
	if ep == "" {
		ep = defaultDataEndpoint
	}
	polA := b.driver.effectiveCallerTransportPolicy(opts.TransportPolicy)
	polC := b.driver.effectiveLocalExportPolicy(ep)
	if polA.Direct == model.TransportRuleDeny || polC.Direct == model.TransportRuleDeny {
		if reqMode == "direct" {
			reason := "receiver_denied"
			if polA.Direct == model.TransportRuleDeny {
				reason = "caller_denied"
			}
			return nil, false, fmt.Errorf("%w: direct stage blocked (%s)", ErrPolicyDenied, reason)
		}
		// auto mode with direct: deny skips local loopback and falls through to P2P/Relay.
		return nil, false, nil
	}
	b.mu.RLock()
	ln := b.listeners[ep]
	if ln == nil && ep != defaultDataEndpoint {
		ln = b.listeners[defaultDataEndpoint]
	}
	b.mu.RUnlock()
	if ln == nil {
		return nil, false, ErrDataEndpointNotFound
	}
	c1, c2 := net.Pipe()
	meta := nxtransport.StreamPathMeta{
		PathType:      "local",
		PathTransport: "memory",
		PeerAddr:      "local",
		RemotePeerID:  peerID,
	}
	srvConn := nxtransport.WrapConnWithMeta(b.trackConn(peerID, c2), meta)
	if !ln.deliver(srvConn) {
		_ = c1.Close()
		_ = srvConn.Close()
		return nil, false, ErrDataEndpointNotFound
	}
	cliConn := nxtransport.WrapConnWithMeta(b.trackConn(peerID, c1), meta)
	return cliConn, true, nil
}

func (b *clusterDataBus) dialFlightKey(target, reqMode string, opts nxtransport.DialOptions) string {
	polKey := b.driver.effectiveCallerTransportPolicy(opts.TransportPolicy).Key()
	if peerID, _, err := b.resolveLocalDirectSummary(target, "", opts); err == nil && peerID != "" {
		if polKey == "auto" {
			return peerID + "|" + reqMode
		}
		return peerID + "|" + reqMode + "|" + polKey
	}
	if polKey == "auto" {
		return target + "|" + reqMode
	}
	return target + "|" + reqMode + "|" + polKey
}

func (b *clusterDataBus) acquireDialFlight(key string) (*muxDialFlight, bool) {
	b.dialFlightMu.Lock()
	defer b.dialFlightMu.Unlock()
	if existing, ok := b.dialFlights[key]; ok {
		return existing, false
	}
	f := &muxDialFlight{done: make(chan struct{})}
	b.dialFlights[key] = f
	return f, true
}

func (b *clusterDataBus) releaseDialFlight(key string, f *muxDialFlight) {
	b.dialFlightMu.Lock()
	if b.dialFlights[key] == f {
		delete(b.dialFlights, key)
	}
	b.dialFlightMu.Unlock()
	close(f.done)
}

func (b *clusterDataBus) dialStreamCold(ctx context.Context, target, endpoint, reqMode string, protos []string, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	effPolA := b.driver.effectiveCallerTransportPolicy(opts.TransportPolicy)
	// 1. Try control-plane ConnectRequest to obtain a signed SessionTicket & connection plan.
	plan, planErr := b.driver.RequestConnect(ctx, ConnectRequest{
		Target:          target,
		Endpoint:        endpoint,
		Mode:            reqMode,
		Protos:          protos,
		TransportPolicy: &effPolA,
	})
	if planErr == nil && plan != nil {
		return b.dialFromPlan(ctx, plan, endpoint, opts.Mode, effPolA)
	}
	if planErr != nil && isStrictConnectError(planErr) {
		return nil, planErr
	}

	// 2. Fallback: direct dial from local route table when no Signal peer is configured.
	// Note: leaf peers still attach their active seed-signed CapabilityGrant; target enforces it.
	if reqMode == "relay" {
		if planErr != nil && !errors.Is(planErr, ErrSignalDisabled) {
			return nil, fmt.Errorf("%w: signal connect request failed: %w", ErrRelayUnavailable, planErr)
		}
		return nil, fmt.Errorf("%w: no signal/relay peer available", ErrRelayUnavailable)
	}
	if reqMode == "p2p" {
		if planErr != nil && !errors.Is(planErr, ErrSignalDisabled) {
			return nil, fmt.Errorf("%w: signal connect request failed: %w", ErrP2PFailed, planErr)
		}
		return nil, fmt.Errorf("%w: no signal peer available for p2p coordination", ErrP2PFailed)
	}
	rec, err := b.resolveLocalDirectTarget(target, opts)
	if err != nil {
		if planErr != nil {
			return nil, fmt.Errorf("cluster data: connect plan failed (%v) and local resolution failed: %w", planErr, err)
		}
		return nil, err
	}
	if resolvedEP := resolveConcreteEndpointForRecord(rec, target, endpoint); resolvedEP != "" {
		endpoint = resolvedEP
	}
	rawURLs := rec.ControlAddrs
	if len(rawURLs) == 0 && rec.ControlAddr != "" {
		rawURLs = []string{canonicalPeerAddr(rec.ControlAddr)}
	}
	polC := effectiveTargetTransportPolicy(rec, endpoint)
	directRes := NegotiateTransportStage(effPolA.Direct, polC.Direct, normalizeSupportedProtocols(rawURLs), defaultDirectProtoOrder)
	if !directRes.Allowed {
		if isPolicyBlockReason(directRes.Reason) {
			return nil, fmt.Errorf("%w: direct stage blocked (%s)", ErrPolicyDenied, directRes.Reason)
		}
		if reqMode == "direct" {
			return nil, fmt.Errorf("%w: target peer %s has no matching direct protocol (%s)", ErrDirectUnreachable, rec.PeerID, directRes.Reason)
		}
		if planErr != nil && !errors.Is(planErr, ErrSignalDisabled) {
			return nil, fmt.Errorf("cluster data: signal connect request failed (%w) and target peer %s has no reachable direct address", planErr, rec.PeerID)
		}
		return nil, fmt.Errorf("cluster data: target peer %s has no reachable data address", rec.PeerID)
	}
	orderedURLs := orderURLsByProtos(rawURLs, directRes.Protos)
	if len(orderedURLs) == 0 {
		if reqMode == "direct" {
			return nil, fmt.Errorf("%w: target peer %s has no reachable data address", ErrDirectUnreachable, rec.PeerID)
		}
		if planErr != nil && !errors.Is(planErr, ErrSignalDisabled) {
			return nil, fmt.Errorf("cluster data: signal connect request failed (%w) and target peer %s has no reachable direct address", planErr, rec.PeerID)
		}
		return nil, fmt.Errorf("cluster data: target peer %s has no reachable data address", rec.PeerID)
	}

	var grantTok string
	if opts.Metadata != nil && opts.Metadata["clusterGrant"] != "" {
		grantTok = opts.Metadata["clusterGrant"]
	} else if b.driver.Tier() == model.ClusterTierLeaf {
		if g := b.driver.ActiveGrant(); g != nil {
			grantTok, _ = EncodeGrant(g)
		}
	}

	directLim := b.driver.negotiateDirectMux(rec.PeerID, nil)
	var lastErr error
	for idx, targetURL := range orderedURLs {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		dCtx := ctx
		var cancel context.CancelFunc
		if len(orderedURLs) > 1 && idx < len(orderedURLs)-1 {
			dCtx, cancel = context.WithTimeout(ctx, multiAttemptTimeout(ctx, dataOpenTimeout, idx, len(orderedURLs), 0))
		}
		sc, derr := b.dialDirectEndpoint(dCtx, targetURL, rec.PeerID, directLim, &dataStreamOpenReq{
			Endpoint:   endpoint,
			GrantToken: grantTok,
		})
		if cancel != nil {
			cancel()
		}
		if derr == nil {
			if mp, ok := sc.(nxtransport.StreamMetaProvider); ok {
				b.recordDialPrefOutcome(rec.PeerID, endpoint, "direct", directRes.Preferred, effPolA, mp.StreamMeta().PathTransport)
			}
			return sc, nil
		}
		lastErr = derr
		if strings.Contains(derr.Error(), ErrPolicyDenied.Error()) {
			return nil, fmt.Errorf("%w: %v", ErrPolicyDenied, derr)
		}
	}
	if reqMode == "direct" {
		return nil, fmt.Errorf("%w: %v", ErrDirectUnreachable, lastErr)
	}
	return nil, lastErr
}

func (b *clusterDataBus) dialDirectEndpoint(ctx context.Context, targetURL, targetPeerID string, lim model.ClusterMuxLimits, openReq *dataStreamOpenReq) (nxtransport.StreamConn, error) {
	sess, rawConn, pathTransport, err := b.driver.dialDirectMuxSession(ctx, targetURL, targetPeerID, lim)
	if err != nil {
		return nil, err
	}
	var (
		stream   net.Conn
		peerAddr string
	)
	if sess != nil {
		st, serr := sess.OpenStream(ctx)
		if serr != nil {
			_ = sess.Close()
			return nil, serr
		}
		if herr := openDataStreamHandshake(ctx, st, openReq); herr != nil {
			_ = st.Close()
			_ = sess.Close()
			return nil, herr
		}
		b.storePooledMux(targetPeerID, sess)
		stream = st
		peerAddr = sess.PeerAddr()
		pathTransport = sess.PathTransport()
	} else {
		if herr := openDataStreamHandshake(ctx, rawConn, openReq); herr != nil {
			_ = rawConn.Close()
			return nil, herr
		}
		stream = rawConn
		if rawConn.RemoteAddr() != nil {
			peerAddr = rawConn.RemoteAddr().String()
		}
	}
	b.driver.dataMetrics.directStreams.Add(1)
	tracked := b.trackConn(targetPeerID, stream)
	return nxtransport.WrapConnWithMeta(tracked, nxtransport.StreamPathMeta{
		PathType:      "direct",
		PathTransport: pathTransport,
		PeerAddr:      peerAddr,
		RemotePeerID:  targetPeerID,
	}), nil
}

func (b *clusterDataBus) dialFromPlan(ctx context.Context, plan *ConnectPlan, endpoint string, mode nxtransport.Mode, effPolA model.ClusterTransportPolicy) (nxtransport.StreamConn, error) {
	if plan.Endpoint != "" {
		endpoint = plan.Endpoint
	}
	if endpoint == "" {
		endpoint = defaultDataEndpoint
	}
	encodedTicket, err := EncodeSessionTicket(plan.Ticket)
	if err != nil {
		return nil, err
	}
	reqMode := normalizeDialMode(string(mode))

	// Direct path: multiplexed ALPN nexxara-data/1 (QUIC) or nexxara-data-mux/1 (TCP smux) straight to Peer C.
	if plan.Mode == "direct" && reqMode != "relay" && len(plan.TargetURLs) > 0 {
		var ticketMux *model.ClusterMuxLimits
		if plan.Ticket != nil {
			ticketMux = plan.Ticket.Mux
		}
		directLim := b.driver.negotiateDirectMux(plan.TargetPeerID, ticketMux)
		var lastErr error
		for idx, u := range plan.TargetURLs {
			if ctx.Err() != nil {
				if lastErr == nil {
					lastErr = ctx.Err()
				}
				break
			}
			dCtx := ctx
			var cancel context.CancelFunc
			if len(plan.TargetURLs) > 1 && idx < len(plan.TargetURLs)-1 {
				dCtx, cancel = context.WithTimeout(ctx, multiAttemptTimeout(ctx, dataOpenTimeout, idx, len(plan.TargetURLs), 0))
			}
			sc, derr := b.dialDirectEndpoint(dCtx, u, plan.TargetPeerID, directLim, &dataStreamOpenReq{
				Endpoint:     endpoint,
				SessionToken: encodedTicket,
			})
			if cancel != nil {
				cancel()
			}
			if derr == nil {
				if mp, ok := sc.(nxtransport.StreamMetaProvider); ok {
					b.recordDialPrefOutcome(plan.TargetPeerID, endpoint, "direct", plan.PreferredProto, effPolA, mp.StreamMeta().PathTransport)
				}
				return sc, nil
			}
			lastErr = derr
		}
		if reqMode == "direct" || !plan.AllowRelayFallback {
			return nil, fmt.Errorf("%w: %v", ErrDirectUnreachable, lastErr)
		}
	}

	// P2P path: Signal-coordinated NAT-to-NAT UDP/QUIC and/or TCP hole-punching.
	if plan.Mode == "p2p" {
		sc, perr := b.dialP2PFromPlan(ctx, plan, endpoint, encodedTicket)
		if perr == nil {
			if mp, ok := sc.(nxtransport.StreamMetaProvider); ok {
				b.recordDialPrefOutcome(plan.TargetPeerID, endpoint, "p2p", plan.PreferredProto, effPolA, mp.StreamMeta().PathTransport)
			}
			return sc, nil
		}
		if reqMode == "p2p" || !plan.AllowRelayFallback {
			if reqMode != "p2p" && plan.RelayDeniedReason != "" {
				return nil, fmt.Errorf("%w: p2p failed (%v) and relay fallback blocked (%s)", ErrPolicyDenied, perr, plan.RelayDeniedReason)
			}
			return nil, fmt.Errorf("%w: %v", ErrP2PFailed, perr)
		}
		slog.Debug("cluster p2p punch failed; falling back to e2ee relay", "component", "cluster", "sessionId", plan.SessionID, "target", plan.TargetPeerID, "err", perr)
	}

	if reqMode == "direct" {
		return nil, ErrDirectUnreachable
	}
	if reqMode == "p2p" {
		return nil, ErrP2PFailed
	}

	// Relay path: independent ALPN nexxara-relay/1 bridge on assigned RelayPeerID + E2EE TLS 1.3 mTLS (+ smux) to Peer C.
	if len(plan.RelayURLs) == 0 {
		return nil, fmt.Errorf("%w: session %s requires relay but no relay URLs were assigned", ErrRelayUnavailable, plan.SessionID)
	}
	relayConn, relayTransport, lastErr := b.driver.dialRelayBridgeURLs(ctx, plan.RelayURLs, plan.Ticket)
	if relayConn == nil {
		return nil, fmt.Errorf("%w: %v", ErrRelayUnavailable, lastErr)
	}

	// Upgrade bridged relay byte stream to end-to-end TLS 1.3 mTLS directly with Peer C (Relay never sees plaintext).
	// Honor 3-party negotiated Relay mux limits min(A, Relay, C): if any party disabled mux,
	// negotiate raw alpnRelayE2EE (single stream, zero mux pooling).
	relayLim := b.driver.negotiateRelayMux(plan.Ticket)
	relayALPNs := []string{alpnRelayE2EEMux, alpnRelayE2EE}
	if relayLim.Disabled {
		relayALPNs = []string{alpnRelayE2EE}
	}
	clientTLS, err := b.driver.buildClusterClientTLSProtos(relayALPNs, nil)
	if err != nil {
		_ = relayConn.Close()
		return nil, err
	}
	tlsConn := tls.Client(relayConn, clientTLS)
	hCtx, cancel := context.WithTimeout(ctx, dataOpenTimeout)
	herr := tlsConn.HandshakeContext(hCtx)
	cancel()
	if herr != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("cluster data: e2ee tls over relay failed: %w", herr)
	}
	st := tlsConn.ConnectionState()
	remotePeerID := peerIDFromTLSState(st)
	if plan.TargetPeerID != "" && remotePeerID != "" && remotePeerID != plan.TargetPeerID {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("cluster data: relay peer mismatch got %s want %s", remotePeerID, plan.TargetPeerID)
	}

	peerAddr := ""
	if tlsConn.RemoteAddr() != nil {
		peerAddr = tlsConn.RemoteAddr().String()
	}
	var stream net.Conn
	if !relayLim.Disabled && st.NegotiatedProtocol == alpnRelayE2EEMux {
		sess, serr := newSmuxClientSession(plan.TargetPeerID, "relay", relayTransport, plan.RelayPeerID, tlsConn, relayLim)
		if serr != nil {
			_ = tlsConn.Close()
			return nil, serr
		}
		ms, merr := sess.OpenStream(ctx)
		if merr != nil {
			_ = sess.Close()
			return nil, merr
		}
		if herr := openDataStreamHandshake(ctx, ms, &dataStreamOpenReq{
			Endpoint:     endpoint,
			SessionToken: encodedTicket,
		}); herr != nil {
			_ = ms.Close()
			_ = sess.Close()
			return nil, herr
		}
		b.storePooledMux(plan.TargetPeerID, sess)
		stream = ms
	} else {
		if err := openDataStreamHandshake(ctx, tlsConn, &dataStreamOpenReq{
			Endpoint:     endpoint,
			SessionToken: encodedTicket,
		}); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		stream = tlsConn
	}
	b.recordDialPrefOutcome(plan.TargetPeerID, endpoint, "relay", "", effPolA, relayTransport)
	b.driver.dataMetrics.relayStreams.Add(1)
	tracked := b.trackConn(plan.TargetPeerID, stream)
	return nxtransport.WrapConnWithMeta(tracked, nxtransport.StreamPathMeta{
		PathType:      "relay",
		PathTransport: relayTransport,
		PeerAddr:      peerAddr,
		RemotePeerID:  plan.TargetPeerID,
		RelayPeerID:   plan.RelayPeerID,
	}), nil
}

func isStrictConnectError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDirectUnreachable) || errors.Is(err, ErrP2PFailed) ||
		errors.Is(err, ErrRelayUnavailable) || errors.Is(err, ErrHopNotEnabled) ||
		errors.Is(err, ErrPolicyDenied) || errors.Is(err, ErrPairwiseACLDenied) ||
		errors.Is(err, ErrTargetNotFound) || errors.Is(err, ErrTicketUnauthorized) ||
		errors.Is(err, ErrGrantUnauthorized) || errors.Is(err, ErrPeerAdmissionDenied) ||
		errors.Is(err, ErrNodeRevoked) || errors.Is(err, ErrClusterDegraded) ||
		errors.Is(err, ErrPeerKicked) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, ErrDirectUnreachable.Error()) ||
		strings.Contains(msg, ErrP2PFailed.Error()) ||
		strings.Contains(msg, ErrRelayUnavailable.Error()) ||
		strings.Contains(msg, ErrHopNotEnabled.Error()) ||
		strings.Contains(msg, ErrPolicyDenied.Error()) ||
		strings.Contains(msg, ErrPairwiseACLDenied.Error()) ||
		strings.Contains(msg, ErrTargetNotFound.Error()) ||
		strings.Contains(msg, ErrTicketUnauthorized.Error()) ||
		strings.Contains(msg, ErrGrantUnauthorized.Error()) ||
		strings.Contains(msg, ErrPeerAdmissionDenied.Error()) ||
		strings.Contains(msg, ErrNodeRevoked.Error()) ||
		strings.Contains(msg, ErrClusterDegraded.Error()) ||
		strings.Contains(msg, ErrPeerKicked.Error()) ||
		strings.Contains(msg, "CLUSTER_DEGRADED") ||
		strings.Contains(msg, "ADMISSION_DENIED")
}

// ListenStream registers a logical endpoint listener (e.g. "egress:hk", "service:nas", or "default")
// on the node-shared data bus and automatically synchronizes live export advertisement with cluster CRDT.
func (b *clusterDataBus) ListenStream(_ context.Context, opts nxtransport.ListenOptions) (net.Listener, error) {
	ep := strings.TrimSpace(opts.EndpointKey)
	if opts.Metadata != nil && strings.TrimSpace(opts.Metadata["serviceEndpoint"]) != "" {
		ep = strings.TrimSpace(opts.Metadata["serviceEndpoint"])
	}
	if ep == "" {
		ep = defaultDataEndpoint
	}

	ln := newEndpointListener(b, ep)
	var prev *endpointListener
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	if old, exists := b.listeners[ep]; exists {
		prev = old
	}
	b.listeners[ep] = ln
	b.mu.Unlock()
	if prev != nil {
		_ = prev.closeInternal()
	}

	if exp, ok := parseLiveExportEndpoint(ep); ok {
		if opts.TransportPolicy != nil {
			if normTP, err := opts.TransportPolicy.Normalize(); err == nil {
				exp.TransportPolicy = normTP
			}
		}
		b.driver.registerLiveExport(ep, exp)
	}
	return ln, nil
}

func (b *clusterDataBus) Close() error {
	if b == nil {
		return nil
	}
	var (
		lns   []*endpointListener
		conns []net.Conn
	)
	b.mu.Lock()
	b.closed = true
	for k, ln := range b.listeners {
		lns = append(lns, ln)
		delete(b.listeners, k)
	}
	b.mu.Unlock()

	b.connsMu.Lock()
	b.connsClosed = true
	for pid, set := range b.conns {
		for c := range set {
			conns = append(conns, c)
		}
		delete(b.conns, pid)
	}
	b.connsMu.Unlock()
	b.closeAllMux()
	for _, ln := range lns {
		_ = ln.closeInternal()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}

// resolveLocalDirectSummary resolves target to (peerID, concreteEndpoint) without
// deep-cloning the ClusterRouteRecord on the 0ms pooled mux fast path.
func (b *clusterDataBus) resolveLocalDirectSummary(target, endpoint string, opts nxtransport.DialOptions) (string, string, error) {
	if opts.Metadata != nil && opts.Metadata["resolvedPeerId"] != "" {
		if rec, ok := b.driver.routes.Get(opts.Metadata["resolvedPeerId"]); ok {
			ep := endpoint
			if resolvedEP := resolveConcreteEndpointForRecord(rec, target, endpoint); resolvedEP != "" {
				ep = resolvedEP
			}
			return rec.PeerID, ep, nil
		}
	}
	base, sel := splitTargetAndSelector(target, "lowest_rtt")
	if opts.Metadata != nil && opts.Metadata["selector"] != "" {
		sel = opts.Metadata["selector"]
	}
	if !strings.Contains(base, ":") {
		if rec, ok := b.driver.routes.Get(base); ok {
			ep := endpoint
			if resolvedEP := resolveConcreteEndpointForRecord(rec, target, endpoint); resolvedEP != "" {
				ep = resolvedEP
			}
			return rec.PeerID, ep, nil
		}
		base = "peer:" + base
	}
	return b.driver.routes.ResolveTargetSummary(base, sel, endpoint)
}

func (b *clusterDataBus) resolveLocalDirectTarget(target string, opts nxtransport.DialOptions) (*model.ClusterRouteRecord, error) {
	if opts.Metadata != nil && opts.Metadata["resolvedPeerId"] != "" {
		if rec, ok := b.driver.routes.Get(opts.Metadata["resolvedPeerId"]); ok {
			return rec, nil
		}
	}
	base, sel := splitTargetAndSelector(target, "lowest_rtt")
	if opts.Metadata != nil && opts.Metadata["selector"] != "" {
		sel = opts.Metadata["selector"]
	}
	if !strings.Contains(base, ":") {
		if rec, ok := b.driver.routes.Get(base); ok {
			return rec, nil
		}
		base = "peer:" + base
	}
	return b.driver.routes.Resolve(base, sel)
}

func openDataStreamHandshake(ctx context.Context, conn net.Conn, req *dataStreamOpenReq) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(dataOpenTimeout))
	}
	if err := writeFramedJSON(conn, req); err != nil {
		return err
	}
	var resp dataStreamOpenResp
	if err := readFramedJSON(conn, &resp); err != nil {
		return err
	}
	if !resp.OK {
		if resp.Error != "" {
			return fmt.Errorf("%w: %s", errDataStreamRejected, resp.Error)
		}
		return errDataStreamRejected
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func resolveOutboundDataEndpoint(target string, opts nxtransport.DialOptions) string {
	if opts.Metadata != nil {
		if ep := strings.TrimSpace(opts.Metadata["targetEndpoint"]); ep != "" {
			return ep
		}
		if kind := strings.TrimSpace(opts.Metadata["resolvedExportKind"]); kind != "" {
			if name := strings.TrimSpace(opts.Metadata["resolvedExport"]); name != "" {
				return kind + ":" + name
			}
			if name := strings.TrimSpace(opts.Metadata["resolvedService"]); name != "" {
				return kind + ":" + name
			}
		}
	}
	base, _ := splitTargetAndSelector(target, "")
	lower := strings.ToLower(base)
	if strings.HasPrefix(lower, "egress:") || strings.HasPrefix(lower, "service:") {
		return base
	}
	if ep := strings.TrimSpace(opts.EndpointKey); ep != "" && ep != opts.Backend {
		return ep
	}
	return defaultDataEndpoint
}

func preferredDialProtos(mode nxtransport.Mode) []string {
	switch mode {
	case nxtransport.ModeNxRPC, nxtransport.ModeNxRPCReverse:
		return []string{"tcp"}
	default:
		return []string{"udp", "tcp"}
	}
}

func parseLiveExportEndpoint(ep string) (model.ClusterExport, bool) {
	ep = strings.TrimSpace(ep)
	kindRaw, name, ok := strings.Cut(ep, ":")
	if !ok {
		return model.ClusterExport{}, false
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "*" {
		return model.ClusterExport{}, false
	}
	switch strings.ToLower(strings.TrimSpace(kindRaw)) {
	case string(model.ClusterExportEgress):
		return model.ClusterExport{
			Kind:        model.ClusterExportEgress,
			Name:        name,
			EndpointKey: ep,
		}, true
	case string(model.ClusterExportService):
		return model.ClusterExport{
			Kind:        model.ClusterExportService,
			Name:        name,
			EndpointKey: ep,
		}, true
	default:
		return model.ClusterExport{}, false
	}
}
