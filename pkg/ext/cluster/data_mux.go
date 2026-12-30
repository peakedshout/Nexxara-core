package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
	"github.com/quic-go/quic-go"
)

const (
	alpnDataMux      = "nexxara-data-mux/1"
	alpnRelayE2EEMux = "nexxara-e2ee-mux/1"
)

func (b *clusterDataBus) precheckIncomingMuxPeer(callerPeerID, remoteAddr string) bool {
	if callerPeerID == "" || b.driver == nil || b.driver.IsDegraded() || b.driver.routes.IsRevoked(callerPeerID) {
		return false
	}
	callerTier, err := b.driver.resolveCallerTier(callerPeerID, model.ClusterTierMember)
	if err != nil {
		callerTier = model.ClusterTierLeaf
	}
	dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
		Scope:      "data",
		PeerID:     callerPeerID,
		Tier:       string(callerTier),
		RemoteAddr: remoteAddr,
	})
	return dec.Allowed
}

// serveIncomingSmuxConn upgrades an accepted TLS 1.3 connection (TCP Direct, TCP P2P, or
// Relay E2EE) into a smux v2 server session with negotiated mux limits and dispatches every
// incoming multiplexed stream through the 4 zero-trust data-plane gates.
func (b *clusterDataBus) serveIncomingSmuxConn(rawConn net.Conn, callerPeerID, pathType, pathTransport, relayPeerID string, lim model.ClusterMuxLimits, onFirstDelivered func()) {
	eff := model.NormalizeClusterMuxLimits(&lim)
	if eff.Disabled {
		if rawConn != nil {
			_ = rawConn.Close()
		}
		return
	}
	remoteAddr := ""
	if rawConn != nil && rawConn.RemoteAddr() != nil {
		remoteAddr = rawConn.RemoteAddr().String()
	}
	if !b.precheckIncomingMuxPeer(callerPeerID, remoteAddr) {
		if rawConn != nil {
			_ = rawConn.Close()
		}
		return
	}
	entry, err := newSmuxServerSession(callerPeerID, pathType, pathTransport, relayPeerID, rawConn, eff)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	b.registerMuxServerSession(callerPeerID, entry)
	defer func() {
		b.unregisterMuxServerSession(callerPeerID, entry)
		_ = entry.Close()
	}()

	var firstOnce sync.Once
	for {
		st, aerr := entry.AcceptStream()
		if aerr != nil {
			return
		}
		go func(stream net.Conn) {
			if b.handleIncomingDataConnWithMeta(stream, callerPeerID, pathType, entry.PathTransport(), entry.PeerAddr(), relayPeerID) {
				if onFirstDelivered != nil {
					firstOnce.Do(onFirstDelivered)
				}
			}
		}(st)
	}
}

// serveIncomingQuicDataConn serves streams over a direct/P2P *quic.Conn honoring negotiated mux limits.
// When lim.Disabled is true, strictly accepts a single stream and closes the QUIC connection (and any
// owned transport/socket via onSingleClose) only after that stream is closed.
func (b *clusterDataBus) serveIncomingQuicDataConn(qconn *quic.Conn, tr *quic.Transport, pc net.PacketConn, callerPeerID, pathType string, lim model.ClusterMuxLimits, onFirstDelivered func(), onSingleClose ...func()) {
	var releaseSingle func()
	if len(onSingleClose) > 0 {
		releaseSingle = onSingleClose[0]
	}
	closeSingleResources := func() {
		if tr != nil {
			_ = tr.Close()
		}
		if pc != nil {
			_ = pc.Close()
		}
		if releaseSingle != nil {
			releaseSingle()
		}
	}
	remoteAddr := ""
	if qconn != nil && qconn.RemoteAddr() != nil {
		remoteAddr = qconn.RemoteAddr().String()
	}
	if !b.precheckIncomingMuxPeer(callerPeerID, remoteAddr) {
		if qconn != nil {
			_ = qconn.CloseWithError(1, "peer denied")
		}
		closeSingleResources()
		return
	}
	eff := model.NormalizeClusterMuxLimits(&lim)
	if eff.Disabled {
		lCtx := b.driver.lifecycleCtx()
		sCtx, cancel := context.WithTimeout(lCtx, dataOpenTimeout)
		st, serr := qconn.AcceptStream(sCtx)
		cancel()
		if serr != nil {
			_ = qconn.CloseWithError(0, "no stream")
			closeSingleResources()
			return
		}
		var nc net.Conn = &quicStreamNetConn{conn: qconn, stream: st}
		if tr != nil || pc != nil || releaseSingle != nil {
			nc = &p2pSingleQuicConn{
				quicStreamNetConn: quicStreamNetConn{conn: qconn, stream: st},
				onClose:           closeSingleResources,
			}
		}
		if b.handleIncomingDataConnWithMeta(nc, callerPeerID, pathType, "quic", remoteAddr, "") {
			if onFirstDelivered != nil {
				onFirstDelivered()
			}
		}
		return
	}
	entry := newQuicMuxSession(callerPeerID, pathType, qconn, tr, pc, eff)
	b.registerMuxServerSession(callerPeerID, entry)
	defer func() {
		b.unregisterMuxServerSession(callerPeerID, entry)
		_ = entry.Close()
		if releaseSingle != nil {
			releaseSingle()
		}
	}()

	lCtx := b.driver.lifecycleCtx()
	var firstOnce sync.Once
	for {
		st, serr := qconn.AcceptStream(lCtx)
		if serr != nil {
			return
		}
		nc := entry.WrapAcceptedStream(st)
		go func(stream net.Conn) {
			if b.handleIncomingDataConnWithMeta(stream, callerPeerID, pathType, "quic", entry.PeerAddr(), "") {
				if onFirstDelivered != nil {
					firstOnce.Do(onFirstDelivered)
				}
			}
		}(nc)
	}
}

func shouldEvictFailedPooledMux(ctx context.Context, sess dataMuxSession, attemptStart time.Time) bool {
	return sess.IsClosed() || time.Since(attemptStart) >= muxStaleEvictWindow || ctx.Err() == nil
}

// tryDialPooledMux reuses an already-established multiplexed data session (QUIC or smux over
// Direct, P2P, or Relay) matching reqMode so subsequent streams open in 0ms without re-punching,
// re-handshaking TLS, or re-pairing Relay bridges.
// Leaf peers always obtain a fresh Seed-signed SessionTicket (ReusePooledP2P=true) before reusing
// any pooled session so live Seed admission/blacklist/ACL revocations take effect immediately.
func (b *clusterDataBus) tryDialPooledMux(ctx context.Context, target, endpoint, reqMode string, protos []string, opts nxtransport.DialOptions) (nxtransport.StreamConn, bool, error) {
	if b.driver.localMuxLimits().Disabled {
		return nil, false, nil
	}
	targetPeerID, concreteEP, rerr := b.resolveLocalDirectSummary(target, endpoint, opts)
	if rerr != nil || targetPeerID == "" {
		return nil, false, nil //nolint:nilerr // local route miss falls through to RequestConnect
	}
	var allowedPaths []string
	switch reqMode {
	case "direct":
		allowedPaths = muxPathsDirect
	case "p2p":
		allowedPaths = muxPathsP2P
	case "relay":
		allowedPaths = muxPathsRelay
	default: // "auto"
		allowedPaths = muxPathsAuto
	}
	effPolA := b.driver.effectiveCallerTransportPolicy(opts.TransportPolicy)
	effPolC := b.driver.routes.TargetTransportPolicy(targetPeerID, concreteEP)
	var matchBuf [3]poolStageMatch
	matchN := 0
	for _, pt := range allowedPaths {
		m := negotiatePoolStageMatch(pt, effPolA, effPolC)
		if m.allowMask != 0 {
			matchBuf[matchN] = m
			matchN++
		}
	}
	if matchN == 0 {
		return nil, false, nil
	}
	matches := matchBuf[:matchN]
	sess := b.pickPooledMux(targetPeerID, matches)
	if sess == nil {
		return nil, false, nil
	}
	if concreteEP == "" || isWildcardEndpoint(concreteEP) {
		return nil, false, nil
	}

	var sessionTok, grantTok string
	if b.driver.Tier() == model.ClusterTierLeaf {
		plan, planErr := b.driver.RequestConnect(ctx, ConnectRequest{
			Target:          "peer:" + targetPeerID,
			Endpoint:        concreteEP,
			Mode:            reqMode,
			ReusePooledP2P:  true,
			Protos:          protos,
			TransportPolicy: &effPolA,
		})
		if planErr != nil {
			b.evictAllPooledMuxForPeer(targetPeerID)
			return nil, false, planErr
		}
		if plan != nil && plan.TargetPeerID != "" && plan.TargetPeerID != targetPeerID {
			return nil, false, nil
		}
		if plan != nil && plan.Ticket != nil {
			tok, terr := EncodeSessionTicket(plan.Ticket)
			if terr != nil {
				return nil, false, terr
			}
			sessionTok = tok
			if plan.Endpoint != "" {
				concreteEP = plan.Endpoint
			}
		}
	} else if opts.Metadata != nil && opts.Metadata["clusterGrant"] != "" {
		grantTok = opts.Metadata["clusterGrant"]
	}

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			sess = b.pickPooledMux(targetPeerID, matches)
			if sess == nil {
				return nil, false, nil
			}
		}
		attemptStart := time.Now()
		openCtx, cancel := context.WithTimeout(ctx, muxStreamOpenTimeout)
		st, err := sess.OpenStream(openCtx)
		if err != nil {
			cancel()
			if shouldEvictFailedPooledMux(ctx, sess, attemptStart) {
				b.evictPooledMux(targetPeerID, sess)
			}
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			continue
		}
		err = openDataStreamHandshake(openCtx, st, &dataStreamOpenReq{
			Endpoint:     concreteEP,
			SessionToken: sessionTok,
			GrantToken:   grantTok,
		})
		cancel()
		if err != nil {
			_ = st.Close()
			if errors.Is(err, errDataStreamRejected) {
				msg := err.Error()
				if strings.Contains(msg, "PEER_REVOKED") || strings.Contains(msg, "ADMISSION_DENIED") || strings.Contains(msg, "blacklisted") || strings.Contains(msg, "whitelist") || strings.Contains(msg, "CLUSTER_DEGRADED") {
					b.evictAllPooledMuxForPeer(targetPeerID)
					return nil, false, err
				}
				if strings.Contains(msg, ErrPeerKicked.Error()) {
					// Remote peer quarantined us after a Seed kick; evict pooled mux and fall through
					// to cold dial so we obtain a fresh post-kick SessionTicket from Seed if re-authorized.
					b.evictAllPooledMuxForPeer(targetPeerID)
					return nil, false, nil
				}
				if strings.Contains(msg, "GRANT_UNAUTHORIZED") || strings.Contains(msg, "TICKET_UNAUTHORIZED") || strings.Contains(msg, ErrDataEndpointNotFound.Error()) {
					if sess.IsClosed() {
						b.evictPooledMux(targetPeerID, sess)
					}
					return nil, false, err
				}
				if sess.IsClosed() {
					b.evictPooledMux(targetPeerID, sess)
				}
				return nil, false, nil
			}
			if shouldEvictFailedPooledMux(ctx, sess, attemptStart) {
				b.evictPooledMux(targetPeerID, sess)
			}
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			continue
		}

		switch sess.PathType() {
		case "direct":
			b.driver.dataMetrics.directStreams.Add(1)
		case "p2p":
			b.driver.dataMetrics.p2pStreams.Add(1)
		case "relay":
			b.driver.dataMetrics.relayStreams.Add(1)
		}
		tracked := b.trackConn(targetPeerID, st)
		return nxtransport.WrapConnWithMeta(tracked, nxtransport.StreamPathMeta{
			PathType:      sess.PathType(),
			PathTransport: sess.PathTransport(),
			PeerAddr:      sess.PeerAddr(),
			RemotePeerID:  targetPeerID,
			RelayPeerID:   sess.RelayPeerID(),
		}), true, nil
	}
	return nil, false, nil
}

func (f *FederationDriver) buildClusterClientTLSProtos(alpns []string, capturedPeerID *string) (*tls.Config, error) {
	if len(alpns) == 0 {
		return nil, errors.New("cluster: empty ALPN list")
	}
	clientTLS, err := f.buildClusterClientTLS(alpns[0], capturedPeerID)
	if err != nil {
		return nil, err
	}
	clientTLS.NextProtos = append([]string(nil), alpns...)
	return clientTLS, nil
}
