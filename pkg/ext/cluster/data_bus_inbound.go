package cluster

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// handleIncomingOffer is invoked on target Peer C when Signal Peer B pushes a SessionIncoming
// offer over the control plane. For P2P offers, C executes UDP/QUIC + TCP hole-punching first
// and only falls back to the Relay E2EE bridge if AllowRelayFallback is explicitly enabled.
func (b *clusterDataBus) handleIncomingOffer(offer *SessionIncoming) {
	if offer == nil || offer.Ticket == nil || b.driver.IsDegraded() {
		return
	}
	if offer.Ticket.PeerA != "" {
		if err := b.driver.checkSeedKickAdmission(offer.Ticket.PeerA, offer.Ticket.IssuerPeerID, offer.Ticket.IssuedAt, b.driver.isTrustedSeed(offer.Ticket.IssuerPeerID)); err != nil {
			return
		}
	}
	relayTimeout := defaultRelayPairTTL + 5*time.Second
	if offer.Mode == "p2p" {
		pCtx, pCancel := context.WithTimeout(b.driver.lifecycleCtx(), p2pProbeTimeout+p2pRendezvousTimeout+p2pPunchWindow+time.Second)
		ok := b.acceptP2POffer(pCtx, offer)
		pCancel()
		if ok {
			return
		}
		if !offer.AllowRelayFallback || len(offer.RelayURLs) == 0 {
			slog.Debug("cluster incoming p2p offer failed with no relay fallback",
				"component", "cluster", "sessionId", offer.SessionID, "peerA", offer.PeerA, "endpoint", offer.Endpoint)
			return
		}
		relayTimeout = p2pRelayFallbackWait
	}
	if len(offer.RelayURLs) == 0 {
		return
	}
	dCtx, cancel := context.WithTimeout(b.driver.lifecycleCtx(), relayTimeout)
	defer cancel()

	relayConn, relayTransport, lastRelayErr := b.driver.dialRelayBridgeURLs(dCtx, offer.RelayURLs, offer.Ticket)
	if relayConn == nil {
		slog.Warn("cluster incoming relay bridge dial failed",
			"component", "cluster", "sessionId", offer.SessionID, "peerA", offer.PeerA, "endpoint", offer.Endpoint, "err", lastRelayErr)
		return
	}
	relayLim := b.driver.negotiateRelayMux(offer.Ticket)
	relayALPNs := []string{alpnRelayE2EEMux, alpnRelayE2EE}
	if relayLim.Disabled {
		relayALPNs = []string{alpnRelayE2EE}
	}
	serverTLS, err := b.driver.buildClusterServerTLS(relayALPNs)
	if err != nil {
		_ = relayConn.Close()
		return
	}
	tlsConn := tls.Server(relayConn, serverTLS)
	hCtx, hCancel := context.WithTimeout(dCtx, dataOpenTimeout)
	herr := tlsConn.HandshakeContext(hCtx)
	hCancel()
	if herr != nil {
		_ = tlsConn.Close()
		return
	}
	st := tlsConn.ConnectionState()
	peerID := peerIDFromTLSState(st)
	if peerID == "" || b.driver.routes.IsRevoked(peerID) || (offer.Ticket.PeerA != "" && peerID != offer.Ticket.PeerA) {
		_ = tlsConn.Close()
		return
	}
	if !relayLim.Disabled && st.NegotiatedProtocol == alpnRelayE2EEMux {
		b.serveIncomingSmuxConn(tlsConn, peerID, "relay", relayTransport, offer.RelayPeerID, relayLim, nil)
		return
	}
	peerAddr := ""
	if tlsConn.RemoteAddr() != nil {
		peerAddr = tlsConn.RemoteAddr().String()
	}
	b.handleIncomingDataConnWithMeta(tlsConn, peerID, "relay", relayTransport, peerAddr, offer.RelayPeerID)
}

// handleIncomingDataConn enforces all 4 zero-trust data-plane gates on direct ALPN nexxara-data/1 connections.
func (b *clusterDataBus) handleIncomingDataConn(conn net.Conn, callerPeerID string) {
	peerAddr := ""
	if conn != nil && conn.RemoteAddr() != nil {
		peerAddr = conn.RemoteAddr().String()
	}
	b.handleIncomingDataConnWithMeta(conn, callerPeerID, "direct", "tcp", peerAddr, "")
}

// handleIncomingDataConnWithMeta enforces all 4 zero-trust data-plane gates (live CRL,
// PeerAdmissionHook, offline SessionTicket/CapabilityGrant verification, and Quota rate-limiting)
// before delivering the stream with path metadata to the registered Xray inbound endpoint listener.
func (b *clusterDataBus) handleIncomingDataConnWithMeta(conn net.Conn, callerPeerID, pathType, pathTransport, peerAddr, relayPeerID string) bool {
	_ = conn.SetDeadline(time.Now().Add(dataOpenTimeout))
	var req dataStreamOpenReq
	if err := readFramedJSON(conn, &req); err != nil {
		_ = conn.Close()
		return false
	}

	// Gate 0: Strict control-tethered fail-closed gate when Seed anchor is lost past SeedLostTTL.
	if b.driver.IsDegraded() {
		_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: "CLUSTER_DEGRADED: control anchor lost"})
		closeAfterResponse(conn)
		return false
	}

	// Gate 1: Cryptographic floor (live CRL check).
	if callerPeerID == "" || b.driver.routes.IsRevoked(callerPeerID) {
		_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: "PEER_REVOKED"})
		closeAfterResponse(conn)
		return false
	}

	// Gate 2: Universal Peer Admission Plugin hook (blacklist / whitelist / quota).
	callerTier, tierErr := b.driver.resolveCallerTier(callerPeerID, model.ClusterTierMember)
	if tierErr != nil {
		callerTier = model.ClusterTierLeaf
	}
	remoteAddr := peerAddr
	if remoteAddr == "" && conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}
	dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
		Scope:      "data",
		PeerID:     callerPeerID,
		Tier:       string(callerTier),
		RemoteAddr: remoteAddr,
	})
	if !dec.Allowed {
		reason := dec.Reason
		if reason == "" {
			reason = "ADMISSION_DENIED"
		}
		_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: reason})
		closeAfterResponse(conn)
		return false
	}

	ep := strings.TrimSpace(req.Endpoint)
	if ep == "" {
		ep = defaultDataEndpoint
	}

	// Gate 3: Offline SessionTicket / CapabilityGrant verification (mandatory for leaf peers).
	var (
		quotaSpec        string
		authIssuerID     string
		authIssuedAt     time.Time
		authIsSeedSigned bool
	)
	switch {
	case strings.TrimSpace(req.SessionToken) != "":
		ticket, err := DecodeSessionTicket(req.SessionToken)
		if err != nil {
			_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: "TICKET_INVALID: " + err.Error()})
			closeAfterResponse(conn)
			return false
		}
		if err := ticket.VerifyForTarget(callerPeerID, b.driver.id.PeerID, ep, b.driver.trustedSignalKeys(), b.driver.adjustedNowForIssuer(ticket.IssuerPeerID, time.Now())); err != nil {
			_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: "TICKET_UNAUTHORIZED: " + err.Error()})
			closeAfterResponse(conn)
			return false
		}
		quotaSpec = ticket.Quota
		authIssuerID = ticket.IssuerPeerID
		authIssuedAt = ticket.IssuedAt
		authIsSeedSigned = b.driver.isTrustedSeed(ticket.IssuerPeerID)

	case strings.TrimSpace(req.GrantToken) != "":
		grant, err := DecodeGrant(req.GrantToken)
		if err != nil {
			_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: "GRANT_INVALID: " + err.Error()})
			closeAfterResponse(conn)
			return false
		}
		if err := b.driver.VerifyLeafGrant(grant, callerPeerID, ep); err != nil {
			_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: "GRANT_UNAUTHORIZED: " + err.Error()})
			closeAfterResponse(conn)
			return false
		}
		quotaSpec = grant.Quota
		authIssuerID = grant.IssuerPeerID
		authIssuedAt = grant.IssuedAt
		authIsSeedSigned = true

	case callerTier == model.ClusterTierLeaf:
		_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: ErrLeafDataAuthRequired.Error()})
		closeAfterResponse(conn)
		return false
	}

	// Gate 3.2: Enforce active Seed kick quarantine against direct-dial bypass and non-Seed
	// or cross-Seed tickets until the kicking Seed issues a fresh post-kick ticket/grant.
	if kerr := b.driver.checkSeedKickAdmission(callerPeerID, authIssuerID, authIssuedAt, authIsSeedSigned); kerr != nil {
		_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: kerr.Error()})
		closeAfterResponse(conn)
		return false
	}

	// Gate 3.5: Receiver-side TransportPolicy hard enforcement (defense-in-depth against
	// no-Signal direct dials and hot-reloaded export tightening on existing mux sessions).
	// Reject only this logical stream without tearing down the underlying mux session.
	if pathType == "direct" || pathType == "p2p" || pathType == "relay" {
		polC := b.driver.effectiveLocalExportPolicy(ep)
		stageRule := polC.RuleForStage(pathType)
		proto := pathTransportToProto(pathTransport)
		if stageRule == model.TransportRuleDeny || (proto != "" && !ruleAllowsProto(stageRule, proto)) {
			_ = writeFramedJSON(conn, &dataStreamOpenResp{
				Error: fmt.Sprintf("POLICY_DENIED: endpoint %s forbids %s/%s (rule=%s)", ep, pathType, proto, stageRule),
			})
			closeAfterResponse(conn)
			return false
		}
	}

	// Gate 4: Lookup live Xray endpoint listener.
	b.mu.RLock()
	ln := b.listeners[ep]
	if ln == nil && ep != defaultDataEndpoint {
		ln = b.listeners[defaultDataEndpoint]
	}
	b.mu.RUnlock()
	if ln == nil {
		_ = writeFramedJSON(conn, &dataStreamOpenResp{Error: ErrDataEndpointNotFound.Error()})
		closeAfterResponse(conn)
		return false
	}

	if err := writeFramedJSON(conn, &dataStreamOpenResp{OK: true}); err != nil {
		_ = conn.Close()
		return false
	}
	_ = conn.SetDeadline(time.Time{})

	// Apply strictest non-zero rate limit from ticket/grant quota and admission plugin.
	limitBps := effectiveRateLimitBps(ParseQuotaBytesPerSec(quotaSpec), dec.RateLimitBps)
	wrapped := b.trackConn(callerPeerID, conn)
	if limitBps > 0 {
		wrapped = newQuotaLimitedConn(wrapped, limitBps)
	}
	streamWrapped := nxtransport.WrapConnWithMeta(wrapped, nxtransport.StreamPathMeta{
		PathType:      pathType,
		PathTransport: pathTransport,
		PeerAddr:      peerAddr,
		RemotePeerID:  callerPeerID,
		RelayPeerID:   relayPeerID,
	})
	if !ln.deliver(streamWrapped) {
		_ = streamWrapped.Close()
		return false
	}
	return true
}

func (b *clusterDataBus) trackConn(peerID string, conn net.Conn) net.Conn {
	if peerID == "" {
		return conn
	}
	tc := &trackedDataConn{
		Conn:   conn,
		bus:    b,
		peerID: peerID,
	}
	var out net.Conn = tc
	if cw, ok := conn.(nxtransport.CloseWriter); ok {
		out = &trackedHalfCloseDataConn{
			trackedDataConn: tc,
			cw:              cw,
		}
	}
	b.connsMu.Lock()
	if b.connsClosed || (b.driver != nil && b.driver.IsDegraded()) {
		b.connsMu.Unlock()
		_ = conn.Close()
		return out
	}
	set := b.conns[peerID]
	if set == nil {
		set = make(map[net.Conn]struct{})
		b.conns[peerID] = set
	}
	set[tc] = struct{}{}
	b.connsMu.Unlock()
	return out
}

func (b *clusterDataBus) untrackConn(peerID string, tc net.Conn) {
	b.connsMu.Lock()
	if set, ok := b.conns[peerID]; ok {
		delete(set, tc)
		if len(set) == 0 {
			delete(b.conns, peerID)
		}
	}
	b.connsMu.Unlock()
}

func (b *clusterDataBus) kickPeer(peerID string) bool {
	if b == nil || peerID == "" {
		return false
	}
	var toClose []net.Conn
	b.connsMu.Lock()
	if set, ok := b.conns[peerID]; ok {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(b.conns, peerID)
	}
	b.connsMu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
	kickedMux := b.kickMuxPeer(peerID)
	if len(toClose) > 0 || kickedMux {
		slog.Info("cluster data streams closed for peer", "component", "cluster", "peerId", peerID, "streams", len(toClose))
	}
	return len(toClose) > 0 || kickedMux
}

// kickAllActiveData terminates all active data streams and pooled/inbound mux sessions while
// keeping the bus open for automatic recovery once the peer re-anchors to a healthy Seed.
func (b *clusterDataBus) kickAllActiveData(reason string) {
	if b == nil {
		return
	}
	var toClose []net.Conn
	b.connsMu.Lock()
	for pid, set := range b.conns {
		for c := range set {
			toClose = append(toClose, c)
		}
		delete(b.conns, pid)
	}
	b.connsMu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
	kickedMux := b.evictAllMuxForDegraded()
	if len(toClose) > 0 || kickedMux > 0 {
		slog.Warn("cluster data plane terminated all active sessions",
			"component", "cluster", "reason", reason, "streams", len(toClose), "muxSessions", kickedMux)
	}
}
