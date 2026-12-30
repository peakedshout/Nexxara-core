package cluster

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/quic-go/quic-go"
)

type udpPunchPrep struct {
	pc         *net.UDPConn
	tr         *quic.Transport
	candidates []punchCandidate
	natType    string
}

func (u *udpPunchPrep) close() {
	if u == nil {
		return
	}
	if u.tr != nil {
		_ = u.tr.Close()
	}
	if u.pc != nil {
		_ = u.pc.Close()
	}
}

func (b *clusterDataBus) prepareUDPPunch(ctx context.Context, probeURLs, auxProbeURLs []string, ticket *SessionTicket) (*udpPunchPrep, error) {
	primary := firstURLWithScheme(probeURLs, "udp")
	if primary == nil {
		return nil, errors.New("cluster: no udp probe URL available")
	}
	aux := firstURLWithScheme(auxProbeURLs, "udp")
	network := "udp4"
	bindIP := net.IPv4zero
	if isIPv6Host(primary.Host) {
		network = "udp6"
		bindIP = net.IPv6zero
	}
	pc, err := net.ListenUDP(network, &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	pCtx, cancel := context.WithTimeout(ctx, p2pProbeTimeout)
	defer cancel()

	obs1, err := b.driver.probeQUICOnTransport(pCtx, tr, primary.HostPort(), ticket)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	natType := ""
	if aux != nil {
		if obs2, err2 := b.driver.probeQUICOnTransport(pCtx, tr, aux.HostPort(), ticket); err2 == nil {
			natType = classifyObservedMapping(obs1, obs2)
		}
	}
	localPort := pc.LocalAddr().(*net.UDPAddr).Port
	cands := buildPunchCandidates("udp", obs1, localPort)
	return &udpPunchPrep{
		pc:         pc,
		tr:         tr,
		candidates: cands,
		natType:    natType,
	}, nil
}

func (b *clusterDataBus) runUDPPunchInitiator(punchCtx, openCtx context.Context, prep *udpPunchPrep, peerCands []string, plan *ConnectPlan, endpoint, encodedTicket string) (net.Conn, dataMuxSession, string, error) {
	resolved := resolveUDPCandidates(b.driver, peerCands)
	if len(resolved) == 0 {
		prep.close()
		return nil, nil, "", errPunchNoCandidates
	}

	// Send periodic non-QUIC UDP pinhole packets to open NAT mappings while QUIC dials race.
	punchDone := make(chan struct{})
	go sendUDPPunchBursts(punchCtx, prep.pc, resolved, punchDone)

	var (
		winConn             *quic.Conn
		winMu               sync.Mutex
		dialCtx, dialCancel = context.WithCancel(punchCtx)
		wg                  sync.WaitGroup
		lastErr             error
	)
	var ticketMux *model.ClusterMuxLimits
	if plan.Ticket != nil {
		ticketMux = plan.Ticket.Mux
	}
	lim := b.driver.negotiateDirectMux(plan.TargetPeerID, ticketMux)
	qcfg := clusterQuicConfigFor(lim)
	for _, ra := range resolved {
		wg.Add(1)
		go func(addr *net.UDPAddr) {
			defer wg.Done()
			var verifiedPeerID string
			clientTLS, err := b.driver.buildClusterClientTLS(alpnData, &verifiedPeerID)
			if err != nil {
				return
			}
			for {
				if dialCtx.Err() != nil {
					return
				}
				aCtx, aCancel := context.WithTimeout(dialCtx, 1500*time.Millisecond)
				qconn, derr := prep.tr.Dial(aCtx, addr, clientTLS, qcfg)
				aCancel()
				if derr != nil {
					winMu.Lock()
					lastErr = derr
					winMu.Unlock()
					select {
					case <-dialCtx.Done():
						return
					case <-time.After(120 * time.Millisecond):
						continue
					}
				}
				if verifiedPeerID == "" {
					verifiedPeerID = peerIDFromTLSState(qconn.ConnectionState().TLS)
				}
				if plan.TargetPeerID != "" && verifiedPeerID != "" && verifiedPeerID != plan.TargetPeerID {
					_ = qconn.CloseWithError(1, "peer mismatch")
					return
				}
				winMu.Lock()
				if winConn == nil {
					winConn = qconn
					dialCancel()
					winMu.Unlock()
					return
				}
				winMu.Unlock()
				_ = qconn.CloseWithError(0, "secondary punch conn")
				return
			}
		}(ra)
	}
	wg.Wait()
	dialCancel()
	close(punchDone)

	if winConn == nil {
		prep.close()
		if lastErr != nil {
			return nil, nil, "", lastErr
		}
		return nil, nil, "", ErrP2PFailed
	}

	// Use openCtx (not the expiring punchCtx) for opening and handshaking the first stream
	// so a connection punched near the end of p2pPunchWindow is never killed prematurely.
	hCtx, hCancel := context.WithTimeout(openCtx, dataOpenTimeout)
	defer hCancel()
	if lim.Disabled {
		st, err := winConn.OpenStreamSync(hCtx)
		if err != nil {
			_ = winConn.CloseWithError(1, "open stream failed")
			prep.close()
			return nil, nil, "", err
		}
		nc := &p2pSingleQuicConn{
			quicStreamNetConn: quicStreamNetConn{conn: winConn, stream: st},
			onClose:           prep.close,
		}
		if err := openDataStreamHandshake(hCtx, nc, &dataStreamOpenReq{
			Endpoint:     endpoint,
			SessionToken: encodedTicket,
		}); err != nil {
			_ = nc.Close()
			return nil, nil, "", err
		}
		peerAddr := ""
		if winConn.RemoteAddr() != nil {
			peerAddr = winConn.RemoteAddr().String()
		}
		return nc, nil, peerAddr, nil
	}
	sess := newQuicMuxSession(plan.TargetPeerID, "p2p", winConn, prep.tr, prep.pc, lim)
	nc, err := sess.OpenStream(hCtx)
	if err != nil {
		_ = sess.Close()
		return nil, nil, "", err
	}
	if err := openDataStreamHandshake(hCtx, nc, &dataStreamOpenReq{
		Endpoint:     endpoint,
		SessionToken: encodedTicket,
	}); err != nil {
		_ = nc.Close()
		_ = sess.Close()
		return nil, nil, "", err
	}
	return nc, sess, sess.PeerAddr(), nil
}

func (b *clusterDataBus) runUDPPunchResponder(ctx context.Context, prep *udpPunchPrep, peerCands []string, offer *SessionIncoming) bool {
	resolved := resolveUDPCandidates(b.driver, peerCands)
	if len(resolved) == 0 {
		prep.close()
		return false
	}
	serverTLS, err := b.driver.buildClusterServerTLS([]string{alpnData})
	if err != nil {
		prep.close()
		return false
	}
	var offerMux *model.ClusterMuxLimits
	if offer != nil && offer.Ticket != nil {
		offerMux = offer.Ticket.Mux
	}
	lim := b.driver.negotiateDirectMux(offer.PeerA, offerMux)
	ln, err := prep.tr.Listen(serverTLS, clusterQuicConfigFor(lim))
	if err != nil {
		prep.close()
		return false
	}

	acceptCtx, acceptCancel := context.WithCancel(ctx)
	defer acceptCancel()

	punchDone := make(chan struct{})
	go sendUDPPunchBursts(acceptCtx, prep.pc, resolved, punchDone)

	// Refcount prep.tr/prep.pc across the accept loop AND all accepted QUIC connections so
	// multi-candidate races (e.g. srflx + LAN host) never close a winning QUIC connection
	// prematurely while Peer A picks its winner.
	var refs atomic.Int32
	refs.Store(1) // owned by this accept loop
	releasePrep := func() {
		if refs.Add(-1) == 0 {
			prep.close()
		}
	}

	var (
		delivered atomic.Bool
		markOnce  sync.Once
	)
	for {
		qconn, aerr := ln.Accept(acceptCtx)
		if aerr != nil {
			break
		}
		peerID := peerIDFromTLSState(qconn.ConnectionState().TLS)
		if offer.PeerA != "" && peerID != offer.PeerA {
			_ = qconn.CloseWithError(1, "unexpected p2p peer")
			continue
		}
		if b.driver.routes.IsRevoked(peerID) {
			_ = qconn.CloseWithError(1, "peer revoked")
			continue
		}
		callerTier, tierErr := b.driver.resolveCallerTier(peerID, model.ClusterTierMember)
		if tierErr != nil {
			callerTier = model.ClusterTierLeaf
		}
		if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
			Scope:      "data",
			PeerID:     peerID,
			Tier:       string(callerTier),
			RemoteAddr: qconn.RemoteAddr().String(),
		}); !dec.Allowed {
			_ = qconn.CloseWithError(1, "admission denied")
			continue
		}
		refs.Add(1)
		go func(qc *quic.Conn, pid string) {
			b.serveIncomingQuicDataConn(qc, nil, nil, pid, "p2p", lim, func() {
				markOnce.Do(func() {
					delivered.Store(true)
					acceptCancel()
				})
			}, releasePrep)
		}(qconn, peerID)
	}
	close(punchDone)
	_ = ln.Close()
	releasePrep()
	return delivered.Load()
}

// sendUDPPunchBursts sends lightweight non-QUIC UDP pinhole packets to open NAT mappings.
// Byte 0 clears bits 0x80 (Header Form) and 0x40 (QUIC Fixed Bit) per RFC 9000/9443 so the
// peer's quic.Transport safely ignores pinhole packets without mistaking them for QUIC 1-RTT
// traffic or emitting Stateless Resets, and uses random bytes to avoid fixed plaintext fingerprints.
func sendUDPPunchBursts(ctx context.Context, pc *net.UDPConn, targets []*net.UDPAddr, stop <-chan struct{}) {
	var payload [20]byte
	_, _ = rand.Read(payload[:])
	payload[0] &= 0x3F
	sendAll := func() {
		for _, ra := range targets {
			_, _ = pc.WriteToUDP(payload[:], ra)
		}
	}
	sendAll()
	ticker := time.NewTicker(p2pUDPPunchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			sendAll()
		}
	}
}

func resolveUDPCandidates(drv *FederationDriver, cands []string) []*net.UDPAddr {
	seen := make(map[string]bool, len(cands))
	var out []*net.UDPAddr
	for _, raw := range cands {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		if drv != nil {
			if err := drv.checkDialFilter("udp://" + raw); err != nil {
				slog.Debug("cluster p2p udp candidate blocked by dial policy", "component", "cluster", "addr", raw, "err", err)
				continue
			}
			if err := drv.checkDialFilter(raw); err != nil {
				slog.Debug("cluster p2p udp candidate blocked by dial policy", "component", "cluster", "addr", raw, "err", err)
				continue
			}
		}
		ra, err := net.ResolveUDPAddr("udp", raw)
		if err != nil {
			continue
		}
		out = append(out, ra)
	}
	return out
}

type p2pSingleQuicConn struct {
	quicStreamNetConn
	onClose   func()
	closeOnce sync.Once
}

func (c *p2pSingleQuicConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.quicStreamNetConn.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
