package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	tcpPunchDialAttemptTimeout = 700 * time.Millisecond
	tcpPunchRetryInterval      = 120 * time.Millisecond
	tcpPunchHandshakeTimeout   = 2 * time.Second
)

type tcpPunchPrep struct {
	network    string
	ln         net.Listener
	localAddr  *net.TCPAddr
	candidates []punchCandidate
	natType    string
	closeOnce  sync.Once
}

func (t *tcpPunchPrep) close() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		if t.ln != nil {
			_ = t.ln.Close()
		}
	})
}

// prepareTCPPunch binds a SO_REUSEADDR+SO_REUSEPORT TCP listener on an ephemeral local port,
// probes the primary (and optional auxiliary) Signal probe endpoint from that exact same local
// TCP port, and gathers external + host TCP candidates for simultaneous TCP hole-punching.
func (b *clusterDataBus) prepareTCPPunch(ctx context.Context, probeURLs, auxProbeURLs []string, ticket *SessionTicket) (*tcpPunchPrep, error) {
	primary := firstURLWithScheme(probeURLs, "tcp")
	if primary == nil {
		return nil, errors.New("cluster: no tcp probe URL available")
	}
	aux := firstURLWithScheme(auxProbeURLs, "tcp")

	network := "tcp4"
	bindAddr := "0.0.0.0:0"
	if isIPv6Host(primary.Host) {
		network = "tcp6"
		bindAddr = "[::]:0"
	}

	lc := net.ListenConfig{Control: reusePortSocketControl}
	// Disable MPTCP explicitly on SO_REUSEPORT simultaneous hole-punch sockets so Go 1.24+'s
	// default listener MPTCP does not interfere with single-NAT-mapping TCP hole-punching.
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, network, bindAddr)
	if err != nil {
		return nil, err
	}
	localTCP, ok := ln.Addr().(*net.TCPAddr)
	if !ok || localTCP.Port <= 0 {
		_ = ln.Close()
		return nil, errors.New("cluster: failed to determine bound tcp punch port")
	}

	pCtx, cancel := context.WithTimeout(ctx, p2pProbeTimeout)
	defer cancel()

	obs1, err := b.driver.ProbeEndpoint(pCtx, primary.String(), ticket, localTCP.String(), true)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	natType := ""
	if aux != nil {
		if obs2, err2 := b.driver.ProbeEndpoint(pCtx, aux.String(), ticket, localTCP.String(), true); err2 == nil {
			natType = classifyObservedMapping(obs1, obs2)
		}
	}

	cands := buildPunchCandidates("tcp", obs1, localTCP.Port)
	return &tcpPunchPrep{
		network:    network,
		ln:         ln,
		localAddr:  localTCP,
		candidates: cands,
		natType:    natType,
	}, nil
}

// runTCPPunchInitiator executes Peer A's simultaneous TCP hole-punching (both listening on the
// reusePort socket and dialing Peer C's TCP candidates from the exact same local port).
// Regardless of which TCP connection succeeds (A->C, C->A, or simultaneous open), Peer A ALWAYS
// takes the TLS Client role while Peer C ALWAYS takes the TLS Server role to avoid role collision.
// When alpnDataMux is negotiated, the TLS connection is wrapped in a pooled smux v2 session so
// subsequent streams multiplex in 0ms without re-punching TCP.
func (b *clusterDataBus) runTCPPunchInitiator(punchCtx, openCtx context.Context, prep *tcpPunchPrep, peerCands []string, plan *ConnectPlan, endpoint, encodedTicket string) (net.Conn, dataMuxSession, string, error) {
	targets := filterTCPCandidates(b.driver, peerCands)
	if len(targets) == 0 {
		prep.close()
		return nil, nil, "", errPunchNoCandidates
	}

	dialCtx, dialCancel := context.WithCancel(punchCtx)
	defer dialCancel()

	// Closing prep.ln unblocks Accept immediately once dialCtx ends.
	go func() {
		<-dialCtx.Done()
		prep.close()
	}()

	var (
		winConn *tls.Conn
		winMu   sync.Mutex
		lastErr error
		wg      sync.WaitGroup
	)

	var ticketMux *model.ClusterMuxLimits
	if plan.Ticket != nil {
		ticketMux = plan.Ticket.Mux
	}
	lim := b.driver.negotiateDirectMux(plan.TargetPeerID, ticketMux)
	dialALPNs := []string{alpnDataMux, alpnData}
	if lim.Disabled {
		dialALPNs = []string{alpnData}
	}

	handleRawConn := func(raw net.Conn) {
		var verifiedPeerID string
		clientTLS, err := b.driver.buildClusterClientTLSProtos(dialALPNs, &verifiedPeerID)
		if err != nil {
			_ = raw.Close()
			return
		}
		tc := tls.Client(raw, clientTLS)
		hCtx, hCancel := context.WithTimeout(dialCtx, tcpPunchHandshakeTimeout)
		herr := tc.HandshakeContext(hCtx)
		hCancel()
		if herr != nil {
			_ = tc.Close()
			winMu.Lock()
			lastErr = herr
			winMu.Unlock()
			return
		}
		if verifiedPeerID == "" {
			verifiedPeerID = peerIDFromTLSState(tc.ConnectionState())
		}
		if plan.TargetPeerID != "" && verifiedPeerID != "" && verifiedPeerID != plan.TargetPeerID {
			_ = tc.Close()
			return
		}
		winMu.Lock()
		if winConn == nil {
			winConn = tc
			dialCancel()
			winMu.Unlock()
			return
		}
		winMu.Unlock()
		_ = tc.Close()
	}

	// Accept loop on the reusePort TCP listener.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, aerr := prep.ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				handleRawConn(c)
			}(raw)
		}
	}()

	// Simultaneous outbound dialers from the exact same local TCP port.
	for _, addr := range targets {
		wg.Add(1)
		go func(targetAddr string) {
			defer wg.Done()
			for {
				if dialCtx.Err() != nil {
					return
				}
				d := &net.Dialer{
					Timeout:   tcpPunchDialAttemptTimeout,
					LocalAddr: &net.TCPAddr{IP: prep.localAddr.IP, Port: prep.localAddr.Port},
					Control:   reusePortSocketControl,
				}
				d.SetMultipathTCP(false)
				raw, derr := d.DialContext(dialCtx, prep.network, targetAddr)
				if derr != nil {
					winMu.Lock()
					lastErr = derr
					winMu.Unlock()
					select {
					case <-dialCtx.Done():
						return
					case <-time.After(tcpPunchRetryInterval):
						continue
					}
				}
				handleRawConn(raw)
				select {
				case <-dialCtx.Done():
					return
				case <-time.After(tcpPunchRetryInterval):
					continue
				}
			}
		}(addr)
	}

	wg.Wait()
	prep.close()

	if winConn == nil {
		if lastErr != nil {
			return nil, nil, "", lastErr
		}
		return nil, nil, "", ErrP2PFailed
	}

	peerAddr := ""
	if winConn.RemoteAddr() != nil {
		peerAddr = winConn.RemoteAddr().String()
	}
	hCtx, hCancel := context.WithTimeout(openCtx, dataOpenTimeout)
	defer hCancel()
	if !lim.Disabled && winConn.ConnectionState().NegotiatedProtocol == alpnDataMux {
		sess, err := newSmuxClientSession(plan.TargetPeerID, "p2p", "tcp", "", winConn, lim)
		if err != nil {
			_ = winConn.Close()
			return nil, nil, "", err
		}
		st, err := sess.OpenStream(hCtx)
		if err != nil {
			_ = sess.Close()
			return nil, nil, "", err
		}
		if err := openDataStreamHandshake(hCtx, st, &dataStreamOpenReq{
			Endpoint:     endpoint,
			SessionToken: encodedTicket,
		}); err != nil {
			_ = st.Close()
			_ = sess.Close()
			return nil, nil, "", err
		}
		return st, sess, peerAddr, nil
	}

	if err := openDataStreamHandshake(hCtx, winConn, &dataStreamOpenReq{
		Endpoint:     endpoint,
		SessionToken: encodedTicket,
	}); err != nil {
		_ = winConn.Close()
		return nil, nil, "", err
	}
	return winConn, nil, peerAddr, nil
}

// runTCPPunchResponder executes Peer C's simultaneous TCP hole-punching and ALWAYS takes the
// TLS Server role on any raw TCP connection established via accept or outbound dial.
func (b *clusterDataBus) runTCPPunchResponder(ctx context.Context, prep *tcpPunchPrep, peerCands []string, offer *SessionIncoming) bool {
	targets := filterTCPCandidates(b.driver, peerCands)
	if len(targets) == 0 {
		prep.close()
		return false
	}

	var offerMux *model.ClusterMuxLimits
	if offer != nil && offer.Ticket != nil {
		offerMux = offer.Ticket.Mux
	}
	lim := b.driver.negotiateDirectMux(offer.PeerA, offerMux)
	srvALPNs := []string{alpnDataMux, alpnData}
	if lim.Disabled {
		srvALPNs = []string{alpnData}
	}
	serverTLS, err := b.driver.buildClusterServerTLS(srvALPNs)
	if err != nil {
		prep.close()
		return false
	}

	punchCtx, punchCancel := context.WithCancel(ctx)
	defer punchCancel()

	go func() {
		<-punchCtx.Done()
		prep.close()
	}()

	var (
		delivered atomic.Bool
		wg        sync.WaitGroup
	)

	handleRawConn := func(raw net.Conn) {
		tc := tls.Server(raw, serverTLS)
		hCtx, hCancel := context.WithTimeout(punchCtx, tcpPunchHandshakeTimeout)
		herr := tc.HandshakeContext(hCtx)
		hCancel()
		if herr != nil {
			_ = tc.Close()
			return
		}
		st := tc.ConnectionState()
		peerID := peerIDFromTLSState(st)
		if offer.PeerA != "" && peerID != offer.PeerA {
			_ = tc.Close()
			return
		}
		if !lim.Disabled && st.NegotiatedProtocol == alpnDataMux {
			go b.serveIncomingSmuxConn(tc, peerID, "p2p", "tcp", "", lim, func() {
				delivered.Store(true)
				punchCancel()
			})
			return
		}
		peerAddr := ""
		if tc.RemoteAddr() != nil {
			peerAddr = tc.RemoteAddr().String()
		}
		if b.handleIncomingDataConnWithMeta(tc, peerID, "p2p", "tcp", peerAddr, "") {
			delivered.Store(true)
			punchCancel()
		}
	}

	// Accept loop on the reusePort TCP listener.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, aerr := prep.ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				handleRawConn(c)
			}(raw)
		}
	}()

	// Simultaneous outbound dialers from the exact same local TCP port.
	for _, addr := range targets {
		wg.Add(1)
		go func(targetAddr string) {
			defer wg.Done()
			for {
				if punchCtx.Err() != nil {
					return
				}
				d := &net.Dialer{
					Timeout:   tcpPunchDialAttemptTimeout,
					LocalAddr: &net.TCPAddr{IP: prep.localAddr.IP, Port: prep.localAddr.Port},
					Control:   reusePortSocketControl,
				}
				d.SetMultipathTCP(false)
				raw, derr := d.DialContext(punchCtx, prep.network, targetAddr)
				if derr != nil {
					select {
					case <-punchCtx.Done():
						return
					case <-time.After(tcpPunchRetryInterval):
						continue
					}
				}
				handleRawConn(raw)
				select {
				case <-punchCtx.Done():
					return
				case <-time.After(tcpPunchRetryInterval):
					continue
				}
			}
		}(addr)
	}

	wg.Wait()
	prep.close()
	return delivered.Load()
}

func filterTCPCandidates(drv *FederationDriver, cands []string) []string {
	seen := make(map[string]bool, len(cands))
	var out []string
	for _, raw := range cands {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		if drv != nil {
			if err := drv.checkDialFilter("tcp://" + raw); err != nil {
				slog.Debug("cluster p2p tcp candidate blocked by dial policy", "component", "cluster", "addr", raw, "err", err)
				continue
			}
			if err := drv.checkDialFilter(raw); err != nil {
				slog.Debug("cluster p2p tcp candidate blocked by dial policy", "component", "cluster", "addr", raw, "err", err)
				continue
			}
		}
		if _, err := net.ResolveTCPAddr("tcp", raw); err != nil {
			continue
		}
		out = append(out, raw)
	}
	return out
}
