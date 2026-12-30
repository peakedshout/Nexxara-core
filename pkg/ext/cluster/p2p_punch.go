package cluster

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// dialP2PFromPlan executes Peer A's side of Signal-coordinated NAT-to-NAT hole-punching across
// UDP/QUIC and/or TCP according to plan.Protos.
func (b *clusterDataBus) dialP2PFromPlan(ctx context.Context, plan *ConnectPlan, endpoint, encodedTicket string) (nxtransport.StreamConn, error) {
	wantUDP := hasStrFold(plan.Protos, "udp") && firstURLWithScheme(plan.ProbeURLs, "udp") != nil
	wantTCP := hasStrFold(plan.Protos, "tcp") && firstURLWithScheme(plan.ProbeURLs, "tcp") != nil
	if !wantUDP && !wantTCP {
		return nil, fmt.Errorf("%w: no supported probe protocol in plan", ErrP2PFailed)
	}

	var (
		udpPrep *udpPunchPrep
		tcpPrep *tcpPunchPrep
		wg      sync.WaitGroup
	)
	if wantUDP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if prep, err := b.prepareUDPPunch(ctx, plan.ProbeURLs, plan.AuxProbeURLs, plan.Ticket); err == nil {
				udpPrep = prep
			}
		}()
	}
	if wantTCP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if prep, err := b.prepareTCPPunch(ctx, plan.ProbeURLs, plan.AuxProbeURLs, plan.Ticket); err == nil {
				tcpPrep = prep
			}
		}()
	}
	wg.Wait()

	var (
		cands    []punchCandidate
		natHints = make(map[string]string)
	)
	if udpPrep != nil {
		cands = append(cands, udpPrep.candidates...)
		if udpPrep.natType != "" {
			natHints["udp"] = udpPrep.natType
		}
	}
	if tcpPrep != nil {
		cands = append(cands, tcpPrep.candidates...)
		if tcpPrep.natType != "" {
			natHints["tcp"] = tcpPrep.natType
		}
	}
	if len(natHints) > 0 {
		b.driver.setLocalNATHints(natHints)
	}
	if len(cands) == 0 {
		udpPrep.close()
		tcpPrep.close()
		return nil, errPunchNoCandidates
	}

	issuerID := ""
	if plan.Ticket != nil {
		issuerID = plan.Ticket.IssuerPeerID
	}
	readyResp, err := b.driver.callPunchReady(ctx, issuerID, plan.ProbeURLs, &punchReadyReq{
		PeerID:     b.driver.id.PeerID,
		Role:       "initiator",
		SessionID:  plan.SessionID,
		Ticket:     encodedTicket,
		Candidates: cands,
		NATHints:   natHints,
	})
	if err != nil {
		udpPrep.close()
		tcpPrep.close()
		return nil, err
	}
	if readyResp.SkipP2P {
		udpPrep.close()
		tcpPrep.close()
		return nil, errPunchSymmetricSkip
	}

	udpPeerCands := filterCandidatesByProto(readyResp.PeerCandidates, "udp")
	tcpPeerCands := filterCandidatesByProto(readyResp.PeerCandidates, "tcp")
	if len(udpPeerCands) == 0 {
		udpPrep.close()
		udpPrep = nil
	}
	if len(tcpPeerCands) == 0 {
		tcpPrep.close()
		tcpPrep = nil
	}
	if udpPrep == nil && tcpPrep == nil {
		return nil, errPunchNoCandidates
	}

	waitSyncLead(ctx, readyResp.StartAfterMs)

	punchCtx, punchCancel := context.WithTimeout(ctx, p2pPunchWindow)
	defer punchCancel()

	type punchWin struct {
		conn          net.Conn
		sess          dataMuxSession
		pathTransport string // "quic" | "tcp"
		peerAddr      string
		err           error
		kind          string // "udp" | "tcp"
	}
	resCh := make(chan punchWin, 2)
	launched := 0

	preferTCP := strings.EqualFold(plan.PreferredProto, "tcp") ||
		(plan.PreferredProto == "" && len(plan.Protos) > 0 && strings.EqualFold(plan.Protos[0], "tcp"))
	preferUDPExplicit := strings.EqualFold(plan.PreferredProto, "udp")

	var (
		udpDelay        time.Duration
		tcpDelay        time.Duration
		primaryFailedCh = make(chan struct{})
		primaryFailOnce sync.Once
	)
	if udpPrep != nil && tcpPrep != nil {
		switch {
		case preferTCP:
			udpDelay = p2pPreferTCPHeadStartDelay
		case preferUDPExplicit:
			tcpDelay = p2pPreferUDPHeadStartDelay
		default:
			tcpDelay = p2pAutoHeadStartDelay
		}
	}

	if udpPrep != nil {
		launched++
		go func(prep *udpPunchPrep, delay time.Duration) {
			if !waitPunchHeadStart(punchCtx, delay, primaryFailedCh) {
				prep.close()
				resCh <- punchWin{err: punchCtx.Err(), kind: "udp"}
				return
			}
			conn, sess, peerAddr, uerr := b.runUDPPunchInitiator(punchCtx, ctx, prep, udpPeerCands, plan, endpoint, encodedTicket)
			if uerr != nil && delay == 0 {
				primaryFailOnce.Do(func() { close(primaryFailedCh) })
			}
			resCh <- punchWin{conn: conn, sess: sess, pathTransport: "quic", peerAddr: peerAddr, err: uerr, kind: "udp"}
		}(udpPrep, udpDelay)
	}
	if tcpPrep != nil {
		launched++
		go func(prep *tcpPunchPrep, delay time.Duration) {
			if !waitPunchHeadStart(punchCtx, delay, primaryFailedCh) {
				prep.close()
				resCh <- punchWin{err: punchCtx.Err(), kind: "tcp"}
				return
			}
			conn, sess, peerAddr, terr := b.runTCPPunchInitiator(punchCtx, ctx, prep, tcpPeerCands, plan, endpoint, encodedTicket)
			if terr != nil && delay == 0 {
				primaryFailOnce.Do(func() { close(primaryFailedCh) })
			}
			resCh <- punchWin{conn: conn, sess: sess, pathTransport: "tcp", peerAddr: peerAddr, err: terr, kind: "tcp"}
		}(tcpPrep, tcpDelay)
	}

	var lastErr error
	for i := 0; i < launched; i++ {
		res := <-resCh
		if res.err == nil && res.conn != nil {
			punchCancel()
			if res.sess != nil {
				b.storePooledMux(plan.TargetPeerID, res.sess)
			}
			// Drain any losing goroutine asynchronously and close BOTH its stream and underlying mux session.
			remaining := launched - i - 1
			if remaining > 0 {
				go func(n int) {
					for j := 0; j < n; j++ {
						r := <-resCh
						if r.conn != nil {
							_ = r.conn.Close()
						}
						if r.sess != nil {
							_ = r.sess.Close()
						}
					}
				}(remaining)
			}
			b.driver.dataMetrics.punchOK.Add(1)
			if res.kind == "udp" {
				b.driver.dataMetrics.punchOKUDP.Add(1)
			} else {
				b.driver.dataMetrics.punchOKTCP.Add(1)
			}
			b.driver.dataMetrics.p2pStreams.Add(1)
			tracked := b.trackConn(plan.TargetPeerID, res.conn)
			return nxtransport.WrapConnWithMeta(tracked, nxtransport.StreamPathMeta{
				PathType:      "p2p",
				PathTransport: res.pathTransport,
				PeerAddr:      res.peerAddr,
				RemotePeerID:  plan.TargetPeerID,
			}), nil
		}
		switch res.kind {
		case "udp":
			b.driver.dataMetrics.punchTimeoutUDP.Add(1)
		case "tcp":
			b.driver.dataMetrics.punchTimeoutTCP.Add(1)
		}
		lastErr = res.err
	}
	b.driver.dataMetrics.punchTimeout.Add(1)
	if lastErr == nil {
		lastErr = ErrP2PFailed
	}
	return nil, lastErr
}

// acceptP2POffer executes Peer C's side of Signal-coordinated NAT-to-NAT hole-punching.
// It returns true if at least one P2P stream/connection was established with Peer A.
func (b *clusterDataBus) acceptP2POffer(ctx context.Context, offer *SessionIncoming) bool {
	if offer == nil || offer.Ticket == nil {
		return false
	}
	encodedTicket, err := EncodeSessionTicket(offer.Ticket)
	if err != nil {
		return false
	}

	wantUDP := hasStrFold(offer.Protos, "udp") && firstURLWithScheme(offer.ProbeURLs, "udp") != nil
	wantTCP := hasStrFold(offer.Protos, "tcp") && firstURLWithScheme(offer.ProbeURLs, "tcp") != nil
	if !wantUDP && !wantTCP {
		return false
	}

	var (
		udpPrep *udpPunchPrep
		tcpPrep *tcpPunchPrep
		wg      sync.WaitGroup
	)
	if wantUDP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if prep, err := b.prepareUDPPunch(ctx, offer.ProbeURLs, offer.AuxProbeURLs, offer.Ticket); err == nil {
				udpPrep = prep
			}
		}()
	}
	if wantTCP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if prep, err := b.prepareTCPPunch(ctx, offer.ProbeURLs, offer.AuxProbeURLs, offer.Ticket); err == nil {
				tcpPrep = prep
			}
		}()
	}
	wg.Wait()

	var (
		cands    []punchCandidate
		natHints = make(map[string]string)
	)
	if udpPrep != nil {
		cands = append(cands, udpPrep.candidates...)
		if udpPrep.natType != "" {
			natHints["udp"] = udpPrep.natType
		}
	}
	if tcpPrep != nil {
		cands = append(cands, tcpPrep.candidates...)
		if tcpPrep.natType != "" {
			natHints["tcp"] = tcpPrep.natType
		}
	}
	if len(natHints) > 0 {
		b.driver.setLocalNATHints(natHints)
	}
	if len(cands) == 0 {
		udpPrep.close()
		tcpPrep.close()
		return false
	}

	readyResp, err := b.driver.callPunchReady(ctx, offer.Ticket.IssuerPeerID, offer.ProbeURLs, &punchReadyReq{
		PeerID:     b.driver.id.PeerID,
		Role:       "responder",
		SessionID:  offer.SessionID,
		Ticket:     encodedTicket,
		Candidates: cands,
		NATHints:   natHints,
	})
	if err != nil || readyResp.SkipP2P {
		udpPrep.close()
		tcpPrep.close()
		return false
	}

	udpPeerCands := filterCandidatesByProto(readyResp.PeerCandidates, "udp")
	tcpPeerCands := filterCandidatesByProto(readyResp.PeerCandidates, "tcp")
	if len(udpPeerCands) == 0 {
		udpPrep.close()
		udpPrep = nil
	}
	if len(tcpPeerCands) == 0 {
		tcpPrep.close()
		tcpPrep = nil
	}
	if udpPrep == nil && tcpPrep == nil {
		return false
	}

	waitSyncLead(ctx, readyResp.StartAfterMs)

	punchCtx, punchCancel := context.WithTimeout(ctx, p2pPunchWindow)
	defer punchCancel()

	doneCh := make(chan bool, 2)
	launched := 0
	if udpPrep != nil {
		launched++
		go func(prep *udpPunchPrep) {
			doneCh <- b.runUDPPunchResponder(punchCtx, prep, udpPeerCands, offer)
		}(udpPrep)
	}
	if tcpPrep != nil {
		launched++
		go func(prep *tcpPunchPrep) {
			doneCh <- b.runTCPPunchResponder(punchCtx, prep, tcpPeerCands, offer)
		}(tcpPrep)
	}

	succeeded := false
	for i := 0; i < launched; i++ {
		if <-doneCh {
			succeeded = true
			punchCancel()
		}
	}
	return succeeded
}

func buildPunchCandidates(proto, observed string, localPort int) []punchCandidate {
	var out []punchCandidate
	seen := make(map[string]bool)
	add := func(addr, kind string) {
		addr = strings.TrimSpace(addr)
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, punchCandidate{Proto: proto, Addr: addr, Kind: kind})
	}
	if observed != "" {
		add(observed, "srflx")
	}
	if localPort > 0 {
		obsHost, _, _ := net.SplitHostPort(observed)
		if obsIP, err := netip.ParseAddr(obsHost); err == nil && obsIP.IsLoopback() {
			add(net.JoinHostPort(obsIP.String(), fmt.Sprintf("%d", localPort)), "host")
		}
		for _, ip := range localNonLoopbackIPs() {
			add(net.JoinHostPort(ip, fmt.Sprintf("%d", localPort)), "host")
		}
	}
	return out
}

func localNonLoopbackIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualContainerIface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				out = append(out, v4.String())
			}
		}
	}
	return out
}

func isVirtualContainerIface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, pfx := range []string{"docker", "veth", "br-", "virbr", "cni", "flannel", "kube", "podman"} {
		if strings.HasPrefix(n, pfx) {
			return true
		}
	}
	return false
}

func filterCandidatesByProto(cands []punchCandidate, proto string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, c := range cands {
		if !strings.EqualFold(c.Proto, proto) {
			continue
		}
		addr := strings.TrimSpace(c.Addr)
		if addr != "" && !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out
}

func firstURLWithScheme(urls []string, scheme string) *model.EndpointURL {
	for _, raw := range urls {
		u, err := model.NormalizeEndpointURL(raw, "tcp")
		if err != nil {
			continue
		}
		if strings.EqualFold(u.Scheme, scheme) {
			return &u
		}
	}
	return nil
}

func isIPv6Host(host string) bool {
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.Is6() && !ip.Is4In6()
}

func waitPunchHeadStart(ctx context.Context, delay time.Duration, wakeCh <-chan struct{}) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-wakeCh:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func waitSyncLead(ctx context.Context, startAfterMs int64) {
	if startAfterMs <= 0 {
		return
	}
	if startAfterMs > 250 {
		startAfterMs = 250
	}
	t := time.NewTimer(time.Duration(startAfterMs) * time.Millisecond)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
