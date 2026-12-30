package cluster

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func (f *FederationDriver) handleProbeConn(conn net.Conn, callerPeerID, transportProto string) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var req probeReq
	if err := readFramedJSON(conn, &req); err != nil {
		_ = conn.Close()
		return
	}
	if req.Ticket != "" {
		ticket, err := DecodeSessionTicket(req.Ticket)
		if err != nil {
			_ = conn.Close()
			return
		}
		if err := VerifySessionTicket(ticket, f.trustedSignalKeys(), f.adjustedNowForIssuer(ticket.IssuerPeerID, time.Now())); err != nil {
			_ = conn.Close()
			return
		}
		if callerPeerID != "" && callerPeerID != ticket.PeerA && callerPeerID != ticket.PeerC {
			_ = conn.Close()
			return
		}
	}
	_ = writeFramedJSON(conn, &probeResp{
		ObservedAddr: conn.RemoteAddr().String(),
		Proto:        transportProto,
	})
	closeAfterResponse(conn)
}

// ProbeEndpoint opens an independent ALPN nexxara-probe/1 connection to probeURL and returns
// the remote-observed external host:port for this socket.
func (f *FederationDriver) ProbeEndpoint(ctx context.Context, probeURL string, ticket *SessionTicket, localAddr string, reusePort bool) (string, error) {
	conn, _, err := f.dialEndpointConn(ctx, probeURL, alpnProbe, localAddr, reusePort)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	return runProbeExchange(ctx, conn, ticket)
}

func runProbeExchange(ctx context.Context, conn net.Conn, ticket *SessionTicket) (string, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	var req probeReq
	if ticket != nil {
		enc, err := EncodeSessionTicket(ticket)
		if err != nil {
			return "", err
		}
		req.Ticket = enc
	}
	if err := writeFramedJSON(conn, &req); err != nil {
		return "", err
	}
	var resp probeResp
	if err := readFramedJSON(conn, &resp); err != nil {
		return "", err
	}
	return resp.ObservedAddr, nil
}

// ProbeNATMapping probes primaryURL (and optional same-IP auxURL from the same local source port)
// to determine per-protocol NAT mapping behavior: "cone", "symmetric", or "unknown" (when auxURL is empty).
func (f *FederationDriver) ProbeNATMapping(ctx context.Context, primaryURL, auxURL string, ticket *SessionTicket) (observedPrimary string, natType string, err error) {
	_, obs1, _, nt, _, err := f.probeNATMappingDetail(ctx, primaryURL, auxURL, ticket)
	return obs1, nt, err
}

func (f *FederationDriver) probeNATMappingDetail(ctx context.Context, primaryURL, auxURL string, ticket *SessionTicket) (localAddr, observedPrimary, observedAux, natType string, auxErr error, err error) {
	pu, err := model.NormalizeEndpointURL(primaryURL, "tcp")
	if err != nil {
		return "", "", "", "unknown", nil, err
	}
	if strings.TrimSpace(auxURL) == "" {
		conn, _, derr := f.dialEndpointConn(ctx, pu.String(), alpnProbe, "", false)
		if derr != nil {
			return "", "", "", "unknown", nil, derr
		}
		if conn.LocalAddr() != nil {
			localAddr = conn.LocalAddr().String()
		}
		obs, perr := runProbeExchange(ctx, conn, ticket)
		_ = conn.Close()
		return localAddr, obs, "", "unknown", nil, perr
	}
	au, err := model.NormalizeEndpointURL(auxURL, pu.Scheme)
	if err != nil {
		return "", "", "", "unknown", nil, err
	}
	if au.Scheme != pu.Scheme {
		return "", "", "", "unknown", nil, fmt.Errorf("cluster: auxProbe scheme %q does not match primary %q", au.Scheme, pu.Scheme)
	}

	switch pu.Scheme {
	case "udp":
		// Share ONE local UDP socket & QUIC transport across both probes so the NAT maps the same local port.
		udpNet := "udp4"
		bindIP := net.IPv4zero
		if isIPv6Host(pu.Host) {
			udpNet = "udp6"
			bindIP = net.IPv6zero
		}
		pc, perr := net.ListenUDP(udpNet, &net.UDPAddr{IP: bindIP, Port: 0})
		if perr != nil {
			return "", "", "", "unknown", nil, perr
		}
		if pc.LocalAddr() != nil {
			localAddr = pc.LocalAddr().String()
		}
		tr := &quic.Transport{Conn: pc}
		defer func() {
			_ = tr.Close()
			_ = pc.Close()
		}()
		obs1, err1 := f.probeQUICOnTransport(ctx, tr, pu.HostPort(), ticket)
		if err1 != nil {
			return localAddr, "", "", "unknown", nil, err1
		}
		obs2, err2 := f.probeQUICOnTransport(ctx, tr, au.HostPort(), ticket)
		if err2 != nil && ctx.Err() == nil && !errors.Is(err2, context.DeadlineExceeded) {
			// Retry once on transient non-timeout QUIC stream errors (e.g. peer closed early on WAN jitter).
			if retryObs, retryErr := f.probeQUICOnTransport(ctx, tr, au.HostPort(), ticket); retryErr == nil {
				obs2, err2 = retryObs, nil
			}
		}
		if err2 != nil {
			return localAddr, obs1, "", "unknown", err2, nil
		}
		return localAddr, obs1, obs2, classifyObservedMapping(obs1, obs2), nil, nil

	case "tcp":
		// Use SO_REUSEADDR + SO_REUSEPORT to probe primary and aux from the exact same local TCP port.
		conn1, _, err1 := f.dialEndpointConn(ctx, pu.String(), alpnProbe, "", true)
		if err1 != nil {
			return "", "", "", "unknown", nil, err1
		}
		if conn1.LocalAddr() != nil {
			localAddr = conn1.LocalAddr().String()
		}
		obs1, err1 := runProbeExchange(ctx, conn1, ticket)
		_ = conn1.Close()
		if err1 != nil {
			return localAddr, "", "", "unknown", nil, err1
		}
		obs2, err2 := f.ProbeEndpoint(ctx, au.String(), ticket, localAddr, true)
		if err2 != nil {
			return localAddr, obs1, "", "unknown", err2, nil
		}
		return localAddr, obs1, obs2, classifyObservedMapping(obs1, obs2), nil, nil

	default:
		return "", "", "", "unknown", nil, fmt.Errorf("cluster: unsupported probe scheme %q", pu.Scheme)
	}
}

type natProbeSignalTarget struct {
	peerID      string
	nodeName    string
	primaryURLs []string
	auxURLs     []string
	rttMs       int64
}

func (f *FederationDriver) selectSignalTargetForNATProbe() (*natProbeSignalTarget, bool) {
	selfAddrs := f.selfAddrSet()
	var cands []natProbeSignalTarget
	if f.routes != nil {
		for _, v := range f.routes.Views(nil) {
			if v.IsSelf || v.State != model.ClusterNodeOnline || v.Reachability == "outbound_only" {
				continue
			}
			if !hasStrFold(v.Infra, model.ClusterInfraSignal) {
				continue
			}
			var prim []string
			seen := make(map[string]bool)
			for _, raw := range append(append([]string(nil), v.ControlAddrs...), v.ControlAddr) {
				a := strings.TrimSpace(raw)
				if a == "" || selfAddrs[a] || seen[a] {
					continue
				}
				seen[a] = true
				prim = append(prim, a)
			}
			if len(prim) == 0 {
				continue
			}
			var aux []string
			seenAux := make(map[string]bool)
			for _, raw := range v.AuxProbeURLs {
				a := strings.TrimSpace(raw)
				if a == "" || selfAddrs[a] || seenAux[a] {
					continue
				}
				seenAux[a] = true
				aux = append(aux, a)
			}
			rtt := v.RTTMs
			if rtt <= 0 {
				rtt = 1000
			}
			cands = append(cands, natProbeSignalTarget{
				peerID:      v.PeerID,
				nodeName:    v.NodeName,
				primaryURLs: prim,
				auxURLs:     aux,
				rttMs:       rtt,
			})
		}
	}
	if len(cands) > 0 {
		sort.Slice(cands, func(i, j int) bool {
			hi := len(cands[i].auxURLs) > 0
			hj := len(cands[j].auxURLs) > 0
			if hi != hj {
				return hi
			}
			if cands[i].rttMs != cands[j].rttMs {
				return cands[i].rttMs < cands[j].rttMs
			}
			return cands[i].peerID < cands[j].peerID
		})
		return &cands[0], true
	}

	// Fallback to configured seed addresses (useful for leaf peers whose scoped route view may omit seeds).
	for _, s := range f.currentSeeds() {
		var prim []string
		for _, a := range s.EffectiveAddrs() {
			a = strings.TrimSpace(a)
			if a != "" && !selfAddrs[a] {
				prim = append(prim, a)
			}
		}
		if len(prim) > 0 {
			return &natProbeSignalTarget{
				peerID:      s.PeerID,
				nodeName:    s.Name,
				primaryURLs: prim,
			}, true
		}
	}
	return nil, false
}

func isDirectPublicObserved(localAddr, observed string) bool {
	obsHost, obsPort, err1 := net.SplitHostPort(strings.TrimSpace(observed))
	_, locPort, err2 := net.SplitHostPort(strings.TrimSpace(localAddr))
	if err1 != nil || err2 != nil || obsPort != locPort {
		return false
	}
	obsIP, err := netip.ParseAddr(strings.Trim(obsHost, "[]"))
	if err != nil {
		return false
	}
	obsIP = obsIP.Unmap()
	if !obsIP.IsGlobalUnicast() || obsIP.IsPrivate() {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isVirtualContainerIface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			localIP, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			if localIP.Unmap() == obsIP {
				return true
			}
		}
	}
	return false
}

// ProbeNAT performs an on-demand active UDP/QUIC and TCP NAT reflection probe against an online
// remote Signal peer (using primary + optional auxProbe dual-port reflection) and returns a
// structured NAT type and P2P readiness report.
func (f *FederationDriver) ProbeNAT(ctx context.Context) (*model.ClusterNATProbeResult, error) {
	target, ok := f.selectSignalTargetForNATProbe()
	if !ok {
		return nil, fmt.Errorf("%w: no remote signal peer available for external NAT probe", ErrSignalDisabled)
	}

	reach := f.currentReachability()
	probeProto := func(proto string) (*model.ClusterNATProtoProbeResult, string) {
		res := &model.ClusterNATProtoProbeResult{
			Proto:      proto,
			NATType:    "unknown",
			P2PCapable: "no",
		}
		primary := firstURLWithScheme(target.primaryURLs, proto)
		if primary == nil {
			res.Error = fmt.Sprintf("signal peer does not expose a %s probe endpoint", proto)
			return res, ""
		}
		res.Supported = true
		res.PrimaryURL = primary.String()
		auxStr := ""
		if aux := firstURLWithScheme(target.auxURLs, proto); aux != nil {
			auxStr = aux.String()
			res.AuxURL = auxStr
		}
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		start := time.Now()
		locAddr, obs1, obs2, natType, auxErr, err := f.probeNATMappingDetail(pCtx, primary.String(), auxStr, nil)
		res.LatencyMs = time.Since(start).Milliseconds()
		cancel()
		res.LocalAddr = locAddr
		if err != nil {
			res.Error = err.Error()
			return res, ""
		}
		res.ObservedPrimary = obs1
		res.ObservedAux = obs2
		if reach == "public" && isDirectPublicObserved(locAddr, obs1) {
			natType = "public"
		}
		res.NATType = natType
		switch natType {
		case "public", "cone":
			res.P2PCapable = "yes"
		case "symmetric":
			res.P2PCapable = "partial"
		default:
			res.P2PCapable = "unknown"
		}
		if auxErr != nil {
			return res, auxErr.Error()
		}
		return res, ""
	}

	var (
		udpRes    *model.ClusterNATProtoProbeResult
		tcpRes    *model.ClusterNATProtoProbeResult
		udpAuxErr string
		tcpAuxErr string
		wg        sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		udpRes, udpAuxErr = probeProto("udp")
	}()
	go func() {
		defer wg.Done()
		tcpRes, tcpAuxErr = probeProto("tcp")
	}()
	wg.Wait()

	hasAux := (udpRes != nil && udpRes.AuxURL != "") || (tcpRes != nil && tcpRes.AuxURL != "")
	var warnings []string
	if !hasAux {
		warnings = append(warnings, "Signal peer has no auxProbe configured; cannot distinguish Cone vs Symmetric NAT. Configure cluster.capabilities.signal.auxProbe on your Seed/Signal node for accurate classification.")
	} else {
		for _, r := range []*model.ClusterNATProtoProbeResult{udpRes, tcpRes} {
			if r != nil && r.Supported && r.ObservedPrimary != "" && r.AuxURL == "" && r.NATType == "unknown" {
				p := strings.ToUpper(r.Proto)
				warnings = append(warnings, fmt.Sprintf("%s auxProbe is not configured on Signal peer; %s NAT type cannot be classified as Cone vs Symmetric.", p, p))
			}
		}
	}
	if udpAuxErr != "" && udpRes != nil {
		warnings = append(warnings, fmt.Sprintf("UDP auxProbe %s failed: %s (primary reflection succeeded; check firewall rules)", udpRes.AuxURL, udpAuxErr))
	}
	if tcpAuxErr != "" && tcpRes != nil {
		warnings = append(warnings, fmt.Sprintf("TCP auxProbe %s failed: %s (primary reflection succeeded; check firewall rules or SO_REUSEPORT support)", tcpRes.AuxURL, tcpAuxErr))
	}
	if udpRes != nil && udpRes.Supported && udpRes.Error != "" && tcpRes != nil && tcpRes.ObservedPrimary != "" {
		warnings = append(warnings, "UDP/QUIC reflection probe failed (UDP may be blocked by firewall/ISP), but TCP reflection succeeded; TCP P2P fallback remains available.")
	}
	if udpRes != nil && udpRes.NATType == "symmetric" {
		warnings = append(warnings, "UDP Symmetric NAT detected: UDP P2P works with public/cone peers, while double-symmetric pairs fall back to E2EE relay.")
	}
	if tcpRes != nil && tcpRes.NATType == "symmetric" {
		warnings = append(warnings, "TCP Symmetric NAT detected: TCP P2P works with public/cone peers, while double-symmetric pairs fall back to E2EE relay.")
	}

	rankCap := func(capStr string) int {
		switch capStr {
		case "yes":
			return 3
		case "partial":
			return 2
		case "unknown":
			return 1
		default:
			return 0
		}
	}
	best := "no"
	for _, r := range []*model.ClusterNATProtoProbeResult{udpRes, tcpRes} {
		if r != nil && rankCap(r.P2PCapable) > rankCap(best) {
			best = r.P2PCapable
		}
	}

	var summary string
	switch best {
	case "yes":
		summary = fmt.Sprintf("P2P ready (udp=%s, tcp=%s)", udpRes.NATType, tcpRes.NATType)
	case "partial":
		summary = fmt.Sprintf("P2P partially supported: symmetric NAT (udp=%s, tcp=%s); works with public/cone peers, relay used for double-symmetric pairs", udpRes.NATType, tcpRes.NATType)
	case "unknown":
		summary = fmt.Sprintf("External reflection succeeded (udp=%s, tcp=%s), but NAT type is unknown without Signal auxProbe", udpRes.NATType, tcpRes.NATType)
	default:
		summary = "NAT reflection probe failed on all protocols; check network connectivity to Signal peer"
	}

	hints := make(map[string]string, 2)
	if udpRes != nil && udpRes.NATType != "" && udpRes.NATType != "unknown" {
		hints["udp"] = udpRes.NATType
	}
	if tcpRes != nil && tcpRes.NATType != "" && tcpRes.NATType != "unknown" {
		hints["tcp"] = tcpRes.NATType
	}
	if len(hints) > 0 {
		f.setLocalNATHints(hints)
		go func() {
			rCtx, cancel := context.WithTimeout(f.lifecycleCtx(), 5*time.Second)
			defer cancel()
			_ = f.ReportNATHints(rCtx, hints)
		}()
	}

	return &model.ClusterNATProbeResult{
		PeerID:         f.id.PeerID,
		Reachability:   reach,
		SignalPeerID:   target.peerID,
		SignalNodeName: target.nodeName,
		HasAuxProbe:    hasAux,
		UDP:            udpRes,
		TCP:            tcpRes,
		P2PReady:       best,
		Summary:        summary,
		Warnings:       warnings,
		ProbedAt:       time.Now().UTC(),
	}, nil
}

func (f *FederationDriver) probeQUICOnTransport(ctx context.Context, tr *quic.Transport, hostPort string, ticket *SessionTicket) (string, error) {
	clientTLS, err := f.buildClusterClientTLS(alpnProbe, nil)
	if err != nil {
		return "", err
	}
	ra, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		return "", err
	}
	qconn, err := tr.Dial(ctx, ra, clientTLS, clusterQuicConfig())
	if err != nil {
		return "", err
	}
	st, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		_ = qconn.CloseWithError(1, "open stream failed")
		return "", err
	}
	nc := &quicStreamNetConn{conn: qconn, stream: st}
	defer func() { _ = nc.Close() }()
	return runProbeExchange(ctx, nc, ticket)
}

func classifyObservedMapping(obs1, obs2 string) string {
	_, p1, err1 := net.SplitHostPort(obs1)
	_, p2, err2 := net.SplitHostPort(obs2)
	if err1 != nil || err2 != nil {
		return "unknown"
	}
	if p1 == p2 {
		return "cone"
	}
	return "symmetric"
}

func intersectProtos(available, requested []string) []string {
	if len(requested) == 0 {
		return append([]string(nil), available...)
	}
	avail := make(map[string]bool, len(available))
	for _, p := range available {
		avail[strings.ToLower(strings.TrimSpace(p))] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range requested {
		p = strings.ToLower(strings.TrimSpace(p))
		if avail[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func filterURLsMatchingProtos(urls, protos []string) []string {
	allowed := make(map[string]bool, len(protos))
	for _, p := range protos {
		allowed[strings.ToLower(strings.TrimSpace(p))] = true
	}
	var out []string
	for _, raw := range urls {
		u, err := model.NormalizeEndpointURL(raw, "tcp")
		if err != nil {
			continue
		}
		if len(allowed) == 0 || allowed[u.Scheme] {
			out = append(out, u.String())
		}
	}
	return out
}

func allProtosDoubleSymmetric(protos []string, hintsA, hintsC map[string]string) bool {
	if len(protos) == 0 {
		return false
	}
	for _, p := range protos {
		if hintsA[p] != "symmetric" || hintsC[p] != "symmetric" {
			return false
		}
	}
	return true
}

func preferNonSymmetricProtos(protos []string, hintsA, hintsC map[string]string) []string {
	var good, bad []string
	for _, p := range protos {
		if hintsA[p] == "symmetric" && hintsC[p] == "symmetric" {
			bad = append(bad, p)
		} else {
			good = append(good, p)
		}
	}
	return append(good, bad...)
}

func newRandomSessionID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "s-" + hex.EncodeToString(b[:])
}
