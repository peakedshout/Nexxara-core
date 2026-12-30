package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

var errProxyBlocked = errors.New("ext/proxy: destination blocked by routing policy")

type inboundSpec struct {
	tag             string
	protocol        string // "mixed" | "socks5" | "http"
	listen          string
	enableUDP       bool
	auth            *model.ProxyAuthConfig
	sniffEnable     bool
	sniffRouteOnly  bool
	defaultOutbound string
	idleTimeout     time.Duration
}

type outboundSpec struct {
	tag             string
	protocol        string // "direct" | "block" | "cluster" | "transport"
	target          string
	endpoint        string
	backend         string
	mode            string
	selector        string
	transportPolicy *model.ClusterTransportPolicy
	blockPrivate    bool
	allowed         []domainMatcher
	blocked         []domainMatcher
	dialTimeout     time.Duration
}

func (o *outboundSpec) allowHost(host string) bool {
	if len(o.blocked) > 0 && matchAnyDomain(o.blocked, host) {
		return false
	}
	if len(o.allowed) > 0 && !matchAnyDomain(o.allowed, host) {
		return false
	}
	return true
}

type proxyEngine struct {
	ctx             context.Context
	cancel          context.CancelFunc
	instanceID      string
	cfg             *model.ProxyConfig
	router          *proxyRouter
	outbounds       map[string]*outboundSpec
	defaultOutbound string

	trMu          sync.RWMutex
	transports    []*kernel.ManagedTransport
	localBackends map[string]string

	closersMu sync.Mutex
	closers   []io.Closer

	sessMu   sync.RWMutex
	sessions map[uint64]*activeProxySession

	inMonitor  netutil.Monitor
	outMonitor netutil.Monitor

	doneCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newProxyEngine(ctx context.Context, instanceID string, cfg *model.ServiceConfig) (kernel.Engine, error) {
	if cfg == nil {
		return nil, errors.New("ext/proxy: missing service config")
	}
	pc, err := cfg.DecodeProxyConfig()
	if err != nil {
		return nil, err
	}
	engCtx, cancel := context.WithCancel(ctx)
	if instanceID == "" {
		instanceID = cfg.EffectiveInstanceID()
	}
	if instanceID == "" {
		instanceID = "proxy-instance"
	}
	inMon, err := netutil.NewMonitor()
	if err != nil {
		cancel()
		return nil, err
	}
	outMon, err := netutil.NewMonitor()
	if err != nil {
		inMon.Dead()
		cancel()
		return nil, err
	}
	baseDir := model.GetBaseDirContext(ctx)
	router, err := compileProxyRouterWithBaseDir(pc, baseDir)
	if err != nil {
		inMon.Dead()
		outMon.Dead()
		cancel()
		return nil, err
	}
	e := &proxyEngine{
		ctx:           engCtx,
		cancel:        cancel,
		instanceID:    instanceID,
		cfg:           pc,
		router:        router,
		outbounds:     make(map[string]*outboundSpec),
		localBackends: make(map[string]string),
		sessions:      make(map[uint64]*activeProxySession),
		inMonitor:     inMon,
		outMonitor:    outMon,
		doneCh:        make(chan struct{}),
	}

	// Initialize any instance-local transport backends declared in ServiceConfig.Transports.
	for _, tcfg := range cfg.EffectiveTransports() {
		mt, err := kernel.DefaultRegistry().BuildTransport(engCtx, instanceID, baseDir, tcfg)
		if err != nil {
			_ = e.Close()
			return nil, fmt.Errorf("ext/proxy: transport %q: %w", tcfg.Name, err)
		}
		if err := nxtransport.DefaultRegistry().Replace(mt.RegKey, mt.Transport); err != nil {
			if mt.Transport != nil {
				_ = mt.Transport.Close()
			}
			_ = e.Close()
			return nil, fmt.Errorf("ext/proxy: register transport %q: %w", tcfg.Name, err)
		}
		e.trMu.Lock()
		e.transports = append(e.transports, mt)
		e.localBackends[strings.TrimSpace(tcfg.Name)] = mt.RegKey
		e.trMu.Unlock()
	}

	for _, ob := range pc.Outbounds {
		proto, _ := model.NormalizeProxyOutboundProtocol(ob.Protocol)
		timeout := defaultProxyDialWait
		if ob.DialTimeoutSec > 0 {
			timeout = time.Duration(ob.DialTimeoutSec) * time.Second
		}
		tag := strings.TrimSpace(ob.Tag)
		if e.defaultOutbound == "" {
			e.defaultOutbound = tag
		}
		e.outbounds[tag] = &outboundSpec{
			tag:             tag,
			protocol:        proto,
			target:          strings.TrimSpace(ob.Target),
			endpoint:        strings.TrimSpace(ob.Endpoint),
			backend:         e.resolveBackendKey(ob.Backend),
			mode:            strings.TrimSpace(ob.Mode),
			selector:        strings.TrimSpace(ob.Selector),
			transportPolicy: ob.TransportPolicy.Clone(),
			blockPrivate:    ob.BlockPrivate,
			allowed:         compileDomainMatchers(ob.AllowedDomains),
			blocked:         compileDomainMatchers(ob.BlockedDomains),
			dialTimeout:     timeout,
		}
	}

	// Start cluster/transport inbounds first, then local listener inbounds.
	for i, in := range pc.Inbounds {
		proto, err := model.NormalizeProxyInboundProtocol(in.Protocol)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		if proto == "cluster" || proto == "transport" {
			if err := e.startClusterInbound(i, in); err != nil {
				_ = e.Close()
				return nil, err
			}
		}
	}
	for i, in := range pc.Inbounds {
		proto, err := model.NormalizeProxyInboundProtocol(in.Protocol)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		if proto != "cluster" && proto != "transport" {
			if err := e.startInbound(i, in); err != nil {
				_ = e.Close()
				return nil, err
			}
		}
	}
	return e, nil
}

func (e *proxyEngine) resolveBackendKey(raw string) string {
	b := strings.TrimSpace(raw)
	e.trMu.RLock()
	defer e.trMu.RUnlock()
	if b != "" {
		if regKey, ok := e.localBackends[b]; ok {
			return regKey
		}
		return b
	}
	if len(e.transports) == 1 {
		return e.transports[0].RegKey
	}
	return ""
}

func (e *proxyEngine) lookupOutbound(tag string) *outboundSpec {
	if ob, ok := e.outbounds[tag]; ok {
		return ob
	}
	return e.outbounds[e.defaultOutbound]
}

func (e *proxyEngine) addCloser(c io.Closer) {
	if c == nil {
		return
	}
	e.closersMu.Lock()
	e.closers = append(e.closers, c)
	e.closersMu.Unlock()
}

func (e *proxyEngine) trackSession(rec model.LocalSessionRecord) *activeProxySession {
	rec.InstanceID = e.instanceID
	s := globalProxySessions.start(rec)
	e.sessMu.Lock()
	e.sessions[s.rec.ID] = s
	e.sessMu.Unlock()
	return s
}

func (e *proxyEngine) finishSession(s *activeProxySession) {
	if s == nil {
		return
	}
	e.sessMu.Lock()
	delete(e.sessions, s.rec.ID)
	e.sessMu.Unlock()
	globalProxySessions.finish(s)
}

func (e *proxyEngine) startInbound(idx int, cfg model.ProxyInboundConfig) error {
	proto, err := model.NormalizeProxyInboundProtocol(cfg.Protocol)
	if err != nil {
		return err
	}
	tag := strings.TrimSpace(cfg.Tag)
	if tag == "" {
		tag = fmt.Sprintf("inbound-%d", idx)
	}
	enableUDP := true
	if cfg.UDP != nil {
		enableUDP = *cfg.UDP
	}
	idle := defaultUDPIdleTimeout
	if cfg.IdleTimeoutSec > 0 {
		idle = time.Duration(cfg.IdleTimeoutSec) * time.Second
	}
	spec := &inboundSpec{
		tag:             tag,
		protocol:        proto,
		listen:          strings.TrimSpace(cfg.Listen),
		enableUDP:       enableUDP && (proto == "mixed" || proto == "socks5"),
		auth:            cfg.Auth,
		sniffEnable:     cfg.Sniffing != nil && cfg.Sniffing.Enable,
		sniffRouteOnly:  cfg.Sniffing != nil && cfg.Sniffing.RouteOnly,
		defaultOutbound: strings.TrimSpace(cfg.DefaultOutbound),
		idleTimeout:     idle,
	}

	ln, err := (&net.ListenConfig{}).Listen(e.ctx, "tcp", spec.listen)
	if err != nil {
		return fmt.Errorf("ext/proxy: listen %s (%s): %w", spec.listen, spec.protocol, err)
	}
	e.addCloser(ln)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			e.wg.Add(1)
			go func(c net.Conn) {
				defer e.wg.Done()
				e.handleInboundConn(spec, c)
			}(conn)
		}
	}()
	return nil
}

func (e *proxyEngine) handleInboundConn(in *inboundSpec, conn net.Conn) {
	switch in.protocol {
	case "socks5":
		e.handleSocks5Conn(in, conn)
	case "http":
		e.handleHTTPProxyConn(in, conn)
	default: // "mixed": peek first byte to distinguish SOCKS5 (0x05) vs HTTP proxy
		stopPeekClose := context.AfterFunc(e.ctx, func() {
			_ = conn.Close()
		})
		_ = conn.SetReadDeadline(time.Now().Add(defaultProxyDialWait))
		var first [1]byte
		n, err := conn.Read(first[:])
		_ = conn.SetReadDeadline(time.Time{})
		stopPeekClose()
		if err != nil || n == 0 {
			_ = conn.Close()
			return
		}
		wrapped := newBufferedConn(conn, first[:1])
		if first[0] == socksVersion5 {
			e.handleSocks5Conn(in, wrapped)
		} else {
			e.handleHTTPProxyConn(in, wrapped)
		}
	}
}

func (e *proxyEngine) dispatchTCP(in *inboundSpec, clientConn net.Conn, rawDst targetAddr, sn sniffResult, onDialed func(error) error) {
	routeHost := rawDst.Host
	dialDst := rawDst
	if sn.Domain != "" {
		routeHost = sn.Domain
		if !in.sniffRouteOnly {
			dialDst.Host = sn.Domain
		}
	}

	if in.sniffEnable {
		switch sn.Protocol {
		case "tls":
			globalProxyMetrics.sniffTLS.Add(1)
		case "http":
			globalProxyMetrics.sniffHTTP.Add(1)
		default:
			globalProxyMetrics.sniffNone.Add(1)
		}
	}

	obTag := e.router.selectOutboundContext(e.ctx, routeContext{
		Inbound:  in.tag,
		Network:  "tcp",
		Protocol: sn.Protocol,
		Host:     routeHost,
		RawHost:  rawDst.Host,
		Port:     rawDst.Port,
	}, in.defaultOutbound)
	ob := e.lookupOutbound(obTag)
	if ob == nil || ob.protocol == "block" {
		globalProxyMetrics.reqBlock.Add(1)
		if onDialed != nil {
			_ = onDialed(errProxyBlocked)
		}
		return
	}
	if ob.protocol == "cluster" {
		globalProxyMetrics.reqCluster.Add(1)
	} else {
		globalProxyMetrics.reqDirect.Add(1)
	}

	dCtx, cancel := context.WithTimeout(e.ctx, ob.dialTimeout)
	upConn, meta, derr := e.dialOutboundTCP(dCtx, ob, dialDst)
	cancel()
	if onDialed != nil {
		if cbErr := onDialed(derr); cbErr != nil {
			if upConn != nil {
				_ = upConn.Close()
			}
			return
		}
	}
	if derr != nil {
		if l := logger.GetLogger(e.ctx); l != nil {
			l.Warn("proxy tcp dial failed", "instanceId", e.instanceID, "inbound", in.tag, "outbound", obTag, "dst", dialDst.String(), "err", derr)
		}
		return
	}
	defer func() { _ = upConn.Close() }()

	peerID := meta.RemotePeerID
	if peerID == "" {
		peerID = obTag
	}
	sessDst := dialDst.String()
	if sn.Domain != "" && in.sniffRouteOnly {
		sessDst = targetAddr{Host: sn.Domain, Port: rawDst.Port}.String()
	}
	sess := e.trackSession(model.LocalSessionRecord{
		Network:       "tcp",
		SrcAddr:       clientConn.RemoteAddr().String(),
		DstAddr:       sessDst,
		InboundTag:    in.tag,
		OutboundTag:   obTag,
		PeerID:        peerID,
		PathType:      meta.PathType,
		PathTransport: meta.PathTransport,
		PeerAddr:      meta.PeerAddr,
		RemotePeerID:  meta.RemotePeerID,
		RelayPeerID:   meta.RelayPeerID,
	})
	defer e.finishSession(sess)

	e.pipeTCP(clientConn, upConn, sess)
}

func (e *proxyEngine) buildClusterDialOpts(ob *outboundSpec) nxtransport.DialOptions {
	meta := map[string]string{}
	if ob.mode != "" {
		meta["dialMode"] = ob.mode
	}
	if ob.selector != "" {
		meta["selector"] = ob.selector
	}
	if ob.endpoint != "" {
		meta["targetEndpoint"] = ob.endpoint
	}
	return nxtransport.DialOptions{
		InstanceID:      e.instanceID,
		Backend:         ob.backend,
		Target:          ob.target,
		EndpointKey:     ob.endpoint,
		Mode:            nxtransport.Mode(ob.mode),
		TransportPolicy: ob.transportPolicy,
		Metadata:        meta,
	}
}

func (e *proxyEngine) dialOutboundTCP(ctx context.Context, ob *outboundSpec, dst targetAddr) (net.Conn, nxtransport.StreamPathMeta, error) {
	switch ob.protocol {
	case "direct":
		if !ob.allowHost(dst.Host) {
			return nil, nxtransport.StreamPathMeta{}, fmt.Errorf("%w: destination %s denied by outbound domain policy", errProxyBlocked, dst.Host)
		}
		conn, err := dialDirectChecked(ctx, "tcp", dst, ob.blockPrivate, ob.dialTimeout)
		if err != nil {
			return nil, nxtransport.StreamPathMeta{}, err
		}
		return conn, nxtransport.StreamPathMeta{PathType: "direct", PathTransport: "tcp", PeerAddr: dst.String()}, nil
	case "cluster":
		stream, err := nxtransport.DefaultRegistry().DialStream(ctx, e.buildClusterDialOpts(ob))
		if err != nil {
			return nil, nxtransport.StreamPathMeta{}, err
		}
		if err := writeProxyWireRequest(stream, proxyCmdTCP, dst); err != nil {
			_ = stream.Close()
			return nil, nxtransport.StreamPathMeta{}, err
		}
		_ = stream.SetReadDeadline(time.Now().Add(ob.dialTimeout))
		st, err := readProxyWireStatus(stream)
		_ = stream.SetReadDeadline(time.Time{})
		if err != nil {
			_ = stream.Close()
			return nil, nxtransport.StreamPathMeta{}, err
		}
		if st != proxyStatusOK {
			_ = stream.Close()
			if st == proxyStatusForbidden {
				return nil, nxtransport.StreamPathMeta{}, fmt.Errorf("%w: remote egress denied %s", errProxyBlocked, dst.String())
			}
			return nil, nxtransport.StreamPathMeta{}, fmt.Errorf("ext/proxy: remote egress failed to dial %s (status=%d)", dst.String(), st)
		}
		return stream, extractStreamMeta(stream), nil
	case "transport":
		// Dial the destination directly as a raw stream over a registered transport backend
		// (e.g., ssh_forward direct-tcpip to a stock OpenSSH server without Nexxara proxy framing).
		stream, err := nxtransport.DefaultRegistry().DialStream(ctx, nxtransport.DialOptions{
			InstanceID: e.instanceID,
			Backend:    ob.backend,
			Target:     dst.String(),
			Mode:       nxtransport.Mode(ob.mode),
		})
		if err != nil {
			return nil, nxtransport.StreamPathMeta{}, err
		}
		return stream, extractStreamMeta(stream), nil
	default:
		return nil, nxtransport.StreamPathMeta{}, errProxyBlocked
	}
}

func (e *proxyEngine) dialOutboundUDP(ctx context.Context, ob *outboundSpec, dst targetAddr) (net.Conn, bool, nxtransport.StreamPathMeta, error) {
	switch ob.protocol {
	case "direct":
		if !ob.allowHost(dst.Host) {
			return nil, false, nxtransport.StreamPathMeta{}, fmt.Errorf("%w: destination %s denied by outbound domain policy", errProxyBlocked, dst.Host)
		}
		conn, err := dialDirectChecked(ctx, "udp", dst, ob.blockPrivate, ob.dialTimeout)
		if err != nil {
			return nil, false, nxtransport.StreamPathMeta{}, err
		}
		return conn, false, nxtransport.StreamPathMeta{PathType: "direct", PathTransport: "udp", PeerAddr: dst.String()}, nil
	case "cluster":
		stream, err := nxtransport.DefaultRegistry().DialStream(ctx, e.buildClusterDialOpts(ob))
		if err != nil {
			return nil, false, nxtransport.StreamPathMeta{}, err
		}
		if err := writeProxyWireRequest(stream, proxyCmdUDP, dst); err != nil {
			_ = stream.Close()
			return nil, false, nxtransport.StreamPathMeta{}, err
		}
		_ = stream.SetReadDeadline(time.Now().Add(ob.dialTimeout))
		st, err := readProxyWireStatus(stream)
		_ = stream.SetReadDeadline(time.Time{})
		if err != nil {
			_ = stream.Close()
			return nil, false, nxtransport.StreamPathMeta{}, err
		}
		if st != proxyStatusOK {
			_ = stream.Close()
			return nil, false, nxtransport.StreamPathMeta{}, fmt.Errorf("ext/proxy: remote egress failed UDP dial %s (status=%d)", dst.String(), st)
		}
		return stream, true, extractStreamMeta(stream), nil
	default:
		return nil, false, nxtransport.StreamPathMeta{}, errProxyBlocked
	}
}

func (e *proxyEngine) Serve() error {
	if l := logger.GetLogger(e.ctx); l != nil {
		e.trMu.RLock()
		trCount := len(e.transports)
		e.trMu.RUnlock()
		l.Info("proxy instance started", "instanceId", e.instanceID, "inbounds", len(e.cfg.Inbounds), "outbounds", len(e.cfg.Outbounds), "transports", trCount)
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			e.inMonitor.RecordSpeed()
			e.outMonitor.RecordSpeed()
		case <-e.ctx.Done():
			_ = e.Close()
			return context.Cause(e.ctx)
		case <-e.doneCh:
			return nil
		}
	}
}

func (e *proxyEngine) Close() error {
	e.closeOnce.Do(func() {
		e.cancel()
		close(e.doneCh)
		e.closersMu.Lock()
		closers := append([]io.Closer(nil), e.closers...)
		e.closers = nil
		e.closersMu.Unlock()
		for _, c := range closers {
			_ = c.Close()
		}
		e.trMu.Lock()
		trs := append([]*kernel.ManagedTransport(nil), e.transports...)
		e.transports = nil
		e.trMu.Unlock()
		for _, mt := range trs {
			nxtransport.DefaultRegistry().Unregister(mt.RegKey)
			if mt.Transport != nil {
				_ = mt.Transport.Close()
			}
		}
		e.wg.Wait()
		if e.inMonitor != nil {
			e.inMonitor.Dead()
		}
		if e.outMonitor != nil {
			e.outMonitor.Dead()
		}
	})
	return nil
}

func (e *proxyEngine) Monitor() (netutil.MonitorInfo, netutil.MonitorInfo) {
	return e.inMonitor.Info(), e.outMonitor.Info()
}

func (e *proxyEngine) SessionStatusCount() map[uint64]string {
	e.sessMu.RLock()
	defer e.sessMu.RUnlock()
	out := make(map[uint64]string, len(e.sessions))
	for id, s := range e.sessions {
		out[id] = s.rec.Network + ":" + s.rec.DstAddr
	}
	return out
}

func (e *proxyEngine) SessionView(id uint64) *model.SessionView {
	e.sessMu.RLock()
	s, ok := e.sessions[id]
	e.sessMu.RUnlock()
	if !ok || s == nil {
		return nil
	}
	return &model.SessionView{
		Id:        s.rec.ID,
		Status:    s.rec.Status,
		CreatedAt: s.rec.StartedAt,
		InBound:   &model.SessionBoundView{Name: s.rec.InboundTag},
		OutBound:  &model.SessionBoundView{Name: s.rec.OutboundTag},
		Request: &model.SessionCallView{
			Call:    s.rec.Network + "://" + s.rec.DstAddr,
			Monitor: netutil.MonitorInfo{WCount: s.txBytes.Load()},
		},
		Response: &model.SessionCallView{
			Call:    s.rec.PathType,
			Monitor: netutil.MonitorInfo{RCount: s.rxBytes.Load()},
		},
	}
}

func (e *proxyEngine) TransportStatus() []model.TransportStatusView {
	e.trMu.RLock()
	trs := append([]*kernel.ManagedTransport(nil), e.transports...)
	e.trMu.RUnlock()
	out := make([]model.TransportStatusView, 0, len(trs))
	for _, mt := range trs {
		if mt.Status != nil {
			out = append(out, mt.Status(e.ctx))
			continue
		}
		out = append(out, model.TransportStatusView{
			Name:       mt.Name,
			Type:       mt.Kind,
			ActivePath: "running",
		})
	}
	return out
}
