package forward

import (
	"context"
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

const (
	forwardProtoMagic      = byte(0x4E) // 'N'
	forwardProtoTCP        = byte(0x01)
	forwardProtoUDP        = byte(0x02)
	defaultForwardDialWait = 15 * time.Second
	defaultUDPIdleTimeout  = 60 * time.Second
	maxUDPDatagramBytes    = 65507
)

type forwardOutboundSpec struct {
	tag             string
	protocol        string // "direct" | "cluster" | "transport"
	target          string
	endpoint        string
	backend         string
	mode            string
	selector        string
	transportPolicy *model.ClusterTransportPolicy
}

type forwardRouteRule struct {
	inbounds map[string]bool
	networks map[string]bool
	outbound string
}

type forwardRouter struct {
	defaultOutbound string
	rules           []forwardRouteRule
}

func compileForwardRouter(fc *model.ForwardConfig) *forwardRouter {
	r := &forwardRouter{}
	if fc == nil {
		return r
	}
	if len(fc.Outbounds) > 0 {
		r.defaultOutbound = strings.TrimSpace(fc.Outbounds[0].Tag)
	}
	if fc.Routing == nil {
		return r
	}
	if def := strings.TrimSpace(fc.Routing.DefaultOutbound); def != "" {
		r.defaultOutbound = def
	}
	for _, rule := range fc.Routing.Rules {
		cr := forwardRouteRule{
			outbound: strings.TrimSpace(rule.Outbound),
		}
		if len(rule.Inbounds) > 0 {
			cr.inbounds = make(map[string]bool, len(rule.Inbounds))
			for _, in := range rule.Inbounds {
				if s := strings.TrimSpace(in); s != "" {
					cr.inbounds[s] = true
				}
			}
		}
		if len(rule.Networks) > 0 {
			cr.networks = make(map[string]bool, len(rule.Networks))
			for _, nw := range rule.Networks {
				if s := strings.ToLower(strings.TrimSpace(nw)); s != "" {
					cr.networks[s] = true
				}
			}
		}
		r.rules = append(r.rules, cr)
	}
	return r
}

func (r *forwardRouter) selectOutbound(inboundTag, network, inboundDefault string) string {
	netLower := strings.ToLower(strings.TrimSpace(network))
	for i := range r.rules {
		rule := &r.rules[i]
		if len(rule.inbounds) > 0 && !rule.inbounds[inboundTag] {
			continue
		}
		if len(rule.networks) > 0 && !rule.networks[netLower] {
			continue
		}
		return rule.outbound
	}
	if def := strings.TrimSpace(inboundDefault); def != "" {
		return def
	}
	return r.defaultOutbound
}

// forwardEngine executes native zero-VLESS L4 TCP/UDP port-forwarding rules directly over
// Nexxara's shared cluster data bus or instance-local transports.
type forwardEngine struct {
	ctx        context.Context
	cancel     context.CancelFunc
	instanceID string

	outbounds map[string]*forwardOutboundSpec
	router    *forwardRouter

	trMu       sync.RWMutex
	transports []*kernel.ManagedTransport
	keyMap     map[string]string

	closersMu sync.Mutex
	closers   []io.Closer

	inMonitor  netutil.Monitor
	outMonitor netutil.Monitor

	sessMu   sync.RWMutex
	sessions map[uint64]*activeForwardSession

	wg        sync.WaitGroup
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newForwardEngine(ctx context.Context, instanceID string, cfg *model.ServiceConfig) (kernel.Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("ext/forward: service config is nil")
	}
	fc, err := cfg.DecodeForwardConfig()
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	if instanceID == "" {
		instanceID = cfg.EffectiveInstanceID()
	}
	if instanceID == "" {
		instanceID = "forward-instance"
	}

	inMon, err := netutil.NewMonitor()
	if err != nil {
		cancel()
		return nil, err
	}
	outMon, err := netutil.NewMonitor()
	if err != nil {
		cancel()
		return nil, err
	}

	eng := &forwardEngine{
		ctx:        runCtx,
		cancel:     cancel,
		instanceID: instanceID,
		outbounds:  make(map[string]*forwardOutboundSpec, len(fc.Outbounds)),
		router:     compileForwardRouter(fc),
		keyMap:     make(map[string]string),
		inMonitor:  inMon,
		outMonitor: outMon,
		sessions:   make(map[uint64]*activeForwardSession),
		doneCh:     make(chan struct{}),
	}

	// 1. Instantiate any instance-local transports declared on this service.
	baseDir := model.GetBaseDirContext(ctx)
	for _, tcfg := range cfg.EffectiveTransports() {
		mt, err := kernel.DefaultRegistry().BuildTransport(runCtx, instanceID, baseDir, tcfg)
		if err != nil {
			_ = eng.Close()
			return nil, fmt.Errorf("ext/forward: transport %q: %w", tcfg.Name, err)
		}
		if err := nxtransport.DefaultRegistry().Replace(mt.RegKey, mt.Transport); err != nil {
			_ = mt.Transport.Close()
			_ = eng.Close()
			return nil, fmt.Errorf("ext/forward: register transport %q: %w", mt.RegKey, err)
		}
		eng.transports = append(eng.transports, mt)
		eng.keyMap[tcfg.Name] = mt.RegKey
	}

	// 2. Index explicitly declared outbounds.
	for _, ob := range fc.Outbounds {
		proto, err := model.NormalizeForwardOutboundProtocol(ob.Protocol)
		if err != nil {
			_ = eng.Close()
			return nil, err
		}
		tag := strings.TrimSpace(ob.Tag)
		eng.outbounds[tag] = &forwardOutboundSpec{
			tag:             tag,
			protocol:        proto,
			target:          strings.TrimSpace(ob.Target),
			endpoint:        strings.TrimSpace(ob.Endpoint),
			backend:         eng.resolveBackendKey(ob.Backend),
			mode:            strings.TrimSpace(ob.Mode),
			selector:        strings.TrimSpace(ob.Selector),
			transportPolicy: ob.TransportPolicy.Clone(),
		}
	}

	// 3. Start all declared inbounds (cluster/transport endpoints first, then local listeners).
	for i, in := range fc.Inbounds {
		proto, err := model.NormalizeForwardInboundProtocol(in.Protocol)
		if err != nil {
			_ = eng.Close()
			return nil, err
		}
		if proto == "cluster" || proto == "transport" {
			if err := eng.startTunnelInbound(i, in); err != nil {
				_ = eng.Close()
				return nil, err
			}
		}
	}
	for i, in := range fc.Inbounds {
		proto, err := model.NormalizeForwardInboundProtocol(in.Protocol)
		if err != nil {
			_ = eng.Close()
			return nil, err
		}
		if proto == "listen" {
			if err := eng.startListenInbound(i, in); err != nil {
				_ = eng.Close()
				return nil, err
			}
		}
	}

	return eng, nil
}

func (e *forwardEngine) selectOutbound(inboundTag, network, inboundDefault string) (*forwardOutboundSpec, error) {
	tag := e.router.selectOutbound(inboundTag, network, inboundDefault)
	if ob, ok := e.outbounds[tag]; ok {
		return ob, nil
	}
	return nil, fmt.Errorf("ext/forward: unknown outbound %q", tag)
}

func (e *forwardEngine) resolveBackendKey(raw string) string {
	b := strings.TrimSpace(raw)
	if b != "" {
		if mapped, ok := e.keyMap[b]; ok {
			return mapped
		}
		return b
	}
	e.trMu.RLock()
	defer e.trMu.RUnlock()
	if len(e.transports) == 1 {
		return e.transports[0].RegKey
	}
	return ""
}

func (e *forwardEngine) addCloser(c io.Closer) {
	if c == nil {
		return
	}
	e.closersMu.Lock()
	e.closers = append(e.closers, c)
	e.closersMu.Unlock()
}

func (e *forwardEngine) trackSession(rec model.LocalSessionRecord) *activeForwardSession {
	rec.InstanceID = e.instanceID
	s := globalForwardSessions.start(rec)
	e.sessMu.Lock()
	e.sessions[s.rec.ID] = s
	e.sessMu.Unlock()
	return s
}

func (e *forwardEngine) finishSession(s *activeForwardSession) {
	if s == nil {
		return
	}
	e.sessMu.Lock()
	delete(e.sessions, s.rec.ID)
	e.sessMu.Unlock()
	globalForwardSessions.finish(s)
}

func (e *forwardEngine) startListenInbound(idx int, in model.ForwardInboundConfig) error {
	nets, err := model.EffectiveForwardNetworks(in.Networks)
	if err != nil {
		return err
	}
	tag := strings.TrimSpace(in.Tag)
	if tag == "" {
		tag = fmt.Sprintf("inbound-%d", idx)
	}
	for _, nw := range nets {
		ob, err := e.selectOutbound(tag, nw, in.DefaultOutbound)
		if err != nil {
			return err
		}
		switch nw {
		case "tcp":
			if err := e.startListenTCP(tag, in, ob); err != nil {
				return err
			}
		case "udp":
			if err := e.startListenUDP(tag, in, ob); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *forwardEngine) buildOutboundDialOpts(ob *forwardOutboundSpec) nxtransport.DialOptions {
	opts := nxtransport.DialOptions{
		InstanceID:      e.instanceID,
		EndpointKey:     ob.endpoint,
		Target:          ob.target,
		Mode:            nxtransport.Mode(ob.mode),
		Backend:         ob.backend,
		TransportPolicy: ob.transportPolicy,
	}
	md := map[string]string{}
	if opts.EndpointKey != "" {
		md["targetEndpoint"] = opts.EndpointKey
	}
	if ob.selector != "" {
		md["selector"] = ob.selector
	}
	if len(md) > 0 {
		opts.Metadata = md
	}
	return opts
}

func (e *forwardEngine) startListenTCP(tag string, in model.ForwardInboundConfig, ob *forwardOutboundSpec) error {
	ln, err := (&net.ListenConfig{}).Listen(e.ctx, "tcp", strings.TrimSpace(in.Listen))
	if err != nil {
		return fmt.Errorf("ext/forward: listen tcp %s: %w", in.Listen, err)
	}
	e.addCloser(ln)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			clientConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			e.wg.Add(1)
			go func(cc net.Conn) {
				defer e.wg.Done()
				e.handleListenTCPConn(tag, ob, cc)
			}(clientConn)
		}
	}()
	return nil
}

func (e *forwardEngine) handleListenTCPConn(tag string, ob *forwardOutboundSpec, clientConn net.Conn) {
	defer func() { _ = clientConn.Close() }()

	var (
		upConn net.Conn
		meta   nxtransport.StreamPathMeta
		err    error
	)
	if ob.protocol == "direct" {
		upConn, err = (&net.Dialer{Timeout: defaultForwardDialWait}).DialContext(e.ctx, "tcp", ob.target)
		meta = nxtransport.StreamPathMeta{PathType: "direct", PathTransport: "tcp", PeerAddr: ob.target}
	} else {
		dCtx, cancel := context.WithTimeout(e.ctx, defaultForwardDialWait)
		var stream nxtransport.StreamConn
		stream, err = nxtransport.DefaultRegistry().DialStream(dCtx, e.buildOutboundDialOpts(ob))
		cancel()
		if err == nil {
			// Write 2-byte protocol header identifying a raw TCP stream over Nexxara tunnel.
			if herr := writeProtoHeader(stream, forwardProtoTCP); herr != nil {
				_ = stream.Close()
				return
			}
			meta = extractStreamMeta(stream)
			upConn = stream
		}
	}
	if err != nil {
		if l := logger.GetLogger(e.ctx); l != nil {
			l.Warn("forward tcp dial failed", "instanceId", e.instanceID, "inbound", tag, "outbound", ob.tag, "target", ob.target, "err", err)
		}
		return
	}
	defer func() { _ = upConn.Close() }()

	peerID := meta.RemotePeerID
	if peerID == "" {
		peerID = ob.target
	}
	sess := e.trackSession(model.LocalSessionRecord{
		Network:       "tcp",
		SrcAddr:       clientConn.RemoteAddr().String(),
		DstAddr:       ob.target,
		InboundTag:    tag,
		OutboundTag:   ob.tag,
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

func (e *forwardEngine) Serve() error {
	if l := logger.GetLogger(e.ctx); l != nil {
		e.trMu.RLock()
		trCount := len(e.transports)
		e.trMu.RUnlock()
		l.Info("forward instance started", "instanceId", e.instanceID, "transports", trCount)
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

func (e *forwardEngine) Close() error {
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

func (e *forwardEngine) Monitor() (netutil.MonitorInfo, netutil.MonitorInfo) {
	return e.inMonitor.Info(), e.outMonitor.Info()
}

func (e *forwardEngine) SessionStatusCount() map[uint64]string {
	e.sessMu.RLock()
	defer e.sessMu.RUnlock()
	out := make(map[uint64]string, len(e.sessions))
	for id, s := range e.sessions {
		out[id] = s.rec.Network + ":" + s.rec.DstAddr
	}
	return out
}

func (e *forwardEngine) SessionView(id uint64) *model.SessionView {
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

func (e *forwardEngine) TransportStatus() []model.TransportStatusView {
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
