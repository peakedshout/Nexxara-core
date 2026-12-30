package nxrpcbackend

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxnet"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const (
	headerStreamData   = "nexxara_v1_stream"
	headerRevRegister  = "nexxara_v1_rev_register"
	headerRevOpen      = "nexxara_v1_rev_open"
	authEndpointKey    = "nexxara_endpoint"
	authRevStreamToken = "nexxara_rev_token"
)

// Config configures an nxrpc-backed nxtransport.Transport for either forward
// (ModeNxRPC) or reverse (ModeNxRPCReverse) connectivity.
type Config struct {
	// NetworkConfigs specifies transport dial/listen stacks (e.g. tcp, quic, tls, ws).
	NetworkConfigs [][]model.NetworkConfig
	// CryptoConfigs specifies nxrpc-level encryption suites (e.g. aes-256-gcm).
	CryptoConfigs []model.CryptoConfig
	// HandshakeTimeout defaults to 3s when zero.
	HandshakeTimeout time.Duration
	// ReverseRole selects reverse tunnel role when using ModeNxRPCReverse:
	// "server" (public node listening for internal agent registration & dialing into agent)
	// or "client" (internal agent dialing out to server & accepting inbound streams).
	ReverseRole string
	// RegisterKey is the endpoint identifier advertised by a reverse client.
	RegisterKey string
}

// ForwardBackend implements nxtransport.Transport over standard forward nxrpc streams.
// One instance may serve ListenStream, DialStream, or both.
type ForwardBackend struct {
	ctx     context.Context
	cancel  context.CancelFunc
	cfg     Config
	timeout time.Duration

	mu        sync.Mutex
	server    *nxrpc.Server
	rawLns    []net.Listener
	listeners map[string]*streamListener
	client    *nxrpc.Client
	closed    bool
}

// NewForwardBackend builds a forward nxrpc transport backend.
func NewForwardBackend(ctx context.Context, cfg Config) (*ForwardBackend, error) {
	if len(cfg.NetworkConfigs) == 0 {
		return nil, model.ErrNilNetworkConfig
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	bCtx, cancel := context.WithCancel(ctx)
	return &ForwardBackend{
		ctx:       bCtx,
		cancel:    cancel,
		cfg:       cfg,
		timeout:   timeout,
		listeners: make(map[string]*streamListener),
	}, nil
}

// DialStream opens a multiplexed encrypted nxrpc stream to the configured server.
func (b *ForwardBackend) DialStream(ctx context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	cli, err := b.ensureClient()
	if err != nil {
		return nil, err
	}
	ep := opts.Target
	if opts.Metadata != nil && opts.Metadata["targetEndpoint"] != "" {
		ep = opts.Metadata["targetEndpoint"]
	}
	if ep == "" {
		ep = opts.EndpointKey
	}
	auth := nxrpc.GetStreamAuthInfo(ctx).Clone()
	auth.Set(authEndpointKey, ep)
	// Follow standard net.Dialer.DialContext semantics: caller ctx governs dialing only,
	// while the established stream's lifetime is bound to the backend (b.ctx) and Close().
	sctx := nxrpc.SetStreamAuthInfo(b.ctx, auth)

	type dialRes struct {
		st  nxrpc.Stream
		err error
	}
	resCh := make(chan dialRes, 1)
	go func() {
		st, serr := cli.Stream(sctx, headerStreamData)
		if serr != nil {
			resCh <- dialRes{err: serr}
			return
		}
		// Empty activation signal opens the stream without sending application payload.
		if serr = st.Send(nil); serr != nil {
			_ = st.Close()
			resCh <- dialRes{err: serr}
			return
		}
		resCh <- dialRes{st: st}
	}()

	select {
	case r := <-resCh:
		if r.err != nil {
			return nil, r.err
		}
		conn := nxrpc.NewStreamConn(r.st, nil, nil)
		return nxtransport.WrapConn(conn, string(nxtransport.ModeNxRPC)), nil
	case <-ctx.Done():
		go func() {
			if r := <-resCh; r.st != nil {
				_ = r.st.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// ListenStream starts the nxrpc server (once) and returns a virtual net.Listener
// receiving streams addressed to opts.EndpointKey.
func (b *ForwardBackend) ListenStream(ctx context.Context, opts nxtransport.ListenOptions) (net.Listener, error) {
	if err := b.ensureServer(); err != nil {
		return nil, err
	}
	key := opts.EndpointKey
	if key == "" {
		key = nxtransport.DefaultKey
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, net.ErrClosed
	}
	if _, exists := b.listeners[key]; exists {
		return nil, fmt.Errorf("nxrpcbackend: endpoint %q already listening", key)
	}
	addr := b.serverAddrLocked()
	ln := newStreamListener(addr, func() {
		b.mu.Lock()
		delete(b.listeners, key)
		b.mu.Unlock()
	})
	b.listeners[key] = ln
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = ln.Close()
			case <-ln.closedCh:
			}
		}()
	}
	return ln, nil
}

// Addr returns the first bound network listener address once ListenStream is active.
func (b *ForwardBackend) Addr() net.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.serverAddrLocked()
}

func (b *ForwardBackend) serverAddrLocked() net.Addr {
	if len(b.rawLns) > 0 {
		return b.rawLns[0].Addr()
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func (b *ForwardBackend) ensureClient() (*nxrpc.Client, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, net.ErrClosed
	}
	if b.client != nil {
		return b.client, nil
	}
	cryptos, err := buildCryptoConfigs(b.cfg.CryptoConfigs)
	if err != nil {
		return nil, err
	}
	dialFn, err := buildShareDialFunc(b.cfg.NetworkConfigs)
	if err != nil {
		return nil, err
	}
	cli, err := nxrpc.NewClient(&nxrpc.ClientConfig{
		Ctx:              b.ctx,
		HandshakeTimeout: b.timeout,
		CryptoList:       cryptos,
		ShareDialFunc:    dialFn,
	})
	if err != nil {
		return nil, err
	}
	b.client = cli
	return b.client, nil
}

func (b *ForwardBackend) ensureServer() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return net.ErrClosed
	}
	if b.server != nil {
		return nil
	}
	cryptos, err := buildCryptoConfigs(b.cfg.CryptoConfigs)
	if err != nil {
		return err
	}
	srv, err := nxrpc.NewServer(&nxrpc.ServerConfig{
		Ctx:              b.ctx,
		HandshakeTimeout: b.timeout,
		CryptoList:       cryptos,
	})
	if err != nil {
		return err
	}
	if err := srv.AddStreamHandler(headerStreamData, b.handleIncomingStream); err != nil {
		_ = srv.Close()
		return err
	}
	lns, err := buildListeners(b.ctx, b.cfg.NetworkConfigs)
	if err != nil {
		_ = srv.Close()
		return err
	}
	b.server = srv
	b.rawLns = lns
	for _, ln := range lns {
		go func(l net.Listener) {
			_ = srv.Serve(l)
		}(ln)
	}
	return nil
}

func (b *ForwardBackend) handleIncomingStream(st nxrpc.Stream) error {
	ep := nxrpc.GetStreamAuthInfo(st.Context()).Get(authEndpointKey)
	b.mu.Lock()
	ln := b.listeners[ep]
	if ln == nil {
		ln = b.listeners[nxtransport.DefaultKey]
	}
	if ln == nil && len(b.listeners) == 1 {
		for _, only := range b.listeners {
			ln = only
		}
	}
	b.mu.Unlock()
	if ln == nil {
		return fmt.Errorf("nxrpcbackend: no listener for endpoint %q", ep)
	}
	conn := nxrpc.NewStreamConn(st, ln.Addr(), nil)
	sc := nxtransport.WrapConn(conn, string(nxtransport.ModeNxRPC))
	if err := ln.enqueue(st.Context(), sc); err != nil {
		_ = sc.Close()
		return err
	}
	<-st.Context().Done()
	return nil
}

// Close stops all servers, clients, and virtual listeners.
func (b *ForwardBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	srv := b.server
	cli := b.client
	rawLns := b.rawLns
	lns := make([]*streamListener, 0, len(b.listeners))
	for _, ln := range b.listeners {
		lns = append(lns, ln)
	}
	b.listeners = make(map[string]*streamListener)
	b.mu.Unlock()

	b.cancel()
	for _, ln := range lns {
		_ = ln.Close()
	}
	for _, ln := range rawLns {
		_ = ln.Close()
	}
	if cli != nil {
		_ = cli.Close()
	}
	if srv != nil {
		_ = srv.Close()
	}
	return nil
}

// ReverseServerBackend runs on the reachable/public side of a ModeNxRPCReverse tunnel.
type pendingRevStream struct {
	ch   chan nxrpc.Stream
	done chan struct{}
}

// Internal agents register via ReverseRPC; DialStream asks the agent to open a stream back.
type ReverseServerBackend struct {
	ctx     context.Context
	cancel  context.CancelFunc
	timeout time.Duration
	server  *nxrpc.Server
	rawLns  []net.Listener

	mu      sync.Mutex
	agents  map[string]nxrpc.ReverseRpc
	pending map[string]*pendingRevStream
	closed  bool
}

type revRegisterMsg struct {
	EndpointKey string `json:"endpointKey"`
}

type revOpenMsg struct {
	Token string `json:"token"`
}

// NewReverseServerBackend starts the public-side reverse nxrpc listener immediately.
func NewReverseServerBackend(ctx context.Context, cfg Config) (*ReverseServerBackend, error) {
	if len(cfg.NetworkConfigs) == 0 {
		return nil, model.ErrNilNetworkConfig
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	cryptos, err := buildCryptoConfigs(cfg.CryptoConfigs)
	if err != nil {
		return nil, err
	}
	bCtx, cancel := context.WithCancel(ctx)
	b := &ReverseServerBackend{
		ctx:     bCtx,
		cancel:  cancel,
		timeout: timeout,
		agents:  make(map[string]nxrpc.ReverseRpc),
		pending: make(map[string]*pendingRevStream),
	}
	srv, err := nxrpc.NewServer(&nxrpc.ServerConfig{
		Ctx:              bCtx,
		HandshakeTimeout: timeout,
		CryptoList:       cryptos,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	if err := srv.AddReverseRpcHandler(headerRevRegister, b.handleRegister); err != nil {
		cancel()
		_ = srv.Close()
		return nil, err
	}
	if err := srv.AddStreamHandler(headerStreamData, b.handleReverseStream); err != nil {
		cancel()
		_ = srv.Close()
		return nil, err
	}
	lns, err := buildListeners(bCtx, cfg.NetworkConfigs)
	if err != nil {
		cancel()
		_ = srv.Close()
		return nil, err
	}
	b.server = srv
	b.rawLns = lns
	for _, ln := range lns {
		go func(l net.Listener) {
			_ = srv.Serve(l)
		}(ln)
	}
	return b, nil
}

// Addr returns the first bound network address for reverse clients to connect to.
func (b *ReverseServerBackend) Addr() net.Addr {
	if len(b.rawLns) > 0 {
		return b.rawLns[0].Addr()
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

// WaitRegistered blocks until an internal reverse agent registers under key or ctx expires.
func (b *ReverseServerBackend) WaitRegistered(ctx context.Context, key string) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		b.mu.Lock()
		_, ok := b.agents[key]
		b.mu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-b.ctx.Done():
			return b.ctx.Err()
		case <-ticker.C:
		}
	}
}

func (b *ReverseServerBackend) handleRegister(rr nxrpc.ReverseRpc) error {
	var msg revRegisterMsg
	if err := rr.Bind(&msg); err != nil {
		return err
	}
	key := msg.EndpointKey
	if key == "" {
		key = nxtransport.DefaultKey
	}
	b.mu.Lock()
	b.agents[key] = rr
	b.mu.Unlock()
	slog.Info("nxrpc reverse agent registered", "component", "nxrpcbackend", "endpointKey", key)

	<-rr.Context().Done()

	b.mu.Lock()
	if cur, ok := b.agents[key]; ok && cur == rr {
		delete(b.agents, key)
	}
	b.mu.Unlock()
	slog.Info("nxrpc reverse agent disconnected", "component", "nxrpcbackend", "endpointKey", key)
	return context.Cause(rr.Context())
}

func (b *ReverseServerBackend) handleReverseStream(st nxrpc.Stream) error {
	token := nxrpc.GetStreamAuthInfo(st.Context()).Get(authRevStreamToken)
	b.mu.Lock()
	entry, ok := b.pending[token]
	if ok {
		delete(b.pending, token)
	}
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("nxrpcbackend reverse: unknown stream token %q", token)
	}
	select {
	case entry.ch <- st:
	case <-entry.done:
		_ = st.Close()
		return context.Canceled
	case <-st.Context().Done():
		return st.Context().Err()
	case <-b.ctx.Done():
		return b.ctx.Err()
	}
	<-st.Context().Done()
	return nil
}

// DialStream instructs the registered reverse agent to open a data stream back to us.
func (b *ReverseServerBackend) DialStream(ctx context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	key := opts.Target
	if key == "" {
		key = opts.EndpointKey
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	rr := b.agents[key]
	if rr == nil {
		rr = b.agents[nxtransport.DefaultKey]
	}
	if rr == nil {
		b.mu.Unlock()
		return nil, fmt.Errorf("nxrpcbackend reverse: agent %q not registered", key)
	}
	token := idgen.NewId(1)
	entry := &pendingRevStream{
		ch:   make(chan nxrpc.Stream),
		done: make(chan struct{}),
	}
	b.pending[token] = entry
	b.mu.Unlock()

	claimed := false
	defer func() {
		b.mu.Lock()
		delete(b.pending, token)
		b.mu.Unlock()
		if !claimed {
			close(entry.done)
		}
	}()

	dctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	if err := rr.Rpc(dctx, headerRevOpen, revOpenMsg{Token: token}, nil); err != nil {
		return nil, err
	}
	select {
	case st := <-entry.ch:
		claimed = true
		conn := nxrpc.NewStreamConn(st, b.Addr(), nil)
		return nxtransport.WrapConn(conn, string(nxtransport.ModeNxRPCReverse)), nil
	case <-dctx.Done():
		return nil, dctx.Err()
	case <-b.ctx.Done():
		return nil, net.ErrClosed
	}
}

// ListenStream is not used on the reverse server side (use DialStream).
func (b *ReverseServerBackend) ListenStream(context.Context, nxtransport.ListenOptions) (net.Listener, error) {
	return nil, errors.New("nxrpcbackend: ReverseServerBackend supports DialStream only")
}

// Close shuts down the reverse server and all listeners.
func (b *ReverseServerBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mu.Unlock()
	b.cancel()
	for _, ln := range b.rawLns {
		_ = ln.Close()
	}
	return b.server.Close()
}

// ReverseClientBackend runs on the internal/NATed node in ModeNxRPCReverse.
// It actively dials out to ReverseServerBackend and feeds opened reverse streams into ListenStream.
type ReverseClientBackend struct {
	ctx         context.Context
	cancel      context.CancelFunc
	registerKey string
	client      *nxrpc.Client

	mu       sync.Mutex
	listener *streamListener
	closed   bool
}

// NewReverseClientBackend connects to a ReverseServerBackend and keeps ReverseRPC registered.
func NewReverseClientBackend(ctx context.Context, cfg Config) (*ReverseClientBackend, error) {
	if len(cfg.NetworkConfigs) == 0 {
		return nil, model.ErrNilNetworkConfig
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	cryptos, err := buildCryptoConfigs(cfg.CryptoConfigs)
	if err != nil {
		return nil, err
	}
	dialFn, err := buildShareDialFunc(cfg.NetworkConfigs)
	if err != nil {
		return nil, err
	}
	key := cfg.RegisterKey
	if key == "" {
		key = nxtransport.DefaultKey
	}
	bCtx, cancel := context.WithCancel(ctx)
	cli, err := nxrpc.NewClient(&nxrpc.ClientConfig{
		Ctx:              bCtx,
		HandshakeTimeout: timeout,
		CryptoList:       cryptos,
		ShareDialFunc:    dialFn,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	b := &ReverseClientBackend{
		ctx:         bCtx,
		cancel:      cancel,
		registerKey: key,
		client:      cli,
	}
	go b.registerLoop()
	return b, nil
}

func (b *ReverseClientBackend) registerLoop() {
	rctx := nxrpc.SetClientShareStreamClass(b.ctx, nxrpc.ClientNotShareStream)
	for b.ctx.Err() == nil {
		_ = b.client.ReverseRpc(rctx, headerRevRegister, revRegisterMsg{EndpointKey: b.registerKey}, map[string]nxrpc.ClientReverseRpcHandler{
			headerRevOpen: func(c nxrpc.ClientReverseRpcContext) (any, error) {
				var msg revOpenMsg
				if err := c.Bind(&msg); err != nil {
					return nil, err
				}
				return nil, b.openBackStream(msg.Token)
			},
		})
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (b *ReverseClientBackend) openBackStream(token string) error {
	b.mu.Lock()
	ln := b.listener
	b.mu.Unlock()
	if ln == nil {
		return errors.New("nxrpcbackend reverse client: no active listener")
	}
	auth := nxrpc.GetStreamAuthInfo(b.ctx).Clone()
	auth.Set(authRevStreamToken, token)
	sctx := nxrpc.SetStreamAuthInfo(b.ctx, auth)

	st, err := b.client.Stream(sctx, headerStreamData)
	if err != nil {
		return err
	}
	if err := st.Send(nil); err != nil {
		_ = st.Close()
		return err
	}
	conn := nxrpc.NewStreamConn(st, ln.Addr(), nil)
	sc := nxtransport.WrapConn(conn, string(nxtransport.ModeNxRPCReverse))
	if err := ln.enqueue(b.ctx, sc); err != nil {
		_ = sc.Close()
		return err
	}
	return nil
}

// ListenStream returns a virtual net.Listener that accepts reverse streams initiated by the server.
func (b *ReverseClientBackend) ListenStream(ctx context.Context, _ nxtransport.ListenOptions) (net.Listener, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, net.ErrClosed
	}
	if b.listener != nil {
		return nil, errors.New("nxrpcbackend reverse client: listener already active")
	}
	ln := newStreamListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, func() {
		b.mu.Lock()
		b.listener = nil
		b.mu.Unlock()
	})
	b.listener = ln
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = ln.Close()
			case <-ln.closedCh:
			}
		}()
	}
	return ln, nil
}

// DialStream is not used on the reverse client side (use ListenStream).
func (b *ReverseClientBackend) DialStream(context.Context, nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	return nil, errors.New("nxrpcbackend: ReverseClientBackend supports ListenStream only")
}

// Close shuts down the reverse client registration and listener.
func (b *ReverseClientBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	ln := b.listener
	b.listener = nil
	b.mu.Unlock()
	b.cancel()
	if ln != nil {
		_ = ln.Close()
	}
	return b.client.Close()
}

// streamListener delivers accepted StreamConns to net.Listener callers.
type streamListener struct {
	addr      net.Addr
	acceptCh  chan nxtransport.StreamConn
	closedCh  chan struct{}
	closeOnce sync.Once
	onClose   func()
}

func newStreamListener(addr net.Addr, onClose func()) *streamListener {
	return &streamListener{
		addr:     addr,
		acceptCh: make(chan nxtransport.StreamConn, 64),
		closedCh: make(chan struct{}),
		onClose:  onClose,
	}
}

func (l *streamListener) enqueue(ctx context.Context, sc nxtransport.StreamConn) error {
	select {
	case l.acceptCh <- sc:
		return nil
	case <-l.closedCh:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *streamListener) Accept() (net.Conn, error) {
	select {
	case sc := <-l.acceptCh:
		return sc, nil
	case <-l.closedCh:
		return nil, net.ErrClosed
	}
}

func (l *streamListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closedCh)
		if l.onClose != nil {
			l.onClose()
		}
		for {
			select {
			case sc := <-l.acceptCh:
				_ = sc.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *streamListener) Addr() net.Addr { return l.addr }

func buildCryptoConfigs(cfgs []model.CryptoConfig) ([]*nxrpc.CryptoConfig, error) {
	out := make([]*nxrpc.CryptoConfig, 0, len(cfgs))
	for _, cfg := range cfgs {
		var keys [][]byte
		if len(cfg.KeyPaths) > 0 {
			for _, p := range cfg.KeyPaths {
				bs, err := os.ReadFile(p)
				if err != nil {
					return nil, err
				}
				keys = append(keys, bs)
			}
		} else if len(cfg.KeyRaws) > 0 {
			for _, raw := range cfg.KeyRaws {
				keys = append(keys, []byte(raw))
			}
		}
		c, err := pcrypto.GetCrypto(cfg.Crypto, keys...)
		if err != nil {
			return nil, err
		}
		out = append(out, &nxrpc.CryptoConfig{
			Name:     cfg.Name,
			Crypto:   c,
			Priority: cfg.Priority,
		})
	}
	return out, nil
}

func buildListeners(ctx context.Context, stacks [][]model.NetworkConfig) ([]net.Listener, error) {
	var lns []net.Listener
	cleanup := func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}
	for _, configs := range stacks {
		if len(configs) == 0 {
			cleanup()
			return nil, model.ErrNilNetworkConfig
		}
		lc, err := nxnet.GetBaseStreamListenerConfig(configs[0].Network)
		if err != nil {
			cleanup()
			return nil, err
		}
		upgrader, err := model.MakeUpgrade(configs[1:], false)
		if err != nil {
			cleanup()
			return nil, err
		}
		ln, err := lc.ListenContext(ctx, configs[0].Network, configs[0].Address)
		if err != nil {
			cleanup()
			return nil, err
		}
		lns = append(lns, nxcore.NewUListener(ctx, ln, upgrader))
	}
	return lns, nil
}

func buildShareDialFunc(stacks [][]model.NetworkConfig) (func(context.Context) (net.Conn, error), error) {
	type target struct {
		dialer  nxcore.Dialer
		network string
		addr    string
	}
	targets := make([]target, 0, len(stacks))
	for _, configs := range stacks {
		if len(configs) == 0 {
			return nil, model.ErrNilNetworkConfig
		}
		dialer, err := nxnet.GetBaseStreamDialer(configs[0].Network)
		if err != nil {
			return nil, err
		}
		upgrader, err := model.MakeUpgrade(configs[1:], true)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target{
			dialer:  nxcore.NewUpgraderDialer(upgrader, dialer),
			network: configs[0].Network,
			addr:    configs[0].Address,
		})
	}
	return func(ctx context.Context) (net.Conn, error) {
		var lastErr error
		for _, t := range targets {
			dCtx := ctx
			var cancel context.CancelFunc
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				dCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
			}
			conn, err := t.dialer.DialContext(dCtx, t.network, t.addr)
			if cancel != nil {
				cancel()
			}
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, model.ErrNilNetworkConfig
	}, nil
}
