package nxrpc

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"github.com/peakedshout/Nexxara-core/pkg/misc/corn"
	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/misc/mhash"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/aesgcm"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pending"
	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol/cfcprotocol"
	"github.com/peakedshout/Nexxara-core/pkg/misc/tmap"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
	"net"
	"sort"
	"sync"
	"time"
)

func UPAuthCallback(u string, p string) func(info AuthInfo) (AuthInfo, error) {
	return func(info AuthInfo) (AuthInfo, error) {
		cu := info.Get(AuthUserName)
		cp := info.Get(AuthPassword)
		if subtle.ConstantTimeCompare([]byte(u), []byte(cu)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(cp)) != 1 {
			return nil, ErrAuthVerificationFailed
		}
		return make(AuthInfo), nil
	}
}

type ServerConfig struct {
	Ctx                      context.Context
	KeepLive                 time.Duration
	HandshakeTimeout         time.Duration
	StreamPing               time.Duration
	SwitchNetworkSpeedTicker bool
	SessionAuthCallback      func(info AuthInfo) (AuthInfo, error)
	StreamAuthCallback       func(info AuthInfo) (AuthInfo, error)
	CryptoList               []*CryptoConfig
	Upgrader                 nxcore.Upgrader
	CacheTime                time.Duration
}

// NewServer creates a new nxrpc server and returns config/init errors.
func NewServer(sc *ServerConfig) (*Server, error) {
	s := new(Server)
	if sc == nil {
		sc = &ServerConfig{}
	}
	ctx := sc.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.sessionAuthCb = sc.SessionAuthCallback
	s.streamAuthCb = sc.StreamAuthCallback
	s.upgrader = sc.Upgrader
	s.switchNetworkSpeedTicker = sc.SwitchNetworkSpeedTicker
	if sc.KeepLive >= 1*time.Second {
		s.keepLive = sc.KeepLive
	} else {
		s.keepLive = 5 * time.Second
	}
	if sc.HandshakeTimeout >= 1*time.Second {
		s.handshakeTimeout = sc.HandshakeTimeout
	} else {
		s.handshakeTimeout = 5 * time.Second
	}
	if sc.StreamPing > 5*time.Second {
		s.streamPing = sc.StreamPing
	} else {
		s.streamPing = 5 * time.Second
	}
	if len(sc.CryptoList) != 0 {
		s.crypto = sc.CryptoList
		sort.Slice(s.crypto, func(i, j int) bool {
			return s.crypto[i].Priority < s.crypto[j].Priority
		})
	} else {
		s.crypto = []*CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}}
	}
	if sc.CacheTime > 1*time.Second {
		s.cacheTime = sc.CacheTime
		s.cache = corn.NewCornCtx(s.ctx)
	}
	s.rpcRoute = make(map[string]RpcHandler)
	s.ssRoute = make(map[string]StreamHandler)
	s.rsRoute = make(map[string]SendStreamHandler)
	s.srRoute = make(map[string]RecvStreamHandler)
	s.rrRoute = make(map[string]ReverseRpcHandler)
	return s, nil
}

// MustNewServer creates a new nxrpc server and panics on invalid config.
func MustNewServer(sc *ServerConfig) *Server {
	s, err := NewServer(sc)
	if err != nil {
		panic(err)
	}
	return s
}

type Server struct {
	ctx    context.Context
	cancel context.CancelFunc

	keepLive                 time.Duration
	handshakeTimeout         time.Duration
	streamPing               time.Duration
	switchNetworkSpeedTicker bool

	sessionAuthCb func(info AuthInfo) (AuthInfo, error)
	streamAuthCb  func(info AuthInfo) (AuthInfo, error)
	crypto        []*CryptoConfig
	upgrader      nxcore.Upgrader

	rpcRoute map[string]RpcHandler
	ssRoute  map[string]StreamHandler
	rsRoute  map[string]SendStreamHandler
	srRoute  map[string]RecvStreamHandler
	rrRoute  map[string]ReverseRpcHandler

	running bool
	closer  sync.Once
	mux     sync.Mutex
	disable bool
	wg      sync.WaitGroup

	sessMap   tmap.SyncMap[string, *serverSession]
	cacheTime time.Duration
	cache     *corn.CornCtx
}

// AddHandler registers handler by dynamic type and returns error on invalid type.
func (s *Server) AddHandler(header string, handler any) error {
	switch h := handler.(type) {
	case RpcHandler:
		return s.AddRpcHandler(header, h)
	case StreamHandler:
		return s.AddStreamHandler(header, h)
	case SendStreamHandler:
		return s.AddSendStreamHandler(header, h)
	case RecvStreamHandler:
		return s.AddRecvStreamHandler(header, h)
	case ReverseRpcHandler:
		return s.AddReverseRpcHandler(header, h)
	case func(ctx Rpc) (any, error):
		return s.AddRpcHandler(header, h)
	case func(ctx Stream) error:
		return s.AddStreamHandler(header, h)
	case func(ctx SendStream) error:
		return s.AddSendStreamHandler(header, h)
	case func(ctx RecvStream) (any, error):
		return s.AddRecvStreamHandler(header, h)
	case func(ReverseRpc) error:
		return s.AddReverseRpcHandler(header, h)
	default:
		return ErrInvalidCall.Errorf(fmt.Sprintf("invalid handler type %T", handler))
	}
}

// MustAddHandler registers handler by dynamic type and panics on invalid type.
func (s *Server) MustAddHandler(header string, handler any) {
	err := s.AddHandler(header, handler)
	if err != nil {
		panic(err)
	}
}

// MustAddRpcHandler registers rpc handler and panics on failure.
func (s *Server) MustAddRpcHandler(header string, handler RpcHandler) *Server {
	err := s.AddRpcHandler(header, handler)
	if err != nil {
		panic(err)
	}
	return s
}

// MustAddStreamHandler registers stream handler and panics on failure.
func (s *Server) MustAddStreamHandler(header string, handler StreamHandler) *Server {
	err := s.AddStreamHandler(header, handler)
	if err != nil {
		panic(err)
	}
	return s
}

// MustAddSendStreamHandler registers send-stream handler and panics on failure.
func (s *Server) MustAddSendStreamHandler(header string, handler SendStreamHandler) *Server {
	err := s.AddSendStreamHandler(header, handler)
	if err != nil {
		panic(err)
	}
	return s
}

// MustAddRecvStreamHandler registers recv-stream handler and panics on failure.
func (s *Server) MustAddRecvStreamHandler(header string, handler RecvStreamHandler) *Server {
	err := s.AddRecvStreamHandler(header, handler)
	if err != nil {
		panic(err)
	}
	return s
}

// MustAddReverseRpcHandler registers reverse-rpc handler and panics on failure.
func (s *Server) MustAddReverseRpcHandler(header string, handler ReverseRpcHandler) *Server {
	err := s.AddReverseRpcHandler(header, handler)
	if err != nil {
		panic(err)
	}
	return s
}

// AddRpcHandler registers a rpc handler before server running.
func (s *Server) AddRpcHandler(header string, handler RpcHandler) error {
	s.mux.Lock()
	if s.disable {
		s.mux.Unlock()
		return ErrServerClosed
	}
	if s.running {
		s.mux.Unlock()
		return ErrServerRunning
	}
	s.mux.Unlock()
	s.rpcRoute[header] = handler
	return nil
}

// AddStreamHandler registers a stream handler before server running.
func (s *Server) AddStreamHandler(header string, handler StreamHandler) error {
	s.mux.Lock()
	if s.disable {
		s.mux.Unlock()
		return ErrServerClosed
	}
	if s.running {
		s.mux.Unlock()
		return ErrServerRunning
	}
	s.mux.Unlock()
	s.ssRoute[header] = handler
	return nil
}

// AddSendStreamHandler registers a send-stream handler before server running.
func (s *Server) AddSendStreamHandler(header string, handler SendStreamHandler) error {
	s.mux.Lock()
	if s.disable {
		s.mux.Unlock()
		return ErrServerClosed
	}
	if s.running {
		s.mux.Unlock()
		return ErrServerRunning
	}
	s.mux.Unlock()
	s.rsRoute[header] = handler
	return nil
}

// AddRecvStreamHandler registers a recv-stream handler before server running.
func (s *Server) AddRecvStreamHandler(header string, handler RecvStreamHandler) error {
	s.mux.Lock()
	if s.disable {
		s.mux.Unlock()
		return ErrServerClosed
	}
	if s.running {
		s.mux.Unlock()
		return ErrServerRunning
	}
	s.mux.Unlock()
	s.srRoute[header] = handler
	return nil
}

// AddReverseRpcHandler registers a reverse-rpc handler before server running.
func (s *Server) AddReverseRpcHandler(header string, handler ReverseRpcHandler) error {
	s.mux.Lock()
	if s.disable {
		s.mux.Unlock()
		return ErrServerClosed
	}
	if s.running {
		s.mux.Unlock()
		return ErrServerRunning
	}
	s.mux.Unlock()
	s.rrRoute[header] = handler
	return nil
}

// Serve starts accepting network connections.
func (s *Server) Serve(ln net.Listener) error {
	s.mux.Lock()
	if s.disable {
		s.mux.Unlock()
		return ErrServerClosed
	}
	s.running = true
	s.wg.Add(1)
	defer s.wg.Done()
	s.mux.Unlock()
	ctx, cl := context.WithCancel(s.ctx)
	defer cl()
	ctxtool.GWaitFunc(ctx, func() {
		_ = ln.Close()
	})
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serveConn(conn)
	}
}

// Close closes server and waits all running sessions to finish.
func (s *Server) Close() error {
	err := ErrServerClosed
	s.closer.Do(func() {
		s.cancel()
		s.mux.Lock()
		s.disable = true
		s.mux.Unlock()
		s.wg.Wait()
		err = nil
	})
	return err
}

// Context returns server root context.
func (s *Server) Context() context.Context {
	return s.ctx
}

// RouteList returns current registered route names by method.
func (s *Server) RouteList() map[Method][]string {
	m := map[Method][]string{
		MethodRpc:        {},
		MethodStream:     {},
		MethodSendStream: {},
		MethodRecvStream: {},
		MethodReverseRpc: {},
	}
	for k := range s.rpcRoute {
		m[MethodRpc] = append(m[MethodRpc], k)
	}
	for k := range s.ssRoute {
		m[MethodStream] = append(m[MethodStream], k)
	}
	for k := range s.rsRoute {
		m[MethodSendStream] = append(m[MethodSendStream], k)
	}
	for k := range s.srRoute {
		m[MethodRecvStream] = append(m[MethodRecvStream], k)
	}
	for k := range s.rrRoute {
		m[MethodReverseRpc] = append(m[MethodReverseRpc], k)
	}
	return m
}

func (s *Server) serveConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(s.handshakeTimeout))
	defer func() { _ = conn.Close() }()
	if s.upgrader != nil {
		var err error
		conn, err = s.upgrader.UpgradeContext(s.ctx, conn)
		if err != nil {
			return
		}
	}
	if s.switchNetworkSpeedTicker {
		conn, _ = nxcore.FlowUpgrader().Upgrade(conn)
	}
	pCrypto, err := s.handleSelectCrypto(conn)
	if err != nil {
		return
	}
	sc := nxmsg.SessionConfig{
		RWC:      conn,
		Protocol: cfcprotocol.NewCFCProtocol(pCrypto),
		KeepLive: s.keepLive,
		Ctx:      s.ctx,
		Flag:     nxmsg.FlagOne,
	}
	var authInfo AuthInfo
	err = sc.Protocol.Decode(conn, &authInfo)
	if err != nil {
		return
	}
	if authInfo == nil {
		authInfo = make(AuthInfo)
	}
	authInfo = authInfo.connSet(true, conn)
	authInfo = setPayloadCodecInfo(authInfo, nxmsg.StructCodecMsgpack)
	if s.sessionAuthCb != nil {
		info, err := s.sessionAuthCb(authInfo)
		if err != nil {
			return
		}
		if info == nil {
			info = make(AuthInfo)
		}
		info = setPayloadCodecInfo(info, getPayloadCodecInfo(authInfo))
		info.connSet(true, conn)
		err = sc.Protocol.Encode(conn, info)
		if err != nil {
			return
		}
	} else {
		respInfo := setPayloadCodecInfo(make(AuthInfo), getPayloadCodecInfo(authInfo))
		err = sc.Protocol.Encode(conn, respInfo.connSet(true, conn))
		if err != nil {
			return
		}
	}
	sc.Ctx = SetSessionAuthInfo(s.ctx, authInfo.connSet(true, conn))
	session := nxmsg.NewSession(sc)
	session.SetStructCodec(getPayloadCodecInfo(authInfo))
	_ = conn.SetDeadline(time.Time{})
	authInfo.Set(SessionId, session.Id())
	ss := &serverSession{
		s:          s,
		RawSession: session,
		cacheMap:   make(map[uint32]*serverStream),
		streamMap:  make(map[uint32]*serverStream),
	}
	s.sessMap.Store(ss.Id(), ss)
	if s.cache == nil {
		defer s.sessMap.Delete(ss.Id())
	} else {
		defer s.cache.ScheduleAfter(s.cacheTime, func() {
			s.sessMap.Delete(ss.Id())
		})
	}
	s.handleXMsg(ss)
}

func (s *Server) handleSelectCrypto(conn net.Conn) (pcrypto.PCrypto, error) {
	var cryptoNameList []string
	err := cfcprotocol.CFCPlaintext.Decode(conn, &cryptoNameList)
	if err != nil {
		return nil, err
	}
	l := len(cryptoNameList)
	if l == 0 {
		return nil, ErrServerSelectCrypto.Errorf("nil crypto list")
	}
	m := make(map[string]bool, l)
	for _, one := range cryptoNameList {
		m[one] = true
	}
	var pc *CryptoConfig
	for _, one := range s.crypto {
		if m[one.String()] {
			pc = one
			break
		}
	}
	if pc == nil {
		return nil, ErrServerSelectCrypto.Errorf("There is no supported crypto")
	}
	err = cfcprotocol.CFCPlaintext.Encode(conn, pc.String())
	if err != nil {
		return nil, err
	}
	if !pc.Crypto.IsSymmetric() {
		var cb []byte
		err = cfcprotocol.NewCFCProtocol(pc.Crypto).Decode(conn, &cb)
		if err != nil {
			return nil, err
		}
		b := mhash.ToHash(idgen.NewRandomBytes(32))
		err = cfcprotocol.CFCPlaintext.Encode(conn, b)
		if err != nil {
			return nil, err
		}
		key := mhash.ToHash(bytes.Join([][]byte{cb, b}, nil))
		c, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return pc.Crypto, nil
}

func (s *Server) handleXMsg(session *serverSession) {
	defer func() { _ = session.Close() }()
	for {
		xMsg, n, err := session.ReadXMsg()
		if err != nil {
			return
		}
		switch xMsg.Opt() {
		case optRpcReq:
			s.handleRpc(session, xMsg)
		case optStreamOpen:
			s.handleOpenStream(session, xMsg, n)
		case optStreamOpenRecv:
			s.handleOpenStreamRecv(session, xMsg, n)
		case optStreamOpenSend:
			s.handleOpenStreamSend(session, xMsg, n)
		case optStreamOpenRRpc:
			s.handleRRpc(session, xMsg, n)
		case optStreamClose, optStreamFailed:
			s.handleCloseStream(session, xMsg, n)
		case optStreamSend, optStreamHalfClose, optStreamPing:
			s.handleSendStream(session, xMsg, n)
		default:
			continue
		}
	}
}

func (s *Server) handleRpc(session *serverSession, xMsg *nxmsg.XMsg) {
	handler, ok := s.rpcRoute[xMsg.Header()]
	if !ok {
		hdr, id := xMsg.Header(), xMsg.Id()
		xMsg.Release()
		_, _, _ = session.RecvXMsg(hdr, id, optRpcFailed, ErrInvalidCall.Errorf(hdr))
		return
	}
	go func() {
		defer xMsg.Release()
		ctx := &rpcContext{
			ctx:  session.Context(),
			xMsg: xMsg,
		}
		data, err := handler(ctx)
		if err != nil {
			_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optRpcFailed, err)
			return
		}
		_, _, err = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optRpcResp, data)
		if err != nil {
			_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optRpcFailed, err)
			return
		}
	}()
}

func (s *Server) handleOpenStream(session *serverSession, xMsg *nxmsg.XMsg, r int) {
	handler, ok := s.ssRoute[xMsg.Header()]
	if !ok {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, ErrInvalidCall.Errorf(xMsg.Header()))
		return
	}
	ctx, err := session.newStream(xMsg, optStreamOpen, r)
	if err != nil {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, err)
		return
	}
	//s.wg.Add(1)
	go func() {
		//defer s.wg.Done()
		err := handler(ctx)
		_ = ctx.close(err)
	}()
}

func (s *Server) handleOpenStreamSend(session *serverSession, xMsg *nxmsg.XMsg, r int) {
	handler, ok := s.rsRoute[xMsg.Header()]
	if !ok {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, ErrInvalidCall.Errorf(xMsg.Header()))
		return
	}
	ctx, err := session.newStream(xMsg, optStreamOpenSend, r)
	if err != nil {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, err)
		return
	}
	//s.wg.Add(1)
	go func() {
		//defer s.wg.Done()
		err := handler(&sendStreamContext{
			xMsg:   <-ctx.read,
			stream: ctx,
		})
		_ = ctx.close(err)
	}()
}

func (s *Server) handleOpenStreamRecv(session *serverSession, xMsg *nxmsg.XMsg, r int) {
	handler, ok := s.srRoute[xMsg.Header()]
	if !ok {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, ErrInvalidCall.Errorf(xMsg.Header()))
		return
	}
	ctx, err := session.newStream(xMsg, optStreamOpenRecv, r)
	if err != nil {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, err)
		return
	}
	//s.wg.Add(1)
	go func() {
		//defer s.wg.Done()
		data, err := handler(&recvServerStream{ctx})
		if err != nil {
			_ = ctx.close(err)
		} else {
			_ = ctx.close(ctx.rawSend(data))
		}
	}()
}

func (s *Server) handleRRpc(session *serverSession, xMsg *nxmsg.XMsg, r int) {
	handler, ok := s.rrRoute[xMsg.Header()]
	if !ok {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, ErrInvalidCall.Errorf(xMsg.Header()))
		return
	}
	ctx, err := session.newStream(xMsg, optStreamOpenRRpc, r)
	if err != nil {
		_, _, _ = session.RecvXMsg(xMsg.Header(), xMsg.Id(), optStreamFailed, err)
		return
	}
	//s.wg.Add(1)
	go func() {
		//defer s.wg.Done()
		rctx := &serverReverseRpcContext{
			xMsg:     <-ctx.read,
			stream:   ctx,
			rpcMap:   pending.NewRegistry[chan *rRpcMsg](),
			rpcCache: make(map[uint32]*rRpcMsg),
		}
		go rctx.handleXMsg()
		err := handler(rctx)
		_ = ctx.close(err)
	}()
}

func (s *Server) handleSendStream(session *serverSession, xMsg *nxmsg.XMsg, r int) {
	session.ssMux.Lock()
	sc, ok := session.streamMap[xMsg.Id()]
	if !ok || sc.header != xMsg.Header() {
		sc = nil
	}
	session.ssMux.Unlock()
	if sc == nil || sc.ctx.Err() != nil {
		xMsg.Release()
		return
	}
	if r > 0 {
		sc.monitor.AddCount(uint64(r), 0)
	}
	switch xMsg.Opt() {
	case optStreamSend, optStreamHalfClose:
		if sc.st != typeStreamFullDuplex && sc.st != typeStreamSimplexRecv {
			xMsg.Release()
			return
		}
		if sc.readEOF.Load() {
			xMsg.Release()
			return
		}
		select {
		case <-session.Context().Done():
			xMsg.Release()
			_ = sc.close(ErrStreamClosed)
		case <-sc.ctx.Done():
			xMsg.Release()
		case sc.read <- xMsg:
		}
	case optStreamPing:
		xMsg.Release()
		select {
		case sc.ping <- struct{}{}:
		default:
		}
	default:
		xMsg.Release()
	}
}

func (s *Server) handleCloseStream(session *serverSession, xMsg *nxmsg.XMsg, r int) {
	defer xMsg.Release()
	session.ssMux.Lock()
	sc, ok := session.streamMap[xMsg.Id()]
	if !ok || sc.header != xMsg.Header() {
		sc = nil
	}
	if sc == nil || sc.ctx.Err() != nil {
		session.ssMux.Unlock()
		return
	}
	session.ssMux.Unlock()
	if r > 0 {
		sc.monitor.AddCount(uint64(r), 0)
	}
	switch xMsg.Opt() {
	case optStreamFailed:
		var str string
		err := xMsg.Unmarshal(&str)
		if err != nil {
			_ = sc.close(err)
			return
		}
		_ = sc.close(errors.New(str))
	case optStreamClose:
		_ = sc.close(ErrStreamClosed)
	}
}

func (s *Server) GetDelay(sid string) time.Duration {
	sess, ok := s.sessMap.Load(sid)
	if ok {
		return sess.GetDelay()
	}
	return 0
}

type serverSession struct {
	s *Server

	*nxmsg.RawSession
	ssMux sync.Mutex
	//ssMap    map[uint32]*streamContext
	cacheMap map[uint32]*serverStream

	streamMap map[uint32]*serverStream
}

func (ss *serverSession) GetDelay() time.Duration {
	return ss.RawSession.GetDelay()
}

func (ss *serverSession) newStream(xMsg *nxmsg.XMsg, opt nxmsg.OptType, r int) (*serverStream, error) {
	st := typeStreamFullDuplex
	switch opt {
	case optStreamOpenSend:
		st = typeStreamSimplexSend
	case optStreamOpenRecv:
		st = typeStreamSimplexRecv
	}
	monitor := nxcore.MustNewMonitor()
	stream := &serverStream{
		sess:    ss,
		header:  xMsg.Header(),
		id:      xMsg.Id(),
		ctx:     nil,
		cl:      nil,
		read:    make(chan *nxmsg.XMsg, 64),
		ping:    make(chan struct{}, 1),
		st:      st,
		monitor: monitor,
	}
	msgHeader := xMsg.Header()
	msgID := xMsg.Id()

	// handshake
	var info streamHandshakeInfo
	err := xMsg.Unmarshal(&info)
	if err != nil {
		xMsg.Release()
		return nil, err
	}
	if info.AuthInfo == nil {
		info.AuthInfo = make(AuthInfo)
	}
	var sendInfo AuthInfo
	if ss.s.streamAuthCb != nil {
		sendInfo, err = ss.s.streamAuthCb(info.AuthInfo)
		if err != nil {
			xMsg.Release()
			return nil, err
		}
		if sendInfo == nil {
			sendInfo = make(AuthInfo)
		}
	}

	// data
	if info.Data == nil {
		_ = xMsg.Marshal(nil)
	} else {
		_ = xMsg.Marshal(info.Data)
	}
	if xMsg.NilData() && (opt == optStreamOpen || opt == optStreamRecv) {
		xMsg.Release()
	} else {
		stream.read <- xMsg
	}

	streamCtx := SetStreamAuthInfo(ss.Context(), info.AuthInfo)
	stream.ctx, stream.cl = context.WithCancelCause(streamCtx)
	ss.ssMux.Lock()
	old, ok := ss.streamMap[msgID]
	ss.streamMap[msgID] = stream
	ss.ssMux.Unlock()
	if ok && old != nil {
		_ = old.close(ErrStreamClosed)
	}
	_, n, err := ss.RecvXMsg(msgHeader, msgID, opt, sendInfo)
	monitor.AddCount(uint64(max(r, 0)), uint64(max(n, 0)))
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	go stream.keepPing(ss.s.streamPing)
	return stream, nil
}
