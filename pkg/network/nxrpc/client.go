package nxrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"sync/atomic"
	"time"
)

func BuildUPAuth(u string, p string) AuthInfo {
	m := make(AuthInfo)
	m.Set(AuthUserName, u)
	m.Set(AuthPassword, p)
	return m
}

// ClientConfig defines nxrpc client runtime options.
type ClientConfig struct {
	Ctx                      context.Context
	KeepLive                 time.Duration
	HandshakeTimeout         time.Duration
	StreamPing               time.Duration
	SwitchNetworkSpeedTicker bool
	SessionAuthInfo          AuthInfo
	StreamAuthInfo           AuthInfo
	CryptoList               []*CryptoConfig
	Upgrader                 nxcore.Upgrader
	CacheTime                time.Duration
	ShareDialFunc            ShareDialFunc
	ShareStreamConfigList    []*ShareStreamConfig
}

// NewClient creates a new nxrpc client and returns config errors.
func NewClient(cc *ClientConfig) (*Client, error) {
	c := new(Client)
	ctx := cc.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.sessionAuthInfo = cc.SessionAuthInfo
	c.streamAuthInfo = cc.StreamAuthInfo
	c.upgrader = cc.Upgrader
	c.switchNetworkSpeedTicker = cc.SwitchNetworkSpeedTicker
	if cc.KeepLive >= 1*time.Second {
		c.keepLive = cc.KeepLive
	} else {
		c.keepLive = 5 * time.Second
	}
	if cc.HandshakeTimeout >= 1*time.Second {
		c.handshakeTimeout = cc.HandshakeTimeout
	} else {
		c.handshakeTimeout = 5 * time.Second
	}
	if cc.StreamPing > 5*time.Second {
		c.streamPing = cc.StreamPing
	} else {
		c.streamPing = 5 * time.Second
	}
	if len(cc.CryptoList) != 0 {
		c.crypto = cc.CryptoList
		sort.Slice(c.crypto, func(i, j int) bool {
			return c.crypto[i].Priority < c.crypto[j].Priority
		})
	} else {
		c.crypto = []*CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}}
	}
	c.structCodec = nxmsg.StructCodecMsgpack
	if cc.CacheTime > 1*time.Second {
		c.cacheTime = cc.CacheTime
		c.cache = corn.NewCornCtx(c.ctx)
	}
	if err := c.initShareManager(cc.ShareDialFunc, cc.ShareStreamConfigList...); err != nil {
		return nil, err
	}
	return c, nil
}

// MustNewClient creates a new nxrpc client and panics on invalid config.
func MustNewClient(cc *ClientConfig) *Client {
	c, err := NewClient(cc)
	if err != nil {
		panic(err)
	}
	return c
}

type Client struct {
	ctx    context.Context
	cancel context.CancelFunc

	keepLive                 time.Duration
	handshakeTimeout         time.Duration
	streamPing               time.Duration
	switchNetworkSpeedTicker bool

	sessionAuthInfo AuthInfo
	streamAuthInfo  AuthInfo
	crypto          []*CryptoConfig
	upgrader        nxcore.Upgrader
	structCodec     nxmsg.StructCodec

	closer  sync.Once
	mux     sync.Mutex
	disable bool
	wg      sync.WaitGroup

	sessMap   tmap.SyncMap[string, *ClientSession]
	cacheTime time.Duration
	cache     *corn.CornCtx

	share *shareManager
}

// Context returns client root context.
func (c *Client) Context() context.Context {
	return c.ctx
}

// DialContext establishes a new session using dialer and target address.
func (c *Client) DialContext(ctx context.Context, dr nxcore.Dialer, network string, addr string) (*ClientSession, error) {
	c.mux.Lock()
	if c.disable {
		c.mux.Unlock()
		return nil, ErrClientClosed
	}
	c.wg.Add(1)
	c.mux.Unlock()
	ctxs, cl := ctxtool.ContextsWithCancel(c.ctx, ctx)
	defer cl()
	conn, err := dr.DialContext(ctxs, network, addr)
	if err != nil {
		c.wg.Done()
		return nil, err
	}
	defer func() {
		if err != nil {
			c.wg.Done()
			_ = conn.Close()
		}
	}()
	cs, err := c.handleConn(ctxs, conn)
	if err != nil {
		return nil, err
	}
	return cs, nil
}

func (c *Client) WithConn(ctx context.Context, conn net.Conn) (*ClientSession, error) {
	c.mux.Lock()
	if c.disable {
		c.mux.Unlock()
		return nil, ErrClientClosed
	}
	c.wg.Add(1)
	c.mux.Unlock()
	tmpCtx, tmpCl := context.WithCancel(ctx)
	defer tmpCl()
	cs, err := c.handleConn(tmpCtx, conn)
	if err != nil {
		c.wg.Done()
		_ = conn.Close()
		return nil, err
	}
	return cs, nil
}

func (c *Client) Close() error {
	err := ErrClientClosed
	c.closer.Do(func() {
		c.cancel()
		c.mux.Lock()
		c.disable = true
		c.mux.Unlock()
		c.wg.Wait()
		err = nil
	})
	return err
}

func (c *Client) Rpc(ctx context.Context, header string, send, recv any) error {
	if c.share == nil {
		return ErrClientNilShareDialMethod
	}
	return c.share.rpc(ctx, header, send, recv)
}

func (c *Client) Stream(ctx context.Context, header string) (Stream, error) {
	if c.share == nil {
		return nil, ErrClientNilShareDialMethod
	}
	return c.share.stream(ctx, header)
}

func (c *Client) RecvStream(ctx context.Context, header string, data any) (RecvStream, error) {
	if c.share == nil {
		return nil, ErrClientNilShareDialMethod
	}
	return c.share.recvStream(ctx, header, data)
}

func (c *Client) SendStream(ctx context.Context, header string) (SendStream, error) {
	if c.share == nil {
		return nil, ErrClientNilShareDialMethod
	}
	return c.share.sendStream(ctx, header)
}

func (c *Client) ReverseRpc(ctx context.Context, header string, data any, route map[string]ClientReverseRpcHandler) error {
	if c.share == nil {
		return ErrClientNilShareDialMethod
	}
	return c.share.reverseRpc(ctx, header, data, route)
}

func (c *Client) RpcCallback(ctx context.Context, fn func(ctx context.Context, fn RpcFunc) error) error {
	if c.share == nil {
		return ErrClientNilShareDialMethod
	}
	return c.share.rpcCallBack(ctx, fn)
}

func (c *Client) handleConn(ctx context.Context, conn net.Conn) (*ClientSession, error) {
	var err error
	rawConn := conn
	var handshakeDone atomic.Bool
	stopClose := context.AfterFunc(ctx, func() {
		if !handshakeDone.Load() {
			_ = rawConn.Close()
		}
	})
	defer stopClose()
	_ = conn.SetDeadline(time.Now().Add(c.handshakeTimeout))
	if c.upgrader != nil {
		conn, err = c.upgrader.UpgradeContext(ctx, conn)
		if err != nil {
			return nil, err
		}
	}
	if c.switchNetworkSpeedTicker {
		conn, _ = nxcore.FlowUpgrader().Upgrade(conn)
	}
	pCrypto, err := c.handleSelectCrypto(conn)
	if err != nil {
		return nil, err
	}
	sc := nxmsg.SessionConfig{
		RWC:      conn,
		Protocol: cfcprotocol.NewCFCProtocol(pCrypto),
		KeepLive: c.keepLive,
		Ctx:      c.ctx,
		Flag:     nxmsg.FlagOne,
	}
	auth := GetSessionAuthInfo(ctx)
	authInfo := make(AuthInfo, len(c.sessionAuthInfo)+len(auth)+4)
	for key, value := range c.sessionAuthInfo {
		authInfo[key] = value
	}
	for key, value := range auth {
		authInfo[key] = value
	}
	authInfo.connSet(false, conn)
	authInfo = setPayloadCodecInfo(authInfo, c.structCodec)
	err = sc.Protocol.Encode(conn, authInfo)
	if err != nil {
		return nil, err
	}
	err = sc.Protocol.Decode(conn, &authInfo)
	if err != nil {
		return nil, err
	}
	if authInfo == nil {
		authInfo = make(AuthInfo)
	}
	authInfo = authInfo.connSet(false, conn)
	sc.Ctx = SetSessionAuthInfo(c.ctx, authInfo)
	session := nxmsg.NewSession(sc)
	codec := getPayloadCodecInfo(authInfo)
	session.SetStructCodec(codec)
	_ = conn.SetDeadline(time.Time{})
	authInfo.Set(SessionId, session.Id())
	cs := &ClientSession{
		c:         c,
		xsess:     session,
		codec:     codec,
		rpcMap:    pending.NewRegistry[chan *nxmsg.XMsg](),
		rpcCache:  make(map[uint32]*nxmsg.XMsg),
		streamMap: make(map[uint32]*clientStream),
		cacheMap:  make(map[uint32]*clientStream),
	}
	go cs.handleXMsg()
	handshakeDone.Store(true)
	stopClose()
	c.sessMap.Store(cs.Id(), cs)
	return cs, nil
}

func (c *Client) handleSelectCrypto(conn net.Conn) (pcrypto.PCrypto, error) {
	sl := make([]string, 0, len(c.crypto))
	for _, one := range c.crypto {
		sl = append(sl, one.String())
	}
	err := cfcprotocol.CFCPlaintext.Encode(conn, sl)
	if err != nil {
		return nil, err
	}
	var cryptoName string
	err = cfcprotocol.CFCPlaintext.Decode(conn, &cryptoName)
	if err != nil {
		return nil, err
	}
	var pc *CryptoConfig
	for _, config := range c.crypto {
		if config.String() == cryptoName {
			pc = config
			break
		}
	}
	if pc == nil {
		return nil, ErrClientSelectCrypto.Errorf("There is no supported crypto")
	}
	if !pc.Crypto.IsSymmetric() {
		b := mhash.ToHash(idgen.NewRandomBytes(32))
		err = cfcprotocol.NewCFCProtocol(pc.Crypto).Encode(conn, b)
		if err != nil {
			return nil, err
		}
		var cb []byte
		err = cfcprotocol.CFCPlaintext.Decode(conn, &cb)
		if err != nil {
			return nil, err
		}
		key := mhash.ToHash(bytes.Join([][]byte{b, cb}, nil))
		p, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	return pc.Crypto, nil
}

type ClientSession struct {
	c     *Client
	xsess *nxmsg.RawSession
	share bool
	codec nxmsg.StructCodec

	rpcMux    sync.Mutex
	rpcMap    *pending.Registry[chan *nxmsg.XMsg]
	rpcCache  map[uint32]*nxmsg.XMsg
	streamNum atomic.Int64
	streamMux sync.Mutex
	streamMap map[uint32]*clientStream
	cacheMap  map[uint32]*clientStream

	closer  sync.Once
	mux     sync.Mutex
	disable bool
	wg      sync.WaitGroup
}

func (cs *ClientSession) Context() context.Context {
	return cs.xsess.Context()
}

func (cs *ClientSession) Close() error {
	err := ErrClientSessionClosed
	cs.closer.Do(func() {
		cs.mux.Lock()
		cs.disable = true
		cs.mux.Unlock()
		_ = cs.xsess.Close()
		cs.wg.Wait()
		if cs.c.cache == nil {
			cs.c.sessMap.Delete(cs.Id())
		} else {
			cs.c.cache.ScheduleAfter(cs.c.cacheTime, func() {
				cs.c.sessMap.Delete(cs.Id())
			})
		}
		cs.c.wg.Done()
		err = nil
	})
	return err
}

func (cs *ClientSession) Rpc(ctx context.Context, header string, send, recv any) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cs.mux.Lock()
	if cs.disable {
		cs.mux.Unlock()
		return ErrClientSessionClosed
	}
	cs.wg.Add(1)
	defer cs.wg.Done()
	cs.mux.Unlock()
	id := cs.xsess.GetXMsgId()
	ch := make(chan *nxmsg.XMsg, 1)
	cs.setRpc(id, ch)
	defer cs.delRpc(id)
	_, _, err := cs.xsess.SendXMsg(header, id, optRpcReq, send)
	if err != nil {
		return err
	}
	select {
	case xMsg := <-ch:
		defer xMsg.Release()
		if xMsg.Opt() == optRpcFailed {
			var errStr string
			err = xMsg.Unmarshal(&errStr)
			if err != nil {
				return err
			}
			return errors.New(errStr)
		}
		if recv == nil {
			return nil
		}
		return xMsg.Unmarshal(recv)
	case <-ctx.Done():
		return ctx.Err()
	case <-cs.xsess.Context().Done():
		return cs.xsess.Context().Err()
	}
}

func (cs *ClientSession) Stream(ctx context.Context, header string) (Stream, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cs.mux.Lock()
	if cs.disable {
		cs.mux.Unlock()
		return nil, ErrClientSessionClosed
	}
	cs.wg.Add(1)
	cs.streamNum.Add(1)
	cs.mux.Unlock()
	s := cs.newStream(ctx, header, optStreamOpen)
	return s, nil
}

func (cs *ClientSession) RecvStream(ctx context.Context, header string, data any) (RecvStream, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cs.mux.Lock()
	if cs.disable {
		cs.mux.Unlock()
		return nil, ErrClientSessionClosed
	}
	cs.wg.Add(1)
	cs.streamNum.Add(1)
	cs.mux.Unlock()
	rs := cs.newStream(ctx, header, optStreamOpenSend)
	_, err := rs.toInit(data)
	if err != nil {
		_ = rs.Close()
		return nil, err
	}
	return &recvClientStream{cs: rs}, nil
}

func (cs *ClientSession) SendStream(ctx context.Context, header string) (SendStream, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cs.mux.Lock()
	if cs.disable {
		cs.mux.Unlock()
		return nil, ErrClientSessionClosed
	}
	cs.wg.Add(1)
	cs.streamNum.Add(1)
	cs.mux.Unlock()
	s := cs.newStream(ctx, header, optStreamOpenRecv)
	ss := &sendClientStream{
		cs: s,
	}
	go ss.run()
	return ss, nil
}

func (cs *ClientSession) ReverseRpc(ctx context.Context, header string, data any, route map[string]ClientReverseRpcHandler) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cs.mux.Lock()
	if cs.disable {
		cs.mux.Unlock()
		return ErrClientSessionClosed
	}
	cs.wg.Add(1)
	cs.streamNum.Add(1)
	cs.mux.Unlock()
	s := cs.newStream(ctx, header, optStreamOpenRRpc)
	defer func() { _ = s.Close() }()
	err := s.Send(data)
	if err != nil {
		return err
	}
	for {
		msg := new(rRpcMsg)
		err := s.Recv(msg)
		if err != nil {
			return err
		}
		handler, ok := route[msg.Header]
		if !ok {
			err = s.Send(&rRpcMsg{
				Header: msg.Header,
				Id:     msg.Id,
				Type:   rMsgTypeErr,
				Data:   []byte(ErrInvalidCall.Errorf(msg.Header).Error()),
			})
			if err != nil {
				return err
			}
			continue
		}
		rpcMsg := msg
		go func() {
			bs, err := handler(&clientReverseRpcContext{ctx: s.ctx, msg: rpcMsg})
			if err != nil {
				_ = s.Send(&rRpcMsg{
					Header: rpcMsg.Header,
					Id:     rpcMsg.Id,
					Type:   rMsgTypeErr,
					Data:   []byte(err.Error()),
				})
			} else {
				data, mErr := json.Marshal(bs)
				if mErr != nil {
					_ = s.Send(&rRpcMsg{
						Header: rpcMsg.Header,
						Id:     rpcMsg.Id,
						Type:   rMsgTypeErr,
						Data:   []byte(mErr.Error()),
					})
					return
				}
				_ = s.Send(&rRpcMsg{
					Header: rpcMsg.Header,
					Id:     rpcMsg.Id,
					Type:   rMsgTypeMsg,
					Data:   data,
				})
			}
		}()
	}
}

func (cs *ClientSession) Id() string {
	return cs.xsess.Id()
}

func (cs *ClientSession) GetDelay() time.Duration {
	return cs.xsess.GetDelay()
}

func (cs *ClientSession) GetCount() (r, w uint64) {
	return cs.xsess.GetCount()
}

func (cs *ClientSession) Speed() (r, w float64) {
	return cs.xsess.Speed()
}

func (cs *ClientSession) SpeedView() (r, w string) {
	return cs.xsess.SpeedView()
}

func (cs *ClientSession) LifeDuration() time.Duration {
	return cs.xsess.LifeDuration()
}

func (cs *ClientSession) CreateTime() time.Time {
	return cs.xsess.CreateTime()
}

func (cs *ClientSession) DeadTime() time.Time {
	return cs.xsess.DeadTime()
}

func (cs *ClientSession) newStream(ctx context.Context, header string, opt nxmsg.OptType) *clientStream {
	st := typeStreamFullDuplex
	switch opt {
	case optStreamOpenSend:
		st = typeStreamSimplexRecv
	case optStreamOpenRecv:
		st = typeStreamSimplexSend
	}
	s := &clientStream{
		sess:    cs,
		header:  header,
		id:      0,
		read:    make(chan *nxmsg.XMsg, 64),
		ping:    make(chan struct{}, 1),
		st:      st,
		opt:     opt,
		monitor: nxcore.MustNewMonitor(),
		initCh:  make(chan error, 1),
	}

	auth := GetStreamAuthInfo(ctx)
	authInfo := make(AuthInfo, len(cs.c.streamAuthInfo)+len(auth))
	for key, value := range cs.c.streamAuthInfo {
		authInfo[key] = value
	}
	for key, value := range auth {
		authInfo[key] = value
	}
	streamCtx := SetStreamAuthInfo(cs.xsess.Context(), authInfo)
	s.ctx, s.cl = ctxtool.ContextsWithCancelCause(streamCtx, ctx)
	return s
}

func (cs *ClientSession) handleXMsg() {
	defer func() { _ = cs.Close() }()
	for {
		xMsg, n, err := cs.xsess.ReadXMsg()
		if err != nil {
			return
		}
		switch xMsg.Opt() {
		case optRpcResp, optRpcFailed:
			cs.handleRpc(xMsg)
		case optStreamOpen, optStreamPing,
			optStreamOpenRecv, optStreamOpenSend, optStreamOpenRRpc,
			optStreamRecv, optStreamHalfClose, optStreamClose, optStreamFailed:
			cs.handleStream(xMsg, n)
		default:
			continue
		}
	}
}

func (cs *ClientSession) handleRpc(xMsg *nxmsg.XMsg) {
	cs.rpcMux.Lock()
	ch, ok := cs.rpcMap.LoadAndDelete(xMsg.Id())
	if ok {
		delete(cs.rpcCache, xMsg.Id())
	}
	cs.rpcMux.Unlock()
	if ok {
		ch <- xMsg
		return
	}
	// Drop unsolicited or timed-out RPC responses instead of retaining them unboundedly.
	xMsg.Release()
}

func (cs *ClientSession) setRpc(sid uint32, ch chan *nxmsg.XMsg) {
	cs.rpcMux.Lock()
	defer cs.rpcMux.Unlock()
	err := cs.rpcMap.Add(sid, ch)
	if errors.Is(err, pending.ErrConflict) {
		if old, ok := cs.rpcMap.LoadAndDelete(sid); ok {
			close(old)
		}
		cs.rpcMap.Delete(sid)
		_ = cs.rpcMap.Add(sid, ch)
	}
	if xMsg, ok := cs.rpcCache[sid]; ok {
		ch <- xMsg
		cs.rpcMap.Delete(sid)
		delete(cs.rpcCache, sid)
	}
}

func (cs *ClientSession) delRpc(sid uint32) {
	cs.rpcMux.Lock()
	defer cs.rpcMux.Unlock()
	cs.rpcMap.Delete(sid)
	delete(cs.rpcCache, sid)
}

func (cs *ClientSession) handleStream(xMsg *nxmsg.XMsg, r int) {
	cs.streamMux.Lock()
	s, ok := cs.streamMap[xMsg.Id()]
	cs.streamMux.Unlock()
	if !ok {
		xMsg.Release()
		return
	}
	if r > 0 {
		s.monitor.AddCount(uint64(r), 0)
	}
	switch xMsg.Opt() {
	case optStreamOpen, optStreamOpenSend, optStreamOpenRecv, optStreamOpenRRpc:
		var info AuthInfo
		err := xMsg.Unmarshal(&info)
		xMsg.Release()
		if err == nil {
			authInfo := GetStreamAuthInfo(s.Context())
			for k, v := range info {
				authInfo[k] = v
			}
		}
		if s.ctx.Err() != nil {
			return
		}
		select {
		case s.initCh <- err:
		default:
		}
	case optStreamPing:
		xMsg.Release()
		select {
		case s.ping <- struct{}{}:
		default:
		}
	case optStreamRecv, optStreamHalfClose:
		if s.readEOF.Load() {
			xMsg.Release()
			return
		}
		select {
		case <-cs.xsess.Context().Done():
			xMsg.Release()
			_ = s.Close()
		case <-s.ctx.Done():
			xMsg.Release()
		case s.read <- xMsg:
		}
	case optStreamClose:
		xMsg.Release()
		_ = s.Close()
	case optStreamFailed:
		var str string
		err := xMsg.Unmarshal(&str)
		xMsg.Release()
		if err == nil {
			err = errors.New(str)
		}
		select {
		case s.initCh <- err:
		default:
		}
		_ = s.close(err)
	default:
		xMsg.Release()
	}
}
