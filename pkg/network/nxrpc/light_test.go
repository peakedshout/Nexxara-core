package nxrpc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
)

type dummyStream struct {
	id      string
	typeStr string
}

func (d *dummyStream) Id() string                       { return d.id }
func (d *dummyStream) Recv(out any) error               { return nil }
func (d *dummyStream) Send(data any) error              { return nil }
func (d *dummyStream) Close() error                     { return nil }
func (d *dummyStream) Context() context.Context         { return context.Background() }
func (d *dummyStream) Type() string                     { return d.typeStr }
func (d *dummyStream) GetCount() (uint64, uint64)       { return 1, 2 }
func (d *dummyStream) GetCountView() (string, string)   { return "1.00B", "2.00B" }
func (d *dummyStream) Speed() (float64, float64)        { return 1, 2 }
func (d *dummyStream) SpeedView() (string, string)      { return "1.00B/s", "2.00B/s" }
func (d *dummyStream) LifeDuration() (td time.Duration) { return 0 }
func (d *dummyStream) CreateTime() (t time.Time)        { return time.Time{} }
func (d *dummyStream) DeadTime() (t time.Time)          { return time.Time{} }
func (d *dummyStream) GetDelay() (td time.Duration)     { return 0 }

type testDialer struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *testDialer) Dial(network string, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d *testDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.fn(ctx, network, addr)
}

func TestConstAndHelpers(t *testing.T) {
	if typeStream(0).String() == "" {
		t.Fatal("empty stream type string")
	}
	if MethodRpc == "" || MethodStream == "" {
		t.Fatal("method const empty")
	}

	cc := &CryptoConfig{Name: "a", Crypto: pcrypto.CryptoPlaintext, Priority: 1}
	if cc.String() == "" {
		t.Fatal("crypto config string empty")
	}

	up := UPAuthCallback("u", "p")
	if _, err := up(AuthInfo{AuthUserName: "u", AuthPassword: "x"}); err == nil {
		t.Fatal("expected auth fail")
	}
}

func TestAuthInfoContextHelpers(t *testing.T) {
	ctx := context.Background()
	ctx = SetSessionAuthInfo(ctx, AuthInfo{"a": "1"})
	if GetSessionAuthInfo(ctx).Get("a") != "1" {
		t.Fatal("session auth get failed")
	}
	ctx2, err := SetSessionAuthInfoT(ctx, "b", 2)
	if err != nil {
		t.Fatal(err)
	}
	v, err := GetSessionAuthInfoT[int](ctx2, "b")
	if err != nil || v != 2 {
		t.Fatalf("session auth typed v=%d err=%v", v, err)
	}

	ctx3, err := SetStreamAuthInfoT(context.Background(), "", map[string]string{"x": "y"})
	if err != nil {
		t.Fatal(err)
	}
	if GetStreamAuthInfo(ctx3).Get("x") != "y" {
		t.Fatal("stream auth typed set failed")
	}

	info := AuthInfo{}
	if err = SetAuthInfo(info, "k", 1); err != nil {
		t.Fatal(err)
	}
	iv, err := GetAuthInfo[int](info, "k")
	if err != nil || iv != 1 {
		t.Fatalf("get auth info v=%d err=%v", iv, err)
	}

	ci := GetConnInfo(context.Background())
	if (ci != ConnInfo{}) {
		t.Fatal("empty conn info expected")
	}
}

func TestServerClientFastErrorBranches(t *testing.T) {
	s := MustNewServer(&ServerConfig{})
	defer s.Close()
	if err := s.AddHandler("x", 1); err == nil {
		t.Fatal("expected invalid handler type")
	}
	if got := s.RouteList(); got == nil {
		t.Fatal("route list nil")
	}

	s.disable = true
	if err := s.AddRpcHandler("x", func(ctx Rpc) (any, error) { return nil, nil }); err == nil {
		t.Fatal("expected server closed")
	}

	c := MustNewClient(&ClientConfig{})
	defer c.Close()
	if err := c.Rpc(context.Background(), "x", nil, nil); !errors.Is(err, ErrClientNilShareDialMethod) {
		t.Fatalf("unexpected rpc err: %v", err)
	}
	if _, err := c.Stream(context.Background(), "x"); !errors.Is(err, ErrClientNilShareDialMethod) {
		t.Fatalf("unexpected stream err: %v", err)
	}

	c2 := MustNewClient(&ClientConfig{})
	c2.Close()
	if _, err := c2.DialContext(context.Background(), &testDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, nil
	}}, "tcp", "x"); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("unexpected closed err: %v", err)
	}
}

func TestViewAndStreamWrappers(t *testing.T) {
	d := &dummyStream{id: "id", typeStr: "type"}
	v := GetStreamView(d)
	if v.Id != "id" {
		t.Fatal("stream view id mismatch")
	}
	if v.Type != "id" {
		t.Fatal("stream view type should follow current implementation")
	}

	e := nxcore.FormatMonitorInfo(d)
	if e.RCount != 1 || e.WCount != 2 {
		t.Fatal("format monitor info mismatch")
	}
}

func TestSessionViewAndMetricsPaths(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	server := MustNewServer(&ServerConfig{Ctx: ctx, KeepLive: 5 * time.Second, StreamPing: 6 * time.Second})
	defer server.Close()

	server.MustAddStreamHandler("echo", func(s Stream) error {
		for {
			var in string
			if err := s.Recv(&in); err != nil {
				return err
			}
			if err := s.Send(in); err != nil {
				return err
			}
		}
	})
	server.MustAddRecvStreamHandler("recv", func(s RecvStream) (any, error) {
		var in string
		if err := s.Recv(&in); err != nil {
			return nil, err
		}
		return in, nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln)

	client := MustNewClient(&ClientConfig{Ctx: ctx, KeepLive: 5 * time.Second, StreamPing: 6 * time.Second})
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	if client.Context() == nil || server.Context() == nil || sess.Context() == nil {
		t.Fatal("context should not be nil")
	}

	st, err := sess.Stream(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Send("ok"); err != nil {
		t.Fatal(err)
	}
	var out string
	if err = st.Recv(&out); err != nil {
		t.Fatal(err)
	}
	if out != "ok" {
		t.Fatalf("unexpected stream output: %q", out)
	}
	_ = st.Id()
	_ = st.Type()
	_, _ = st.GetCount()
	_, _ = st.GetCountView()
	_, _ = st.Speed()
	_, _ = st.SpeedView()
	_ = st.LifeDuration()
	_ = st.CreateTime()
	_ = st.DeadTime()
	_ = st.GetDelay()
	_ = st.Context()

	sendSt, err := sess.SendStream(ctx, "recv")
	if err != nil {
		t.Fatal(err)
	}
	if sendSt.Context() == nil {
		t.Fatal("send stream context should not be nil")
	}
	if err = sendSt.Send("bind-ok"); err != nil {
		t.Fatal(err)
	}
	var bindOut string
	if err = sendSt.Bind(&bindOut); err != nil {
		t.Fatal(err)
	}
	if bindOut != "bind-ok" {
		t.Fatalf("unexpected send stream bind output: %q", bindOut)
	}
	if err = sendSt.Close(); err != nil && !errors.Is(err, ErrStreamClosed) {
		t.Fatal(err)
	}

	if err = st.Close(); err != nil {
		t.Fatal(err)
	}

	_ = sess.Id()
	_ = sess.GetDelay()
	_, _ = sess.GetCount()
	_, _ = sess.Speed()
	_, _ = sess.SpeedView()
	_ = sess.LifeDuration()
	_ = sess.CreateTime()
	_ = sess.DeadTime()

	_ = server.GetDelay(sess.Id())
	sv := server.SessionView()
	cv := client.SessionView()
	if len(sv) == 0 || len(cv) == 0 {
		t.Fatal("session view should not be empty")
	}
}

func TestInfoCloneAndBindHelpers(t *testing.T) {
	src := SetSessionAuthInfo(context.Background(), AuthInfo{"k": "v"})
	dst := CloneSessionAuthInfo(src, context.Background())
	if GetSessionAuthInfo(dst).Get("k") != "v" {
		t.Fatal("clone session auth failed")
	}

	srcs := SetStreamAuthInfo(context.Background(), AuthInfo{"s": "v"})
	dsts := CloneStreamAuthInfo(srcs, context.Background())
	if GetStreamAuthInfo(dsts).Get("s") != "v" {
		t.Fatal("clone stream auth failed")
	}

	ctx, err := SetStreamAuthInfoT(context.Background(), "n", 123)
	if err != nil {
		t.Fatal(err)
	}
	v, err := GetStreamAuthInfoT[int](ctx, "n")
	if err != nil || v != 123 {
		t.Fatalf("get stream auth typed failed: v=%d err=%v", v, err)
	}

	b := BuildUPAuth("u", "p")
	if b.Get(AuthUserName) != "u" || b.Get(AuthPassword) != "p" {
		t.Fatal("build up auth failed")
	}

	bctx := bindsAuthInfo(SetSessionAuthInfo(context.Background(), AuthInfo{"a": "1"}), SetSessionAuthInfo(context.Background(), AuthInfo{"b": "2"}))
	if GetSessionAuthInfo(bctx).Get("b") != "2" {
		t.Fatal("binds auth info failed")
	}
}

func TestMustAddWrappersAndRouteList(t *testing.T) {
	s := MustNewServer(&ServerConfig{})
	defer s.Close()

	s.MustAddHandler("rpc1", func(ctx Rpc) (any, error) { return nil, nil })
	s.MustAddRpcHandler("rpc2", func(ctx Rpc) (any, error) { return nil, nil })
	s.MustAddStreamHandler("st", func(ctx Stream) error { return nil })
	s.MustAddSendStreamHandler("send", func(ctx SendStream) error { return nil })
	s.MustAddRecvStreamHandler("recv", func(ctx RecvStream) (any, error) { return nil, nil })
	s.MustAddReverseRpcHandler("rr", func(ctx ReverseRpc) error { return nil })

	routes := s.RouteList()
	if len(routes[MethodRpc]) < 2 || len(routes[MethodStream]) == 0 || len(routes[MethodSendStream]) == 0 || len(routes[MethodRecvStream]) == 0 || len(routes[MethodReverseRpc]) == 0 {
		t.Fatal("route list should contain all handler methods")
	}

	defer func() {
		if recover() == nil {
			t.Fatal("MustAddHandler should panic on invalid handler")
		}
	}()
	s.MustAddHandler("bad", 123)
}

func TestStreamContextWrappers(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	ss := &serverStream{
		sess:    &serverSession{s: &Server{}, streamMap: map[uint32]*serverStream{}, cacheMap: map[uint32]*serverStream{}},
		header:  "h",
		id:      1,
		ctx:     ctx,
		cl:      cancel,
		read:    make(chan *nxmsg.XMsg, 1),
		ping:    make(chan struct{}, 1),
		st:      typeStreamFullDuplex,
		monitor: nxcore.MustNewMonitor(),
	}

	if ss.Type() == "" {
		t.Fatal("server stream type should not be empty")
	}
	_, _ = ss.GetCountView()
	_ = ss.LifeDuration()

	sendCtx := &sendStreamContext{xMsg: &nxmsg.XMsg{}, stream: ss}
	if sendCtx.Context() == nil {
		t.Fatal("send stream context should not be nil")
	}
	if err := sendCtx.Close(); err != nil {
		t.Fatal(err)
	}

	rCtx := &recvServerStream{stream: ss}
	if rCtx.Context() == nil {
		t.Fatal("recv server stream context should not be nil")
	}
	_ = rCtx.Close()

	cc, cl := context.WithCancel(context.Background())
	cl()
	rcs := &recvClientStream{cs: &clientStream{ctx: cc}}
	if rcs.Context() == nil {
		t.Fatal("recv client stream context should not be nil")
	}
}

func TestClientSession_ReverseRpcToInitTimeout(t *testing.T) {
	// Simulate a half-open peer that completes the session handshake, then stalls stream
	// initialization (no optStreamOpenRRpc ack). ReverseRpc must return context.DeadlineExceeded
	// within HandshakeTimeout instead of blocking indefinitely.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := MustNewServer(&ServerConfig{
		KeepLive: 10 * time.Second,
	})
	defer srv.Close()
	blockCh := make(chan struct{})
	defer close(blockCh)
	srv.streamAuthCb = func(info AuthInfo) (AuthInfo, error) {
		<-blockCh
		return info, nil
	}
	srv.MustAddReverseRpcHandler("rr", func(ctx ReverseRpc) error {
		<-ctx.Context().Done()
		return ctx.Context().Err()
	})
	go func() { _ = srv.Serve(ln) }()

	cli := MustNewClient(&ClientConfig{
		KeepLive:         10 * time.Second,
		HandshakeTimeout: 1 * time.Second,
	})
	defer cli.Close()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sess, err := cli.WithConn(context.Background(), rawConn)
	if err != nil {
		t.Fatalf("WithConn: %v", err)
	}
	defer sess.Close()

	start := time.Now()
	err = sess.ReverseRpc(context.Background(), "rr", map[string]string{"hello": "world"}, map[string]ClientReverseRpcHandler{})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from stalled ReverseRpc init, got %v (elapsed=%v)", err, elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("ReverseRpc init took too long to time out: %v", elapsed)
	}
}
