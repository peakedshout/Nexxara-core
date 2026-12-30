package nxrpc

import (
	"context"
	"errors"
	"fmt"
	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

var (
	testLoopHeavy = 2000
	testLoopSpeed = 50000
	testReadyWait = 1 * time.Second
)

func TestNewServer(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 5*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	_ = server.Serve(listen)
}

func TestNewClientRpc(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddRpcHandler("test", func(ctx Rpc) (any, error) {
		var str string
		err := ctx.Bind(&str)
		if err != nil {
			return nil, err
		}
		return str, nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for i := 0; i < testLoopHeavy; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = sess.Rpc(ctx, "test", str, &str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
}

func TestNewClientStream(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddStreamHandler("test", func(ctx Stream) error {
		for {
			var str string
			err := ctx.Recv(&str)
			if err != nil {
				return err
			}
			err = ctx.Send(str)
			if err != nil {
				return err
			}
		}
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	ss, err := sess.Stream(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	for i := 0; i < 1000; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = ss.Send(str)
		if err != nil {
			t.Fatal(err)
		}
		err = ss.Recv(&str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
	_ = ss.Close()
	if ss.Send("dwdw") == nil {
		t.Fatal()
	}
	if ss.Send(new(string)) == nil {
		t.Fatal()
	}
}

func TestSendClientStream(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	recvCh := make(chan string, 1)
	var finalStr string
	server.AddRecvStreamHandler("test", func(ctx RecvStream) (any, error) {
		var str string
		for i := 0; i < testLoopHeavy; i++ {
			err := ctx.Recv(&str)
			if err != nil {
				return nil, err
			}
			recvCh <- str
		}
		finalStr = idgen.NewIdn(4096)
		return finalStr, nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	stream, err := sess.SendStream(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for i := 0; i < testLoopHeavy; i++ {
		tmp := idgen.NewIdn(4096)
		err = stream.Send(tmp)
		if err != nil {
			t.Fatal(err)
		}
		recv := <-recvCh
		if tmp != recv {
			t.Fatal()
		}
	}
	time.Sleep(1 * time.Second)
	err = stream.Send("dwdwdw")
	if err == nil {
		t.Fatal()
	}
	var tmp string
	err = stream.Bind(&tmp)
	if err != nil {
		t.Fatal(err)
	}
	if tmp != finalStr {
		t.Fatal()
	}
}

func TestRecvClientStream(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	str := idgen.NewIdn(4096)
	ch := make(chan struct{})
	server.AddSendStreamHandler("test", func(ctx SendStream) error {
		var tmp string
		err := ctx.Bind(&tmp)
		if err != nil {
			return err
		}
		if str != tmp {
			return errors.New("failed")
		}
		for i := 0; i < testLoopHeavy; i++ {
			str = idgen.NewIdn(4096)
			err = ctx.Send(str)
			if err != nil {
				return err
			}
			ch <- struct{}{}
		}
		return nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	stream, err := sess.RecvStream(ctx, "test", str)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for i := 0; i < testLoopHeavy; i++ {
		var tmp string
		err = stream.Recv(&tmp)
		if err != nil {
			t.Fatal(err)
		}
		if tmp != str {
			t.Fatal()
		}
		<-ch
	}
}

func TestNewClientRpc2(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddRpcHandler("test", func(ctx Rpc) (any, error) {
		var str string
		err := ctx.Bind(&str)
		if err != nil {
			return nil, err
		}
		return str, nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	conn, err := net.Dial(listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	sess, err := client.WithConn(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for i := 0; i < testLoopHeavy; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = sess.Rpc(ctx, "test", str, &str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
}

func TestNewClientReverseRpc(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 20*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	server.AddReverseRpcHandler("test", func(ctx ReverseRpc) error {
		defer wg.Done()
		var h string
		err := ctx.Bind(&h)
		if err != nil {
			return err
		}
		for i := 0; i < testLoopHeavy; i++ {
			data := idgen.NewIdn(4096)
			var resp string
			err = ctx.Rpc(ctx.Context(), h, data, &resp)
			if err != nil {
				return err
			}
			if data != resp {
				t.Error()
				return errors.New("failed")
			}
		}
		return nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	go sess.ReverseRpc(ctx, "test", "subTest", map[string]ClientReverseRpcHandler{
		"subTest": func(rpcContext ClientReverseRpcContext) (any, error) {
			var str string
			err := rpcContext.Bind(&str)
			if err != nil {
				return nil, err
			}
			return str, nil
		},
	})
	wg.Wait()
}

func TestNewClientReverseRpc2(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 20*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	var (
		xxx   ReverseRpc
		xxxMu sync.RWMutex
	)
	server.AddReverseRpcHandler("test", func(ctx ReverseRpc) error {
		var h string
		err := ctx.Bind(&h)
		if err != nil {
			return err
		}
		xxxMu.Lock()
		xxx = ctx
		xxxMu.Unlock()
		<-ctx.Context().Done()
		return nil
	})
	server.AddRpcHandler("test", func(ctx Rpc) (any, error) {
		var str string
		err := ctx.Bind(&str)
		if err != nil {
			return nil, err
		}
		xxxMu.RLock()
		rCtx := xxx
		xxxMu.RUnlock()
		if rCtx == nil {
			return nil, errors.New("reverse rpc context not ready")
		}
		err = rCtx.Rpc(ctx.Context(), "subTest", str, &str)
		return str, err
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	go sess.ReverseRpc(ctx, "test", "subTest", map[string]ClientReverseRpcHandler{
		"subTest": func(rpcContext ClientReverseRpcContext) (any, error) {
			var str string
			err := rpcContext.Bind(&str)
			if err != nil {
				return nil, err
			}
			return str, nil
		},
	})
	time.Sleep(testReadyWait)
	for i := 0; i < testLoopHeavy; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = sess.Rpc(ctx, "test", str, &str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
}

func TestNewClientReverseRpcx(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 20*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	var (
		xxx   Stream
		xxxMu sync.RWMutex
	)
	server.AddStreamHandler("test1", func(ctx Stream) error {
		xxxMu.Lock()
		xxx = ctx
		xxxMu.Unlock()
		<-ctx.Context().Done()
		return nil
	})
	server.AddRpcHandler("test", func(ctx Rpc) (any, error) {
		var str string
		err := ctx.Bind(&str)
		if err != nil {
			return nil, err
		}
		xxxMu.RLock()
		sCtx := xxx
		xxxMu.RUnlock()
		if sCtx == nil {
			return nil, errors.New("stream context not ready")
		}
		err = sCtx.Send(str)
		if err != nil {
			return nil, err
		}
		err = sCtx.Recv(&str)
		if err != nil {
			return nil, err
		}
		return str, nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	go func() {
		stream, err := sess.Stream(ctx, "test1")
		if err != nil {
			t.Error(err)
			return
		}
		_ = stream.Send(nil)
		defer stream.Close()
		for {
			var str string
			err = stream.Recv(&str)
			if err != nil {
				return
			}
			err = stream.Send(str)
			if err != nil {
				return
			}
		}
	}()

	time.Sleep(testReadyWait)
	for i := 0; i < testLoopHeavy; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = sess.Rpc(ctx, "test", str, &str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
}

func TestSpeed(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 90*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddStreamHandler("test", func(ctx Stream) error {
		go func() {
			_ = ctxtool.RunTimerFunc(ctx.Context(), 1*time.Second, func(_ context.Context) error {
				fmt.Println("server stream:", fmt.Sprint(ctx.SpeedView()))
				return nil
			})
		}()
		for {
			var str string
			err := ctx.Recv(&str)
			if err != nil {
				return err
			}
			err = ctx.Send(str)
			if err != nil {
				return err
			}
		}
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{}
	client := MustNewClient(cc)
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	ss, err := sess.Stream(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	go func() {
		_ = ctxtool.RunTimerFunc(ctx, 1*time.Second, func(ctx context.Context) error {
			fmt.Println("client session:", fmt.Sprint(sess.SpeedView()))
			fmt.Println("client stream:", fmt.Sprint(ss.SpeedView()))
			return nil
		})
	}()
	str := idgen.NewIdn(4096)
	for i := 0; i < testLoopSpeed; i++ {
		var str2 string
		err = ss.Send(str)
		if err != nil {
			t.Fatal(err)
		}
		err = ss.Recv(&str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
	_ = ss.Close()
	if ss.Send("dwdw") == nil {
		t.Fatal()
	}
	if ss.Send(new(string)) == nil {
		t.Fatal()
	}
	time.Sleep(2 * time.Second)
}

func TestSessMap(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 20*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx, CacheTime: 2 * time.Second}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddStreamHandler("test", func(ctx Stream) error {
		for {
			var str string
			err := ctx.Recv(&str)
			if err != nil {
				return err
			}
			err = ctx.Send(str)
			if err != nil {
				return err
			}
		}
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{CacheTime: 2 * time.Second}
	client := MustNewClient(cc)
	defer client.Close()

	sl := make([]*ClientSession, 0, 1000)
	for i := 0; i < 1000; i++ {
		sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		sl = append(sl, sess)
	}
	for i := 0; i < 1000; i++ {
		_ = sl[i].Close()
	}
	_ = client.Close()
}

func testMem(ctx context.Context) func() {
	var m runtime.MemStats
	go ctxtool.RunTimerFunc(ctx, 1*time.Second, func(ctx context.Context) error {
		runtime.ReadMemStats(&m)
		fmt.Printf("G = %v ", runtime.NumGoroutine())
		fmt.Printf("\tAlloc = %0.2f MiB", float64(m.Alloc)/1024/1024)
		fmt.Printf("\tTotalAlloc = %0.2f MiB", float64(m.TotalAlloc)/1024/1024)
		fmt.Printf("\tSys = %0.2f MiB", float64(m.Sys)/1024/1024)
		fmt.Printf("\tNumGC = %v\n", m.NumGC)
		runtime.GC()
		return nil
	})
	return func() {
		<-ctx.Done()
	}
}

func TestStreamMem(t *testing.T) {
	t.Skip("manual stress test; run with -run TestStreamMem -timeout 180s")
	ctx, cl := context.WithTimeout(context.Background(), 60*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddStreamHandler("test", func(ctx Stream) error {
		for {
			var str string
			err := ctx.Recv(&str)
			if err != nil {
				return err
			}
			err = ctx.Send(str)
			if err != nil {
				return err
			}
		}
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)

	defer testMem(ctx)()

	cc := &ClientConfig{ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, listen.Addr().Network(), listen.Addr().String())
	}}
	client := MustNewClient(cc)
	defer client.Close()

	str := idgen.NewIdn(4096)

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	time.Sleep(2 * time.Second)

	var wg sync.WaitGroup
	for j := 0; j < 2000; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			testStream(str, sess, t)
		}()
	}
	wg.Wait()
}

func testStream(str string, sess *ClientSession, t *testing.T) {
	ss, err := sess.c.Stream(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	for i := 0; i < 100; i++ {
		var str2 string
		err = ss.Send(str)
		if err != nil {
			t.Fatal(err)
		}
		err = ss.Recv(&str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
}

func TestClientShareRpc(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddRpcHandler("test", func(ctx Rpc) (any, error) {
		var str string
		err := ctx.Bind(&str)
		if err != nil {
			return nil, err
		}
		return str, nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, listen.Addr().Network(), listen.Addr().String())
	}}
	client := MustNewClient(cc)
	defer client.Close()

	for i := 0; i < testLoopHeavy; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = client.Rpc(ctx, "test", str, &str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
}

func TestClientShareStream(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	server.AddStreamHandler("test", func(ctx Stream) error {
		for {
			var str string
			err := ctx.Recv(&str)
			if err != nil {
				return err
			}
			err = ctx.Send(str)
			if err != nil {
				return err
			}
		}
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, listen.Addr().Network(), listen.Addr().String())
	}}
	client := MustNewClient(cc)
	defer client.Close()

	ss, err := client.Stream(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	for i := 0; i < 1000; i++ {
		str := idgen.NewIdn(4096)
		var str2 string
		err = ss.Send(str)
		if err != nil {
			t.Fatal(err)
		}
		err = ss.Recv(&str2)
		if err != nil {
			t.Fatal(err)
		}
		if str != str2 {
			t.Fatal()
		}
	}
	_ = ss.Close()
	if ss.Send("dwdw") == nil {
		t.Fatal()
	}
	if ss.Send(new(string)) == nil {
		t.Fatal()
	}
}

func TestClientShareSendStream(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 20*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	recvCh := make(chan string, 1)
	var finalStr string
	server.AddRecvStreamHandler("test", func(ctx RecvStream) (any, error) {
		var str string
		for i := 0; i < testLoopHeavy; i++ {
			err := ctx.Recv(&str)
			if err != nil {
				return nil, err
			}
			recvCh <- str
		}
		finalStr = idgen.NewIdn(4096)
		return finalStr, nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, listen.Addr().Network(), listen.Addr().String())
	}}
	client := MustNewClient(cc)
	defer client.Close()

	stream, err := client.SendStream(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for i := 0; i < testLoopHeavy; i++ {
		tmp := idgen.NewIdn(4096)
		err = stream.Send(tmp)
		if err != nil {
			t.Fatal(err)
		}
		recv := <-recvCh
		if tmp != recv {
			t.Fatal()
		}
	}
	time.Sleep(1 * time.Second)
	err = stream.Send("dwdwdw")
	if err == nil {
		t.Fatal()
	}
	var tmp string
	err = stream.Bind(&tmp)
	if err != nil {
		t.Fatal(err)
	}
	if tmp != finalStr {
		t.Fatal()
	}
}

func TestClientShareRecvStream(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	str := idgen.NewIdn(4096)
	ch := make(chan struct{})
	server.AddSendStreamHandler("test", func(ctx SendStream) error {
		var tmp string
		err := ctx.Bind(&tmp)
		if err != nil {
			return err
		}
		if str != tmp {
			return errors.New("failed")
		}
		for i := 0; i < testLoopHeavy; i++ {
			str = idgen.NewIdn(4096)
			err = ctx.Send(str)
			if err != nil {
				return err
			}
			ch <- struct{}{}
		}
		return nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, listen.Addr().Network(), listen.Addr().String())
	}}
	client := MustNewClient(cc)
	defer client.Close()

	stream, err := client.RecvStream(ctx, "test", str)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for i := 0; i < testLoopHeavy; i++ {
		var tmp string
		err = stream.Recv(&tmp)
		if err != nil {
			t.Fatal(err)
		}
		if tmp != str {
			t.Fatal()
		}
		<-ch
	}
}

func TestClientShareReverseRpc(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 10*time.Second)
	defer cl()
	sc := &ServerConfig{Ctx: ctx}
	server := MustNewServer(sc)
	defer server.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	server.AddReverseRpcHandler("test", func(ctx ReverseRpc) error {
		defer wg.Done()
		var h string
		err := ctx.Bind(&h)
		if err != nil {
			return err
		}
		for i := 0; i < testLoopHeavy; i++ {
			data := idgen.NewIdn(4096)
			var resp string
			err = ctx.Rpc(ctx.Context(), h, data, &resp)
			if err != nil {
				return err
			}
			if data != resp {
				t.Error()
				return errors.New("failed")
			}
		}
		return nil
	})
	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)
	cc := &ClientConfig{ShareDialFunc: func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, listen.Addr().Network(), listen.Addr().String())
	}}
	client := MustNewClient(cc)
	defer client.Close()

	go client.ReverseRpc(ctx, "test", "subTest", map[string]ClientReverseRpcHandler{
		"subTest": func(rpcContext ClientReverseRpcContext) (any, error) {
			var str string
			err := rpcContext.Bind(&str)
			if err != nil {
				return nil, err
			}
			return str, nil
		},
	})
	wg.Wait()
}

func TestStreamInitCloseRace(t *testing.T) {
	ctx, cl := context.WithTimeout(context.Background(), 15*time.Second)
	defer cl()

	server := MustNewServer(&ServerConfig{Ctx: ctx})
	defer server.Close()
	if err := server.AddStreamHandler("race", func(s Stream) error {
		<-s.Context().Done()
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	listen, err := net.Listen("tcp", "127.0.0.1:")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	go server.Serve(listen)

	client := MustNewClient(&ClientConfig{Ctx: ctx})
	defer client.Close()

	sess, err := client.DialContext(ctx, new(net.Dialer), listen.Addr().Network(), listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	const rounds = 300
	errCh := make(chan error, rounds)
	var wg sync.WaitGroup
	for i := 0; i < rounds; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithCancel(ctx)
			defer cancel()

			done := make(chan error, 1)
			go func() {
				st, openErr := sess.Stream(sctx, "race")
				if openErr == nil {
					_ = st.Close()
				}
				done <- openErr
			}()

			cancel()
			select {
			case openErr := <-done:
				if openErr != nil && !errors.Is(openErr, context.Canceled) && !errors.Is(openErr, context.DeadlineExceeded) {
					errCh <- openErr
				}
			case <-ctx.Done():
				errCh <- ctx.Err()
			}
		}()
	}

	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()

	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	close(errCh)
	for openErr := range errCh {
		if openErr != nil {
			t.Fatal(openErr)
		}
	}
}
