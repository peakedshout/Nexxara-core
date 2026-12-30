package nxrpc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestClientShareConfigAndErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c, err := NewClient(&ClientConfig{Ctx: ctx})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if SetClientShareStreamClass(ctx, "cls") == nil {
		t.Fatal("set class context should not be nil")
	}
	if SetClientShareStreamTmpClass(ctx, NewTmpShareStreamConfig(true, 2)) == nil {
		t.Fatal("set tmp class context should not be nil")
	}

	if err = c.initShareManager(nil); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Stream(ctx, "h"); !errors.Is(err, ErrClientNilShareDialMethod) {
		t.Fatalf("expected nil share method error, got %v", err)
	}
	if err = c.RpcCallback(ctx, nil); !errors.Is(err, ErrClientNilShareDialMethod) {
		t.Fatalf("expected nil share callback error, got %v", err)
	}

	if err = c.initShareManager(func(ctx context.Context) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}, nil); err == nil {
		t.Fatal("expected nil config error")
	}

	if err = c.initShareManager(func(ctx context.Context) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}, &ShareStreamConfig{class: "x", max: -1}); err == nil {
		t.Fatal("expected invalid max error")
	}

	if err = c.initShareManager(func(ctx context.Context) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}, &ShareStreamConfig{class: "x", max: 1, idle: -1}); err == nil {
		t.Fatal("expected invalid idle error")
	}
}

func TestClientShareContextBranches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	server := MustNewServer(&ServerConfig{Ctx: ctx})
	defer server.Close()
	server.MustAddRpcHandler("echo", func(r Rpc) (any, error) {
		var in string
		if err := r.Bind(&in); err != nil {
			return nil, err
		}
		return in, nil
	})
	server.MustAddStreamHandler("stream_ok", func(s Stream) error { return nil })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln)

	client := MustNewClient(&ClientConfig{
		Ctx: ctx,
		ShareDialFunc: func(c context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(c, "tcp", ln.Addr().String())
		},
		ShareStreamConfigList: []*ShareStreamConfig{{class: "c1", mix: true, max: 2, idle: 0}},
	})
	defer client.Close()

	badCtx := context.WithValue(ctx, ClientShareStreamClass, 123)
	if _, err = client.Stream(badCtx, "echo"); err == nil {
		t.Fatal("expected invalid class type error")
	}

	badCtx2 := context.WithValue(ctx, ClientShareStreamClass, "missing")
	if _, err = client.Stream(badCtx2, "echo"); err == nil {
		t.Fatal("expected missing class error")
	}

	badCtx3 := context.WithValue(ctx, ClientShareStreamTmpClass, 123)
	if _, err = client.Stream(badCtx3, "echo"); err == nil {
		t.Fatal("expected invalid tmp class type error")
	}

	classCtx := SetClientShareStreamClass(ctx, "c1")
	if err = client.RpcCallback(classCtx, func(callCtx context.Context, fn RpcFunc) error {
		var out string
		if e := fn(callCtx, "echo", "ok", &out); e != nil {
			return e
		}
		if out != "ok" {
			return errors.New("rpc callback mismatch")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	tmpCfg := NewTmpShareStreamConfig(true, 1)
	tmpCtx := SetClientShareStreamTmpClass(ctx, tmpCfg)
	if _, err = client.share.getShareSessionToStream(tmpCtx); err != nil {
		t.Fatal(err)
	}
}
