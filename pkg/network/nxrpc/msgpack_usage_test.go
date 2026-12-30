package nxrpc

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
)

type msgpackExampleReq struct {
	Name string            `json:"name"`
	Data string            `json:"data"`
	Meta map[string]string `json:"meta"`
}

func TestMsgpackRpcUsage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	server := MustNewServer(&ServerConfig{Ctx: ctx})
	defer server.Close()
	server.MustAddRpcHandler("msgpack_echo", func(ctx Rpc) (any, error) {
		var req msgpackExampleReq
		if err := ctx.Bind(&req); err != nil {
			return nil, err
		}
		return nxmsg.MarshalFast(req)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln)

	client := MustNewClient(&ClientConfig{})
	defer client.Close()
	sess, err := client.DialContext(ctx, new(net.Dialer), ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	req := msgpackExampleReq{Name: "demo", Data: "payload", Meta: map[string]string{"x": "1"}}
	packed, err := nxmsg.MarshalFast(req)
	if err != nil {
		t.Fatal(err)
	}

	var resp nxmsg.FastBytes
	if err = sess.Rpc(ctx, "msgpack_echo", packed, &resp); err != nil {
		t.Fatal(err)
	}

	var out msgpackExampleReq
	if err = nxmsg.UnmarshalFast(resp, &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != req.Name || out.Data != req.Data || out.Meta["x"] != req.Meta["x"] {
		t.Fatal("msgpack rpc result mismatch")
	}
}

func TestDefaultStructCodecUsesMsgpack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	server := MustNewServer(&ServerConfig{Ctx: ctx})
	defer server.Close()
	server.MustAddRpcHandler("default_struct_codec", func(ctx Rpc) (any, error) {
		var req msgpackExampleReq
		if err := ctx.Bind(&req); err != nil {
			return nil, err
		}
		return req, nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln)

	client := MustNewClient(&ClientConfig{})
	defer client.Close()
	sess, err := client.DialContext(ctx, new(net.Dialer), ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	req := msgpackExampleReq{Name: "demo", Data: "payload", Meta: map[string]string{"x": "1"}}
	var out msgpackExampleReq
	if err = sess.Rpc(ctx, "default_struct_codec", req, &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != req.Name || out.Data != req.Data || out.Meta["x"] != req.Meta["x"] {
		t.Fatal("default struct codec result mismatch")
	}
}
