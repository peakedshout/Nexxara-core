package nxrpc

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
)

var benchPayloadXrpc4KB = string(make([]byte, 4096))
var benchPayloadXrpcBytes4KB = make([]byte, 4096)
var benchPayloadXrpc16KB = string(make([]byte, 16*1024))
var benchPayloadXrpc32KB = string(make([]byte, 32*1024))
var benchPayloadXrpc64KB = string(make([]byte, 64*1024))
var benchPayloadXrpc256KB = string(make([]byte, 256*1024))
var benchPayloadXrpcFast16KB = nxmsg.MustMarshalFast(benchPayloadStruct{Name: "bench", Data: string(make([]byte, 16*1024-128)), Meta: map[string]string{"a": "1"}})
var benchPayloadXrpcFast32KB = nxmsg.MustMarshalFast(benchPayloadStruct{Name: "bench", Data: string(make([]byte, 32*1024-128)), Meta: map[string]string{"a": "1"}})
var benchPayloadXrpcFast64KB = nxmsg.MustMarshalFast(benchPayloadStruct{Name: "bench", Data: string(make([]byte, 64*1024-128)), Meta: map[string]string{"a": "1"}})
var benchPayloadXrpcFast256KB = nxmsg.MustMarshalFast(benchPayloadStruct{Name: "bench", Data: string(make([]byte, 256*1024-128)), Meta: map[string]string{"a": "1"}})

type benchPayloadStruct struct {
	Name string            `json:"name"`
	Data string            `json:"data"`
	Meta map[string]string `json:"meta"`
}

var benchPayloadXrpcStruct4KB = benchPayloadStruct{
	Name: "bench",
	Data: string(make([]byte, 3968)),
	Meta: map[string]string{"a": "1", "b": "2", "c": "3"},
}

var benchPayloadXrpcMsgpack4KB = nxmsg.MustMarshalFast(benchPayloadXrpcStruct4KB)

func benchmarkSessionPair(b *testing.B) (context.Context, context.CancelFunc, *ClientSession, func()) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	server := MustNewServer(&ServerConfig{Ctx: ctx})
	server.MustAddRpcHandler("echo_rpc", func(ctx Rpc) (any, error) {
		var in string
		if err := ctx.Bind(&in); err != nil {
			return nil, err
		}
		return in, nil
	})
	server.MustAddRpcHandler("echo_rpc_bytes", func(ctx Rpc) (any, error) {
		var in []byte
		if err := ctx.Bind(&in); err != nil {
			return nil, err
		}
		return in, nil
	})
	server.MustAddRpcHandler("echo_rpc_struct", func(ctx Rpc) (any, error) {
		var in benchPayloadStruct
		if err := ctx.Bind(&in); err != nil {
			return nil, err
		}
		return in, nil
	})
	server.MustAddRpcHandler("echo_rpc_nobytes", func(ctx Rpc) (any, error) {
		var in nxmsg.NoBytes
		if err := ctx.Bind(&in); err != nil {
			return nil, err
		}
		return in, nil
	})
	server.MustAddRpcHandler("echo_rpc_msgpack", func(ctx Rpc) (any, error) {
		var in nxmsg.Msgpack
		if err := ctx.Bind(&in); err != nil {
			return nil, err
		}
		return in, nil
	})
	server.MustAddStreamHandler("echo_stream", func(ctx Stream) error {
		for {
			var in string
			if err := ctx.Recv(&in); err != nil {
				return err
			}
			if err := ctx.Send(in); err != nil {
				return err
			}
		}
	})
	server.MustAddStreamHandler("echo_stream_fast", func(ctx Stream) error {
		for {
			var in nxmsg.FastBytes
			if err := ctx.Recv(&in); err != nil {
				return err
			}
			if err := ctx.Send(in); err != nil {
				return err
			}
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		b.Fatal(err)
	}
	go server.Serve(ln)
	client := MustNewClient(&ClientConfig{})
	sess, err := client.DialContext(ctx, new(net.Dialer), ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		_ = server.Close()
		cancel()
		b.Fatal(err)
	}
	cleanup := func() {
		_ = sess.Close()
		_ = client.Close()
		_ = server.Close()
		_ = ln.Close()
		cancel()
	}
	return ctx, cancel, sess, cleanup
}

func BenchmarkXrpcRpc4KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpc4KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out string
		if err := sess.Rpc(ctx, "echo_rpc", benchPayloadXrpc4KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcBytes4KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcBytes4KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out []byte
		if err := sess.Rpc(ctx, "echo_rpc_bytes", benchPayloadXrpcBytes4KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcStruct4KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcStruct4KB.Data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out benchPayloadStruct
		if err := sess.Rpc(ctx, "echo_rpc_struct", benchPayloadXrpcStruct4KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcNoBytes4KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	payload := nxmsg.NoBytes(benchPayloadXrpcBytes4KB)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out nxmsg.NoBytes
		if err := sess.Rpc(ctx, "echo_rpc_nobytes", payload, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcMsgpack4KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcMsgpack4KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out nxmsg.FastBytes
		if err := sess.Rpc(ctx, "echo_rpc_msgpack", benchPayloadXrpcMsgpack4KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcStream4KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	st, err := sess.Stream(ctx, "echo_stream")
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpc4KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err = st.Send(benchPayloadXrpc4KB); err != nil {
			b.Fatal(err)
		}
		var out string
		if err = st.Recv(&out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcStruct4KBParallel(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcStruct4KB.Data)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var out benchPayloadStruct
			if err := sess.Rpc(ctx, "echo_rpc_struct", benchPayloadXrpcStruct4KB, &out); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkXrpcRpcMsgpack4KBParallel(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcMsgpack4KB)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			var out nxmsg.FastBytes
			if err := sess.Rpc(ctx, "echo_rpc_msgpack", benchPayloadXrpcMsgpack4KB, &out); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkXrpcRpcString16KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpc16KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out string
		if err := sess.Rpc(ctx, "echo_rpc", benchPayloadXrpc16KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcString32KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpc32KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out string
		if err := sess.Rpc(ctx, "echo_rpc", benchPayloadXrpc32KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcString64KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpc64KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out string
		if err := sess.Rpc(ctx, "echo_rpc", benchPayloadXrpc64KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcString256KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpc256KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out string
		if err := sess.Rpc(ctx, "echo_rpc", benchPayloadXrpc256KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcFast16KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcFast16KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out nxmsg.FastBytes
		if err := sess.Rpc(ctx, "echo_rpc_msgpack", benchPayloadXrpcFast16KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcFast32KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcFast32KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out nxmsg.FastBytes
		if err := sess.Rpc(ctx, "echo_rpc_msgpack", benchPayloadXrpcFast32KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcFast64KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcFast64KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out nxmsg.FastBytes
		if err := sess.Rpc(ctx, "echo_rpc_msgpack", benchPayloadXrpcFast64KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcRpcFast256KB(b *testing.B) {
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	b.ReportAllocs()
	b.SetBytes(int64(len(benchPayloadXrpcFast256KB)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out nxmsg.FastBytes
		if err := sess.Rpc(ctx, "echo_rpc_msgpack", benchPayloadXrpcFast256KB, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkStreamPayload(b *testing.B, payload string) {
	b.Helper()
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	st, err := sess.Stream(ctx, "echo_stream")
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err = st.Send(payload); err != nil {
			b.Fatal(err)
		}
		var out string
		if err = st.Recv(&out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcStream16KB(b *testing.B)  { benchmarkStreamPayload(b, benchPayloadXrpc16KB) }
func BenchmarkXrpcStream32KB(b *testing.B)  { benchmarkStreamPayload(b, benchPayloadXrpc32KB) }
func BenchmarkXrpcStream64KB(b *testing.B)  { benchmarkStreamPayload(b, benchPayloadXrpc64KB) }
func BenchmarkXrpcStream256KB(b *testing.B) { benchmarkStreamPayload(b, benchPayloadXrpc256KB) }

func benchmarkStreamFastPayload(b *testing.B, payload nxmsg.FastBytes) {
	b.Helper()
	ctx, _, sess, cleanup := benchmarkSessionPair(b)
	defer cleanup()
	st, err := sess.Stream(ctx, "echo_stream_fast")
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err = st.Send(payload); err != nil {
			b.Fatal(err)
		}
		var out nxmsg.FastBytes
		if err = st.Recv(&out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXrpcStreamFast16KB(b *testing.B) {
	benchmarkStreamFastPayload(b, benchPayloadXrpcFast16KB)
}
func BenchmarkXrpcStreamFast32KB(b *testing.B) {
	benchmarkStreamFastPayload(b, benchPayloadXrpcFast32KB)
}
func BenchmarkXrpcStreamFast64KB(b *testing.B) {
	benchmarkStreamFastPayload(b, benchPayloadXrpcFast64KB)
}
func BenchmarkXrpcStreamFast256KB(b *testing.B) {
	benchmarkStreamFastPayload(b, benchPayloadXrpcFast256KB)
}
