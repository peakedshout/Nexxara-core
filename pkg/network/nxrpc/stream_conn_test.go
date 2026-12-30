package nxrpc

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestStreamConnEchoAndChunking(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := MustNewServer(&ServerConfig{Ctx: ctx})
	srv.MustAddStreamHandler("echo_conn", func(st Stream) error {
		c := NewStreamConn(st, nil, nil)
		defer c.Close()
		_, _ = io.Copy(c, c)
		return nil
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)
	defer srv.Close()

	cli := MustNewClient(&ClientConfig{Ctx: ctx})
	defer cli.Close()
	sess, err := cli.DialContext(ctx, new(net.Dialer), ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	st, err := sess.Stream(ctx, "echo_conn")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(nil); err != nil {
		t.Fatal(err)
	}
	c := NewStreamConn(st, nil, nil)
	defer c.Close()

	payload := bytes.Repeat([]byte("nexxara-stream-conn-"), 8192) // 160KB (> 64KB chunk)
	errCh := make(chan error, 1)
	go func() {
		_, wErr := c.Write(payload)
		errCh <- wErr
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read full: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echo mismatch")
	}
}

func benchmarkStreamConnSize(b *testing.B, size int) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := MustNewServer(&ServerConfig{Ctx: ctx})
	srv.MustAddStreamHandler("echo_conn", func(st Stream) error {
		c := NewStreamConn(st, nil, nil)
		defer c.Close()
		buf := make([]byte, size)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return nil
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return nil
			}
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)
	defer srv.Close()

	cli := MustNewClient(&ClientConfig{Ctx: ctx})
	defer cli.Close()
	sess, err := cli.DialContext(ctx, new(net.Dialer), ln.Addr().Network(), ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()

	st, err := sess.Stream(ctx, "echo_conn")
	if err != nil {
		b.Fatal(err)
	}
	if err := st.Send(nil); err != nil {
		b.Fatal(err)
	}
	c := NewStreamConn(st, nil, nil)
	defer c.Close()

	payload := make([]byte, size)
	recvBuf := make([]byte, size)
	b.ReportAllocs()
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(c, recvBuf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamConn32KB(b *testing.B) { benchmarkStreamConnSize(b, 32*1024) }
func BenchmarkStreamConn64KB(b *testing.B) { benchmarkStreamConnSize(b, 64*1024) }
