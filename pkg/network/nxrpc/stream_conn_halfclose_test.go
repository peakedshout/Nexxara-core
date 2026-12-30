package nxrpc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol/cfcprotocol"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
)

func TestStreamConn_HalfCloseAndLosslessReadDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv, err := NewServer(&ServerConfig{
		Ctx:        ctx,
		CryptoList: []*CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Handler 1: Reads until client half-closes (io.EOF), then writes full response and half-closes back.
	if err := srv.AddStreamHandler("halfclose", func(st Stream) error {
		sc := NewStreamConn(st, ln.Addr(), nil)
		defer sc.Close()
		req, rerr := io.ReadAll(sc)
		if rerr != nil {
			return rerr
		}
		reply := append([]byte("RESP:"), req...)
		if _, werr := sc.Write(reply); werr != nil {
			return werr
		}
		if cerr := sc.CloseWrite(); cerr != nil {
			return cerr
		}
		// Keep stream alive briefly until client finishes draining and closes.
		time.Sleep(150 * time.Millisecond)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Handler 2: Waits 80ms before sending two distinct frames to verify ReadDeadline timeout
	// does not leak goroutines or steal subsequent frames.
	if err := srv.AddStreamHandler("deadline", func(st Stream) error {
		sc := NewStreamConn(st, ln.Addr(), nil)
		defer sc.Close()
		time.Sleep(80 * time.Millisecond)
		if _, werr := sc.Write([]byte("FRAME1-")); werr != nil {
			return werr
		}
		if _, werr := sc.Write([]byte("FRAME2")); werr != nil {
			return werr
		}
		_ = sc.CloseWrite()
		time.Sleep(150 * time.Millisecond)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Handler 3: Writes multiple frames and immediately calls Close() (NOT CloseWrite) so we can
	// verify StreamConn.Read drains every buffered frame before returning io.EOF.
	drainChunk := bytes.Repeat([]byte("drain-after-close-"), 256)
	const drainNumFrames = 8
	if err := srv.AddStreamHandler("write-and-close", func(st Stream) error {
		sc := NewStreamConn(st, ln.Addr(), nil)
		for i := 0; i < drainNumFrames; i++ {
			if _, werr := sc.Write(drainChunk); werr != nil {
				_ = sc.Close()
				return werr
			}
		}
		return sc.Close()
	}); err != nil {
		t.Fatal(err)
	}

	go func() {
		_ = srv.Serve(ln)
	}()

	cli, err := NewClient(&ClientConfig{
		Ctx:        ctx,
		CryptoList: []*CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := cli.WithConn(ctx, rawConn)
	if err != nil {
		_ = rawConn.Close()
		t.Fatal(err)
	}
	defer sess.Close()

	// Subtest 1: Protocol-level half-close (CloseWrite).
	t.Run("HalfClose", func(t *testing.T) {
		st, err := sess.Stream(ctx, "halfclose")
		if err != nil {
			t.Fatal(err)
		}
		cc := NewStreamConn(st, nil, ln.Addr())
		defer cc.Close()

		payload := bytes.Repeat([]byte("hello-half-close-"), 512)
		if _, err := cc.Write(payload); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if err := cc.CloseWrite(); err != nil {
			t.Fatalf("client CloseWrite: %v", err)
		}
		if _, err := cc.Write([]byte("after-close-write")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed writing after CloseWrite, got %v", err)
		}
		got, err := io.ReadAll(cc)
		if err != nil {
			t.Fatalf("client ReadAll after CloseWrite: %v", err)
		}
		want := append([]byte("RESP:"), payload...)
		if !bytes.Equal(got, want) {
			t.Fatalf("half-close response mismatch: got %d bytes want %d bytes", len(got), len(want))
		}
	})

	// Subtest 2: Lossless ReadDeadline (timed-out Read must not steal subsequent frames).
	t.Run("LosslessReadDeadline", func(t *testing.T) {
		st, err := sess.Stream(ctx, "deadline")
		if err != nil {
			t.Fatal(err)
		}
		cc := NewStreamConn(st, nil, ln.Addr())
		defer cc.Close()

		// Trigger stream init so server handler starts.
		if err := st.Send(nil); err != nil {
			t.Fatal(err)
		}

		_ = cc.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		buf := make([]byte, 64)
		if _, err := cc.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
		}

		_ = cc.SetReadDeadline(time.Time{})
		got, err := io.ReadAll(cc)
		if err != nil {
			t.Fatalf("ReadAll after cleared deadline: %v", err)
		}
		if string(got) != "FRAME1-FRAME2" {
			t.Fatalf("expected lossless frames %q, got %q", "FRAME1-FRAME2", string(got))
		}
	})

	// Subtest 3: Peer writes multiple frames and immediately calls Close() (NOT CloseWrite);
	// even if client delays reading until after optStreamClose has closed the stream context,
	// StreamConn.Read MUST drain every buffered frame before returning io.EOF.
	t.Run("DrainBufferedFramesAfterPeerClose", func(t *testing.T) {
		st, err := sess.Stream(ctx, "write-and-close")
		if err != nil {
			t.Fatal(err)
		}
		cc := NewStreamConn(st, nil, ln.Addr())
		defer cc.Close()

		// Trigger stream init so server immediately writes all frames and closes.
		if err := st.Send(nil); err != nil {
			t.Fatal(err)
		}
		// Give server time to flush all frames + optStreamClose into client readCh before reading.
		time.Sleep(100 * time.Millisecond)

		got, err := io.ReadAll(cc)
		if err != nil {
			t.Fatalf("ReadAll after immediate peer Close failed: %v", err)
		}
		want := bytes.Repeat(drainChunk, drainNumFrames)
		if !bytes.Equal(got, want) {
			t.Fatalf("trailing frames lost after peer Close: got %d bytes want %d bytes", len(got), len(want))
		}
	})
}

func TestNXRPC_NullAuthInfoDoesNotPanicAndDuplicateStreamIDDoesNotDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Null AuthInfo JSON frame during handshake must not panic serveConn.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv, err := NewServer(&ServerConfig{
		Ctx:        ctx,
		CryptoList: []*CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}},
		SessionAuthCallback: func(info AuthInfo) (AuthInfo, error) {
			return AuthInfo{"ok": "1"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ln) }()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	// Complete crypto negotiation with plaintext, then send JSON `null` as AuthInfo.
	if err := cfcprotocol.CFCPlaintext.Encode(raw, []string{(&CryptoConfig{Crypto: pcrypto.CryptoPlaintext}).String()}); err != nil {
		t.Fatal(err)
	}
	var ack string
	if err := cfcprotocol.CFCPlaintext.Decode(raw, &ack); err != nil {
		t.Fatal(err)
	}
	var nilMap AuthInfo
	if err := cfcprotocol.CFCPlaintext.Encode(raw, nilMap); err != nil {
		t.Fatal(err)
	}
	var srvResp AuthInfo
	if err := cfcprotocol.CFCPlaintext.Decode(raw, &srvResp); err != nil {
		t.Fatalf("expected server to handle null AuthInfo cleanly without panicking, got %v", err)
	}
	if srvResp.Get("ok") != "1" {
		t.Fatalf("unexpected server auth response: %+v", srvResp)
	}

	// 2. Duplicate msgID in serverSession.newStream must not self-deadlock on ss.ssMux.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	xsess := nxmsg.NewSession(nxmsg.SessionConfig{
		RWC:      c1,
		Protocol: cfcprotocol.CFCPlaintext,
		Ctx:      ctx,
	})
	defer xsess.Close()
	peerSess := nxmsg.NewSession(nxmsg.SessionConfig{
		RWC:      c2,
		Protocol: cfcprotocol.CFCPlaintext,
		Ctx:      ctx,
	})
	defer peerSess.Close()
	go func() {
		for {
			m, _, rerr := peerSess.ReadXMsg()
			if rerr != nil {
				return
			}
			m.Release()
		}
	}()
	ss := &serverSession{
		s:          srv,
		RawSession: xsess,
		streamMap:  make(map[uint32]*serverStream),
		cacheMap:   make(map[uint32]*serverStream),
	}
	readOpenMsg := func() *nxmsg.XMsg {
		t.Helper()
		go func() {
			_, _, _ = peerSess.SendXMsg("dup", 7, optStreamOpen, streamHandshakeInfo{})
		}()
		m, _, rerr := xsess.ReadXMsg()
		if rerr != nil {
			t.Fatalf("ReadXMsg: %v", rerr)
		}
		return m
	}
	st1, err := ss.newStream(readOpenMsg(), optStreamOpen, 0)
	if err != nil {
		t.Fatalf("first newStream failed: %v", err)
	}
	st2, err := ss.newStream(readOpenMsg(), optStreamOpen, 0)
	if err != nil {
		t.Fatalf("duplicate msgID newStream failed: %v", err)
	}
	if !st1.isClosed() {
		t.Fatalf("expected replaced stream st1 to be closed")
	}
	if st2.isClosed() {
		t.Fatalf("expected replacement stream st2 to remain open")
	}
	_ = st2.Close()
}
