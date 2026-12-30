package nxtransport

import (
	"context"
	"io"
	"testing"
)

func TestRegistryAndMemoryMeshHalfClose(t *testing.T) {
	reg := NewRegistry()
	mesh := NewMemoryMesh()
	defer mesh.Close()

	if err := reg.Register("peer-a", mesh); err != nil {
		t.Fatalf("register failed: %v", err)
	}
	defer reg.Unregister("peer-a")

	ln, err := reg.ListenStream(context.Background(), ListenOptions{EndpointKey: "peer-a"})
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		bs, err := io.ReadAll(conn)
		if err != nil {
			errCh <- err
			return
		}
		if string(bs) != "hello-half-close" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		_, err = conn.Write([]byte("ack:" + string(bs)))
		if err != nil {
			errCh <- err
			return
		}
		if cw, ok := conn.(CloseWriter); ok {
			_ = cw.CloseWrite()
		}
		errCh <- nil
	}()

	clientConn, err := reg.DialStream(context.Background(), DialOptions{
		EndpointKey: "peer-a",
		Target:      "peer-a",
	})
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("hello-half-close")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	cw, ok := clientConn.(CloseWriter)
	if !ok {
		t.Fatal("clientConn does not implement CloseWriter")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}

	reply, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("read reply failed: %v", err)
	}
	if string(reply) != "ack:hello-half-close" {
		t.Fatalf("reply = %q, want %q", string(reply), "ack:hello-half-close")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
