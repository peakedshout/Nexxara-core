package e2e_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// TestE2E_StreamInterceptor_MeteringAndRejection verifies that nxtransport.StreamInterceptor
// wraps both dialed and accepted streams for byte metering, rate-limiting, or policy blocking
// without adding new wire-level tunnel stream types.
func TestE2E_StreamInterceptor_MeteringAndRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	reg := nxtransport.NewRegistry()
	if err := reg.Register("ep", mesh); err != nil {
		t.Fatal(err)
	}

	var meteredWrites atomic.Int64
	var blockedCalls atomic.Int32

	unreg := reg.RegisterInterceptor("e2e-meter-and-policy", func(_ context.Context, conn nxtransport.StreamConn, info nxtransport.StreamInterceptorInfo) (nxtransport.StreamConn, error) {
		if info.Direction == "dial" && info.Metadata["blocked"] == "true" {
			blockedCalls.Add(1)
			return nil, errors.New("stream blocked by quota policy")
		}
		if info.Direction == "dial" {
			return &meteredConn{StreamConn: conn, written: &meteredWrites}, nil
		}
		return conn, nil
	})
	defer unreg()

	ln, err := reg.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "ep"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 1. Blocked stream is rejected cleanly before transferring data.
	if _, err := reg.DialStream(ctx, nxtransport.DialOptions{
		EndpointKey: "ep",
		Target:      "ep",
		Metadata:    map[string]string{"blocked": "true"},
	}); err == nil {
		t.Fatal("expected blocked dial to fail")
	}
	if blockedCalls.Load() != 1 {
		t.Fatalf("expected 1 blocked call, got %d", blockedCalls.Load())
	}

	// 2. Allowed stream passes through metering wrapper and counts written bytes accurately.
	sc, err := reg.DialStream(ctx, nxtransport.DialOptions{
		EndpointKey: "ep",
		Target:      "ep",
	})
	if err != nil {
		t.Fatalf("allowed dial failed: %v", err)
	}
	defer sc.Close()

	payload := []byte("intercepted-stream-bytes")
	if _, err := sc.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("echo mismatch: got %q", string(buf))
	}
	if meteredWrites.Load() != int64(len(payload)) {
		t.Fatalf("metered bytes want %d, got %d", len(payload), meteredWrites.Load())
	}
}

type meteredConn struct {
	nxtransport.StreamConn
	written *atomic.Int64
}

func (m *meteredConn) Write(p []byte) (int, error) {
	n, err := m.StreamConn.Write(p)
	m.written.Add(int64(n))
	return n, err
}
