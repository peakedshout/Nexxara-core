package framing

import (
	"net"
	"testing"
	"time"
)

type closeWriteConn struct {
	net.Conn
	closeWriteCh chan struct{}
}

func (c *closeWriteConn) CloseWrite() error {
	select {
	case <-c.closeWriteCh:
	default:
		close(c.closeWriteCh)
	}
	return nil
}

func TestCloseAfterResponse_AllowsHighRTTClientAndExitsPromptly(t *testing.T) {
	// 1. High-RTT client (> 200ms) must still receive the response before server closes conn.
	sConn, cConn := net.Pipe()
	cw := &closeWriteConn{Conn: sConn, closeWriteCh: make(chan struct{})}

	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		_ = WriteFramedJSON(cw, map[string]string{"ok": "yes"})
		CloseAfterResponse(cw)
		done <- time.Since(start)
	}()

	var got map[string]string
	if err := ReadFramedJSON(cConn, &got); err != nil {
		t.Fatalf("ReadFramedJSON: %v", err)
	}
	if got["ok"] != "yes" {
		t.Fatalf("unexpected payload: %+v", got)
	}
	// Simulate 350ms WAN RTT before client closes its side.
	time.Sleep(350 * time.Millisecond)
	_ = cConn.Close()

	elapsed := <-done
	if elapsed < 300*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("expected CloseAfterResponse to wait for client close (~350ms) and exit promptly, got %v", elapsed)
	}
}
