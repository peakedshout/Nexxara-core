package nxcore

import (
	"context"
	"net"
	"testing"
)

func TestNewUListenerAcceptAndCancelClose(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	uln := NewUListener(ctx, rawLn, NewWarpUpgrader())
	defer uln.Close()

	if uln.Addr().String() != rawLn.Addr().String() {
		t.Fatalf("addr mismatch: %s != %s", uln.Addr(), rawLn.Addr())
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aErr := uln.Accept()
		if aErr == nil {
			accepted <- c
		}
	}()

	cli, err := net.Dial("tcp", uln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.Close()

	srv := <-accepted
	_ = srv.Close()

	// Cancelling ctx closes the underlying listener cleanly.
	cancel()
	if _, err := uln.Accept(); err == nil {
		t.Fatalf("expected Accept error after context cancellation")
	}
}
