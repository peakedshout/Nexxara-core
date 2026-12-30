package nxws

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type testFrameHandler struct {
	writeCloseErr error
}

func (h *testFrameHandler) HandleFrame(frame frameReader) (frameReader, error) {
	return frame, nil
}

func (h *testFrameHandler) WriteClose(status int) error {
	_ = status
	return h.writeCloseErr
}

func TestWebsocketConnWrapperMethods(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	wc := &WebsocketConn{conn: c1, laddr: c1.LocalAddr(), raddr: c1.RemoteAddr()}
	if wc.LocalAddr() == nil || wc.RemoteAddr() == nil {
		t.Fatal("addr wrappers should not return nil")
	}
	if err := wc.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := wc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := wc.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWebsocketConnCloseWriteCloseError(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	expectErr := errors.New("write close failed")
	wc := &WebsocketConn{
		conn:         c1,
		laddr:        c1.LocalAddr(),
		raddr:        c1.RemoteAddr(),
		frameHandler: &testFrameHandler{writeCloseErr: expectErr},
	}
	if err := wc.Close(); !errors.Is(err, expectErr) {
		t.Fatalf("expected write close error, got %v", err)
	}
}

func TestFrameHandlerHelpers(t *testing.T) {
	buf := new(bytes.Buffer)
	h := &hybiFrameHandler{conn: &WebsocketConn{frameWriterFactory: hybiFrameWriterFactory{Writer: bufio.NewWriter(buf)}}}
	if _, err := h.WritePong([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteClose(closeStatusNormal); err != nil {
		t.Fatal(err)
	}

	fr := &hybiFrameReader{length: 7}
	if fr.Len() != 7 {
		t.Fatal("frame length mismatch")
	}

	if got := removeZone("[fe80::1%eth0]:8080"); got != "[fe80::1]:8080" {
		t.Fatalf("remove zone failed: %q", got)
	}
	if got := removeZone("127.0.0.1:8080"); got != "127.0.0.1:8080" {
		t.Fatalf("unexpected remove zone output: %q", got)
	}
}
