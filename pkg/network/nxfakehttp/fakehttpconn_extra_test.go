package nxfakehttp

import (
	"net"
	"testing"
	"time"
)

func TestPublicConstructorsAndDeadlineWrappers(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cc := Client(c1, nil)
	if cc == nil {
		t.Fatal("client wrapper should not return nil")
	}
	_ = cc.Close()

	sc := Server(c2, nil)
	if sc == nil {
		t.Fatal("server wrapper should not return nil")
	}

	if sc.LocalAddr() == nil || sc.RemoteAddr() == nil {
		t.Fatal("addr wrappers should not be nil")
	}
	_ = sc.SetDeadline(time.Now().Add(time.Second))
	_ = sc.SetReadDeadline(time.Now().Add(time.Second))
	_ = sc.SetWriteDeadline(time.Now().Add(time.Second))
	_ = sc.Close()
}
