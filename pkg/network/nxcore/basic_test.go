package nxcore

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type testUpgrader struct {
	fn func(ctx context.Context, conn net.Conn) (net.Conn, error)
}

func (tu *testUpgrader) Upgrade(conn net.Conn) (net.Conn, error) {
	return tu.UpgradeContext(context.Background(), conn)
}

func (tu *testUpgrader) UpgradeContext(ctx context.Context, conn net.Conn) (net.Conn, error) {
	return tu.fn(ctx, conn)
}

func TestDialerUtilAndAddrHelpers(t *testing.T) {
	d := NewCallBackDialer(func(ctx context.Context, network string, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	conn, err := d.Dial("tcp", "unused")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	a := NewNetAddr("tcp", "127.0.0.1:1")
	if a.Network() != "tcp" || a.String() != "127.0.0.1:1" {
		t.Fatal("net addr mismatch")
	}

	ma := MultiAddr{a, NewNetAddr("udp", "127.0.0.1:2")}
	if ma.Network() == "" || ma.String() == "" {
		t.Fatal("multi addr string should not be empty")
	}
}

func TestTypeCheckAndListenerConfig(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	idx, err := TypeCheck(c1, c2)
	if err != nil || idx != 0 {
		t.Fatalf("type check idx=%d err=%v", idx, err)
	}

	dlc := NewDefaultListenerConfig(nil)
	ln, err := dlc.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()

	pconn, err := dlc.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = pconn.Close()
}

func TestUpgraderHelpers(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	eu := EmptyUpgrader()
	uc, err := eu.Upgrade(c1)
	if err != nil || uc != c1 {
		t.Fatal("empty upgrader failed")
	}

	wu := NewWarpUpgrader(&testUpgrader{fn: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return conn, nil
	}})
	wu.(*warpUpgrader).Add(&testUpgrader{fn: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return conn, nil
	}})
	if _, err = wu.UpgradeContext(context.Background(), c1); err != nil {
		t.Fatal(err)
	}

	wuErr := NewWarpUpgrader(&testUpgrader{fn: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return nil, errors.New("upgrader failed")
	}})
	if _, err = wuErr.Upgrade(c1); err == nil {
		t.Fatal("expected upgrader error")
	}
}

func TestUpgraderDialerAndPacketListener(t *testing.T) {
	d := NewCallBackDialer(func(ctx context.Context, network string, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	ud := NewUpgraderDialer(&testUpgrader{fn: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return conn, nil
	}}, d)
	conn, err := ud.Dial("tcp", "unused")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	udErr := NewUpgraderDialer(&testUpgrader{fn: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return nil, errors.New("wrap fail")
	}}, d)
	if _, err = udErr.DialContext(context.Background(), "tcp", "unused"); err == nil {
		t.Fatal("expected upgrader dial error")
	}

	cfg := NewXPacketListenCfg(20*time.Millisecond, 20*time.Millisecond)
	ln, err := cfg.ListenContext(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	msg := []byte("ping")
	_, err = pc.WriteTo(msg, ln.Addr())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	b := make([]byte, 8)
	n, err := accepted.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(b[:n]) != "ping" {
		t.Fatalf("unexpected packet %q", string(b[:n]))
	}
}

func TestTypeCheckNegativeAndUpgraderListener(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := TypeCheck(c1, &net.TCPConn{}); err == nil {
		t.Fatal("expected type check mismatch error")
	}

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer baseLn.Close()

	ul := NewUpgraderListener(baseLn, &testUpgrader{fn: func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		return conn, nil
	}}, 1, 0)
	defer ul.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := ul.Accept()
		if e == nil && conn != nil {
			_ = conn.Close()
		}
	}()

	client, err := net.Dial("tcp", baseLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("upgrader listener accept timeout")
	}

	if ul.Addr() == nil {
		t.Fatal("listener addr should not be nil")
	}
}
