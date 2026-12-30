package nxquic

import (
	"context"
	"net"
	"testing"
)

func TestQuicHelpersAndErrorBranches(t *testing.T) {
	if _, err := getDefaultQuicTLSConfig(); err != nil {
		t.Fatal(err)
	}
	if cfg, err := resolveQuicTLSConfig(nil); err != nil || cfg == nil {
		t.Fatalf("resolveQuicTLSConfig(nil) failed: cfg=%v err=%v", cfg, err)
	}

	up := XUpgrader(nil, true)
	if up == nil {
		t.Fatal("upgrader should not be nil")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := up.UpgradeContext(context.Background(), c1); err == nil {
		t.Fatal("non-quic conn should fail type check")
	}

	d := NewDialer(nil, nil)
	if d == nil {
		t.Fatal("dialer should not be nil")
	}
	if _, err := d.DialContext(context.Background(), "udp", "bad-addr"); err == nil {
		t.Fatal("bad address should fail")
	}

	if _, err := DialContext(context.Background(), "udp", "bad-addr"); err == nil {
		t.Fatal("global dial context with bad addr should fail")
	}

	lc := NewQuicListenConfig(nil, nil)
	if lc == nil {
		t.Fatal("listen config should not be nil")
	}
	if _, err := lc.ListenContext(context.Background(), "udp", "bad-addr"); err == nil {
		t.Fatal("bad listen address should fail")
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.Close()
	if _, err = NewQuicListenConfig(pc, nil).Listen("udp", "127.0.0.1:0"); err == nil {
		t.Fatal("closed packet conn should fail")
	}

	if _, err = ListenContext(context.Background(), "udp", "bad-addr"); err == nil {
		t.Fatal("global listen context bad addr should fail")
	}

	if _, err = QuicUpgrader().Upgrade(c2); err == nil {
		t.Fatal("upgrade wrapper should fail for non-quic conn")
	}

}
