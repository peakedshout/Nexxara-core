package identity

import (
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
)

func TestIdentityGenerateLoadAndVerify(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.key")

	id1, err := LoadOrCreate(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate(create): %v", err)
	}
	id2, err := LoadOrCreate(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate(load): %v", err)
	}
	if id1.PeerID != id2.PeerID {
		t.Fatalf("peerID mismatch after reload: %q != %q", id1.PeerID, id2.PeerID)
	}
	msg := []byte("nexxara-challenge-123")
	sig := id1.Sign(msg)
	if !Verify(id1.PeerID, id1.PublicKey, msg, sig) {
		t.Fatalf("Verify returned false for valid signature")
	}
	if Verify("wrong-peer", id1.PublicKey, msg, sig) {
		t.Fatalf("Verify returned true for wrong peerID")
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcpPair listen: %v", err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("tcpPair dial: %v", err)
	}
	c2 := <-srvCh
	if c2 == nil {
		_ = c1.Close()
		t.Fatalf("tcpPair accept failed")
	}
	return c1, c2
}

func TestMutualTLS13Authentication(t *testing.T) {
	srvID, err := Generate()
	if err != nil {
		t.Fatalf("Generate server: %v", err)
	}
	cliID, err := Generate()
	if err != nil {
		t.Fatalf("Generate client: %v", err)
	}
	otherID, err := Generate()
	if err != nil {
		t.Fatalf("Generate other: %v", err)
	}

	// Valid handshake with ACL allowlist.
	srvCfg, err := srvID.ServerTLSConfig(map[string]bool{cliID.PeerID: true}, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliCfg, err := cliID.ClientTLSConfig(srvID.PeerID, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	c1, c2 := tcpPair(t)
	defer c1.Close()
	defer c2.Close()

	errCh := make(chan error, 1)
	var serverSawPeer string
	go func() {
		sc := tls.Server(c2, srvCfg)
		if hErr := sc.Handshake(); hErr != nil {
			errCh <- hErr
			return
		}
		var pErr error
		serverSawPeer, pErr = PeerIDFromConnectionState(sc.ConnectionState())
		errCh <- pErr
	}()

	cc := tls.Client(c1, cliCfg)
	if err := cc.Handshake(); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
	if serverSawPeer != cliID.PeerID {
		t.Fatalf("server saw peer %q want %q", serverSawPeer, cliID.PeerID)
	}
	clientSawPeer, err := PeerIDFromConnectionState(cc.ConnectionState())
	if err != nil || clientSawPeer != srvID.PeerID {
		t.Fatalf("client saw peer (%q, %v) want %q", clientSawPeer, err, srvID.PeerID)
	}

	// Reject mismatched expectedPeerID.
	badCliCfg, err := cliID.ClientTLSConfig(otherID.PeerID, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("bad ClientTLSConfig: %v", err)
	}
	c3, c4 := tcpPair(t)
	defer c3.Close()
	defer c4.Close()
	go func() {
		sc := tls.Server(c4, srvCfg)
		_ = sc.Handshake()
		_ = sc.Close()
	}()
	badCC := tls.Client(c3, badCliCfg)
	if err := badCC.Handshake(); err == nil {
		t.Fatalf("expected handshake failure for mismatched expectedPeerID")
	}

	// Reject unauthorized client peer.
	unauthCliCfg, err := otherID.ClientTLSConfig(srvID.PeerID, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("unauth ClientTLSConfig: %v", err)
	}
	c5, c6 := tcpPair(t)
	defer c5.Close()
	defer c6.Close()
	srvErrCh := make(chan error, 1)
	go func() {
		sc := tls.Server(c6, srvCfg)
		srvErrCh <- sc.Handshake()
		_ = sc.Close()
	}()
	unauthCC := tls.Client(c5, unauthCliCfg)
	_ = unauthCC.Handshake()
	if err := <-srvErrCh; err == nil {
		t.Fatalf("expected server rejection for unauthorized peer")
	}
}
