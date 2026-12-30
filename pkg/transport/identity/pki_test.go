package identity_test

import (
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func tcpLoopbackPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accCh <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c2 := <-accCh
	if c2 == nil {
		_ = c1.Close()
		t.Fatalf("accept failed")
	}
	return c1, c2
}

func handshakeTLS(t *testing.T, srvCfg, cliCfg *tls.Config) (error, error) {
	t.Helper()
	c1, c2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer c2.Close()
	srv := tls.Server(c1, srvCfg)
	cli := tls.Client(c2, cliCfg)
	_ = srv.SetDeadline(time.Now().Add(3 * time.Second))
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
	srvErrCh := make(chan error, 1)
	go func() { srvErrCh <- srv.Handshake() }()
	cliErr := cli.Handshake()
	srvErr := <-srvErrCh
	return srvErr, cliErr
}

func TestClusterPKICertRolePolicyAndSignedCRL(t *testing.T) {
	dir := t.TempDir()
	ca, err := identity.GenerateCA("prod-mesh", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	if err := ca.SaveCA(caCertPath, caKeyPath); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	loadedCA, err := identity.LoadCA(caCertPath, caKeyPath)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}
	if loadedCA.ClusterID != "prod-mesh" {
		t.Fatalf("loaded ClusterID = %q, want prod-mesh", loadedCA.ClusterID)
	}

	// Sign member server cert, member client cert, and leaf cert.
	exitID, _ := identity.Generate()
	ingressID, _ := identity.Generate()
	leafID, _ := identity.Generate()
	rogueID, _ := identity.Generate()

	exitPEM, _, err := loadedCA.SignNodeCert(exitID.PublicKey, "exit-hk", identity.TierMember, []string{identity.InfraHop}, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert exit: %v", err)
	}
	ingressPEM, _, err := loadedCA.SignNodeCert(ingressID.PublicKey, "edge-sh", identity.TierMember, nil, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert ingress: %v", err)
	}
	leafPEM, _, err := loadedCA.SignNodeCert(leafID.PublicKey, "leaf-c1", identity.TierLeaf, nil, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert leaf: %v", err)
	}
	// Verify leaf tier is strictly forbidden from claiming infra capabilities at CA signing time.
	if _, _, err := loadedCA.SignNodeCert(leafID.PublicKey, "bad-leaf", identity.TierLeaf, []string{identity.InfraSignal}, time.Hour); !errors.Is(err, identity.ErrInvalidInfra) {
		t.Fatalf("expected ErrInvalidInfra for leaf claiming signal infra, got %v", err)
	}

	if err := exitID.AttachClusterCert(exitPEM, loadedCA.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert exit: %v", err)
	}
	if err := ingressID.AttachClusterCert(ingressPEM, loadedCA.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert ingress: %v", err)
	}
	if err := leafID.AttachClusterCert(leafPEM, loadedCA.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert leaf: %v", err)
	}

	// 1. Valid CA-signed mTLS handshake with tier policy allowedTiers=["member"].
	srvCfg, err := exitID.ServerTLSConfigWithPolicy(nil, []string{identity.TierMember}, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("ServerTLSConfigWithPolicy: %v", err)
	}
	cliCfg, err := ingressID.ClientTLSConfig(exitID.PeerID, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	if sErr, cErr := handshakeTLS(t, srvCfg, cliCfg); sErr != nil || cErr != nil {
		t.Fatalf("valid CA mTLS failed: srv=%v cli=%v", sErr, cErr)
	}

	// 2. Valid CA cert with tier "leaf" MUST be rejected when allowedTiers=["member"].
	leafCliCfg, _ := leafID.ClientTLSConfig(exitID.PeerID, []string{"nexxara-test"})
	if sErr, _ := handshakeTLS(t, srvCfg, leafCliCfg); sErr == nil {
		t.Fatalf("expected leaf cert to be rejected by member-only TLS policy")
	}

	// 3. Rogue self-signed peer (not signed by Cluster CA) MUST be rejected.
	rogueCliCfg, _ := rogueID.ClientTLSConfig(exitID.PeerID, []string{"nexxara-test"})
	if sErr, _ := handshakeTLS(t, srvCfg, rogueCliCfg); sErr == nil {
		t.Fatalf("expected rogue self-signed peer to be rejected by Cluster CA")
	}

	// 4. Signed CRL revokes ingressID and rejects tampered CRL signatures.
	crl, err := loadedCA.SignCRL(1, []string{ingressID.PeerID})
	if err != nil {
		t.Fatalf("SignCRL: %v", err)
	}
	crlPath := filepath.Join(dir, "crl.json")
	if err := identity.SaveSignedCRL(crlPath, crl); err != nil {
		t.Fatalf("SaveSignedCRL: %v", err)
	}
	loadedCRL, err := identity.LoadSignedCRL(crlPath, loadedCA.Cert)
	if err != nil {
		t.Fatalf("LoadSignedCRL: %v", err)
	}
	exitID.CRL = loadedCRL
	srvRevCfg, _ := exitID.ServerTLSConfigWithPolicy(nil, []string{"ingress"}, []string{"nexxara-test"})
	if sErr, _ := handshakeTLS(t, srvRevCfg, cliCfg); sErr == nil {
		t.Fatalf("expected revoked ingressID to be rejected via Signed CRL")
	}

	// Tampered CRL fails signature verification.
	loadedCRL.RevokedPeers = append(loadedCRL.RevokedPeers, "fake-peer")
	if err := loadedCRL.Verify(loadedCA.Cert); err == nil {
		t.Fatalf("expected tampered CRL to fail signature verification")
	}
}
