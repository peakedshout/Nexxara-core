package identity_test

import (
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func TestTrustStore_LiveCRLPropagationAndPersistence(t *testing.T) {
	ca, err := identity.GenerateCA("trust-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	srvID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate srvID: %v", err)
	}
	cliID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate cliID: %v", err)
	}
	srvCert, _, err := ca.SignNodeCert(srvID.PublicKey, "seed-1", identity.TierSeed, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert srv: %v", err)
	}
	cliCert, _, err := ca.SignNodeCert(cliID.PublicKey, "member-1", identity.TierMember, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert cli: %v", err)
	}
	if err := srvID.AttachClusterCert(srvCert, ca.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert srv: %v", err)
	}
	if err := cliID.AttachClusterCert(cliCert, ca.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert cli: %v", err)
	}

	crlPath := filepath.Join(t.TempDir(), "ca.crl")
	srvTS, err := identity.NewTrustStore(srvID, "", crlPath)
	if err != nil {
		t.Fatalf("NewTrustStore srv: %v", err)
	}
	cliTS, err := identity.NewTrustStore(cliID, "", "")
	if err != nil {
		t.Fatalf("NewTrustStore cli: %v", err)
	}

	var notified []string
	unsub := srvTS.OnCRLUpdate(func(crl *identity.SignedCRL, newlyRevoked []string) {
		notified = append(notified, newlyRevoked...)
	})
	defer unsub()

	srvTLS, err := srvTS.ServerTLSConfig([]string{"nexxara-test"})
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliTLS, err := cliTS.ClientTLSConfig(srvID.PeerID, []string{"nexxara-test"})
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	handshake := func() error {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			return lerr
		}
		defer ln.Close()
		errCh := make(chan error, 1)
		go func() {
			raw, aerr := ln.Accept()
			if aerr != nil {
				errCh <- aerr
				return
			}
			defer raw.Close()
			s := tls.Server(raw, srvTLS)
			if herr := s.Handshake(); herr != nil {
				errCh <- herr
				return
			}
			_, _ = s.Write([]byte("ok"))
			errCh <- nil
		}()
		rawCli, derr := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		if derr != nil {
			return derr
		}
		defer rawCli.Close()
		c := tls.Client(rawCli, cliTLS)
		if cerr := c.Handshake(); cerr != nil {
			<-errCh
			return cerr
		}
		buf := make([]byte, 2)
		if _, rerr := c.Read(buf); rerr != nil {
			serr := <-errCh
			if serr != nil {
				return serr
			}
			return rerr
		}
		return <-errCh
	}

	// Before revocation: handshake succeeds.
	if err := handshake(); err != nil {
		t.Fatalf("expected handshake to succeed before CRL revocation, got %v", err)
	}

	// Apply signed CRL revoking cliID on srvTS without rebuilding srvTLS.
	crlV1, err := ca.SignCRL(1, []string{cliID.PeerID})
	if err != nil {
		t.Fatalf("SignCRL: %v", err)
	}
	updated, newly, err := srvTS.ApplyCRL(crlV1)
	if err != nil || !updated || len(newly) != 1 || newly[0] != cliID.PeerID {
		t.Fatalf("ApplyCRL v1: updated=%v newly=%v err=%v", updated, newly, err)
	}
	if !srvTS.IsRevoked(cliID.PeerID) {
		t.Fatalf("expected cliID to be revoked in TrustStore")
	}
	if len(notified) != 1 || notified[0] != cliID.PeerID {
		t.Fatalf("expected OnCRLUpdate notification for %s, got %v", cliID.PeerID, notified)
	}

	// Existing tls.Config immediately rejects revoked peer dynamically.
	if err := handshake(); err == nil {
		t.Fatalf("expected handshake to fail immediately after dynamic TrustStore CRL update")
	}

	// Verify CRL persisted cleanly to disk and monotonic version prevents replay.
	persisted, err := identity.LoadSignedCRL(crlPath, ca.Cert)
	if err != nil || persisted.Version != 1 || !persisted.IsRevoked(cliID.PeerID) {
		t.Fatalf("expected persisted CRL v1 on disk, got crl=%+v err=%v", persisted, err)
	}
	if updated2, _, err2 := srvTS.ApplyCRL(crlV1); err2 != nil || updated2 {
		t.Fatalf("expected duplicate CRL v1 to be ignored, got updated=%v err=%v", updated2, err2)
	}
}
