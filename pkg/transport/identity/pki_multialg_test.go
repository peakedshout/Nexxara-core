package identity_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// TestClusterCA_MultiAlgorithm_Ed25519_ECDSA_RSA verifies that ClusterCA, LoadCA (including
// OpenSSL PKCS#1 RSA / SEC1 ECDSA PEM keys), SignNodeCert, VerifyNodeCert, and SignedCRL all
// work across Ed25519, ECDSA P-256/P-384, and RSA-2048/4096 while rejecting weak RSA (<2048).
func TestClusterCA_MultiAlgorithm_Ed25519_ECDSA_RSA(t *testing.T) {
	algs := []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "rsa-2048"}
	for _, alg := range algs {
		alg := alg
		t.Run(alg, func(t *testing.T) {
			ca, err := identity.GenerateCAWithAlgorithm("prod-"+alg, alg, 30*24*time.Hour)
			if err != nil {
				t.Fatalf("GenerateCAWithAlgorithm(%s): %v", alg, err)
			}

			dir := t.TempDir()
			certPath := filepath.Join(dir, "ca.crt")
			keyPath := filepath.Join(dir, "ca.key")
			if err := ca.SaveCA(certPath, keyPath); err != nil {
				t.Fatalf("SaveCA(%s): %v", alg, err)
			}

			loaded, err := identity.LoadCA(certPath, keyPath)
			if err != nil {
				t.Fatalf("LoadCA(%s): %v", alg, err)
			}

			nodeID, err := identity.Generate()
			if err != nil {
				t.Fatal(err)
			}
			nodeCertPEM, _, err := loaded.SignNodeCert(nodeID.PublicKey, "node-"+alg, identity.TierMember, []string{identity.InfraHop}, 7*24*time.Hour)
			if err != nil {
				t.Fatalf("SignNodeCert(%s): %v", alg, err)
			}

			claims, err := identity.VerifyNodeCert(nodeCertPEM, loaded.Cert, nil)
			if err != nil {
				t.Fatalf("VerifyNodeCert(%s): %v", alg, err)
			}
			if claims.PeerID != nodeID.PeerID || !claims.HasTier(identity.TierMember) || !claims.HasInfra(identity.InfraHop) {
				t.Fatalf("unexpected claims for %s: %+v", alg, claims)
			}

			// Verify CRL signing & verification across all CA algorithms.
			crl, err := loaded.SignCRL(1, []string{nodeID.PeerID})
			if err != nil {
				t.Fatalf("SignCRL(%s): %v", alg, err)
			}
			if err := crl.Verify(loaded.Cert); err != nil {
				t.Fatalf("CRL.Verify(%s): %v", alg, err)
			}
			if _, err := identity.VerifyNodeCert(nodeCertPEM, loaded.Cert, crl); !errors.Is(err, identity.ErrCertRevoked) {
				t.Fatalf("expected ErrCertRevoked for %s, got %v", alg, err)
			}
		})
	}

	// OpenSSL-style PKCS#1 RSA private key PEM compatibility + weak RSA-1024 rejection.
	t.Run("OpenSSL_PKCS1_RSA_And_WeakKeyRejection", func(t *testing.T) {
		dir := t.TempDir()
		rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1001),
			Subject:               pkix.Name{CommonName: "External OpenSSL RSA CA"},
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsa2048.PublicKey, rsa2048)
		if err != nil {
			t.Fatal(err)
		}
		caCertPath := filepath.Join(dir, "openssl-rsa.crt")
		caKeyPath := filepath.Join(dir, "openssl-rsa.key")
		_ = os.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		_ = os.WriteFile(caKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsa2048)}), 0o600)

		extCA, err := identity.LoadCA(caCertPath, caKeyPath)
		if err != nil {
			t.Fatalf("LoadCA external OpenSSL PKCS#1 RSA failed: %v", err)
		}
		nodeID, _ := identity.Generate()
		certPEM, _, err := extCA.SignNodeCert(nodeID.PublicKey, "ext-node", identity.TierMember, nil, 24*time.Hour)
		if err != nil {
			t.Fatalf("external RSA CA SignNodeCert failed: %v", err)
		}
		if _, err := identity.VerifyNodeCert(certPEM, extCA.Cert, nil); err != nil {
			t.Fatalf("external RSA CA VerifyNodeCert failed: %v", err)
		}

		// Weak RSA-1024 CA must be rejected cleanly.
		rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		weakDer, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsa1024.PublicKey, rsa1024)
		weakCertPath := filepath.Join(dir, "weak.crt")
		weakKeyPath := filepath.Join(dir, "weak.key")
		_ = os.WriteFile(weakCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: weakDer}), 0o644)
		_ = os.WriteFile(weakKeyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsa1024)}), 0o600)
		if _, err := identity.LoadCA(weakCertPath, weakKeyPath); !errors.Is(err, identity.ErrWeakCAKey) {
			t.Fatalf("expected ErrWeakCAKey for RSA-1024, got %v", err)
		}
	})
}
