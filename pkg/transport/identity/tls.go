package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"
)

var (
	ErrPeerCertMissing   = errors.New("identity: peer certificate missing")
	ErrPeerKeyNotEd25519 = errors.New("identity: peer certificate public key is not ed25519")
	ErrPeerIDMismatch    = errors.New("identity: peer certificate identity mismatch")
	ErrPeerUnauthorized  = errors.New("identity: peer not in allowed list")
)

// SelfSignedCertificate generates a dynamic self-signed X.509 certificate for TLS 1.3.
func (id *Identity) SelfSignedCertificate() (tls.Certificate, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: generate serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: id.PeerID,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{id.PeerID + ".nexxara.peer"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.PublicKey, id.PrivateKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: create cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: parse cert: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.PrivateKey,
		Leaf:        leaf,
	}, nil
}

// TLSCertificate returns the CA-signed node certificate if attached, otherwise generates a self-signed certificate.
func (id *Identity) TLSCertificate() (tls.Certificate, error) {
	if id.Cert != nil && len(id.Cert.Raw) > 0 {
		return tls.Certificate{
			Certificate: [][]byte{id.Cert.Raw},
			PrivateKey:  id.PrivateKey,
			Leaf:        id.Cert,
		}, nil
	}
	return id.SelfSignedCertificate()
}

// ClientTLSConfig builds a mutual TLS 1.3 client configuration that verifies
// the remote certificate's Ed25519 public key hashes to expectedPeerID, and when
// id.CACert is configured, enforces Cluster CA signature + validity + CRL checks.
func (id *Identity) ClientTLSConfig(expectedPeerID string, nextProtos []string) (*tls.Config, error) {
	cert, err := id.TLSCertificate()
	if err != nil {
		return nil, err
	}
	caCert := id.CACert
	crl := id.CRL
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		NextProtos:         nextProtos,
		InsecureSkipVerify: true, // Peer identity & optional Cluster CA are strictly verified in VerifyPeerCertificate.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			peerID, err := verifyPeerRawCerts(rawCerts, caCert, crl, nil)
			if err != nil {
				return err
			}
			if expectedPeerID != "" && peerID != expectedPeerID {
				return fmt.Errorf("%w: got %s want %s", ErrPeerIDMismatch, peerID, expectedPeerID)
			}
			return nil
		},
	}, nil
}

// ServerTLSConfig builds a mutual TLS 1.3 server configuration requiring a valid
// Ed25519 client certificate (and Cluster CA + CRL verification when id.CACert is set).
func (id *Identity) ServerTLSConfig(allowedPeers map[string]bool, nextProtos []string) (*tls.Config, error) {
	return id.ServerTLSConfigWithPolicy(allowedPeers, nil, nextProtos)
}

// ServerTLSConfigWithPolicy builds a mutual TLS 1.3 server configuration enforcing
// optional allowedPeers and/or CA-signed allowedTiers (requires id.CACert).
func (id *Identity) ServerTLSConfigWithPolicy(allowedPeers map[string]bool, allowedTiers []string, nextProtos []string) (*tls.Config, error) {
	cert, err := id.TLSCertificate()
	if err != nil {
		return nil, err
	}
	caCert := id.CACert
	crl := id.CRL
	tiersCopy := append([]string(nil), allowedTiers...)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			peerID, err := verifyPeerRawCerts(rawCerts, caCert, crl, tiersCopy)
			if err != nil {
				return err
			}
			if allowedPeers != nil && !allowedPeers[peerID] {
				return fmt.Errorf("%w: %s", ErrPeerUnauthorized, peerID)
			}
			return nil
		},
	}, nil
}

// VerifyRawCertClaims validates raw TLS peer certificates and returns parsed claims (with CA verification when caCert != nil).
func VerifyRawCertClaims(rawCerts [][]byte, caCert *x509.Certificate, crl *SignedCRL) (*NodeCertClaims, error) {
	if len(rawCerts) == 0 {
		return nil, ErrPeerCertMissing
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, fmt.Errorf("identity: parse peer cert: %w", err)
	}
	if caCert != nil {
		return VerifyParsedNodeCert(cert, caCert, crl)
	}
	claims, err := ParseNodeCertClaims(cert)
	if err != nil {
		return nil, err
	}
	if crl != nil && crl.IsRevoked(claims.PeerID) {
		return nil, fmt.Errorf("%w: %s", ErrCertRevoked, claims.PeerID)
	}
	return claims, nil
}

func verifyPeerRawCerts(rawCerts [][]byte, caCert *x509.Certificate, crl *SignedCRL, allowedTiers []string) (string, error) {
	if len(rawCerts) == 0 {
		return "", ErrPeerCertMissing
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", fmt.Errorf("identity: parse peer cert: %w", err)
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrPeerKeyNotEd25519
	}
	peerID := PeerIDFromPublicKey(pub)
	if caCert != nil {
		claims, err := VerifyParsedNodeCert(cert, caCert, crl)
		if err != nil {
			return "", err
		}
		if len(allowedTiers) > 0 {
			matched := false
			for _, reqTier := range allowedTiers {
				if claims.HasTier(reqTier) {
					matched = true
					break
				}
			}
			if !matched {
				return "", fmt.Errorf("%w: peer %s has tier %q, need one of %v", ErrTierDenied, peerID, claims.Tier, allowedTiers)
			}
		}
		return claims.PeerID, nil
	}
	if crl != nil && crl.IsRevoked(peerID) {
		return "", fmt.Errorf("%w: %s", ErrCertRevoked, peerID)
	}
	return peerID, nil
}

// PeerIDFromRawCerts extracts and validates the Ed25519 PeerID from TLS raw certificates.
func PeerIDFromRawCerts(rawCerts [][]byte) (string, error) {
	if len(rawCerts) == 0 {
		return "", ErrPeerCertMissing
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", fmt.Errorf("identity: parse peer cert: %w", err)
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrPeerKeyNotEd25519
	}
	return PeerIDFromPublicKey(pub), nil
}

// PeerIDFromConnectionState extracts the authenticated PeerID from a completed TLS handshake.
func PeerIDFromConnectionState(cs tls.ConnectionState) (string, error) {
	if len(cs.PeerCertificates) == 0 {
		return "", ErrPeerCertMissing
	}
	pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrPeerKeyNotEd25519
	}
	return PeerIDFromPublicKey(pub), nil
}
