package identity

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
)

// TrustStore holds a node's single authoritative Ed25519 identity, optional Cluster CA
// certificate, optional shared clusterToken, and live monotonically-versioned SignedCRL.
// All subsystems (cluster control plane, signaling/probe, relay, data-plane transports)
// share one TrustStore so CRL revocations propagate atomically across the entire node.
type TrustStore struct {
	mu           sync.RWMutex
	diskMu       sync.Mutex
	id           *Identity
	caCert       *x509.Certificate
	crl          *SignedCRL
	crlPath      string
	clusterToken string
	revoked      map[string]bool
	nextSubID    uint64
	subs         map[uint64]func(crl *SignedCRL, newlyRevoked []string)
}

// NewTrustStore wraps id in a thread-safe live TrustStore.
func NewTrustStore(id *Identity, clusterToken, crlPath string) (*TrustStore, error) {
	if id == nil {
		return nil, fmt.Errorf("identity: nil identity for TrustStore")
	}
	ts := &TrustStore{
		id:           cloneIdentityShallow(id),
		caCert:       id.CACert,
		crlPath:      strings.TrimSpace(crlPath),
		clusterToken: clusterToken,
		revoked:      make(map[string]bool),
		subs:         make(map[uint64]func(*SignedCRL, []string)),
	}
	if id.CRL != nil {
		cp := cloneSignedCRL(id.CRL)
		ts.crl = cp
		ts.id.CRL = cp
		for _, pid := range cp.RevokedPeers {
			ts.revoked[pid] = true
		}
	}
	return ts, nil
}

// PeerID returns the node's stable Ed25519 PeerID.
func (ts *TrustStore) PeerID() string {
	if ts == nil {
		return ""
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	if ts.id == nil {
		return ""
	}
	return ts.id.PeerID
}

// Identity returns a shallow-cloned Identity carrying the live CRL snapshot.
func (ts *TrustStore) Identity() *Identity {
	if ts == nil {
		return nil
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	cp := cloneIdentityShallow(ts.id)
	cp.CRL = cloneSignedCRL(ts.crl)
	return cp
}

// CACert returns the Cluster CA certificate if PKI mode is enabled.
func (ts *TrustStore) CACert() *x509.Certificate {
	if ts == nil {
		return nil
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return ts.caCert
}

// ClusterToken returns the shared cluster token fallback (when CA PKI is not configured).
func (ts *TrustStore) ClusterToken() string {
	if ts == nil {
		return ""
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return ts.clusterToken
}

// CRL returns a deep copy of the currently active SignedCRL, if any.
func (ts *TrustStore) CRL() *SignedCRL {
	if ts == nil {
		return nil
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return cloneSignedCRL(ts.crl)
}

// IsRevoked reports whether peerID is revoked in the active CRL.
func (ts *TrustStore) IsRevoked(peerID string) bool {
	if ts == nil || peerID == "" {
		return false
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return ts.revoked[peerID]
}

// OnCRLUpdate subscribes to monotonic CRL updates and returns an unsubscribe closure.
func (ts *TrustStore) OnCRLUpdate(fn func(crl *SignedCRL, newlyRevoked []string)) func() {
	if ts == nil || fn == nil {
		return func() {}
	}
	ts.mu.Lock()
	ts.nextSubID++
	subID := ts.nextSubID
	ts.subs[subID] = fn
	ts.mu.Unlock()
	return func() {
		ts.mu.Lock()
		delete(ts.subs, subID)
		ts.mu.Unlock()
	}
}

// ApplyCRL verifies crl against the TrustStore's CA certificate, installs it if its version
// is strictly newer, persists it atomically to crlPath when configured, and notifies all
// registered subscribers with the updated CRL and newly revoked PeerIDs.
func (ts *TrustStore) ApplyCRL(crl *SignedCRL) (bool, []string, error) {
	if ts == nil || crl == nil {
		return false, nil, nil
	}
	ts.mu.RLock()
	caCert := ts.caCert
	ts.mu.RUnlock()
	if caCert == nil {
		return false, nil, fmt.Errorf("identity: cannot verify CRL without configured Cluster CA")
	}
	if err := crl.Verify(caCert); err != nil {
		return false, nil, err
	}

	ts.mu.Lock()
	if ts.crl != nil && crl.Version <= ts.crl.Version {
		ts.mu.Unlock()
		return false, nil, nil
	}
	cp := cloneSignedCRL(crl)
	nextRevoked := make(map[string]bool, len(cp.RevokedPeers))
	var newlyRevoked []string
	for _, pid := range cp.RevokedPeers {
		nextRevoked[pid] = true
		if !ts.revoked[pid] {
			newlyRevoked = append(newlyRevoked, pid)
		}
	}
	ts.crl = cp
	ts.revoked = nextRevoked
	if ts.id != nil {
		ts.id.CRL = cp
	}
	crlPath := ts.crlPath
	subs := make([]func(*SignedCRL, []string), 0, len(ts.subs))
	for _, fn := range ts.subs {
		subs = append(subs, fn)
	}
	ts.mu.Unlock()

	if crlPath != "" {
		// Serialize disk writes and always persist the latest in-memory CRL snapshot
		// so concurrent ApplyCRL calls can never regress the on-disk CRL version.
		ts.diskMu.Lock()
		ts.mu.RLock()
		latest := cloneSignedCRL(ts.crl)
		ts.mu.RUnlock()
		if latest != nil {
			_ = SaveSignedCRL(crlPath, latest)
		}
		ts.diskMu.Unlock()
	}
	for _, fn := range subs {
		fn(cloneSignedCRL(cp), append([]string(nil), newlyRevoked...))
	}
	return true, newlyRevoked, nil
}

// ClientTLSConfig builds a mutual TLS 1.3 client configuration that verifies remote peer
// identity and dynamically checks the TrustStore's live CRL on every handshake.
func (ts *TrustStore) ClientTLSConfig(expectedPeerID string, nextProtos []string) (*tls.Config, error) {
	if ts == nil {
		return nil, fmt.Errorf("identity: nil TrustStore")
	}
	id := ts.Identity()
	cert, err := id.TLSCertificate()
	if err != nil {
		return nil, err
	}
	caCert := ts.CACert()
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		NextProtos:         nextProtos,
		InsecureSkipVerify: true, // Peer identity & Cluster CA/CRL are strictly verified below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			peerID, err := verifyPeerRawCerts(rawCerts, caCert, ts.CRL(), nil)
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

// ServerTLSConfig builds a mutual TLS 1.3 server configuration that requires a client
// Ed25519 certificate and dynamically checks the TrustStore's live CRL on every handshake.
func (ts *TrustStore) ServerTLSConfig(nextProtos []string) (*tls.Config, error) {
	if ts == nil {
		return nil, fmt.Errorf("identity: nil TrustStore")
	}
	id := ts.Identity()
	cert, err := id.TLSCertificate()
	if err != nil {
		return nil, err
	}
	caCert := ts.CACert()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, err := verifyPeerRawCerts(rawCerts, caCert, ts.CRL(), nil)
			return err
		},
	}, nil
}

func cloneIdentityShallow(id *Identity) *Identity {
	if id == nil {
		return nil
	}
	cp := *id
	cp.PublicKey = append([]byte(nil), id.PublicKey...)
	cp.PrivateKey = append([]byte(nil), id.PrivateKey...)
	cp.CertPEM = append([]byte(nil), id.CertPEM...)
	return &cp
}

func cloneSignedCRL(crl *SignedCRL) *SignedCRL {
	if crl == nil {
		return nil
	}
	cp := *crl
	cp.RevokedPeers = append([]string(nil), crl.RevokedPeers...)
	cp.Signature = append([]byte(nil), crl.Signature...)
	return &cp
}
