package routing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

var (
	ErrTicketInvalid      = errors.New("cluster: session ticket verification failed")
	ErrTicketExpired      = errors.New("cluster: session ticket expired")
	ErrTicketUnauthorized = errors.New("cluster: session ticket does not authorize caller or target")
	ErrTicketReplayed     = errors.New("cluster: session ticket already consumed")
)

const ticketClockSkewGrace = 30 * time.Second

// SessionTicket is a short-lived Ed25519-signed rendezvous and authorization credential issued
// by a cluster Signal/Seed node when Peer A requests a connection to Peer C.
// It authorizes:
//   - Independent probe connections (ALPN: nexxara-probe/1)
//   - Independent direct/P2P data connections to Peer C (ALPN: nexxara-data/1)
//   - One-time independent relay bridge pairing on the assigned RelayPeerID (ALPN: nexxara-relay/1)
type SessionTicket struct {
	SessionID       string                  `json:"sessionId"`
	ClusterName     string                  `json:"clusterName,omitempty"`
	IssuerPeerID    string                  `json:"issuerPeerId"`
	IssuerPubKey    []byte                  `json:"issuerPubKey"`
	PeerA           string                  `json:"peerA"`
	PeerC           string                  `json:"peerC"`
	Endpoint        string                  `json:"endpoint,omitempty"`
	Quota           string                  `json:"quota,omitempty"`
	RelayPeerID     string                  `json:"relayPeerId,omitempty"`
	RelayURLs       []string                `json:"relayUrls,omitempty"`
	TargetRelayURLs []string                `json:"targetRelayUrls,omitempty"`
	ProbeURLs       []string                `json:"probeUrls,omitempty"`
	AuxProbeURLs    []string                `json:"auxProbeUrls,omitempty"`
	Protos          []string                `json:"protos,omitempty"`
	Mux             *model.ClusterMuxLimits `json:"mux,omitempty"`      // 2-party min(A, C) negotiated limits for Direct/P2P
	RelayMux        *model.ClusterMuxLimits `json:"relayMux,omitempty"` // 3-party min(A, Relay, C) negotiated limits for Relay
	IssuedAt        time.Time               `json:"issuedAt"`
	ExpiresAt       time.Time               `json:"expiresAt"`
	Signature       []byte                  `json:"signature,omitempty"`
}

func sessionTicketSigningPayload(t *SessionTicket) ([]byte, error) {
	cp := *t
	cp.Signature = nil
	if !cp.IssuedAt.IsZero() {
		cp.IssuedAt = cp.IssuedAt.UTC().Round(0)
	}
	if !cp.ExpiresAt.IsZero() {
		cp.ExpiresAt = cp.ExpiresAt.UTC().Round(0)
	}
	if len(cp.RelayURLs) == 0 {
		cp.RelayURLs = nil
	}
	if len(cp.TargetRelayURLs) == 0 {
		cp.TargetRelayURLs = nil
	}
	if len(cp.ProbeURLs) == 0 {
		cp.ProbeURLs = nil
	}
	if len(cp.AuxProbeURLs) == 0 {
		cp.AuxProbeURLs = nil
	}
	if len(cp.Protos) == 0 {
		cp.Protos = nil
	}
	return json.Marshal(&cp)
}

// SignSessionTicket cryptographically signs t using issuerID's Ed25519 private key.
func SignSessionTicket(issuerID *identity.Identity, t *SessionTicket) error {
	if issuerID == nil || len(issuerID.PrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: invalid issuer identity", ErrTicketInvalid)
	}
	if t == nil || t.SessionID == "" || t.PeerA == "" || t.PeerC == "" {
		return fmt.Errorf("%w: missing sessionId, peerA, or peerC", ErrTicketInvalid)
	}
	t.IssuerPeerID = issuerID.PeerID
	t.IssuerPubKey = append([]byte(nil), issuerID.PublicKey...)
	if t.IssuedAt.IsZero() {
		t.IssuedAt = time.Now().UTC().Round(0)
	} else {
		t.IssuedAt = t.IssuedAt.UTC().Round(0)
	}
	if t.ExpiresAt.IsZero() {
		t.ExpiresAt = t.IssuedAt.Add(45 * time.Second)
	} else {
		t.ExpiresAt = t.ExpiresAt.UTC().Round(0)
	}
	payload, err := sessionTicketSigningPayload(t)
	if err != nil {
		return err
	}
	t.Signature = ed25519.Sign(issuerID.PrivateKey, payload)
	return nil
}

// VerifySessionTicket performs stateless offline Ed25519 signature and expiration verification
// against the map of trusted Signal/Seed issuer public keys.
func VerifySessionTicket(t *SessionTicket, trustedIssuers map[string]ed25519.PublicKey, now time.Time) error {
	if t == nil {
		return fmt.Errorf("%w: nil ticket", ErrTicketInvalid)
	}
	if t.SessionID == "" || t.PeerA == "" || t.PeerC == "" {
		return fmt.Errorf("%w: incomplete session ticket", ErrTicketInvalid)
	}
	if t.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: missing expiration timestamp", ErrTicketInvalid)
	}
	if len(t.IssuerPubKey) != ed25519.PublicKeySize || len(t.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed ticket signature", ErrTicketInvalid)
	}
	derived := identity.PeerIDFromPublicKey(ed25519.PublicKey(t.IssuerPubKey))
	if derived != t.IssuerPeerID {
		return fmt.Errorf("%w: issuer peerId mismatch", ErrTicketInvalid)
	}
	if len(trustedIssuers) == 0 {
		return fmt.Errorf("%w: no trusted signal/seed issuers available", ErrTicketInvalid)
	}
	pub, ok := trustedIssuers[t.IssuerPeerID]
	if !ok || !ed25519.PublicKey(t.IssuerPubKey).Equal(pub) {
		return fmt.Errorf("%w: issuer %s is not a trusted signal/seed peer", ErrTicketInvalid, t.IssuerPeerID)
	}
	payload, err := sessionTicketSigningPayload(t)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(t.IssuerPubKey), payload, t.Signature) {
		return fmt.Errorf("%w: invalid Ed25519 signature", ErrTicketInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.UTC().After(t.ExpiresAt.Add(ticketClockSkewGrace)) {
		return ErrTicketExpired
	}
	return nil
}

// VerifyForTarget validates that t authorizes callerPeerID to reach targetPeerID and optional endpoint.
func (t *SessionTicket) VerifyForTarget(callerPeerID, targetPeerID, endpoint string, trustedIssuers map[string]ed25519.PublicKey, now time.Time) error {
	if err := VerifySessionTicket(t, trustedIssuers, now); err != nil {
		return err
	}
	if t.PeerA != callerPeerID || t.PeerC != targetPeerID {
		return fmt.Errorf("%w: ticket peer binding (%s -> %s) does not match (%s -> %s)",
			ErrTicketUnauthorized, t.PeerA, t.PeerC, callerPeerID, targetPeerID)
	}
	if endpoint != "" && !strings.EqualFold(endpoint, DefaultDataEndpoint) {
		if t.Endpoint == "" || (t.Endpoint != "*" && !strings.EqualFold(t.Endpoint, endpoint)) {
			return fmt.Errorf("%w: ticket endpoint %q does not authorize %q", ErrTicketUnauthorized, t.Endpoint, endpoint)
		}
	}
	return nil
}

// VerifyForRelay validates that t assigns relayPeerID as the relay bridge and callerPeerID is
// one of the two authorized session participants (PeerA or PeerC).
func (t *SessionTicket) VerifyForRelay(relayPeerID, callerPeerID string, trustedIssuers map[string]ed25519.PublicKey, now time.Time) error {
	if err := VerifySessionTicket(t, trustedIssuers, now); err != nil {
		return err
	}
	if t.RelayPeerID == "" || t.RelayPeerID != relayPeerID {
		return fmt.Errorf("%w: ticket is not assigned to relay peer %s", ErrTicketUnauthorized, relayPeerID)
	}
	if callerPeerID != t.PeerA && callerPeerID != t.PeerC {
		return fmt.Errorf("%w: caller %s is not a participant of session %s", ErrTicketUnauthorized, callerPeerID, t.SessionID)
	}
	return nil
}

// EncodeSessionTicket encodes t as base64url JSON for compact wire/header transport.
func EncodeSessionTicket(t *SessionTicket) (string, error) {
	if t == nil {
		return "", fmt.Errorf("%w: nil ticket", ErrTicketInvalid)
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeSessionTicket decodes a base64url-encoded SessionTicket.
func DecodeSessionTicket(encoded string) (*SessionTicket, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTicketInvalid, err)
	}
	var t SessionTicket
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTicketInvalid, err)
	}
	return &t, nil
}
