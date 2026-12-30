package routing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

const grantClockSkewGrace = 30 * time.Second

func capabilityGrantSigningPayload(g *model.ClusterCapabilityGrant) ([]byte, error) {
	cp := *g
	cp.Signature = nil
	if !cp.IssuedAt.IsZero() {
		cp.IssuedAt = cp.IssuedAt.UTC().Round(0)
	}
	if !cp.ExpiresAt.IsZero() {
		cp.ExpiresAt = cp.ExpiresAt.UTC().Round(0)
	}
	return json.Marshal(&cp)
}

// SignCapabilityGrant signs a short-lived capability grant using a seed peer's Ed25519 private key.
func SignCapabilityGrant(seedID *identity.Identity, g *model.ClusterCapabilityGrant) error {
	if seedID == nil || len(seedID.PrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("cluster: invalid seed identity for grant signing")
	}
	if g == nil || strings.TrimSpace(g.SubPeerID) == "" {
		return fmt.Errorf("cluster: invalid capability grant")
	}
	g.IssuerPeerID = seedID.PeerID
	if g.IssuedAt.IsZero() {
		g.IssuedAt = time.Now().UTC().Round(0)
	} else {
		g.IssuedAt = g.IssuedAt.UTC().Round(0)
	}
	if g.ExpiresAt.IsZero() {
		g.ExpiresAt = g.IssuedAt.Add(10 * time.Minute)
	} else {
		g.ExpiresAt = g.ExpiresAt.UTC().Round(0)
	}
	payload, err := capabilityGrantSigningPayload(g)
	if err != nil {
		return err
	}
	g.Signature = ed25519.Sign(seedID.PrivateKey, payload)
	return nil
}

// VerifyCapabilityGrant performs stateless offline verification of a seed-signed capability grant
// on a target member peer, verifying signature, expiration, subject PeerID, and export authorization.
func VerifyCapabilityGrant(
	g *model.ClusterCapabilityGrant,
	expectedSubPeerID string,
	targetPeerID string,
	endpointKey string,
	trustedSeeds map[string]ed25519.PublicKey,
	now time.Time,
) error {
	if err := verifyGrantCore(g, expectedSubPeerID, trustedSeeds, now); err != nil {
		return err
	}
	if targetPeerID == "" {
		return nil
	}
	for _, ae := range g.AllowExports {
		if ae.PeerID != targetPeerID {
			continue
		}
		allowedEP := strings.TrimSpace(ae.EndpointKey)
		if allowedEP == "" && ae.Kind != "" && ae.Name != "" {
			allowedEP = string(ae.Kind) + ":" + ae.Name
		}
		if endpointKey == "" {
			return nil
		}
		if allowedEP != "" && strings.EqualFold(allowedEP, endpointKey) {
			return nil
		}
		if !strings.Contains(endpointKey, ":") && ae.Name != "" && strings.EqualFold(ae.Name, endpointKey) {
			return nil
		}
	}
	return fmt.Errorf("%w: sub=%s target=%s endpoint=%q", ErrGrantUnauthorized, expectedSubPeerID, targetPeerID, endpointKey)
}

// VerifyHopGrant verifies that a leaf peer's signed capability grant permits using hopPeerID as a chain hop.
func VerifyHopGrant(
	g *model.ClusterCapabilityGrant,
	expectedSubPeerID string,
	hopPeerID string,
	trustedSeeds map[string]ed25519.PublicKey,
	now time.Time,
) error {
	if err := verifyGrantCore(g, expectedSubPeerID, trustedSeeds, now); err != nil {
		return err
	}
	for _, h := range g.AllowHops {
		if h == hopPeerID || h == "*" {
			return nil
		}
	}
	return fmt.Errorf("%w: sub=%s hop=%s", ErrGrantUnauthorized, expectedSubPeerID, hopPeerID)
}

func verifyGrantCore(
	g *model.ClusterCapabilityGrant,
	expectedSubPeerID string,
	trustedSeeds map[string]ed25519.PublicKey,
	now time.Time,
) error {
	if g == nil {
		return fmt.Errorf("%w: missing grant", ErrGrantInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expectedSubPeerID != "" && g.SubPeerID != expectedSubPeerID {
		return fmt.Errorf("%w: subject mismatch (grant=%s peer=%s)", ErrGrantInvalid, g.SubPeerID, expectedSubPeerID)
	}
	if g.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: missing expiration timestamp", ErrGrantInvalid)
	}
	if now.UTC().After(g.ExpiresAt.Add(grantClockSkewGrace)) {
		return fmt.Errorf("%w: expired at %s", ErrGrantExpired, g.ExpiresAt.Format(time.RFC3339))
	}
	if len(g.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length", ErrGrantInvalid)
	}
	pub, ok := trustedSeeds[g.IssuerPeerID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: unknown or untrusted seed issuer %s", ErrGrantInvalid, g.IssuerPeerID)
	}
	payload, err := capabilityGrantSigningPayload(g)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGrantInvalid, err)
	}
	if !ed25519.Verify(pub, payload, g.Signature) {
		return fmt.Errorf("%w: bad ed25519 signature from seed %s", ErrGrantInvalid, g.IssuerPeerID)
	}
	return nil
}

// EncodeGrant serializes a capability grant into a compact URL-safe base64 token for metadata propagation.
func EncodeGrant(g *model.ClusterCapabilityGrant) (string, error) {
	if g == nil {
		return "", nil
	}
	bs, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bs), nil
}

// DecodeGrant decodes a compact base64url capability grant token.
func DecodeGrant(raw string) (*model.ClusterCapabilityGrant, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: empty grant token", ErrGrantInvalid)
	}
	bs, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode: %v", ErrGrantInvalid, err)
	}
	var g model.ClusterCapabilityGrant
	if err := json.Unmarshal(bs, &g); err != nil {
		return nil, fmt.Errorf("%w: json decode: %v", ErrGrantInvalid, err)
	}
	return &g, nil
}
