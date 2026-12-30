package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	// JoinTokenPrefix identifies serialized v1 Nexxara Join Tokens.
	JoinTokenPrefix = "nxj1."
)

var (
	ErrEnrollDisabled = errors.New("ext/cluster: online enrollment is not enabled on this node (requires seed tier with caKeyPath)")
	ErrInviteInvalid  = errors.New("ext/cluster: invalid or expired join token")
)

// JoinTokenPayload is the compact JSON structure encoded inside an nxj1.<base64url> join token.
type JoinTokenPayload struct {
	TokenID       string            `json:"id"`
	Secret        string            `json:"sec"`
	SeedAddrs     []string          `json:"seeds"`
	CAFingerprint string            `json:"caFp"`
	ClusterName   string            `json:"cluster,omitempty"`
	Tier          model.ClusterTier `json:"tier"`
	NodeName      string            `json:"name,omitempty"`
	ExpiresAt     time.Time         `json:"exp"`
}

// EnrollResult carries the signed identity material and bootstrap metadata returned by a Seed.
type EnrollResult struct {
	ClusterName string            `json:"clusterName"`
	PeerID      string            `json:"peerId"`
	Tier        model.ClusterTier `json:"tier"`
	NodeName    string            `json:"nodeName"`
	Infra       []string          `json:"infra,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	SeedAddrs   []string          `json:"seedAddrs"`
	NodeCertPEM []byte            `json:"nodeCertPem"`
	CACertPEM   []byte            `json:"caCertPem"`
	CRLJSON     []byte            `json:"crlJson,omitempty"`
}

// Request is the framed JSON payload sent by a joining node over nexxara-enroll/1.
type Request struct {
	TokenID   string `json:"tokenId"`
	Secret    string `json:"secret"`
	NodeName  string `json:"nodeName,omitempty"`
	PublicKey []byte `json:"publicKey"`
}

// Response is the framed JSON response returned by a Seed over nexxara-enroll/1.
type Response struct {
	Error       string            `json:"error,omitempty"`
	ClusterName string            `json:"clusterName,omitempty"`
	PeerID      string            `json:"peerId,omitempty"`
	Tier        model.ClusterTier `json:"tier,omitempty"`
	NodeName    string            `json:"nodeName,omitempty"`
	Infra       []string          `json:"infra,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	SeedAddrs   []string          `json:"seedAddrs,omitempty"`
	NodeCertPEM []byte            `json:"nodeCertPem,omitempty"`
	CACertPEM   []byte            `json:"caCertPem,omitempty"`
	CRLJSON     []byte            `json:"crlJson,omitempty"`
}

// EncodeJoinToken serializes a JoinTokenPayload into an nxj1.<base64url> string.
func EncodeJoinToken(p *JoinTokenPayload) (string, error) {
	if p == nil {
		return "", errors.New("join token payload is nil")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return JoinTokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeJoinToken parses and validates the syntax of an nxj1.<base64url> join token.
func DecodeJoinToken(raw string) (*JoinTokenPayload, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, JoinTokenPrefix) {
		return nil, fmt.Errorf("%w: missing %q prefix", ErrInviteInvalid, JoinTokenPrefix)
	}
	bs, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, JoinTokenPrefix))
	if err != nil {
		return nil, fmt.Errorf("%w: decode base64: %v", ErrInviteInvalid, err)
	}
	var p JoinTokenPayload
	if err := json.Unmarshal(bs, &p); err != nil {
		return nil, fmt.Errorf("%w: decode json: %v", ErrInviteInvalid, err)
	}
	if p.TokenID == "" || p.Secret == "" || p.CAFingerprint == "" || len(p.SeedAddrs) == 0 {
		return nil, fmt.Errorf("%w: incomplete token fields", ErrInviteInvalid)
	}
	if !p.ExpiresAt.IsZero() && time.Now().After(p.ExpiresAt) {
		return nil, fmt.Errorf("%w: expired at %s", ErrInviteInvalid, p.ExpiresAt.Format(time.RFC3339))
	}
	return &p, nil
}

// RandomHexBytes returns n cryptographically random bytes encoded as lowercase hex.
func RandomHexBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// CertSHA256Hex returns the lowercase hex SHA-256 fingerprint of cert.Raw.
func CertSHA256Hex(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
