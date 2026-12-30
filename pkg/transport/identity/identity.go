package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// Identity holds a node's Ed25519 keypair, deterministic PeerID, and optional Cluster PKI material.
type Identity struct {
	PrivateKey  ed25519.PrivateKey
	PublicKey   ed25519.PublicKey
	PeerID      string
	Cert        *x509.Certificate
	CertPEM     []byte
	Claims      *NodeCertClaims
	CACert      *x509.Certificate
	AdminCACert *x509.Certificate
	CRL         *SignedCRL
}

// Generate creates a brand-new random Ed25519 node identity.
func Generate() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate key: %w", err)
	}
	return &Identity{
		PrivateKey: priv,
		PublicKey:  pub,
		PeerID:     PeerIDFromPublicKey(pub),
	}, nil
}

// FromSeed derives a deterministic Identity from a 32-byte Ed25519 seed.
func FromSeed(seed []byte) (*Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("identity: invalid seed length %d, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &Identity{
		PrivateKey: priv,
		PublicKey:  pub,
		PeerID:     PeerIDFromPublicKey(pub),
	}, nil
}

// FromPrivateKey constructs an Identity from a 64-byte Ed25519 private key.
func FromPrivateKey(priv ed25519.PrivateKey) (*Identity, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("identity: invalid private key length %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
	cp := make(ed25519.PrivateKey, len(priv))
	copy(cp, priv)
	pub := cp.Public().(ed25519.PublicKey)
	return &Identity{
		PrivateKey: cp,
		PublicKey:  pub,
		PeerID:     PeerIDFromPublicKey(pub),
	}, nil
}

// Load reads an existing hex-encoded 32-byte Ed25519 seed from path.
func Load(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: read key file %q: %w", path, err)
	}
	seed, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
	if decErr != nil {
		return nil, fmt.Errorf("identity: decode key file %q: %w", path, decErr)
	}
	return FromSeed(seed)
}

// Save writes the hex-encoded 32-byte Ed25519 seed to path with 0600 permissions.
func (id *Identity) Save(path string) error {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return errors.New("identity: invalid private key")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("identity: mkdir %q: %w", dir, mkErr)
		}
	}
	if writeErr := os.WriteFile(path, []byte(hex.EncodeToString(id.PrivateKey.Seed())+"\n"), 0o600); writeErr != nil {
		return fmt.Errorf("identity: write key file %q: %w", path, writeErr)
	}
	return nil
}

// LoadOrCreate reads a hex-encoded 32-byte seed from path, or generates and saves one if absent.
func LoadOrCreate(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		seed, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil {
			return nil, fmt.Errorf("identity: decode key file %q: %w", path, decErr)
		}
		return FromSeed(seed)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("identity: read key file %q: %w", path, err)
	}
	id, err := Generate()
	if err != nil {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("identity: mkdir %q: %w", dir, mkErr)
		}
	}
	if writeErr := os.WriteFile(path, []byte(hex.EncodeToString(id.PrivateKey.Seed())+"\n"), 0o600); writeErr != nil {
		return nil, fmt.Errorf("identity: write key file %q: %w", path, writeErr)
	}
	return id, nil
}

// PeerIDFromPublicKey computes PeerID = Base58(SHA256(PubKey)[:20]).
func PeerIDFromPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return EncodeBase58(sum[:20])
}

// Sign signs msg with the identity's Ed25519 private key.
func (id *Identity) Sign(msg []byte) []byte {
	return ed25519.Sign(id.PrivateKey, msg)
}

// Verify checks an Ed25519 signature for msg and validates that pub matches peerID when non-empty.
func Verify(peerID string, pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if peerID != "" && PeerIDFromPublicKey(pub) != peerID {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// EncodeBase58 encodes bytes using Bitcoin Base58 alphabet.
func EncodeBase58(input []byte) string {
	if len(input) == 0 {
		return ""
	}
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	val := new(big.Int).SetBytes(input)
	base := big.NewInt(58)
	mod := new(big.Int)

	var encoded []byte
	for val.Sign() > 0 {
		val.DivMod(val, base, mod)
		encoded = append(encoded, base58Alphabet[mod.Int64()])
	}
	for i := 0; i < zeros; i++ {
		encoded = append(encoded, base58Alphabet[0])
	}
	for i, j := 0, len(encoded)-1; i < j; i, j = i+1, j-1 {
		encoded[i], encoded[j] = encoded[j], encoded[i]
	}
	return string(encoded)
}
