package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	uriClusterPrefix = "urn:nexxara:cluster:"
	uriPeerPrefix    = "urn:nexxara:peer:"
	uriNamePrefix    = "urn:nexxara:name:"
	uriTierPrefix    = "urn:nexxara:tier:"
	uriInfraPrefix   = "urn:nexxara:infra:"
	uriTagPrefix     = "urn:nexxara:tag:"
	uriAdminPrefix   = "urn:nexxara:admin:"

	TierSeed   = "seed"
	TierMember = "member"
	TierLeaf   = "leaf"

	InfraSignal = "signal"
	InfraRelay  = "relay"
	InfraHop    = "hop"

	minRSABits = 2048
)

var (
	ErrCertUntrusted = errors.New("identity: certificate not signed by trusted CA")
	ErrCertRevoked   = errors.New("identity: peer certificate is revoked")
	ErrTierDenied    = errors.New("identity: peer certificate lacks required tier")
	ErrInvalidTier   = errors.New("identity: invalid cluster tier (must be seed, member, or leaf)")
	ErrInvalidInfra  = errors.New("identity: invalid infrastructure supply (must be signal, relay, or hop; forbidden on leaf)")
	ErrCRLInvalid    = errors.New("identity: signed CRL verification failed")
	ErrWeakCAKey     = errors.New("identity: CA key algorithm or strength is unsupported (require Ed25519, ECDSA P-256/P-384, or RSA >= 2048 bits)")
)

// NormalizeTier validates and normalizes a cluster tier ("seed", "member", or "leaf").
// Empty tier defaults to "member".
func NormalizeTier(tier string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(tier))
	if t == "" {
		return TierMember, nil
	}
	switch t {
	case TierSeed, TierMember, TierLeaf:
		return t, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidTier, tier)
	}
}

// NormalizeInfra validates and deduplicates infrastructure supply capabilities ("signal", "relay", "hop").
// Leaf peers are strictly forbidden from advertising infrastructure capabilities.
func NormalizeInfra(tier string, infra []string) ([]string, error) {
	normTier, err := NormalizeTier(tier)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(infra))
	var out []string
	for _, raw := range infra {
		capName := strings.ToLower(strings.TrimSpace(raw))
		if capName == "" {
			continue
		}
		switch capName {
		case InfraSignal, InfraRelay, InfraHop:
		default:
			return nil, fmt.Errorf("%w: %q", ErrInvalidInfra, raw)
		}
		if _, dup := seen[capName]; dup {
			continue
		}
		seen[capName] = struct{}{}
		out = append(out, capName)
	}
	if normTier == TierLeaf && len(out) > 0 {
		return nil, fmt.Errorf("%w: leaf tier cannot declare infra %v", ErrInvalidInfra, out)
	}
	sort.Strings(out)
	return out, nil
}

// ClusterCA represents an offline Cluster Root Certificate Authority supporting
// Ed25519 (default), ECDSA (P-256/P-384), and RSA (>= 2048-bit) CA keys — including
// externally generated OpenSSL CA certificates and keys.
// Only Cert / CertPEM is distributed to cluster peers; PrivateKey stays offline.
type ClusterCA struct {
	ClusterID  string
	Algorithm  string
	Cert       *x509.Certificate
	CertPEM    []byte
	PrivateKey crypto.Signer
}

// NodeCertClaims contains cryptographically verified identity attributes embedded in a peer certificate.
type NodeCertClaims struct {
	PeerID    string    `json:"peerId"`
	ClusterID string    `json:"clusterId,omitempty"`
	Name      string    `json:"name,omitempty"`
	Tier      string    `json:"tier,omitempty"`  // seed | member | leaf
	Infra     []string  `json:"infra,omitempty"` // signal, relay, hop
	Tags      []string  `json:"tags,omitempty"`  // CA-signed ACL tags
	Admin     bool      `json:"admin,omitempty"` // orthogonal management-plane admin claim
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
}

// HasTier reports whether claims matches the given cluster tier.
func (c *NodeCertClaims) HasTier(tier string) bool {
	if c == nil {
		return false
	}
	return strings.EqualFold(c.Tier, strings.TrimSpace(tier))
}

// HasInfra reports whether claims includes the given infrastructure capability.
func (c *NodeCertClaims) HasInfra(capName string) bool {
	if c == nil {
		return false
	}
	for _, v := range c.Infra {
		if strings.EqualFold(v, capName) {
			return true
		}
	}
	return false
}

// SignedCRL is a CA-signed revocation list that can be safely broadcast across untrusted peers.
type SignedCRL struct {
	Version      uint64    `json:"version"`
	ClusterID    string    `json:"clusterId,omitempty"`
	IssuedAt     time.Time `json:"issuedAt"`
	RevokedPeers []string  `json:"revokedPeers"`
	SigAlg       string    `json:"sigAlg,omitempty"` // ed25519 (default when empty) | ecdsa-sha256 | rsa-pss-sha256 | rsa-pkcs1v15-sha256
	Signature    []byte    `json:"signature"`
}

// GenerateCA creates a brand-new Ed25519 Cluster Root CA certificate and private key.
func GenerateCA(clusterID string, ttl time.Duration) (*ClusterCA, error) {
	return GenerateCAWithAlgorithm(clusterID, "ed25519", ttl)
}

// GenerateCAWithAlgorithm creates a Cluster Root CA using alg:
// "ed25519" (default), "ecdsa" / "ecdsa-p256", "ecdsa-p384", "rsa" / "rsa-2048", "rsa-3072", or "rsa-4096".
func GenerateCAWithAlgorithm(clusterID, alg string, ttl time.Duration) (*ClusterCA, error) {
	if strings.TrimSpace(clusterID) == "" {
		clusterID = "default"
	}
	if ttl <= 0 {
		ttl = 5 * 365 * 24 * time.Hour
	}
	normAlg := strings.ToLower(strings.TrimSpace(alg))
	if normAlg == "" {
		normAlg = "ed25519"
	}
	var (
		priv crypto.Signer
		err  error
	)
	switch normAlg {
	case "ed25519":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case "ecdsa", "ecdsa-p256", "p256":
		normAlg = "ecdsa-p256"
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384", "p384":
		normAlg = "ecdsa-p384"
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa", "rsa-2048":
		normAlg = "rsa-2048"
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-3072":
		priv, err = rsa.GenerateKey(rand.Reader, 3072)
	case "rsa-4096":
		priv, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("%w: %q", ErrWeakCAKey, alg)
	}
	if err != nil {
		return nil, fmt.Errorf("identity: generate CA key (%s): %w", normAlg, err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	clusterURI, _ := url.Parse(uriClusterPrefix + clusterID)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Nexxara Cluster CA (" + clusterID + ")",
			Organization: []string{"Nexxara"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		URIs:                  []*url.URL{clusterURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("identity: create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("identity: parse CA cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &ClusterCA{
		ClusterID:  clusterID,
		Algorithm:  normAlg,
		Cert:       cert,
		CertPEM:    certPEM,
		PrivateKey: priv,
	}, nil
}

// SaveCA persists ca.crt (0644) and ca.key (0600, PKCS#8 PEM).
func (ca *ClusterCA) SaveCA(certPath, keyPath string) error {
	if ca == nil || len(ca.CertPEM) == 0 || ca.PrivateKey == nil {
		return errors.New("identity: invalid ClusterCA")
	}
	for _, p := range []string{certPath, keyPath} {
		if dir := filepath.Dir(p); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(certPath, ca.CertPEM, 0o644); err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ca.PrivateKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return os.WriteFile(keyPath, keyPEM, 0o600)
}

// LoadCACert loads a public CA certificate PEM used by cluster nodes.
func LoadCACert(certPath string) (*x509.Certificate, error) {
	bs, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("identity: read CA cert %q: %w", certPath, err)
	}
	return ParseCertPEM(bs)
}

// LoadCA loads both CA certificate and offline CA private key (Ed25519, ECDSA P-256/P-384,
// or RSA >= 2048-bit in PKCS#8, PKCS#1, or SEC1 PEM format, including OpenSSL-generated CAs).
func LoadCA(certPath, keyPath string) (*ClusterCA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("identity: read CA cert %q: %w", certPath, err)
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("identity: read CA key %q: %w", keyPath, err)
	}
	block, _ := pem.Decode(keyBytes)
	if block == nil {
		return nil, errors.New("identity: invalid CA key PEM")
	}
	signer, alg, err := parseCASigner(block.Bytes)
	if err != nil {
		return nil, err
	}
	clusterID := extractClusterID(cert)
	return &ClusterCA{
		ClusterID:  clusterID,
		Algorithm:  alg,
		Cert:       cert,
		CertPEM:    certPEM,
		PrivateKey: signer,
	}, nil
}

func parseCASigner(der []byte) (crypto.Signer, string, error) {
	var parsed any
	var err error
	if parsed, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		if rsaKey, rerr := x509.ParsePKCS1PrivateKey(der); rerr == nil {
			parsed = rsaKey
		} else if ecKey, eerr := x509.ParseECPrivateKey(der); eerr == nil {
			parsed = ecKey
		} else {
			return nil, "", fmt.Errorf("identity: parse CA private key (PKCS#8/PKCS#1/EC): %w", err)
		}
	}
	switch k := parsed.(type) {
	case ed25519.PrivateKey:
		return k, "ed25519", nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return k, "ecdsa-p256", nil
		case elliptic.P384():
			return k, "ecdsa-p384", nil
		default:
			return nil, "", fmt.Errorf("%w: unsupported ECDSA curve", ErrWeakCAKey)
		}
	case *rsa.PrivateKey:
		if k.N.BitLen() < minRSABits {
			return nil, "", fmt.Errorf("%w: RSA key is %d bits (< %d)", ErrWeakCAKey, k.N.BitLen(), minRSABits)
		}
		return k, fmt.Sprintf("rsa-%d", k.N.BitLen()), nil
	default:
		return nil, "", ErrWeakCAKey
	}
}

// SignNodeCert issues an X.509 Ed25519 certificate binding pub/PeerID, nodeName, tier, infra, and TTL.
func (ca *ClusterCA) SignNodeCert(pub ed25519.PublicKey, name, tier string, infra []string, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	return ca.signPeerCert(pub, name, tier, infra, nil, false, ttl)
}

// SignNodeCertWithTags issues an X.509 Ed25519 node certificate embedding optional CA-signed ACL tags.
func (ca *ClusterCA) SignNodeCertWithTags(pub ed25519.PublicKey, name, tier string, infra, tags []string, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	return ca.signPeerCert(pub, name, tier, infra, tags, false, ttl)
}

// SignAdminCert issues an X.509 Ed25519 certificate carrying the orthogonal management-plane admin claim.
func (ca *ClusterCA) SignAdminCert(pub ed25519.PublicKey, name string, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	return ca.signPeerCert(pub, name, TierMember, nil, nil, true, ttl)
}

func (ca *ClusterCA) signPeerCert(pub ed25519.PublicKey, name, tier string, infra, tags []string, isAdmin bool, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	if ca == nil || ca.Cert == nil || ca.PrivateKey == nil {
		return nil, nil, errors.New("identity: ClusterCA is not initialized for signing")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, nil, ErrPeerKeyNotEd25519
	}
	normTier, err := NormalizeTier(tier)
	if err != nil {
		return nil, nil, err
	}
	normInfra, err := NormalizeInfra(normTier, infra)
	if err != nil {
		return nil, nil, err
	}
	if ttl <= 0 {
		ttl = 90 * 24 * time.Hour
	}
	peerID := PeerIDFromPublicKey(pub)
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()

	var uris []*url.URL
	if ca.ClusterID != "" {
		if u, err := url.Parse(uriClusterPrefix + ca.ClusterID); err == nil {
			uris = append(uris, u)
		}
	}
	if u, err := url.Parse(uriPeerPrefix + peerID); err == nil {
		uris = append(uris, u)
	}
	if n := strings.TrimSpace(name); n != "" {
		if u, err := url.Parse(uriNamePrefix + url.PathEscape(n)); err == nil {
			uris = append(uris, u)
		}
	}
	if u, err := url.Parse(uriTierPrefix + normTier); err == nil {
		uris = append(uris, u)
	}
	for _, capName := range normInfra {
		if u, err := url.Parse(uriInfraPrefix + capName); err == nil {
			uris = append(uris, u)
		}
	}
	for _, rawTag := range tags {
		if t := strings.TrimSpace(rawTag); t != "" {
			if u, err := url.Parse(uriTagPrefix + url.PathEscape(t)); err == nil {
				uris = append(uris, u)
			}
		}
	}
	if isAdmin {
		if u, err := url.Parse(uriAdminPrefix + "true"); err == nil {
			uris = append(uris, u)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   peerID,
			Organization: []string{"Nexxara"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{peerID + ".nexxara.peer"},
		URIs:                  uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("identity: sign node cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("identity: parse signed node cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, cert, nil
}

// ParseCertPEM decodes the first CERTIFICATE PEM block (or raw DER bytes) into *x509.Certificate.
func ParseCertPEM(data []byte) (*x509.Certificate, error) {
	if block, _ := pem.Decode(data); block != nil {
		return x509.ParseCertificate(block.Bytes)
	}
	return x509.ParseCertificate(data)
}

// ParseNodeCertClaims extracts PeerID, ClusterID, Name, Tier, Infra, and Admin from an X.509 peer certificate.
func ParseNodeCertClaims(cert *x509.Certificate) (*NodeCertClaims, error) {
	if cert == nil {
		return nil, ErrPeerCertMissing
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, ErrPeerKeyNotEd25519
	}
	peerID := PeerIDFromPublicKey(pub)
	claims := &NodeCertClaims{
		PeerID:    peerID,
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
	}
	for _, u := range cert.URIs {
		raw := u.String()
		switch {
		case strings.HasPrefix(raw, uriClusterPrefix):
			claims.ClusterID = strings.TrimPrefix(raw, uriClusterPrefix)
		case strings.HasPrefix(raw, uriPeerPrefix):
			declared := strings.TrimPrefix(raw, uriPeerPrefix)
			if declared != "" && declared != peerID {
				return nil, fmt.Errorf("%w: cert SAN peer %s != pubkey peer %s", ErrPeerIDMismatch, declared, peerID)
			}
		case strings.HasPrefix(raw, uriNamePrefix):
			if unesc, err := url.PathUnescape(strings.TrimPrefix(raw, uriNamePrefix)); err == nil {
				claims.Name = unesc
			}
		case strings.HasPrefix(raw, uriTierPrefix):
			tierVal := strings.TrimPrefix(raw, uriTierPrefix)
			normTier, err := NormalizeTier(tierVal)
			if err != nil {
				return nil, err
			}
			claims.Tier = normTier
		case strings.HasPrefix(raw, uriInfraPrefix):
			if unesc, err := url.PathUnescape(strings.TrimPrefix(raw, uriInfraPrefix)); err == nil && unesc != "" {
				claims.Infra = append(claims.Infra, strings.ToLower(strings.TrimSpace(unesc)))
			}
		case strings.HasPrefix(raw, uriTagPrefix):
			if unesc, err := url.PathUnescape(strings.TrimPrefix(raw, uriTagPrefix)); err == nil && strings.TrimSpace(unesc) != "" {
				claims.Tags = append(claims.Tags, strings.TrimSpace(unesc))
			}
		case strings.HasPrefix(raw, uriAdminPrefix):
			if strings.EqualFold(strings.TrimPrefix(raw, uriAdminPrefix), "true") {
				claims.Admin = true
			}
		}
	}
	if claims.Tier == "" {
		claims.Tier = TierMember
	}
	normInfra, err := NormalizeInfra(claims.Tier, claims.Infra)
	if err != nil {
		return nil, err
	}
	claims.Infra = normInfra
	return claims, nil
}

// VerifyNodeCert validates a PEM or DER node certificate against caCert, current time, and optional CRL.
func VerifyNodeCert(certData []byte, caCert *x509.Certificate, crl *SignedCRL) (*NodeCertClaims, error) {
	if len(certData) == 0 {
		return nil, ErrPeerCertMissing
	}
	cert, err := ParseCertPEM(certData)
	if err != nil {
		return nil, fmt.Errorf("identity: parse node cert: %w", err)
	}
	return VerifyParsedNodeCert(cert, caCert, crl)
}

// VerifyParsedNodeCert validates an already-parsed X.509 node certificate against caCert and optional CRL.
func VerifyParsedNodeCert(cert *x509.Certificate, caCert *x509.Certificate, crl *SignedCRL) (*NodeCertClaims, error) {
	if cert == nil {
		return nil, ErrPeerCertMissing
	}
	if caCert == nil {
		return nil, errors.New("identity: CA certificate is nil")
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return VerifyParsedNodeCertWithPool(cert, pool, crl)
}

// VerifyParsedNodeCertWithPool validates an already-parsed X.509 node certificate using a
// pre-built root CertPool to avoid per-call x509.NewCertPool allocations on hot paths.
func VerifyParsedNodeCertWithPool(cert *x509.Certificate, pool *x509.CertPool, crl *SignedCRL) (*NodeCertClaims, error) {
	if cert == nil {
		return nil, ErrPeerCertMissing
	}
	if pool == nil {
		return nil, errors.New("identity: CA certificate pool is nil")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: time.Now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCertUntrusted, err)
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

// SignCRL creates a CA-signed revocation list for revokedPeers using Ed25519, ECDSA, or RSA-PSS.
func (ca *ClusterCA) SignCRL(version uint64, revokedPeers []string) (*SignedCRL, error) {
	if ca == nil || ca.PrivateKey == nil {
		return nil, errors.New("identity: ClusterCA is not initialized for CRL signing")
	}
	uniq := make([]string, 0, len(revokedPeers))
	seen := make(map[string]struct{}, len(revokedPeers))
	for _, p := range revokedPeers {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		uniq = append(uniq, p)
	}
	sort.Strings(uniq)

	crl := &SignedCRL{
		Version:      version,
		ClusterID:    ca.ClusterID,
		IssuedAt:     time.Now().UTC().Truncate(time.Second),
		RevokedPeers: uniq,
	}
	payload, err := crl.canonicalPayload()
	if err != nil {
		return nil, err
	}
	switch k := ca.PrivateKey.(type) {
	case ed25519.PrivateKey:
		crl.SigAlg = "ed25519"
		crl.Signature = ed25519.Sign(k, payload)
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(payload)
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest[:])
		if err != nil {
			return nil, fmt.Errorf("identity: ecdsa sign CRL: %w", err)
		}
		crl.SigAlg = "ecdsa-sha256"
		crl.Signature = sig
	case *rsa.PrivateKey:
		if k.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("%w: RSA key is %d bits (< %d)", ErrWeakCAKey, k.N.BitLen(), minRSABits)
		}
		digest := sha256.Sum256(payload)
		sig, err := rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest[:], nil)
		if err != nil {
			return nil, fmt.Errorf("identity: rsa-pss sign CRL: %w", err)
		}
		crl.SigAlg = "rsa-pss-sha256"
		crl.Signature = sig
	default:
		return nil, ErrWeakCAKey
	}
	return crl, nil
}

// Verify checks the CA signature (Ed25519, ECDSA, or RSA >= 2048-bit) over the CRL payload.
func (c *SignedCRL) Verify(caCert *x509.Certificate) error {
	if c == nil {
		return ErrCRLInvalid
	}
	if caCert == nil {
		return errors.New("identity: CA certificate is nil")
	}
	payload, err := c.canonicalPayload()
	if err != nil {
		return err
	}
	switch pub := caCert.PublicKey.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, payload, c.Signature) {
			return ErrCRLInvalid
		}
		return nil
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(payload)
		if !ecdsa.VerifyASN1(pub, digest[:], c.Signature) {
			return ErrCRLInvalid
		}
		return nil
	case *rsa.PublicKey:
		if pub.N.BitLen() < minRSABits {
			return fmt.Errorf("%w: RSA CA cert is %d bits (< %d)", ErrWeakCAKey, pub.N.BitLen(), minRSABits)
		}
		digest := sha256.Sum256(payload)
		if strings.EqualFold(c.SigAlg, "rsa-pkcs1v15-sha256") {
			if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], c.Signature); err != nil {
				return ErrCRLInvalid
			}
			return nil
		}
		if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], c.Signature, nil); err != nil {
			return ErrCRLInvalid
		}
		return nil
	default:
		return ErrWeakCAKey
	}
}

// IsRevoked reports whether peerID is listed in the CRL.
func (c *SignedCRL) IsRevoked(peerID string) bool {
	if c == nil || peerID == "" {
		return false
	}
	for _, p := range c.RevokedPeers {
		if p == peerID {
			return true
		}
	}
	return false
}

func (c *SignedCRL) canonicalPayload() ([]byte, error) {
	return json.Marshal(struct {
		Version      uint64   `json:"version"`
		ClusterID    string   `json:"clusterId,omitempty"`
		IssuedAtUnix int64    `json:"issuedAtUnix"`
		RevokedPeers []string `json:"revokedPeers"`
	}{
		Version:      c.Version,
		ClusterID:    c.ClusterID,
		IssuedAtUnix: c.IssuedAt.UTC().Unix(),
		RevokedPeers: c.RevokedPeers,
	})
}

// SaveSignedCRL writes a SignedCRL JSON file atomically via temp file + rename.
func SaveSignedCRL(path string, crl *SignedCRL) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else {
		dir = "."
	}
	bs, err := json.MarshalIndent(crl, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".nexxara-crl-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(bs); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// LoadSignedCRL reads and verifies a SignedCRL against caCert.
func LoadSignedCRL(path string, caCert *x509.Certificate) (*SignedCRL, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: read CRL %q: %w", path, err)
	}
	var crl SignedCRL
	if err := json.Unmarshal(bs, &crl); err != nil {
		return nil, fmt.Errorf("identity: decode CRL %q: %w", path, err)
	}
	if caCert != nil {
		if err := crl.Verify(caCert); err != nil {
			return nil, fmt.Errorf("identity: verify CRL %q: %w", path, err)
		}
	}
	return &crl, nil
}

// AttachClusterCert binds a CA-signed node certificate, CA root, and optional CRL to id.
func (id *Identity) AttachClusterCert(certPEM []byte, caCert *x509.Certificate, crl *SignedCRL) error {
	if id == nil {
		return errors.New("identity: nil identity")
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return err
	}
	claims, err := ParseNodeCertClaims(cert)
	if err != nil {
		return err
	}
	if claims.PeerID != id.PeerID {
		return fmt.Errorf("%w: cert peer %s != identity peer %s", ErrPeerIDMismatch, claims.PeerID, id.PeerID)
	}
	if caCert != nil {
		if _, err := VerifyParsedNodeCert(cert, caCert, crl); err != nil {
			return err
		}
	}
	id.Cert = cert
	id.CertPEM = append([]byte(nil), certPEM...)
	id.Claims = claims
	id.CACert = caCert
	id.CRL = crl
	return nil
}

// AttachClusterCertFiles loads certPath, caCertPath, and optional crlPath and binds them to id.
func (id *Identity) AttachClusterCertFiles(certPath, caCertPath, crlPath string) error {
	var caCert *x509.Certificate
	if strings.TrimSpace(caCertPath) != "" {
		var err error
		caCert, err = LoadCACert(caCertPath)
		if err != nil {
			return err
		}
	}
	var crl *SignedCRL
	if strings.TrimSpace(crlPath) != "" {
		var err error
		crl, err = LoadSignedCRL(crlPath, caCert)
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(certPath) != "" {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return fmt.Errorf("identity: read node cert %q: %w", certPath, err)
		}
		return id.AttachClusterCert(certPEM, caCert, crl)
	}
	id.CACert = caCert
	id.CRL = crl
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("identity: generate serial: %w", err)
	}
	return serial, nil
}

func extractClusterID(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, u := range cert.URIs {
		raw := u.String()
		if strings.HasPrefix(raw, uriClusterPrefix) {
			return strings.TrimPrefix(raw, uriClusterPrefix)
		}
	}
	return ""
}
