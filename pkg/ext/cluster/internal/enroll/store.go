package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

const (
	DefaultInviteTTL      = time.Hour
	DefaultInviteCertDays = 90
)

// StoredInvite tracks an active join token minted on a Seed peer.
type StoredInvite struct {
	TokenID       string
	SecretHash    [32]byte
	ClusterName   string
	Tier          model.ClusterTier
	NodeName      string
	Infra         []string
	Tags          []string
	SeedAddrs     []string
	CAFingerprint string
	MaxUses       int
	RemainingUses int
	CertTTLDays   int
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// ConsumedInvite holds the immutable parameters extracted when a join token is redeemed.
type ConsumedInvite struct {
	Tier        model.ClusterTier
	NodeName    string
	Infra       []string
	Tags        []string
	SeedAddrs   []string
	CertTTLDays int
}

// Store is an in-memory, thread-safe registry of active join invitations.
type Store struct {
	mu      sync.Mutex
	invites map[string]*StoredInvite
}

// NewStore creates an empty enrollment invitation store.
func NewStore() *Store {
	return &Store{
		invites: make(map[string]*StoredInvite),
	}
}

func (s *Store) pruneLocked(now time.Time) {
	for id, inv := range s.invites {
		if now.After(inv.ExpiresAt) || inv.RemainingUses <= 0 {
			delete(s.invites, id)
		}
	}
}

// Create validates req, mints a random secret + CA-pinned nxj1 join token, and stores the hashed secret.
func (s *Store) Create(clusterName, caFP string, seedAddrs []string, req model.ClusterInviteRequest) (*model.ClusterInviteView, error) {
	rawTier := strings.ToLower(strings.TrimSpace(string(req.Tier)))
	if rawTier == "" {
		rawTier = string(model.ClusterTierLeaf)
	}
	if rawTier != string(model.ClusterTierMember) && rawTier != string(model.ClusterTierLeaf) {
		return nil, fmt.Errorf("ext/cluster: invite tier must be member or leaf (got %q)", req.Tier)
	}
	normInfra, err := identity.NormalizeInfra(rawTier, req.Infra)
	if err != nil {
		return nil, fmt.Errorf("ext/cluster: %w", err)
	}
	ttl := DefaultInviteTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	maxUses := req.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}
	certDays := req.CertTTLDays
	if certDays <= 0 {
		certDays = DefaultInviteCertDays
	}

	tokenID, err := RandomHexBytes(8)
	if err != nil {
		return nil, err
	}
	secretBuf := make([]byte, 32)
	if _, err := rand.Read(secretBuf); err != nil {
		return nil, err
	}
	secretStr := base64.RawURLEncoding.EncodeToString(secretBuf)
	secretHash := sha256.Sum256([]byte(secretStr))

	now := time.Now().UTC()
	exp := now.Add(ttl)

	inv := &StoredInvite{
		TokenID:       tokenID,
		SecretHash:    secretHash,
		ClusterName:   clusterName,
		Tier:          model.ClusterTier(rawTier),
		NodeName:      strings.TrimSpace(req.NodeName),
		Infra:         normInfra,
		Tags:          append([]string(nil), req.Tags...),
		SeedAddrs:     append([]string(nil), seedAddrs...),
		CAFingerprint: caFP,
		MaxUses:       maxUses,
		RemainingUses: maxUses,
		CertTTLDays:   certDays,
		CreatedAt:     now,
		ExpiresAt:     exp,
	}

	tokStr, err := EncodeJoinToken(&JoinTokenPayload{
		TokenID:       tokenID,
		Secret:        secretStr,
		SeedAddrs:     inv.SeedAddrs,
		CAFingerprint: caFP,
		ClusterName:   clusterName,
		Tier:          inv.Tier,
		NodeName:      inv.NodeName,
		ExpiresAt:     exp,
	})
	if err != nil {
		return nil, err
	}

	view := &model.ClusterInviteView{
		TokenID:       inv.TokenID,
		JoinToken:     tokStr,
		ClusterName:   inv.ClusterName,
		Tier:          inv.Tier,
		NodeName:      inv.NodeName,
		Infra:         append([]string(nil), inv.Infra...),
		Tags:          append([]string(nil), inv.Tags...),
		SeedAddrs:     append([]string(nil), inv.SeedAddrs...),
		CAFingerprint: inv.CAFingerprint,
		MaxUses:       inv.MaxUses,
		RemainingUses: inv.RemainingUses,
		CertTTLDays:   inv.CertTTLDays,
		CreatedAt:     inv.CreatedAt,
		ExpiresAt:     inv.ExpiresAt,
	}

	s.mu.Lock()
	s.pruneLocked(now)
	s.invites[tokenID] = inv
	s.mu.Unlock()

	return view, nil
}

// List returns all currently active (non-expired, non-exhausted) join invitations.
func (s *Store) List() []model.ClusterInviteView {
	now := time.Now().UTC()
	s.mu.Lock()
	s.pruneLocked(now)
	out := make([]model.ClusterInviteView, 0, len(s.invites))
	for _, inv := range s.invites {
		out = append(out, model.ClusterInviteView{
			TokenID:       inv.TokenID,
			ClusterName:   inv.ClusterName,
			Tier:          inv.Tier,
			NodeName:      inv.NodeName,
			Infra:         append([]string(nil), inv.Infra...),
			Tags:          append([]string(nil), inv.Tags...),
			SeedAddrs:     append([]string(nil), inv.SeedAddrs...),
			CAFingerprint: inv.CAFingerprint,
			MaxUses:       inv.MaxUses,
			RemainingUses: inv.RemainingUses,
			CertTTLDays:   inv.CertTTLDays,
			CreatedAt:     inv.CreatedAt,
			ExpiresAt:     inv.ExpiresAt,
		})
	}
	s.mu.Unlock()
	return out
}

// Revoke deletes a pending invitation by ID and reports whether it existed.
func (s *Store) Revoke(tokenID string) bool {
	s.mu.Lock()
	_, existed := s.invites[tokenID]
	delete(s.invites, tokenID)
	s.mu.Unlock()
	return existed
}

// Consume atomically validates tokenID + secret in constant time, decrements remaining uses,
// and returns the invite attributes if valid.
func (s *Store) Consume(tokenID, secret, nodeNameOverride string, now time.Time) (ConsumedInvite, bool) {
	secHash := sha256.Sum256([]byte(secret))
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(now)
	inv, exists := s.invites[tokenID]
	if !exists {
		return ConsumedInvite{}, false
	}
	if subtle.ConstantTimeCompare(secHash[:], inv.SecretHash[:]) != 1 || inv.RemainingUses <= 0 || now.After(inv.ExpiresAt) {
		return ConsumedInvite{}, false
	}
	inv.RemainingUses--
	// Enforce admin-pinned invite NodeName so a joining client cannot mint a cert under a different name.
	nodeName := strings.TrimSpace(inv.NodeName)
	if nodeName == "" {
		nodeName = strings.TrimSpace(nodeNameOverride)
	}
	res := ConsumedInvite{
		Tier:        inv.Tier,
		NodeName:    nodeName,
		Infra:       append([]string(nil), inv.Infra...),
		Tags:        append([]string(nil), inv.Tags...),
		SeedAddrs:   append([]string(nil), inv.SeedAddrs...),
		CertTTLDays: inv.CertTTLDays,
	}
	if inv.RemainingUses <= 0 {
		delete(s.invites, tokenID)
	}
	return res, true
}
