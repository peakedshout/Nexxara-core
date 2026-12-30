package routing

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

var (
	ErrTargetNotFound       = errors.New("cluster: no healthy peer matches logical target")
	ErrNodeRevoked          = errors.New("cluster: peer is revoked by Cluster CA CRL")
	ErrLeafCRDTWriteDenied  = errors.New("cluster: leaf peers cannot write to the global CRDT directory")
	ErrLeafLandingDenied    = errors.New("cluster: only seed or member(signal) peers accept leaf subscriptions")
	ErrClusterDegraded      = errors.New("cluster: member lost fresh seed liveness pulse and is degraded")
	ErrGrantInvalid         = errors.New("cluster: capability grant verification failed")
	ErrGrantExpired         = errors.New("cluster: capability grant expired")
	ErrGrantUnauthorized    = errors.New("cluster: target export or hop not authorized by capability grant")
	ErrPairwiseACLDenied    = errors.New("cluster: pairwise signaling/dial denied by cluster ACL")
	ErrTempExportDenied     = errors.New("cluster: temporary leaf export denied by cluster ACL")
	ErrHopCapabilityMissing = errors.New("cluster: intermediate chain peer does not advertise infra=hop")
	ErrPolicyReadDenied     = errors.New("cluster: leaf peers cannot read global cluster ACL policies")
	ErrLeafAdminDenied      = errors.New("cluster: only seed or member(signal) peers can inspect or kick leaf sessions")
	ErrPeerAdmissionDenied  = errors.New("cluster: peer denied by admission policy")
	ErrLeafNotFound         = errors.New("cluster: leaf peer is not currently attached")
)

// RecordDigest is the compact anti-entropy version vector entry exchanged during cluster.sync.
type RecordDigest struct {
	PeerID string                 `json:"peerId"`
	Epoch  int64                  `json:"epoch"`
	Seq    uint64                 `json:"seq"`
	State  model.ClusterNodeState `json:"state"`
}

func routeRecordSigningPayload(rec *model.ClusterRouteRecord) ([]byte, error) {
	cp := *rec
	cp.Signature = nil
	cp.CertPEM = nil
	if !cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = cp.UpdatedAt.UTC().Truncate(time.Second)
	}
	if len(cp.Infra) == 0 {
		cp.Infra = nil
	}
	if len(cp.Exports) == 0 {
		cp.Exports = nil
	}
	if len(cp.Tags) == 0 {
		cp.Tags = nil
	}
	if len(cp.Features) == 0 {
		cp.Features = nil
	}
	if len(cp.DataEndpoints) == 0 {
		cp.DataEndpoints = nil
	}
	if len(cp.ControlAddrs) == 0 {
		cp.ControlAddrs = nil
	}
	if len(cp.AuxProbeURLs) == 0 {
		cp.AuxProbeURLs = nil
	}
	if len(cp.RelayURLs) == 0 {
		cp.RelayURLs = nil
	}
	return json.Marshal(&cp)
}

// SignRouteRecord cryptographically signs rec using id's Ed25519 private key.
func SignRouteRecord(id *identity.Identity, rec *model.ClusterRouteRecord) error {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("cluster: invalid identity for route record signing")
	}
	normTier, err := identity.NormalizeTier(string(rec.Tier))
	if err != nil {
		return err
	}
	normInfra, err := identity.NormalizeInfra(normTier, rec.Infra)
	if err != nil {
		return err
	}
	rec.Tier = model.ClusterTier(normTier)
	rec.Infra = normInfra
	rec.PeerID = id.PeerID
	rec.PublicKey = append([]byte(nil), id.PublicKey...)
	if len(rec.CertPEM) == 0 && len(id.CertPEM) > 0 {
		rec.CertPEM = append([]byte(nil), id.CertPEM...)
	}
	if !rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = rec.UpdatedAt.UTC().Truncate(time.Second)
	}
	payload, err := routeRecordSigningPayload(rec)
	if err != nil {
		return err
	}
	rec.Signature = ed25519.Sign(id.PrivateKey, payload)
	return nil
}

// VerifyRouteRecord validates PeerID binding, tier/infra invariants, and Ed25519 signature authenticity.
func VerifyRouteRecord(rec *model.ClusterRouteRecord) error {
	if rec == nil {
		return fmt.Errorf("cluster: nil route record")
	}
	normTier, err := identity.NormalizeTier(string(rec.Tier))
	if err != nil {
		return err
	}
	if _, err := identity.NormalizeInfra(normTier, rec.Infra); err != nil {
		return err
	}
	if len(rec.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("cluster: invalid public key length %d", len(rec.PublicKey))
	}
	derived := identity.PeerIDFromPublicKey(ed25519.PublicKey(rec.PublicKey))
	if rec.PeerID != derived {
		return fmt.Errorf("cluster: peerId %q does not match public key %q", rec.PeerID, derived)
	}
	if len(rec.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("cluster: invalid signature length %d", len(rec.Signature))
	}
	payload, err := routeRecordSigningPayload(rec)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(rec.PublicKey), payload, rec.Signature) {
		return fmt.Errorf("cluster: route record signature verification failed for %s", rec.PeerID)
	}
	return nil
}

type routeEntry struct {
	rec         *model.ClusterRouteRecord
	localState  model.ClusterNodeState // local liveness override (absent/offline/revoked) so signed rec stays immutable
	lastSeen    time.Time
	lastPulseAt time.Time // local monotonic liveness pulse (immune to cross-node NTP skew & stale record replay)
	rttMs       int64
}

func (e *routeEntry) effectiveState() model.ClusterNodeState {
	if e.localState != "" {
		return e.localState
	}
	return e.rec.State
}

// RouteTable stores verified self-signed backbone RouteRecords (seed & member) with CRDT LWW (Epoch, Seq)
// merge, Signed CRL monotonic precedence, Seed ABSENT handling, Seed-Anchored Liveness checks, and
// logical export/hop/signal/relay resolution.
type RouteTable struct {
	mu           sync.RWMutex
	selfID       string
	caCert       *x509.Certificate
	caPool       *x509.CertPool
	crl          *identity.SignedCRL
	revoked      map[string]bool
	entries      map[string]*routeEntry
	sortedOnline []*routeEntry // lazily cached online non-revoked entries sorted by PeerID
	sortedValid  bool
	rrCursor     atomic.Uint64
}

// rlockSortedOnline acquires t.mu.RLock() and returns the cached PeerID-sorted slice of
// online entries. Callers MUST call t.mu.RUnlock() when finished.
func (t *RouteTable) rlockSortedOnline() []*routeEntry {
	for {
		t.mu.RLock()
		if t.sortedValid {
			return t.sortedOnline
		}
		t.mu.RUnlock()

		t.mu.Lock()
		if !t.sortedValid {
			s := make([]*routeEntry, 0, len(t.entries))
			for pid, e := range t.entries {
				if !t.revoked[pid] && e.effectiveState() == model.ClusterNodeOnline {
					s = append(s, e)
				}
			}
			sort.Slice(s, func(i, j int) bool {
				return s[i].rec.PeerID < s[j].rec.PeerID
			})
			t.sortedOnline = s
			t.sortedValid = true
		}
		t.mu.Unlock()
	}
}

// NewRouteTable creates an empty CRDT route directory.
func NewRouteTable(selfID string, caCert *x509.Certificate, crl *identity.SignedCRL) *RouteTable {
	var caPool *x509.CertPool
	if caCert != nil {
		caPool = x509.NewCertPool()
		caPool.AddCert(caCert)
	}
	rt := &RouteTable{
		selfID:  selfID,
		caCert:  caCert,
		caPool:  caPool,
		revoked: make(map[string]bool),
		entries: make(map[string]*routeEntry),
	}
	if crl != nil {
		_, _ = rt.ApplyCRL(crl)
	}
	return rt
}

// ApplyCRL validates and installs crl if its version is strictly newer than the current CRL.
func (t *RouteTable) ApplyCRL(crl *identity.SignedCRL) (bool, error) {
	if crl == nil {
		return false, nil
	}
	if t.caCert == nil {
		return false, fmt.Errorf("cluster: cannot verify CRL without configured Cluster CA")
	}
	if err := crl.Verify(t.caCert); err != nil {
		return false, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.crl != nil && crl.Version <= t.crl.Version {
		return false, nil
	}
	cp := *crl
	cp.RevokedPeers = append([]string(nil), crl.RevokedPeers...)
	t.crl = &cp
	t.revoked = make(map[string]bool, len(cp.RevokedPeers))
	for _, pid := range cp.RevokedPeers {
		t.revoked[pid] = true
		if e, ok := t.entries[pid]; ok {
			e.localState = model.ClusterNodeRevoked
		}
	}
	t.sortedValid = false
	return true, nil
}

// CRL returns a copy of the currently active SignedCRL, if any.
func (t *RouteTable) CRL() *identity.SignedCRL {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.crl == nil {
		return nil
	}
	cp := *t.crl
	cp.RevokedPeers = append([]string(nil), t.crl.RevokedPeers...)
	return &cp
}

// IsRevoked reports whether peerID is revoked by the active Cluster CA CRL.
func (t *RouteTable) IsRevoked(peerID string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.revoked[peerID]
}

// verifyRouteRecordCert enforces Cluster CA authorization on a backbone RouteRecord when
// PKI mode (caCert != nil) is active, binding PeerID, Ed25519 PublicKey, Tier, and Infra
// strictly to the offline-signed X.509 node certificate so no member can self-escalate to
// seed/signal/relay/hop via CRDT gossip.
func verifyRouteRecordCert(rec *model.ClusterRouteRecord, caPool *x509.CertPool, crl *identity.SignedCRL) error {
	if caPool == nil {
		return nil
	}
	if len(rec.CertPEM) == 0 {
		return fmt.Errorf("cluster: route record for %s missing CA-signed node certificate", rec.PeerID)
	}
	cert, err := identity.ParseCertPEM(rec.CertPEM)
	if err != nil {
		return fmt.Errorf("cluster: route record cert parse failed for %s: %w", rec.PeerID, err)
	}
	claims, err := identity.VerifyParsedNodeCertWithPool(cert, caPool, crl)
	if err != nil {
		return fmt.Errorf("cluster: route record cert verification failed for %s: %w", rec.PeerID, err)
	}
	if claims.PeerID != rec.PeerID {
		return fmt.Errorf("cluster: route record peerId %q does not match cert peerId %q", rec.PeerID, claims.PeerID)
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(ed25519.PublicKey(rec.PublicKey)) {
		return fmt.Errorf("cluster: route record public key does not match cert public key for %s", rec.PeerID)
	}
	if claims.Tier != "" && claims.Tier != string(rec.Tier) {
		return fmt.Errorf("cluster: route record tier %q not authorized by cert tier %q for %s", rec.Tier, claims.Tier, rec.PeerID)
	}
	for _, capName := range rec.Infra {
		if !claims.HasInfra(capName) {
			return fmt.Errorf("cluster: route record infra %q not authorized by cert for %s", capName, rec.PeerID)
		}
	}
	return nil
}

// Merge validates and applies a backbone RouteRecord (seed or member) using LWW on (Epoch, Seq).
// Leaf records are strictly rejected from the global CRDT directory.
func (t *RouteTable) Merge(rec *model.ClusterRouteRecord, now time.Time) (bool, error) {
	if rec == nil {
		return false, fmt.Errorf("cluster: nil route record")
	}
	if rec.Tier == model.ClusterTierLeaf {
		return false, ErrLeafCRDTWriteDenied
	}
	if err := VerifyRouteRecord(rec); err != nil {
		return false, err
	}
	if t.caPool != nil {
		t.mu.RLock()
		crl := t.crl
		t.mu.RUnlock()
		if err := verifyRouteRecordCert(rec, t.caPool, crl); err != nil {
			return false, err
		}
	}
	if now.IsZero() {
		now = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.revoked[rec.PeerID] {
		return false, ErrNodeRevoked
	}

	cur, exists := t.entries[rec.PeerID]
	refreshPulse := !exists
	if exists {
		cmp := compareVersion(rec.Epoch, rec.Seq, cur.rec.Epoch, cur.rec.Seq)
		if cmp < 0 {
			return false, nil
		}
		if cmp > 0 {
			refreshPulse = true
		}
		if cmp == 0 {
			if rec.State == cur.rec.State {
				// Do NOT refresh lastPulseAt or lastSeen on identical (Epoch, Seq) replays,
				// preventing stale gossiped records from artificially renewing a dead peer's liveness.
				return false, nil
			}
			if statePrecedence(rec.State) <= statePrecedence(cur.rec.State) {
				return false, nil
			}
		}
	}

	cloned := CloneRouteRecord(rec)
	rtt := int64(0)
	pulseAt := now
	seenAt := now
	if exists {
		rtt = cur.rttMs
		if !refreshPulse {
			pulseAt = cur.lastPulseAt
			seenAt = cur.lastSeen
		}
	}
	t.entries[rec.PeerID] = &routeEntry{
		rec:         cloned,
		lastSeen:    seenAt,
		lastPulseAt: pulseAt,
		rttMs:       rtt,
	}
	t.sortedValid = false
	return true, nil
}

// ReplaceScopedView replaces a leaf peer's local read-only view with the policy-filtered records
// delivered by its authenticated seed or member(signal) upstream.
func (t *RouteTable) ReplaceScopedView(records []*model.ClusterRouteRecord, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	oldRTT := make(map[string]int64, len(t.entries))
	for pid, e := range t.entries {
		oldRTT[pid] = e.rttMs
	}
	next := make(map[string]*routeEntry, len(records))
	for _, rec := range records {
		if rec == nil || rec.PeerID == "" || t.revoked[rec.PeerID] {
			continue
		}
		next[rec.PeerID] = &routeEntry{
			rec:         CloneRouteRecord(rec),
			lastSeen:    now,
			lastPulseAt: now,
			rttMs:       oldRTT[rec.PeerID],
		}
	}
	t.entries = next
	t.sortedValid = false
}

// TouchDirectPulse refreshes the local monotonic liveness pulse for peerID after a verified
// direct control-plane RPC/Ping/ReverseRpc exchange. If a previously ABSENT seed or OFFLINE
// member responds directly, its state is restored to ONLINE.
func (t *RouteTable) TouchDirectPulse(peerID string, now time.Time) {
	if peerID == "" {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	if e, ok := t.entries[peerID]; ok && !t.revoked[peerID] &&
		e.effectiveState() != model.ClusterNodeRevoked && e.rec.State != model.ClusterNodeLeft {
		e.lastPulseAt = now
		e.lastSeen = now
		if e.localState == model.ClusterNodeAbsent || e.localState == model.ClusterNodeOffline {
			e.localState = ""
			t.sortedValid = false
		}
	}
	t.mu.Unlock()
}

// RecordRTT updates the observed control-plane RTT in milliseconds for peerID.
func (t *RouteTable) RecordRTT(peerID string, rttMs int64) {
	if peerID == "" || rttMs < 0 {
		return
	}
	t.mu.Lock()
	if e, ok := t.entries[peerID]; ok {
		e.rttMs = rttMs
	}
	t.mu.Unlock()
}

// MarkSeedAbsent marks a Seed as ABSENT without evicting it when unreachable.
// It returns true if the seed transitioned from ONLINE to ABSENT.
func (t *RouteTable) MarkSeedAbsent(peerID string) bool {
	if peerID == "" || peerID == t.selfID {
		return false
	}
	t.mu.Lock()
	changed := false
	if e, ok := t.entries[peerID]; ok && e.rec.Tier == model.ClusterTierSeed && e.effectiveState() == model.ClusterNodeOnline {
		e.localState = model.ClusterNodeAbsent
		t.sortedValid = false
		changed = true
	}
	t.mu.Unlock()
	return changed
}

// HasFreshSeedPulse reports whether at least one non-revoked seed peer has a fresh local
// monotonic liveness pulse within seedLostTTL (used by member peers for Seed-Anchored Liveness).
// Remote wall-clock UpdatedAt fields are intentionally ignored so cross-node NTP skew cannot
// cause false degraded transitions.
func (t *RouteTable) HasFreshSeedPulse(now time.Time, seedLostTTL time.Duration) bool {
	if now.IsZero() {
		now = time.Now()
	}
	if seedLostTTL <= 0 {
		seedLostTTL = 60 * time.Second
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	for pid, e := range t.entries {
		if t.revoked[pid] || e.rec.Tier != model.ClusterTierSeed {
			continue
		}
		if e.rec.State == model.ClusterNodeRevoked || e.rec.State == model.ClusterNodeLeft {
			continue
		}
		if !e.lastPulseAt.IsZero() && now.Sub(e.lastPulseAt) <= seedLostTTL {
			return true
		}
	}
	return false
}

// SignalPublicKeys returns verified Ed25519 public keys for all non-revoked peers authorized
// to issue SessionTickets (seeds and peers advertising signal infra).
func (t *RouteTable) SignalPublicKeys() map[string]ed25519.PublicKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]ed25519.PublicKey)
	for pid, e := range t.entries {
		if t.revoked[pid] || e.rec.State == model.ClusterNodeRevoked {
			continue
		}
		if e.rec.Tier != model.ClusterTierSeed &&
			!HasStrFold(e.rec.Infra, model.ClusterInfraSignal) {
			continue
		}
		if len(e.rec.PublicKey) == ed25519.PublicKeySize {
			out[pid] = append(ed25519.PublicKey(nil), e.rec.PublicKey...)
		}
	}
	return out
}

// SeedPublicKeys returns verified Ed25519 public keys for all non-revoked seed peers in the directory.
func (t *RouteTable) SeedPublicKeys() map[string]ed25519.PublicKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]ed25519.PublicKey)
	for pid, e := range t.entries {
		if t.revoked[pid] || e.rec.Tier != model.ClusterTierSeed || e.rec.State == model.ClusterNodeRevoked {
			continue
		}
		if len(e.rec.PublicKey) == ed25519.PublicKeySize {
			out[pid] = append(ed25519.PublicKey(nil), e.rec.PublicKey...)
		}
	}
	return out
}

// AllActiveRecords returns clones of all non-revoked records currently stored in the directory
// with their effective local liveness state applied.
func (t *RouteTable) AllActiveRecords() []*model.ClusterRouteRecord {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*model.ClusterRouteRecord, 0, len(t.entries))
	for pid, e := range t.entries {
		st := e.effectiveState()
		if t.revoked[pid] || st == model.ClusterNodeRevoked {
			continue
		}
		cp := CloneRouteRecord(e.rec)
		cp.State = st
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}

// SweepLeases updates expired leases using each record's LeaseTTLSec.
func (t *RouteTable) SweepLeases(now time.Time) {
	t.SweepLeasesWithSeedTTL(now, 0)
}

// SweepLeasesWithSeedTTL updates expired leases using local monotonic pulse timestamps:
// - Seeds transition online -> absent only after max(leaseTTL, seedLostTTL) (never auto-evicted).
// - Members transition online -> offline after leaseTTL, and are pruned after 2*leaseTTL.
func (t *RouteTable) SweepLeasesWithSeedTTL(now time.Time, seedLostTTL time.Duration) {
	if now.IsZero() {
		now = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for pid, e := range t.entries {
		if pid == t.selfID {
			e.lastSeen = now
			e.lastPulseAt = now
			continue
		}
		ttl := time.Duration(e.rec.LeaseTTLSec) * time.Second
		if ttl <= 0 {
			ttl = 30 * time.Second
		}
		pulseAt := e.lastPulseAt
		if pulseAt.IsZero() {
			pulseAt = e.lastSeen
		}
		age := now.Sub(pulseAt)

		if e.rec.Tier == model.ClusterTierSeed {
			seedTTL := ttl
			if seedLostTTL > seedTTL {
				seedTTL = seedLostTTL
			}
			if e.effectiveState() == model.ClusterNodeOnline && age > seedTTL {
				e.localState = model.ClusterNodeAbsent
				t.sortedValid = false
			}
			continue
		}

		switch e.effectiveState() {
		case model.ClusterNodeOnline, model.ClusterNodeDegraded:
			if age > ttl {
				e.localState = model.ClusterNodeOffline
				t.sortedValid = false
			}
		case model.ClusterNodeOffline, model.ClusterNodeLeft:
			if age > 2*ttl {
				delete(t.entries, pid)
				t.sortedValid = false
			}
		}
	}
}

// Digest returns a compact version summary of all records for anti-entropy sync.
func (t *RouteTable) Digest() []RecordDigest {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]RecordDigest, 0, len(t.entries))
	for _, e := range t.entries {
		out = append(out, RecordDigest{
			PeerID: e.rec.PeerID,
			Epoch:  e.rec.Epoch,
			Seq:    e.rec.Seq,
			State:  e.rec.State,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}

// RecordsNewerThan returns all locally stored signed RouteRecords that are newer than
// or missing from remoteDigest (excluding revoked records).
func (t *RouteTable) RecordsNewerThan(remoteDigest []RecordDigest) []*model.ClusterRouteRecord {
	rem := make(map[string]RecordDigest, len(remoteDigest))
	for _, d := range remoteDigest {
		rem[d.PeerID] = d
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	var out []*model.ClusterRouteRecord
	for pid, e := range t.entries {
		if t.revoked[pid] || e.rec.State == model.ClusterNodeRevoked {
			continue
		}
		rd, ok := rem[pid]
		if !ok {
			out = append(out, CloneRouteRecord(e.rec))
			continue
		}
		cmp := compareVersion(e.rec.Epoch, e.rec.Seq, rd.Epoch, rd.Seq)
		if cmp > 0 || (cmp == 0 && statePrecedence(e.rec.State) > statePrecedence(rd.State)) {
			out = append(out, CloneRouteRecord(e.rec))
		}
	}
	return out
}

// Get returns a clone of the record for peerID with its effective local liveness state.
func (t *RouteTable) Get(peerID string) (*model.ClusterRouteRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	e, ok := t.entries[peerID]
	if !ok {
		return nil, false
	}
	cp := CloneRouteRecord(e.rec)
	cp.State = e.effectiveState()
	return cp, true
}

// TargetTransportPolicy returns the effective TransportPolicy for (peerID, endpoint) without
// cloning the RouteRecord, keeping the 0ms pooled-mux hot path allocation-free.
func (t *RouteTable) TargetTransportPolicy(peerID, endpoint string) model.ClusterTransportPolicy {
	t.mu.RLock()
	e, ok := t.entries[peerID]
	if !ok || e == nil || e.rec == nil {
		t.mu.RUnlock()
		return model.EffectiveTransportPolicy(nil, nil)
	}
	var expOverride *model.ClusterTransportPolicy
	if ep := strings.TrimSpace(endpoint); ep != "" {
		for i := range e.rec.Exports {
			ex := &e.rec.Exports[i]
			if ex.TransportPolicy == nil {
				continue
			}
			if strings.EqualFold(ex.EndpointKey, ep) ||
				strings.EqualFold(ex.Name, ep) ||
				(len(ep) == len(ex.Kind)+1+len(ex.Name) &&
					ep[len(ex.Kind)] == ':' &&
					strings.EqualFold(ep[:len(ex.Kind)], string(ex.Kind)) &&
					strings.EqualFold(ep[len(ex.Kind)+1:], ex.Name)) {
				expOverride = ex.TransportPolicy
				break
			}
		}
	}
	eff := model.EffectiveTransportPolicy(e.rec.TransportPolicy, expOverride)
	t.mu.RUnlock()
	return eff
}

// GetSigned returns an unmodified clone of the signed RouteRecord for gossip propagation.
func (t *RouteTable) GetSigned(peerID string) (*model.ClusterRouteRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	e, ok := t.entries[peerID]
	if !ok {
		return nil, false
	}
	return CloneRouteRecord(e.rec), true
}

// Views returns sorted ClusterNodeView snapshots for API & Graph consumption.
func (t *RouteTable) Views(reversePeers map[string]bool) []model.ClusterNodeView {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]model.ClusterNodeView, 0, len(t.entries))
	for pid, e := range t.entries {
		var muxCopy, relayMuxCopy *model.ClusterMuxLimits
		if e.rec.Mux != nil {
			m := *e.rec.Mux
			muxCopy = &m
		}
		if e.rec.RelayMux != nil {
			rm := *e.rec.RelayMux
			relayMuxCopy = &rm
		}
		out = append(out, model.ClusterNodeView{
			PeerID:               e.rec.PeerID,
			NodeName:             e.rec.NodeName,
			Tier:                 e.rec.Tier,
			Infra:                append([]string(nil), e.rec.Infra...),
			Exports:              CloneExports(e.rec.Exports),
			Tags:                 append([]string(nil), e.rec.Tags...),
			Features:             append([]string(nil), e.rec.Features...),
			Reachability:         e.rec.Reachability,
			NATType:              e.rec.NATType,
			ControlAddr:          e.rec.ControlAddr,
			ControlAddrs:         append([]string(nil), e.rec.ControlAddrs...),
			AuxProbeURLs:         append([]string(nil), e.rec.AuxProbeURLs...),
			RelayURLs:            append([]string(nil), e.rec.RelayURLs...),
			Mux:                  muxCopy,
			RelayMux:             relayMuxCopy,
			TransportPolicy:      e.rec.TransportPolicy.Clone(),
			RelayTransportPolicy: e.rec.RelayTransportPolicy,
			Visibility:           e.rec.Visibility,
			State:                e.effectiveState(),
			ViaReverseRPC:        reversePeers[pid],
			Epoch:                e.rec.Epoch,
			Seq:                  e.rec.Seq,
			RTTMs:                e.rttMs,
			LastSeen:             e.lastSeen.UTC(),
			DataEndpoints:        append([]model.ClusterEndpoint(nil), e.rec.DataEndpoints...),
			IsSelf:               pid == t.selfID,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}
