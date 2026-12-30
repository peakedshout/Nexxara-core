package cluster

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func (f *FederationDriver) getReversePeer(peerID string) nxrpc.ReverseRpc {
	f.revMu.RLock()
	defer f.revMu.RUnlock()
	slots := f.reversePeers[peerID]
	for _, s := range slots {
		if s != nil && s.rrc != nil && s.rrc.Context().Err() == nil {
			return s.rrc
		}
	}
	if len(slots) > 0 && slots[0] != nil {
		return slots[0].rrc
	}
	return nil
}

func (f *FederationDriver) getReversePeerSlots(peerID string) []nxrpc.ReverseRpc {
	f.revMu.RLock()
	slots := f.reversePeers[peerID]
	if len(slots) == 0 {
		f.revMu.RUnlock()
		return nil
	}
	out := make([]nxrpc.ReverseRpc, 0, len(slots))
	for _, s := range slots {
		if s != nil && s.rrc != nil && s.rrc.Context().Err() == nil {
			out = append(out, s.rrc)
		}
	}
	f.revMu.RUnlock()
	return out
}

func (f *FederationDriver) reversePeerSlotCount(peerID string) int {
	f.revMu.RLock()
	defer f.revMu.RUnlock()
	return len(f.reversePeers[peerID])
}

func (f *FederationDriver) setVerifiedClaims(c *identity.NodeCertClaims) {
	// Only cache CA-verified claims when PKI is enabled; never populate peerClaims from
	// unauthenticated self-signed handshakes in non-PKI mode (prevents pre-auth OOM & leaf tier confusion).
	if f.caCert == nil || c == nil || c.PeerID == "" {
		return
	}
	f.claimsMu.Lock()
	if len(f.peerClaims) >= 4096 {
		if _, exists := f.peerClaims[c.PeerID]; !exists {
			for k := range f.peerClaims {
				delete(f.peerClaims, k)
				break
			}
		}
	}
	f.peerClaims[c.PeerID] = c
	f.claimsMu.Unlock()
}

func (f *FederationDriver) getVerifiedClaims(peerID string) *identity.NodeCertClaims {
	f.claimsMu.RLock()
	defer f.claimsMu.RUnlock()
	return f.peerClaims[peerID]
}

func (f *FederationDriver) setVerifiedSeedKey(peerID string, pub ed25519.PublicKey) {
	if f.caCert == nil || peerID == "" || len(pub) != ed25519.PublicKeySize {
		return
	}
	f.claimsMu.Lock()
	if f.verifiedSeedKeys == nil {
		f.verifiedSeedKeys = make(map[string]ed25519.PublicKey)
	}
	f.verifiedSeedKeys[peerID] = append(ed25519.PublicKey(nil), pub...)
	f.claimsMu.Unlock()
}

// trustedSeedKeys merges route-table Seed public keys, CA-verified mTLS Seed peer certificates
// (critical for zero-ACL leaf nodes whose scoped route view may omit Seed records), and self.
func (f *FederationDriver) trustedSeedKeys() map[string]ed25519.PublicKey {
	keys := f.routes.SeedPublicKeys()
	f.claimsMu.RLock()
	for pid, pub := range f.verifiedSeedKeys {
		if f.routes.IsRevoked(pid) {
			continue
		}
		if _, exists := keys[pid]; !exists && len(pub) == ed25519.PublicKeySize {
			keys[pid] = append(ed25519.PublicKey(nil), pub...)
		}
	}
	f.claimsMu.RUnlock()
	if f.cfg != nil && f.cfg.Tier == model.ClusterTierSeed && f.id != nil && len(f.id.PublicKey) == ed25519.PublicKeySize {
		keys[f.id.PeerID] = append(ed25519.PublicKey(nil), f.id.PublicKey...)
	}
	return keys
}

func (f *FederationDriver) isTrustedSeed(peerID string) bool {
	if peerID == "" {
		return false
	}
	if f.routes.IsRevoked(peerID) {
		return false
	}
	if f.cfg != nil && f.cfg.Tier == model.ClusterTierSeed && f.id != nil && f.id.PeerID == peerID {
		return true
	}
	f.claimsMu.RLock()
	_, ok := f.verifiedSeedKeys[peerID]
	f.claimsMu.RUnlock()
	if ok {
		return true
	}
	_, ok = f.routes.SeedPublicKeys()[peerID]
	return ok
}

// bindVerifiedLeafIdentity enforces CA-signed Name (and CA-signed Tags when present in the cert)
// so an untrusted leaf cannot spoof privileged ACL subjects via RPC payload fields.
func (f *FederationDriver) bindVerifiedLeafIdentity(peerID, claimedName string, claimedTags []string) (string, []string) {
	if f.caCert == nil {
		return claimedName, claimedTags
	}
	c := f.getVerifiedClaims(peerID)
	if c == nil {
		return claimedName, claimedTags
	}
	name := claimedName
	if c.Name != "" {
		name = c.Name
	}
	tags := claimedTags
	if len(c.Tags) > 0 {
		tags = append([]string(nil), c.Tags...)
	}
	return name, tags
}

func (f *FederationDriver) callerHasSignalInfra(peerID string) bool {
	if peerID == "" {
		return false
	}
	if f.caCert != nil {
		if c := f.getVerifiedClaims(peerID); c != nil {
			return c.HasTier(identity.TierSeed) || c.HasInfra(identity.InfraSignal)
		}
	}
	if rec, ok := f.routes.Get(peerID); ok {
		return rec.Tier == model.ClusterTierSeed || hasStrFold(rec.Infra, model.ClusterInfraSignal)
	}
	return false
}

// localMuxLimits returns this node's resolved data-plane mux limits for Direct/P2P paths.
func (f *FederationDriver) localMuxLimits() model.ClusterMuxLimits {
	if f == nil {
		return model.ResolveClusterMuxConfig(nil)
	}
	if mc := f.currentMuxConfig(); mc != nil {
		return model.ResolveClusterMuxConfig(mc)
	}
	if f.cfg != nil && f.cfg.Runtime != nil && f.cfg.Runtime.Mux != nil {
		return model.ResolveClusterMuxConfig(f.cfg.Runtime.Mux)
	}
	return model.ResolveClusterMuxConfig(nil)
}

// localRelayMuxLimits returns this node's mux ceiling when forwarding relayed sessions
// (runtime relay.mux if set, otherwise falling back to cluster.mux).
func (f *FederationDriver) localRelayMuxLimits() model.ClusterMuxLimits {
	if f != nil {
		if _, _, rm := f.currentRelayRuntime(); rm != nil {
			return model.ResolveClusterMuxConfig(rm)
		}
		if f.cfg != nil && f.cfg.Runtime != nil &&
			f.cfg.Runtime.Relay != nil && f.cfg.Runtime.Relay.Mux != nil {
			return model.ResolveClusterMuxConfig(f.cfg.Runtime.Relay.Mux)
		}
	}
	return f.localMuxLimits()
}

func (f *FederationDriver) peerMuxLimits(peerID string) *model.ClusterMuxLimits {
	if f == nil || peerID == "" {
		return nil
	}
	if f.id != nil && peerID == f.id.PeerID {
		lim := f.localMuxLimits()
		return &lim
	}
	if f.routes != nil {
		if rec, ok := f.routes.Get(peerID); ok && rec != nil && rec.Mux != nil {
			cp := *rec.Mux
			return &cp
		}
	}
	return nil
}

func (f *FederationDriver) peerRelayMuxLimits(peerID string) *model.ClusterMuxLimits {
	if f == nil || peerID == "" {
		return nil
	}
	if f.id != nil && peerID == f.id.PeerID {
		lim := f.localRelayMuxLimits()
		return &lim
	}
	if f.routes != nil {
		if rec, ok := f.routes.Get(peerID); ok && rec != nil {
			if rec.RelayMux != nil {
				cp := *rec.RelayMux
				return &cp
			}
			if rec.Mux != nil {
				cp := *rec.Mux
				return &cp
			}
		}
	}
	return nil
}

// negotiateDirectMux computes 2-party min(local, peer, ticket.Mux) for Direct/P2P paths.
// Signal/Relay B never constrains A<->C direct/P2P scale.
func (f *FederationDriver) negotiateDirectMux(peerID string, ticketMux *model.ClusterMuxLimits) model.ClusterMuxLimits {
	local := f.localMuxLimits()
	if ticketMux != nil {
		return model.NegotiateClusterMux(&local, ticketMux)
	}
	return model.NegotiateClusterMux(&local, f.peerMuxLimits(peerID))
}

// negotiateRelayMux computes 3-party min(local, ticket.RelayMux) for Relay paths where
// Signal B already signed min(A, Relay, C) into ticket.RelayMux.
func (f *FederationDriver) negotiateRelayMux(ticket *SessionTicket) model.ClusterMuxLimits {
	local := f.localMuxLimits()
	if ticket != nil && ticket.RelayMux != nil {
		return model.NegotiateClusterMux(&local, ticket.RelayMux)
	}
	if ticket != nil && ticket.Mux != nil {
		return model.NegotiateClusterMux(&local, ticket.Mux)
	}
	return local
}

func (f *FederationDriver) resolveCallerTier(peerID string, claimed model.ClusterTier) (model.ClusterTier, error) {
	if f.caCert != nil {
		c := f.getVerifiedClaims(peerID)
		if c == nil {
			return "", fmt.Errorf("cluster: unverified peer certificate for %s", peerID)
		}
		norm, err := identity.NormalizeTier(c.Tier)
		if err != nil {
			return "", err
		}
		return model.ClusterTier(norm), nil
	}
	// Non-PKI mode: if peer is a known attached leaf, never let a default/claimed member tier override it.
	if peerID != "" && f.isKnownLeaf(peerID) {
		return model.ClusterTierLeaf, nil
	}
	if peerID != "" {
		if rec, ok := f.routes.Get(peerID); ok && (rec.Tier == model.ClusterTierSeed || rec.Tier == model.ClusterTierMember) {
			return rec.Tier, nil
		}
	}
	norm, err := identity.NormalizeTier(string(claimed))
	if err != nil {
		return "", err
	}
	return model.ClusterTier(norm), nil
}

// Nodes returns a sorted snapshot of all peers visible in the local directory.
func (f *FederationDriver) Nodes() []model.ClusterNodeView {
	f.revMu.RLock()
	rev := make(map[string]bool, len(f.reversePeers))
	for pid := range f.reversePeers {
		rev[pid] = true
	}
	f.revMu.RUnlock()
	return f.routes.Views(rev)
}

// Status summarizes local cluster membership, governance state, and CRL version.
func (f *FederationDriver) Status() model.ClusterStatusView {
	nodes := f.Nodes()
	online, absentSeeds := 0, 0
	for _, n := range nodes {
		if n.State == model.ClusterNodeOnline {
			online++
		}
		if n.Tier == model.ClusterTierSeed && n.State == model.ClusterNodeAbsent {
			absentSeeds++
		}
	}
	f.revMu.RLock()
	revCount := len(f.reversePeers)
	f.revMu.RUnlock()

	f.leafMu.RLock()
	leafCount := len(f.leafPeers)
	f.leafMu.RUnlock()

	var policyVer uint64
	if p := f.currentPolicy(); p != nil {
		policyVer = p.Version
	}

	var crlVer uint64
	var revCountCRL int
	if crl := f.routes.CRL(); crl != nil {
		crlVer = crl.Version
		revCountCRL = len(crl.RevokedPeers)
	}
	return model.ClusterStatusView{
		Enabled:           true,
		Driver:            f.Name(),
		ClusterName:       f.cfg.ClusterName,
		LocalPeerID:       f.id.PeerID,
		NodeName:          f.cfg.NodeName,
		Tier:              f.cfg.Tier,
		Infra:             f.currentInfra(),
		Reachability:      f.currentReachability(),
		NATType:           f.LocalNATType(),
		Visibility:        f.currentVisibility(),
		StepUpTTLMinutes:  f.effectiveStepUpTTLMinutes(),
		StepUpIdleMinutes: f.effectiveStepUpIdleMinutes(),
		ControlAddr:       f.ControlAddr(),
		TotalNodes:        len(nodes),
		OnlineNodes:       online,
		AbsentSeeds:       absentSeeds,
		ReversePeers:      revCount,
		LeafPeers:         leafCount,
		Partitioned:       absentSeeds > 0,
		Degraded:          f.IsDegraded(),
		PolicyVersion:     policyVer,
		HasGrant:          f.ActiveGrant() != nil,
		CRLVersion:        crlVer,
		RevokedCount:      revCountCRL,
	}
}

// ResolveTarget resolves a logical target ("egress:hk", "service:nas", "hop:sg", "signal:*", "relay:*", "tag:hk", "peer:<id>")
// against healthy online peers in the local directory (or scoped view for leaf peers).
func (f *FederationDriver) ResolveTarget(target, selector string) (*model.ClusterRouteRecord, error) {
	rec, err := f.routes.Resolve(target, selector)
	if err != nil {
		base, _ := splitTargetAndSelector(target, selector)
		if tempRec := f.resolveActiveTempExport(base); tempRec != nil {
			return tempRec, nil
		}
	}
	return rec, err
}

func hasStrFold(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), target) {
			return true
		}
	}
	return false
}
