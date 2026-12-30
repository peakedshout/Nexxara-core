package cluster

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// SetACLs updates the cluster ACL rules on a seed peer, increments policy version, signs a new
// bundle, and persists the change to <localDir>/runtime/cluster.yaml.
func (f *FederationDriver) SetACLs(acls []model.ClusterACLRule) error {
	if err := f.applySeedPolicy(acls); err != nil {
		return err
	}
	f.rtMu.Lock()
	f.rtCfg.ACLs = append([]model.ClusterACLRule(nil), acls...)
	snap := model.CloneClusterRuntimeConfig(f.rtCfg)
	f.rtMu.Unlock()
	return f.persistRuntimeConfig(snap)
}

func (f *FederationDriver) applySeedPolicy(acls []model.ClusterACLRule) error {
	if f.cfg.Tier != model.ClusterTierSeed {
		return fmt.Errorf("cluster: only seed peers can author cluster ACL policies")
	}
	f.policyMu.Lock()
	nextVer := uint64(1)
	if f.policy != nil {
		nextVer = f.policy.Version + 1
	}
	b := &model.ClusterPolicyBundle{
		Version:     nextVer,
		ClusterName: f.cfg.ClusterName,
		ACLs:        append([]model.ClusterACLRule(nil), acls...),
		IssuedAt:    time.Now().UTC().Truncate(time.Second),
	}
	if err := SignPolicyBundle(f.id, b); err != nil {
		f.policyMu.Unlock()
		return err
	}
	f.policy = b
	f.policyMu.Unlock()
	f.pruneUnauthorizedTempExports(b.ACLs)
	return nil
}

func (f *FederationDriver) currentPolicy() *model.ClusterPolicyBundle {
	f.policyMu.RLock()
	defer f.policyMu.RUnlock()
	if f.policy == nil {
		return nil
	}
	cp := *f.policy
	cp.ACLs = append([]model.ClusterACLRule(nil), f.policy.ACLs...)
	cp.IssuerPubKey = append([]byte(nil), f.policy.IssuerPubKey...)
	cp.Signature = append([]byte(nil), f.policy.Signature...)
	return &cp
}

func (f *FederationDriver) applyPolicyBundle(b *model.ClusterPolicyBundle) {
	if b == nil {
		return
	}
	trusted := f.routes.SeedPublicKeys()
	if f.cfg.Tier == model.ClusterTierSeed {
		trusted[f.id.PeerID] = append(ed25519.PublicKey(nil), f.id.PublicKey...)
	}
	if len(trusted) == 0 {
		return
	}
	if err := VerifyPolicyBundle(b, trusted); err != nil {
		slog.Warn("cluster rejected invalid policy bundle", "component", "cluster", "issuer", b.IssuerPeerID, "err", err)
		return
	}
	f.policyMu.Lock()
	if f.policy != nil && b.Version <= f.policy.Version {
		f.policyMu.Unlock()
		return
	}
	cp := *b
	cp.ACLs = append([]model.ClusterACLRule(nil), b.ACLs...)
	cp.IssuerPubKey = append([]byte(nil), b.IssuerPubKey...)
	cp.Signature = append([]byte(nil), b.Signature...)
	f.policy = &cp
	f.policyMu.Unlock()
	f.pruneUnauthorizedTempExports(cp.ACLs)
}

func (f *FederationDriver) pruneUnauthorizedTempExports(acls []model.ClusterACLRule) {
	if f == nil {
		return
	}
	f.leafMu.Lock()
	for pid, te := range f.tempExports {
		if te == nil || te.Record == nil || !CheckTempExportAllowed(pid, te.Record.NodeName, te.Record.Tags, acls) {
			delete(f.tempExports, pid)
		}
	}
	f.leafMu.Unlock()
}

// ActiveGrant returns a copy of the active seed-signed capability grant held by a leaf peer.
func (f *FederationDriver) ActiveGrant() *model.ClusterCapabilityGrant {
	f.grantMu.RLock()
	defer f.grantMu.RUnlock()
	if f.activeGrant == nil {
		return nil
	}
	cp := *f.activeGrant
	cp.AllowExports = append([]model.ClusterGrantExport(nil), f.activeGrant.AllowExports...)
	cp.AllowHops = append([]string(nil), f.activeGrant.AllowHops...)
	cp.Signature = append([]byte(nil), f.activeGrant.Signature...)
	return &cp
}

// VerifyLeafGrant performs stateless offline verification of a leaf peer's seed-signed grant
// targeting this peer and optional endpointKey using verified seed public keys in the local CRDT directory.
func (f *FederationDriver) VerifyLeafGrant(grant *model.ClusterCapabilityGrant, leafPeerID, endpointKey string) error {
	if f.routes.IsRevoked(leafPeerID) {
		return ErrNodeRevoked
	}
	if err := f.checkPeerAdmission(leafPeerID, "", model.ClusterTierLeaf, nil); err != nil {
		return err
	}
	trusted := f.trustedSeedKeys()
	var evalNow time.Time
	if grant != nil {
		evalNow = f.adjustedNowForIssuer(grant.IssuerPeerID, time.Now())
	} else {
		evalNow = time.Now().UTC()
	}
	return VerifyCapabilityGrant(grant, leafPeerID, f.id.PeerID, endpointKey, trusted, evalNow)
}

// CheckPairwiseDial evaluates cluster signaling / P2P Pairwise ACL between fromPeerID and toPeerID.
func (f *FederationDriver) CheckPairwiseDial(fromPeerID, toPeerID string) error {
	return f.CheckPairwiseDialEndpoint(fromPeerID, toPeerID, "")
}

// CheckPairwiseDialEndpoint evaluates cluster signaling / P2P Pairwise ACL between fromPeerID and toPeerID,
// enforcing export-level ACL isolation when endpointKey is non-empty.
func (f *FederationDriver) CheckPairwiseDialEndpoint(fromPeerID, toPeerID, endpointKey string) error {
	if fromPeerID == "" || toPeerID == "" {
		return nil
	}
	if f.routes.IsRevoked(fromPeerID) || f.routes.IsRevoked(toPeerID) {
		return ErrNodeRevoked
	}
	if err := f.checkPeerAdmission(fromPeerID, "", "", nil); err != nil {
		return err
	}
	if err := f.checkPeerAdmission(toPeerID, "", "", nil); err != nil {
		return err
	}
	if f.IsDegraded() {
		// When degraded (seed lost), deny new leaf signaling sessions.
		if f.isKnownLeaf(fromPeerID) {
			return ErrClusterDegraded
		}
	}
	if rec, ok := f.routes.Get(fromPeerID); ok && (rec.Tier == model.ClusterTierSeed || rec.Tier == model.ClusterTierMember) {
		return nil
	}
	// Fail closed: any peer not in the verified backbone RouteTable defaults to leaf tier.
	fromTier := model.ClusterTierLeaf
	fromName := ""
	var fromTags []string
	f.leafMu.RLock()
	if lm, ok := f.leafPeers[fromPeerID]; ok {
		fromTier = model.ClusterTierLeaf
		fromName = lm.NodeName
		fromTags = append([]string(nil), lm.Tags...)
	}
	f.leafMu.RUnlock()
	if f.caCert != nil {
		if c := f.getVerifiedClaims(fromPeerID); c != nil && c.Tier != "" {
			fromTier = model.ClusterTier(c.Tier)
			if c.Name != "" {
				fromName = c.Name
			}
			if len(c.Tags) > 0 {
				fromTags = append([]string(nil), c.Tags...)
			}
		}
	}
	if fromTier != model.ClusterTierLeaf {
		return nil
	}
	toRec, ok := f.routes.Get(toPeerID)
	if !ok {
		// Also check active proxy-endorsed temporary exports.
		f.leafMu.RLock()
		if te, exists := f.tempExports[toPeerID]; exists && time.Now().UTC().Before(te.ExpiresAt) {
			toRec = cloneRouteRecord(te.Record)
			ok = true
		}
		f.leafMu.RUnlock()
	}
	if !ok {
		return fmt.Errorf("%w: target peer %s unknown", ErrPairwiseACLDenied, toPeerID)
	}
	var acls []model.ClusterACLRule
	if p := f.currentPolicy(); p != nil {
		acls = p.ACLs
	}
	return CheckPairwiseDialEndpoint(fromPeerID, fromTier, fromName, fromTags, toRec, endpointKey, acls)
}

func (f *FederationDriver) isKnownLeaf(peerID string) bool {
	if c := f.getVerifiedClaims(peerID); c != nil && c.Tier == identity.TierLeaf {
		return true
	}
	f.leafMu.RLock()
	_, ok := f.leafPeers[peerID]
	f.leafMu.RUnlock()
	return ok
}

// RegisterTempExport allows a leaf peer to request a proxy-endorsed temporary export on its
// upstream healthy seed or member(signal) without polluting the global CRDT directory.
func (f *FederationDriver) RegisterTempExport(ctx context.Context, exp model.ClusterExport) error {
	if f.cfg.Tier != model.ClusterTierLeaf {
		return fmt.Errorf("cluster: RegisterTempExport is only for leaf peers (seed/member publish exports directly)")
	}
	exp.Name = strings.TrimSpace(exp.Name)
	if exp.Name == "" {
		return fmt.Errorf("cluster: invalid temporary export name")
	}
	if exp.Kind == "" {
		exp.Kind = model.ClusterExportService
	}
	exp.EndpointKey = string(exp.Kind) + ":" + exp.Name

	f.leafTempSyncMu.Lock()
	defer f.leafTempSyncMu.Unlock()

	lim := f.localMuxLimits()
	req := &tempExportReq{
		LeafPeerID:      f.id.PeerID,
		LeafName:        f.cfg.NodeName,
		LeafTags:        f.currentTags(),
		Export:          exp,
		Exports:         []model.ClusterExport{exp},
		DataEndpoints:   f.currentDataEndpoints(),
		TransportPolicy: f.currentTransportPolicy(),
		Mux:             &lim,
	}
	synced := 0
	var lastErr error
	const maxSyncAnchors = 2
	syncedAnchors := make(map[string]bool, maxSyncAnchors)
	candidates := f.pool.orderAddrsByHealth(f.candidateLeafLandingAddrs())
	for idx, addr := range candidates {
		if synced >= maxSyncAnchors {
			break
		}
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		ak := f.leafAnchorKey(addr)
		if ak != "" && syncedAnchors[ak] {
			continue
		}
		attemptTO := multiAttemptTimeout(ctx, 3*time.Second, idx, len(candidates), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		var resp map[string]bool
		err := f.callPeerRPC(dCtx, addr, rpcTempExport, req, &resp)
		cancel()
		if err == nil {
			synced++
			if ak != "" {
				syncedAnchors[ak] = true
			}
			continue
		}
		lastErr = err
	}
	if synced > 0 {
		f.liveMu.Lock()
		if f.manualTempExports == nil {
			f.manualTempExports = make(map[string]model.ClusterExport)
		}
		f.manualTempExports[strings.ToLower(exp.EndpointKey)] = exp
		f.liveMu.Unlock()
		f.leafTempSynced.Store(true)
		f.leafTempDeniedLogged.Store(false)
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return ErrLeafLandingDenied
}

// leafAnchorKey returns a stable peer-level deduplication key for a landing address so
// dual-stack addresses (tcp:// + udp://) of the same Seed count as one anchor slot.
func (f *FederationDriver) leafAnchorKey(rawAddr string) string {
	ca := canonicalPeerAddr(rawAddr)
	if ca == "" {
		return ""
	}
	for _, s := range f.currentSeeds() {
		if s.PeerID == "" {
			continue
		}
		for _, a := range s.EffectiveAddrs() {
			if canonicalPeerAddr(a) == ca {
				return s.PeerID
			}
		}
	}
	if f.routes != nil {
		for _, v := range f.routes.Views(nil) {
			if v.PeerID == "" {
				continue
			}
			if canonicalPeerAddr(v.ControlAddr) == ca {
				return v.PeerID
			}
			for _, a := range v.ControlAddrs {
				if canonicalPeerAddr(a) == ca {
					return v.PeerID
				}
			}
		}
	}
	if u, err := model.NormalizeEndpointURL(ca, "tcp"); err == nil && u.Host != "" {
		return strings.ToLower(strings.TrimSpace(u.Host))
	}
	return ca
}

// syncLeafTempExportsAsync coalesces rapid ListenStream/Close/runtime-reload triggers into a
// single serialized background drainer so concurrent hot-reload events can never deliver
// out-of-order Replace snapshots to upstream Seed/Signal anchors.
func (f *FederationDriver) syncLeafTempExportsAsync() {
	if f == nil || f.cfg == nil || f.cfg.Tier != model.ClusterTierLeaf || f.ctx == nil || f.ctx.Err() != nil || f.left.Load() {
		return
	}
	f.leafTempSyncPending.Store(true)
	if !f.leafTempSyncRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		for {
			f.leafTempSyncPending.Store(false)
			if f.ctx.Err() != nil || f.left.Load() {
				f.leafTempSyncRunning.Store(false)
				return
			}
			sCtx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
			f.syncLeafTempExportsToAddrs(sCtx, f.candidateLeafLandingAddrs())
			cancel()
			if !f.leafTempSyncPending.Load() {
				f.leafTempSyncRunning.Store(false)
				// Double-check after clearing running flag to close the check-then-clear race window.
				if !f.leafTempSyncPending.Load() || f.ctx.Err() != nil || f.left.Load() || !f.leafTempSyncRunning.CompareAndSwap(false, true) {
					return
				}
			}
		}
	}()
}

// syncLeafTempExportsToAddrs registers, renews, or clears the leaf's proxy-endorsed temporary
// exports across distinct upstream landing anchors (up to maxSyncAnchors). Serialized by
// leafTempSyncMu so snapshots always apply monotonically in exact final-state order.
func (f *FederationDriver) syncLeafTempExportsToAddrs(ctx context.Context, addrs []string) {
	if f == nil || f.cfg == nil || f.cfg.Tier != model.ClusterTierLeaf || f.id == nil || len(addrs) == 0 || f.left.Load() {
		return
	}
	f.leafTempSyncMu.Lock()
	defer f.leafTempSyncMu.Unlock()
	if f.left.Load() {
		return
	}

	exps := f.effectiveExports()
	if len(exps) == 0 && !f.leafTempSynced.Load() {
		return
	}
	lim := f.localMuxLimits()
	req := &tempExportReq{
		LeafPeerID:      f.id.PeerID,
		LeafName:        f.cfg.NodeName,
		LeafTags:        f.currentTags(),
		Exports:         exps,
		Replace:         true,
		DataEndpoints:   f.currentDataEndpoints(),
		TransportPolicy: f.currentTransportPolicy(),
		Mux:             &lim,
	}
	if len(exps) > 0 {
		req.Export = exps[0]
	}

	synced := 0
	denied := false
	const maxSyncAnchors = 2
	syncedAnchors := make(map[string]bool, maxSyncAnchors)
	ordered := f.pool.orderAddrsByHealth(addrs)
	for idx, addr := range ordered {
		if synced >= maxSyncAnchors || ctx.Err() != nil {
			break
		}
		ak := f.leafAnchorKey(addr)
		if ak != "" && syncedAnchors[ak] {
			continue
		}
		attemptTO := multiAttemptTimeout(ctx, 3*time.Second, idx, len(ordered), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		var resp map[string]bool
		err := f.callPeerRPC(dCtx, addr, rpcTempExport, req, &resp)
		cancel()
		if err == nil {
			synced++
			if ak != "" {
				syncedAnchors[ak] = true
			}
			continue
		}
		if strings.Contains(err.Error(), ErrTempExportDenied.Error()) {
			denied = true
		}
	}

	if synced > 0 {
		if len(exps) == 0 {
			f.leafTempSynced.Store(false)
			f.leafTempDeniedLogged.Store(false)
			slog.Info("cluster leaf temporary exports cleared", "component", "cluster", "peerId", f.id.PeerID)
			return
		}
		wasSynced := f.leafTempSynced.Swap(true)
		wasDenied := f.leafTempDeniedLogged.Swap(false)
		if !wasSynced || wasDenied {
			slog.Info("cluster leaf temporary exports registered", "component", "cluster", "peerId", f.id.PeerID, "exports", len(exps))
		}
		return
	}
	if denied && len(exps) > 0 {
		f.leafTempSynced.Store(false)
		if f.leafTempDeniedLogged.CompareAndSwap(false, true) {
			slog.Warn("cluster leaf temporary export denied by upstream ACL (set allowTempExport: true on Seed ACL to expose services from this leaf)",
				"component", "cluster", "peerId", f.id.PeerID, "exports", len(exps))
		}
	}
}

// clearLeafTempExports explicitly clears any registered temporary exports on upstream landing
// anchors during graceful leaf Leave(ctx) so standby anchors without an active ReverseRpc slot
// do not retain stale entries until GrantTTL expires.
func (f *FederationDriver) clearLeafTempExports(ctx context.Context) {
	if f == nil || f.cfg == nil || f.cfg.Tier != model.ClusterTierLeaf || f.id == nil {
		return
	}
	f.leafTempSyncMu.Lock()
	defer f.leafTempSyncMu.Unlock()

	hadAny := f.leafTempSynced.Load() || len(f.effectiveExports()) > 0
	f.liveMu.Lock()
	clear(f.manualTempExports)
	f.liveMu.Unlock()
	if !hadAny {
		return
	}
	req := &tempExportReq{
		LeafPeerID: f.id.PeerID,
		LeafName:   f.cfg.NodeName,
		LeafTags:   f.currentTags(),
		Exports:    nil,
		Replace:    true,
	}
	clearedAnchors := make(map[string]bool)
	candidates := f.pool.orderAddrsByHealth(f.candidateLeafLandingAddrs())
	for idx, addr := range candidates {
		if ctx.Err() != nil {
			break
		}
		ak := f.leafAnchorKey(addr)
		if ak != "" && clearedAnchors[ak] {
			continue
		}
		attemptTO := multiAttemptTimeout(ctx, 2*time.Second, idx, len(candidates), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		var resp map[string]bool
		err := f.callPeerRPC(dCtx, addr, rpcTempExport, req, &resp)
		cancel()
		if err == nil && ak != "" {
			clearedAnchors[ak] = true
		}
	}
	f.leafTempSynced.Store(false)
	f.leafTempDeniedLogged.Store(false)
}

// Policy returns a read-only view of the active cluster ACL policy bundle.
// Allowed on seed and member peers; strictly denied on untrusted leaf peers.
func (f *FederationDriver) Policy() (*model.ClusterPolicyView, error) {
	if f.cfg.Tier == model.ClusterTierLeaf {
		return nil, ErrPolicyReadDenied
	}
	p := f.currentPolicy()
	if p == nil {
		return &model.ClusterPolicyView{
			Version:     0,
			ClusterName: f.cfg.ClusterName,
			ACLs:        []model.ClusterACLRule{},
		}, nil
	}
	acls := make([]model.ClusterACLRule, len(p.ACLs))
	copy(acls, p.ACLs)
	return &model.ClusterPolicyView{
		Version:      p.Version,
		ClusterName:  p.ClusterName,
		IssuerPeerID: p.IssuerPeerID,
		IssuedAt:     p.IssuedAt,
		ACLs:         acls,
	}, nil
}

// Leaves returns a sorted snapshot of all untrusted leaf peers currently attached to this
// seed or member(signal) landing point. Pure member and leaf peers receive ErrLeafAdminDenied.
func (f *FederationDriver) Leaves() ([]model.ClusterLeafSessionView, error) {
	if !f.isLeafLandingEligible() {
		return nil, ErrLeafAdminDenied
	}
	now := time.Now().UTC()
	staleTTL := time.Duration(f.currentLeaseTTLSeconds()) * 2 * time.Second
	if staleTTL < 60*time.Second {
		staleTTL = 60 * time.Second
	}

	f.revMu.RLock()
	rev := make(map[string]bool, len(f.reversePeers))
	for pid := range f.reversePeers {
		rev[pid] = true
	}
	f.revMu.RUnlock()

	f.leafMu.Lock()
	out := make([]model.ClusterLeafSessionView, 0, len(f.leafPeers))
	for pid, lm := range f.leafPeers {
		if lm == nil {
			delete(f.leafPeers, pid)
			continue
		}
		if f.routes.IsRevoked(pid) {
			delete(f.leafPeers, pid)
			delete(f.tempExports, pid)
			continue
		}
		if !rev[pid] && !lm.LastSeen.IsZero() && now.Sub(lm.LastSeen) > staleTTL {
			delete(f.leafPeers, pid)
			delete(f.tempExports, pid)
			continue
		}
		var tempExps []model.ClusterExport
		if te, ok := f.tempExports[pid]; ok && te != nil && now.Before(te.ExpiresAt) && te.Record != nil {
			tempExps = cloneExports(te.Record.Exports)
		}
		connectedAt := lm.ConnectedAt
		if connectedAt.IsZero() {
			connectedAt = lm.LastSeen
		}
		out = append(out, model.ClusterLeafSessionView{
			PeerID:            lm.PeerID,
			NodeName:          lm.NodeName,
			Tags:              append([]string(nil), lm.Tags...),
			ConnectedAt:       connectedAt,
			LastSeen:          lm.LastSeen,
			ViaReverseRPC:     rev[pid],
			PolicyVersion:     lm.PolicyVersion,
			GrantExpiresAt:    lm.GrantExpiresAt,
			Quota:             lm.Quota,
			AuthorizedExports: append([]string(nil), lm.AuthorizedExports...),
			TempExports:       tempExps,
		})
	}
	f.leafMu.Unlock()

	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

// DisconnectPeerLocal forcefully tears down any local cluster ReverseRpc stream, leaf session
// record, and session-bound temporary exports for peerID without triggering cross-subsystem hooks.
// Invoked by kernel.PeerKickHook (e.g. when the admission extension blacklists a peer).
func (f *FederationDriver) DisconnectPeerLocal(peerID, reason string) bool {
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return false
	}
	f.leafMu.Lock()
	_, hadLeaf := f.leafPeers[peerID]
	delete(f.leafPeers, peerID)
	_, hadTemp := f.tempExports[peerID]
	delete(f.tempExports, peerID)
	f.leafMu.Unlock()

	var kickChs []chan struct{}
	f.revMu.Lock()
	slots, hadRev := f.reversePeers[peerID]
	delete(f.reversePeers, peerID)
	for _, s := range slots {
		if s != nil && s.kickCh != nil {
			kickChs = append(kickChs, s.kickCh)
		}
	}
	f.revMu.Unlock()

	hadPool := f.pool != nil && f.pool.evictPeer(peerID)
	hadRelay := f.relay != nil && f.relay.kickPeer(peerID)
	hadData := f.dataBus != nil && f.dataBus.kickPeer(peerID)
	disconnected := hadLeaf || hadTemp || hadRev || hadPool || hadRelay || hadData
	if disconnected {
		slog.Info("cluster peer disconnected locally", "component", "cluster", "peerId", peerID, "reason", reason)
	}
	if f.cfg != nil && f.cfg.Tier == model.ClusterTierSeed {
		if !f.broadcastPeerKick(peerID, reason, slots, kickChs) {
			for _, ch := range kickChs {
				close(ch)
			}
		}
	} else {
		for _, ch := range kickChs {
			close(ch)
		}
	}
	return disconnected
}

// KickLeaf is a pure disconnect primitive: it disconnects an attached leaf peer across both
// the local cluster ReverseRpc plane and all registered kernel.PeerKickHooks (e.g. cluster
// signaling Control-Tethered P2P teardown). Reconnect blocking belongs strictly to admission plugins
// (e.g. pkg/ext/admission blacklist/whitelist) or offline CA SignedCRL revocation.
func (f *FederationDriver) KickLeaf(peerID string) (bool, error) {
	if !f.isLeafLandingEligible() {
		return false, ErrLeafAdminDenied
	}
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return false, ErrLeafNotFound
	}
	localDisconnected := f.DisconnectPeerLocal(peerID, "kicked")
	hookDisconnected := kernel.DefaultRegistry().KickPeer(peerID, "kicked")
	return localDisconnected || hookDisconnected, nil
}

// checkPeerAdmission delegates dynamic peer admission decisions (blacklist, whitelist, quota)
// strictly to registered kernel.PeerAdmissionHooks without embedding policy logic in ext/cluster.
func (f *FederationDriver) checkPeerAdmission(peerID, nodeName string, tier model.ClusterTier, infra []string) error {
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return nil
	}
	t := string(tier)
	if t == "" {
		if c := f.getVerifiedClaims(peerID); c != nil {
			t = c.Tier
			if len(infra) == 0 {
				infra = c.Infra
			}
		}
	}
	dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
		Scope:    "cluster",
		PeerID:   peerID,
		NodeName: nodeName,
		Tier:     t,
		Infra:    infra,
	})
	if !dec.Allowed {
		if dec.Reason != "" {
			return fmt.Errorf("%w: %s", ErrPeerAdmissionDenied, dec.Reason)
		}
		return ErrPeerAdmissionDenied
	}
	return nil
}

func (f *FederationDriver) resolveActiveTempExport(targetBase string) *model.ClusterRouteRecord {
	if f == nil {
		return nil
	}
	base := strings.TrimSpace(targetBase)
	if base == "" {
		return nil
	}
	now := time.Now().UTC()
	f.leafMu.RLock()
	defer f.leafMu.RUnlock()
	for pid, te := range f.tempExports {
		if te == nil || te.Record == nil || !now.Before(te.ExpiresAt) || f.routes.IsRevoked(pid) {
			continue
		}
		if strings.EqualFold(base, "peer:"+pid) || strings.EqualFold(base, pid) || matchExportForTarget(te.Record, base) != nil {
			return cloneRouteRecord(te.Record)
		}
	}
	return nil
}

// ResolveDetail performs logical target resolution and returns structured diagnostics including
// matched export metadata, inferred transport mode, and all evaluated online candidates.
func (f *FederationDriver) ResolveDetail(target, selector string) (*model.ClusterResolveDetail, error) {
	targetBase, effectiveSelector := splitTargetAndSelector(target, selector)
	if effectiveSelector == "" {
		effectiveSelector = "lowest_rtt"
	}
	rec, candidates, err := f.routes.ResolveWithCandidates(targetBase, effectiveSelector)
	if err != nil {
		if tempRec := f.resolveActiveTempExport(targetBase); tempRec != nil {
			return buildResolveDetail(targetBase, effectiveSelector, tempRec, []RouteCandidate{{Record: tempRec}}), nil
		}
		return nil, err
	}
	return buildResolveDetail(targetBase, effectiveSelector, rec, candidates), nil
}

func buildResolveDetail(targetBase, selector string, selected *model.ClusterRouteRecord, candidates []RouteCandidate) *model.ClusterResolveDetail {
	detail := &model.ClusterResolveDetail{
		Target:       targetBase,
		Selector:     selector,
		Selected:     selected,
		InferredMode: inferTransportMode(selected),
		Candidates:   make([]model.ClusterResolveCandidate, 0, len(candidates)),
	}
	if exp := matchTargetExport(selected, targetBase); exp != nil {
		cp := *exp
		cp.Tags = append([]string(nil), exp.Tags...)
		detail.MatchedExport = &cp
	}
	for _, c := range candidates {
		if c.Record == nil {
			continue
		}
		detail.Candidates = append(detail.Candidates, model.ClusterResolveCandidate{
			PeerID:       c.Record.PeerID,
			NodeName:     c.Record.NodeName,
			Tier:         c.Record.Tier,
			Reachability: c.Record.Reachability,
			RTTMs:        c.RTTMs,
			Tags:         append([]string(nil), c.Record.Tags...),
			Selected:     selected != nil && c.Record.PeerID == selected.PeerID,
		})
	}
	return detail
}

func matchTargetExport(rec *model.ClusterRouteRecord, targetBase string) *model.ClusterExport {
	if rec == nil {
		return nil
	}
	lowerBase := strings.ToLower(strings.TrimSpace(targetBase))
	switch {
	case strings.HasPrefix(lowerBase, "service:"):
		svcName := strings.TrimSpace(targetBase[len("service:"):])
		for i := range rec.Exports {
			exp := &rec.Exports[i]
			if exp.Kind == model.ClusterExportService && (svcName == "" || svcName == "*" || strings.EqualFold(svcName, "any") || strings.EqualFold(exp.Name, svcName)) {
				return exp
			}
		}
	case strings.HasPrefix(lowerBase, "egress:"):
		egressVal := strings.TrimSpace(targetBase[len("egress:"):])
		for i := range rec.Exports {
			exp := &rec.Exports[i]
			if exp.Kind != model.ClusterExportEgress {
				continue
			}
			if egressVal == "" || egressVal == "*" || strings.EqualFold(egressVal, "any") || strings.EqualFold(exp.Name, egressVal) || hasStrFold(exp.Tags, egressVal) || hasStrFold(rec.Tags, egressVal) {
				return exp
			}
		}
	}
	return nil
}

func inferTransportMode(rec *model.ClusterRouteRecord) string {
	if rec == nil {
		return "auto"
	}
	if rec.Reachability == "outbound_only" {
		if hasEndpointTransport(rec.DataEndpoints, "cluster") {
			return "relay_only"
		}
		if hasEndpointTransport(rec.DataEndpoints, "nxrpc_reverse") {
			return "nxrpc_reverse"
		}
		return "auto"
	}
	if hasEndpointTransport(rec.DataEndpoints, "nxrpc") && !hasEndpointTransport(rec.DataEndpoints, "cluster") {
		return "nxrpc"
	}
	if hasEndpointTransport(rec.DataEndpoints, "cluster") {
		return "hybrid"
	}
	return "auto"
}

func formatGrantExports(exports []model.ClusterGrantExport) []string {
	if len(exports) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(exports))
	out := make([]string, 0, len(exports))
	for _, e := range exports {
		label := fmt.Sprintf("%s:%s", e.Kind, e.Name)
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			out = append(out, label)
		}
	}
	sort.Strings(out)
	return out
}
