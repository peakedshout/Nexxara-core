package cluster

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func (f *FederationDriver) initSeedPolicy(acls []model.ClusterACLRule) error {
	b := &model.ClusterPolicyBundle{
		Version:     1,
		ClusterName: f.cfg.ClusterName,
		ACLs:        append([]model.ClusterACLRule(nil), acls...),
		IssuedAt:    time.Now().UTC().Truncate(time.Second),
	}
	if err := SignPolicyBundle(f.id, b); err != nil {
		return err
	}
	f.policyMu.Lock()
	f.policy = b
	f.policyMu.Unlock()
	return nil
}

// AttachIdentity overrides the generated identity before Start (for programmatic PKI setups/tests).
func (f *FederationDriver) AttachIdentity(id *identity.Identity) {
	if id == nil {
		return
	}
	f.id = id
	f.caCert = id.CACert
	f.certPEM = append([]byte(nil), id.CertPEM...)
	if id.Claims != nil && id.Claims.Tier != "" {
		f.cfg.Tier = model.ClusterTier(id.Claims.Tier)
		if f.cfg.Tier == model.ClusterTierLeaf {
			f.cfg.Listen = nil
			f.cfg.Capabilities = nil
		}
	}
	f.routes = NewRouteTable(id.PeerID, id.CACert, id.CRL)
	if f.cfg.Tier == model.ClusterTierSeed {
		f.rtMu.RLock()
		acls := append([]model.ClusterACLRule(nil), f.rtCfg.ACLs...)
		f.rtMu.RUnlock()
		_ = f.initSeedPolicy(acls)
	}
}

// SetDialFilter installs an optional dial filter (e.g. to simulate network partitions in tests).
func (f *FederationDriver) SetDialFilter(fn func(addr string) error) {
	f.dialFilterMu.Lock()
	f.dialFilter = fn
	f.dialFilterMu.Unlock()
	if f.pool != nil {
		f.pool.evictFiltered()
	}
}

func canonicalPeerAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := model.NormalizeEndpointURL(raw, "tcp"); err == nil {
		return u.String()
	}
	return raw
}

func (f *FederationDriver) checkDialFilter(addr string) error {
	f.dialFilterMu.RLock()
	filter := f.dialFilter
	f.dialFilterMu.RUnlock()
	if filter == nil {
		return nil
	}
	if err := filter(addr); err != nil {
		return err
	}
	if u, err := model.NormalizeEndpointURL(addr, "tcp"); err == nil {
		if u.String() != addr {
			if ferr := filter(u.String()); ferr != nil {
				return ferr
			}
		}
		if u.HostPort() != addr {
			if ferr := filter(u.HostPort()); ferr != nil {
				return ferr
			}
		}
	}
	return nil
}

func (f *FederationDriver) lifecycleCtx() context.Context {
	if f.ctx != nil {
		return f.ctx
	}
	return context.Background()
}

// PoolDialCount returns the cumulative number of outbound control-plane dials executed by the
// persistent peer session pool (useful for diagnostics and session-reuse verification).
func (f *FederationDriver) PoolDialCount() uint64 {
	if f.pool == nil {
		return 0
	}
	return f.pool.DialCount()
}

// PingPeer sends a lightweight cluster.ping probe over the persistent peer session pool,
// refreshing direct monotonic liveness pulse and RTT on success.
func (f *FederationDriver) PingPeer(ctx context.Context, addr string) (string, int64, error) {
	var resp pingResp
	rpcStart := time.Now().UTC()
	pid, rttMs, err := f.pool.callRPC(ctx, addr, rpcPing, &pingReq{FromPeerID: f.id.PeerID}, &resp, true)
	rpcEnd := time.Now().UTC()
	if err != nil {
		return pid, 0, err
	}
	clockPID := pid
	if clockPID == "" && f.caCert == nil {
		clockPID = resp.PeerID
	}
	if clockPID != "" && !resp.ServerTime.IsZero() {
		f.recordPeerClockSample(clockPID, resp.ServerTime, rpcStart, rpcEnd)
	}
	return pid, rttMs, nil
}

func (f *FederationDriver) Name() string            { return "federation" }
func (f *FederationDriver) LocalPeerID() string     { return f.id.PeerID }
func (f *FederationDriver) Tier() model.ClusterTier { return f.cfg.Tier }
func (f *FederationDriver) IsDegraded() bool        { return f.degraded.Load() }

func (f *FederationDriver) isLeafLandingEligible() bool {
	if f.cfg.Tier == model.ClusterTierSeed {
		return true
	}
	return f.cfg.Tier == model.ClusterTierMember && f.hasSignalCapability()
}

func (f *FederationDriver) ControlAddr() string {
	f.lnMu.RLock()
	defer f.lnMu.RUnlock()
	return f.controlAddr
}

// ControlAddrs returns all advertised multi-protocol cluster URLs (tcp://, udp://).
func (f *FederationDriver) ControlAddrs() []string {
	f.lnMu.RLock()
	defer f.lnMu.RUnlock()
	return append([]string(nil), f.controlAddrs...)
}

// AuxProbeURLs returns all advertised optional secondary NAT probe URLs.
func (f *FederationDriver) AuxProbeURLs() []string {
	f.lnMu.RLock()
	defer f.lnMu.RUnlock()
	return append([]string(nil), f.auxProbeURLs...)
}

// RelayURLs returns all advertised independent-connection E2EE relay URLs.
func (f *FederationDriver) RelayURLs() []string {
	f.lnMu.RLock()
	defer f.lnMu.RUnlock()
	return append([]string(nil), f.relayURLs...)
}

// DataBus returns the node-shared nxtransport.Transport backed by this cluster driver.
func (f *FederationDriver) DataBus() nxtransport.Transport {
	if f.dataBus == nil {
		return nil
	}
	return f.dataBus
}

func (f *FederationDriver) registerLiveExport(key string, exp model.ClusterExport) {
	f.liveMu.Lock()
	f.liveExports[key] = exp
	f.liveMu.Unlock()
	if f.cfg.Tier == model.ClusterTierLeaf {
		// Leaf peers never write to the global CRDT directory; register/renew proxy-endorsed
		// temporary exports on upstream Seed/Signal anchors instead (subject to Seed ACL).
		f.syncLeafTempExportsAsync()
		return
	}
	_ = f.refreshSelfRecord()
}

func (f *FederationDriver) unregisterLiveExport(key string) {
	f.liveMu.Lock()
	_, existed := f.liveExports[key]
	delete(f.liveExports, key)
	f.liveMu.Unlock()
	if !existed {
		return
	}
	if f.cfg.Tier == model.ClusterTierLeaf {
		f.syncLeafTempExportsAsync()
		return
	}
	_ = f.refreshSelfRecord()
}

func (f *FederationDriver) effectiveExports() []model.ClusterExport {
	staticExports := f.currentStaticExports()
	f.liveMu.RLock()
	live := make([]model.ClusterExport, 0, len(f.liveExports)+len(f.manualTempExports))
	seen := make(map[string]bool, len(f.liveExports)+len(f.manualTempExports)+len(staticExports))
	for _, e := range f.liveExports {
		k := strings.ToLower(string(e.Kind) + ":" + e.Name)
		seen[k] = true
		live = append(live, e)
	}
	for _, e := range f.manualTempExports {
		k := strings.ToLower(string(e.Kind) + ":" + e.Name)
		if !seen[k] {
			seen[k] = true
			live = append(live, e)
		}
	}
	f.liveMu.RUnlock()

	out := make([]model.ClusterExport, 0, len(live)+len(staticExports))
	out = append(out, live...)
	for _, e := range staticExports {
		k := strings.ToLower(string(e.Kind) + ":" + e.Name)
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	return cloneExports(out)
}

// ApplyCRL validates and installs a newer Cluster CA Signed CRL and evicts revoked peers.
func (f *FederationDriver) ApplyCRL(crl *identity.SignedCRL) error {
	updated, err := f.routes.ApplyCRL(crl)
	if err != nil {
		return err
	}
	if updated {
		evicted := 0
		var kickChs []chan struct{}
		var revokedIDs []string
		f.revMu.Lock()
		for pid, slots := range f.reversePeers {
			if f.routes.IsRevoked(pid) {
				delete(f.reversePeers, pid)
				for _, s := range slots {
					if s != nil && s.kickCh != nil {
						kickChs = append(kickChs, s.kickCh)
					}
				}
				revokedIDs = append(revokedIDs, pid)
				evicted++
			}
		}
		f.revMu.Unlock()
		for _, ch := range kickChs {
			close(ch)
		}
		f.leafMu.Lock()
		for pid := range f.leafPeers {
			if f.routes.IsRevoked(pid) {
				delete(f.leafPeers, pid)
				delete(f.tempExports, pid)
				revokedIDs = append(revokedIDs, pid)
			}
		}
		f.leafMu.Unlock()
		if f.pool != nil {
			for _, pid := range crl.RevokedPeers {
				f.pool.evictPeer(pid)
			}
		}
		if f.relay != nil {
			for _, pid := range crl.RevokedPeers {
				f.relay.kickPeer(pid)
			}
		}
		if f.dataBus != nil {
			for _, pid := range crl.RevokedPeers {
				f.dataBus.kickPeer(pid)
			}
		}
		if f.trustStore != nil {
			_, _, _ = f.trustStore.ApplyCRL(crl)
		}
		kickedSet := make(map[string]struct{}, len(revokedIDs)+len(crl.RevokedPeers))
		for _, pid := range revokedIDs {
			kickedSet[pid] = struct{}{}
		}
		for _, pid := range crl.RevokedPeers {
			if pid != "" {
				kickedSet[pid] = struct{}{}
			}
		}
		for pid := range kickedSet {
			kernel.DefaultRegistry().KickPeer(pid, "revoked")
		}
		slog.Info("cluster CRL updated", "component", "cluster", "version", crl.Version, "revokedPeers", len(crl.RevokedPeers), "evictedReverse", evicted)
	}
	return nil
}

func (f *FederationDriver) evaluateSeedAnchor(now time.Time) {
	if f.cfg.Tier == model.ClusterTierSeed {
		f.degraded.Store(false)
		return
	}
	seedLostSec := f.currentSeedLostTTLSec()
	ttl := time.Duration(seedLostSec) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}

	var anchored bool
	if f.cfg.Tier == model.ClusterTierLeaf {
		if len(f.currentSeeds()) == 0 {
			f.degraded.Store(false)
			return
		}
		lastNS := f.lastLeafAnchorOK.Load()
		anchored = lastNS > 0 && now.Sub(time.Unix(0, lastNS)) <= ttl
		if anchored {
			f.grantMu.RLock()
			grantRecv := f.grantReceivedAt
			grantDur := f.grantTTL
			hasGrant := f.activeGrant != nil
			f.grantMu.RUnlock()
			// Evaluate leaf grant expiry using local relative receipt duration so cross-node
			// wall-clock skew between leaf and Seed can never falsely trap leaf in degraded mode.
			if hasGrant && !grantRecv.IsZero() && grantDur > 0 && now.Sub(grantRecv) > grantDur {
				anchored = false
			}
		}
	} else {
		// If no seeds are configured and no seed records were ever seen (single-member standalone),
		// stay non-degraded until a seed is configured or observed.
		hasSeedConfigured := len(f.currentSeeds()) > 0 || len(f.routes.SeedPublicKeys()) > 0
		if !hasSeedConfigured {
			f.degraded.Store(false)
			return
		}
		anchored = f.routes.HasFreshSeedPulse(now, ttl)
	}

	wasDegraded := f.degraded.Swap(!anchored)
	if !anchored && !wasDegraded {
		slog.Warn("cluster peer lost fresh seed anchor beyond seedLostTTL, entering fail-closed degraded mode",
			"component", "cluster", "peerId", f.id.PeerID, "tier", f.cfg.Tier, "seedLostTtlSec", seedLostSec)
		f.enforceDegradedTeardown()
		if f.cfg.Tier != model.ClusterTierLeaf {
			_ = f.refreshSelfRecord()
		}
	} else if anchored && wasDegraded {
		slog.Info("cluster peer re-anchored to fresh seed pulse, exiting degraded mode",
			"component", "cluster", "peerId", f.id.PeerID, "tier", f.cfg.Tier)
		if f.cfg.Tier != model.ClusterTierLeaf {
			_ = f.refreshSelfRecord()
		}
	}
}

// enforceDegradedTeardown strictly enforces control-tethered fail-closed isolation once all
// Seed anchors are lost past SeedLostTTL: all active data-plane streams, pooled P2P/Direct/Relay
// mux sessions, active relay pairs, and attached leaf ReverseRpc sessions are terminated so no
// unmanaged/revoked traffic can escape control governance.
func (f *FederationDriver) enforceDegradedTeardown() {
	if f == nil {
		return
	}
	if f.dataBus != nil {
		f.dataBus.kickAllActiveData("cluster_degraded")
	}
	if f.relay != nil {
		f.relay.closeAll()
	}
	// Disconnect any attached leaf ReverseRpc sessions and clear their temp exports.
	f.leafMu.Lock()
	leafIDs := make([]string, 0, len(f.leafPeers))
	for pid := range f.leafPeers {
		leafIDs = append(leafIDs, pid)
	}
	clear(f.leafPeers)
	clear(f.tempExports)
	f.leafMu.Unlock()

	if len(leafIDs) > 0 {
		var kickChs []chan struct{}
		f.revMu.Lock()
		for _, pid := range leafIDs {
			if slots, ok := f.reversePeers[pid]; ok {
				delete(f.reversePeers, pid)
				for _, s := range slots {
					if s != nil && s.kickCh != nil {
						kickChs = append(kickChs, s.kickCh)
					}
				}
			}
		}
		f.revMu.Unlock()
		for _, ch := range kickChs {
			close(ch)
		}
	}
}
