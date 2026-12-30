package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

func (f *FederationDriver) buildSignedSelfRecord(state model.ClusterNodeState) (*model.ClusterRouteRecord, error) {
	if state == model.ClusterNodeOnline && f.IsDegraded() {
		state = model.ClusterNodeDegraded
	}
	features := kernel.DefaultRegistry().Features()
	localMux := f.localMuxLimits()
	var relayMuxPtr *model.ClusterMuxLimits
	var relayPolicy model.ClusterTransportRule
	if f.hasRelayCapability() {
		rm := f.localRelayMuxLimits()
		relayMuxPtr = &rm
		if rp := f.currentRelayTransportPolicy(); rp != "" && rp != model.TransportRuleAuto {
			relayPolicy = rp
		}
	}
	rec := &model.ClusterRouteRecord{
		PeerID:               f.id.PeerID,
		CertPEM:              append([]byte(nil), f.certPEM...),
		ClusterName:          f.cfg.ClusterName,
		NodeName:             f.cfg.NodeName,
		Tier:                 f.cfg.Tier,
		Infra:                f.currentInfra(),
		Exports:              f.effectiveExports(),
		Tags:                 f.currentTags(),
		Features:             features,
		Reachability:         f.currentReachability(),
		NATType:              f.LocalNATType(),
		ControlAddr:          f.ControlAddr(),
		ControlAddrs:         f.ControlAddrs(),
		AuxProbeURLs:         f.AuxProbeURLs(),
		RelayURLs:            f.RelayURLs(),
		Mux:                  &localMux,
		RelayMux:             relayMuxPtr,
		TransportPolicy:      f.currentTransportPolicy(),
		RelayTransportPolicy: relayPolicy,
		Visibility:           f.currentVisibility(),
		DataEndpoints:        f.currentDataEndpoints(),
		Epoch:                f.epoch,
		Seq:                  f.seq.Add(1),
		LeaseTTLSec:          f.currentLeaseTTLSeconds(),
		State:                state,
		UpdatedAt:            time.Now().UTC(),
	}
	if err := SignRouteRecord(f.id, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (f *FederationDriver) refreshSelfRecord() error {
	if f.left.Load() || f.cfg.Tier == model.ClusterTierLeaf {
		return nil
	}
	rec, err := f.buildSignedSelfRecord(model.ClusterNodeOnline)
	if err != nil {
		return err
	}
	_, err = f.routes.Merge(rec, time.Now())
	return err
}

func (f *FederationDriver) controlRPCTimeout() time.Duration {
	if seedLost := f.currentSeedLostTTLSec(); seedLost > 0 && seedLost < 30 {
		half := (time.Duration(seedLost) * time.Second) / 2
		if half < 2*time.Second {
			return 2 * time.Second
		}
		return half
	}
	return defaultControlRPCTimeout
}

func (f *FederationDriver) dialPeerSession(ctx context.Context, addr string) (*nxrpc.Client, *nxrpc.ClientSession, string, error) {
	rawConn, verifiedPeerID, err := f.dialEndpointConn(ctx, addr, alpnCluster, "", false)
	if err != nil {
		return nil, nil, "", err
	}

	rpcCli, err := nxrpc.NewClient(&nxrpc.ClientConfig{
		Ctx:              f.lifecycleCtx(),
		KeepLive:         defaultControlKeepLive,
		HandshakeTimeout: defaultControlDialTimeout,
		CryptoList:       []*nxrpc.CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}},
		SessionAuthInfo: nxrpc.AuthInfo{
			authKeyClusterToken: f.clusterToken,
			authKeyPeerID:       f.id.PeerID,
			authKeyTier:         string(f.cfg.Tier),
		},
	})
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, "", err
	}

	sess, err := rpcCli.WithConn(ctx, rawConn)
	if err != nil {
		_ = rawConn.Close()
		_ = rpcCli.Close()
		return nil, nil, "", err
	}
	if verifiedPeerID == "" {
		verifiedPeerID = nxrpc.GetSessionAuthInfo(sess.Context()).Get(authKeyPeerID)
	}
	return rpcCli, sess, verifiedPeerID, nil
}

func (f *FederationDriver) callPeerRPC(ctx context.Context, addr, header string, req, resp any) error {
	_, _, err := f.pool.callRPC(ctx, addr, header, req, resp, true)
	return err
}

func (f *FederationDriver) selfAddrSet() map[string]bool {
	seen := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		seen[raw] = true
		if u, err := model.NormalizeEndpointURL(raw, "tcp"); err == nil {
			seen[u.String()] = true
			seen[u.HostPort()] = true
		}
	}
	add(f.ControlAddr())
	for _, item := range f.cfg.Listen {
		add(item.Addr)
		add(item.Advertise)
	}
	for _, a := range f.ControlAddrs() {
		add(a)
	}
	return seen
}

func controlAddrScheme(raw string) string {
	u, err := model.NormalizeEndpointURL(raw, "tcp")
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

func controlLinkAllowsScheme(pol model.ClusterControlLinkPolicy, scheme string) bool {
	switch pol.Transport {
	case "tcp_only":
		return scheme == "tcp"
	case "udp_only":
		return scheme == "udp"
	default:
		return scheme == "tcp" || scheme == "udp"
	}
}

func (f *FederationDriver) configuredSeedSchemes() map[string]bool {
	schemes := make(map[string]bool, 2)
	for _, s := range f.currentSeeds() {
		for _, raw := range s.EffectiveAddrs() {
			if sc := controlAddrScheme(raw); sc != "" {
				schemes[sc] = true
			}
		}
	}
	return schemes
}

func allowDiscoveredControlAddr(ca string, pol model.ClusterControlLinkPolicy, seedSchemes map[string]bool) bool {
	if pol.DiscoverAddrs == "off" {
		return false
	}
	sc := controlAddrScheme(ca)
	if !controlLinkAllowsScheme(pol, sc) {
		return false
	}
	if pol.DiscoverAddrs == "same_scheme" && len(seedSchemes) > 0 && !seedSchemes[sc] {
		return false
	}
	return true
}

func appendPeerControlAddrsFiltered(v model.ClusterNodeView, pol model.ClusterControlLinkPolicy, seedSchemes map[string]bool, seen map[string]bool, out *[]string) {
	if pol.DiscoverAddrs == "off" {
		return
	}
	for _, raw := range v.ControlAddrs {
		if ca := canonicalPeerAddr(raw); ca != "" && !seen[ca] && allowDiscoveredControlAddr(ca, pol, seedSchemes) {
			seen[ca] = true
			*out = append(*out, ca)
		}
	}
	if ca := canonicalPeerAddr(v.ControlAddr); ca != "" && !seen[ca] && allowDiscoveredControlAddr(ca, pol, seedSchemes) {
		seen[ca] = true
		*out = append(*out, ca)
	}
}

// applyControlLinkPolicy enforces controlLink.transport hard filters (tcp_only / udp_only) and
// stable within-anchor protocol preferences (prefer_tcp / prefer_udp) while strictly preserving
// configured seed priority order across distinct anchors.
func (f *FederationDriver) applyControlLinkPolicy(addrs []string) []string {
	if len(addrs) == 0 {
		return addrs
	}
	pol := f.currentControlLinkPolicy()
	filtered := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if controlLinkAllowsScheme(pol, controlAddrScheme(a)) {
			filtered = append(filtered, a)
		}
	}
	if len(filtered) <= 1 || (pol.Transport != "prefer_tcp" && pol.Transport != "prefer_udp") {
		return filtered
	}
	wantScheme := "tcp"
	if pol.Transport == "prefer_udp" {
		wantScheme = "udp"
	}

	// Group addresses by anchor (peerID when known, else seed entry index for multi-address
	// seeds[], else normalized host without port) so prefer_tcp/prefer_udp reorders TCP vs UDP
	// within the same Seed/Signal without overriding seed priority order.
	peerByAddr := make(map[string]string, len(filtered))
	seedGroupByAddr := make(map[string]int, len(filtered))
	for idx, s := range f.currentSeeds() {
		for _, a := range s.EffectiveAddrs() {
			if ca := canonicalPeerAddr(a); ca != "" {
				if _, exists := seedGroupByAddr[ca]; !exists {
					seedGroupByAddr[ca] = idx
				}
				if s.PeerID != "" {
					peerByAddr[ca] = s.PeerID
				}
			}
		}
	}
	for _, v := range f.routes.Views(nil) {
		if v.PeerID == "" {
			continue
		}
		if ca := canonicalPeerAddr(v.ControlAddr); ca != "" {
			peerByAddr[ca] = v.PeerID
		}
		for _, a := range v.ControlAddrs {
			if ca := canonicalPeerAddr(a); ca != "" {
				peerByAddr[ca] = v.PeerID
			}
		}
	}
	anchorKey := func(raw string) string {
		ca := canonicalPeerAddr(raw)
		if pid := peerByAddr[ca]; pid != "" {
			return "peer:" + pid
		}
		if gidx, ok := seedGroupByAddr[ca]; ok {
			return fmt.Sprintf("seed:%d", gidx)
		}
		if u, err := model.NormalizeEndpointURL(ca, "tcp"); err == nil {
			return "host:" + strings.ToLower(strings.TrimSpace(u.Host))
		}
		return ca
	}

	type item struct {
		addr   string
		key    string
		scheme string
	}
	items := make([]item, len(filtered))
	for i, a := range filtered {
		items[i] = item{addr: a, key: anchorKey(a), scheme: controlAddrScheme(a)}
	}
	out := make([]string, 0, len(filtered))
	doneGroup := make(map[string]bool, len(filtered))
	for _, it := range items {
		if doneGroup[it.key] {
			continue
		}
		doneGroup[it.key] = true
		var pref, other []string
		for _, cand := range items {
			if cand.key != it.key {
				continue
			}
			if cand.scheme == wantScheme {
				pref = append(pref, cand.addr)
			} else {
				other = append(other, cand.addr)
			}
		}
		out = append(out, pref...)
		out = append(out, other...)
	}
	return out
}

func (f *FederationDriver) candidateSeedAddrs() []string {
	pol := f.currentControlLinkPolicy()
	seedSchemes := f.configuredSeedSchemes()
	seen := f.selfAddrSet()
	var addrs []string
	for _, s := range f.currentSeeds() {
		if s.PeerID != "" && s.PeerID == f.id.PeerID {
			continue
		}
		if s.Name != "" && f.cfg.NodeName != "" && strings.EqualFold(strings.TrimSpace(s.Name), strings.TrimSpace(f.cfg.NodeName)) {
			continue
		}
		for _, raw := range s.EffectiveAddrs() {
			a := canonicalPeerAddr(raw)
			if a != "" && !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
	}
	if pol.DiscoverAddrs != "off" {
		for _, v := range f.routes.Views(nil) {
			if v.IsSelf || v.Reachability == "outbound_only" {
				continue
			}
			if v.Tier == model.ClusterTierSeed {
				appendPeerControlAddrsFiltered(v, pol, seedSchemes, seen, &addrs)
			}
		}
	}
	return f.applyControlLinkPolicy(addrs)
}

// candidateLeafLandingAddrs returns eligible landing points for a leaf peer:
// configured bootstrap seeds in priority order + discovered online seed or member(signal)
// addresses permitted by controlLink.{discoverAddrs, transport}.
func (f *FederationDriver) candidateLeafLandingAddrs() []string {
	pol := f.currentControlLinkPolicy()
	seedSchemes := f.configuredSeedSchemes()
	seen := f.selfAddrSet()
	var addrs []string
	for _, s := range f.currentSeeds() {
		for _, raw := range s.EffectiveAddrs() {
			a := canonicalPeerAddr(raw)
			if a != "" && !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
	}
	if pol.DiscoverAddrs != "off" {
		for _, v := range f.routes.Views(nil) {
			if v.IsSelf || v.Reachability == "outbound_only" || v.State != model.ClusterNodeOnline {
				continue
			}
			if v.Tier == model.ClusterTierSeed || (v.Tier == model.ClusterTierMember && hasStrFold(v.Infra, model.ClusterInfraSignal)) {
				appendPeerControlAddrsFiltered(v, pol, seedSchemes, seen, &addrs)
			}
		}
	}
	return f.applyControlLinkPolicy(addrs)
}

func (f *FederationDriver) candidateSyncAddrs() []string {
	if f.cfg.Tier == model.ClusterTierLeaf {
		return f.candidateLeafLandingAddrs()
	}
	pol := f.currentControlLinkPolicy()
	seedSchemes := f.configuredSeedSchemes()
	seen := f.selfAddrSet()
	var seedAddrs []string
	for _, s := range f.currentSeeds() {
		if s.PeerID != "" && s.PeerID == f.id.PeerID {
			continue
		}
		if s.Name != "" && f.cfg.NodeName != "" && strings.EqualFold(strings.TrimSpace(s.Name), strings.TrimSpace(f.cfg.NodeName)) {
			continue
		}
		for _, raw := range s.EffectiveAddrs() {
			a := canonicalPeerAddr(raw)
			if a != "" && !seen[a] {
				seen[a] = true
				seedAddrs = append(seedAddrs, a)
			}
		}
	}

	var memberAddrs []string
	if pol.DiscoverAddrs != "off" {
		for _, v := range f.routes.Views(nil) {
			if v.IsSelf || v.Reachability == "outbound_only" {
				continue
			}
			if v.Tier == model.ClusterTierSeed {
				appendPeerControlAddrsFiltered(v, pol, seedSchemes, seen, &seedAddrs)
				continue
			}
			if v.Tier == model.ClusterTierMember && (v.State == model.ClusterNodeOnline || v.State == model.ClusterNodeDegraded) {
				appendPeerControlAddrsFiltered(v, pol, seedSchemes, seen, &memberAddrs)
			}
		}
	}
	seedAddrs = f.applyControlLinkPolicy(seedAddrs)
	memberAddrs = f.applyControlLinkPolicy(memberAddrs)

	// Fixed fan-out gossip for large member fleets while keeping all seeds synced.
	if len(memberAddrs) > maxBackboneSyncFanout {
		rand.Shuffle(len(memberAddrs), func(i, j int) {
			memberAddrs[i], memberAddrs[j] = memberAddrs[j], memberAddrs[i]
		})
		memberAddrs = memberAddrs[:maxBackboneSyncFanout]
	}
	return append(seedAddrs, memberAddrs...)
}

func (f *FederationDriver) syncWithSeedsOnce(ctx context.Context, immediate bool) {
	if f.cfg.Tier == model.ClusterTierLeaf {
		f.syncLeafOnce(ctx, immediate)
		return
	}

	selfRec, ok := f.routes.GetSigned(f.id.PeerID)
	var push []*model.ClusterRouteRecord
	if ok {
		push = append(push, selfRec)
	}
	// Propagate reverse-connected outbound_only backbone members we host (never leaf peers).
	f.revMu.RLock()
	for pid := range f.reversePeers {
		if r, exists := f.routes.GetSigned(pid); exists && r.Tier != model.ClusterTierLeaf {
			push = append(push, r)
		}
	}
	f.revMu.RUnlock()

	req := &syncReq{
		FromPeerID:  f.id.PeerID,
		FromName:    f.cfg.NodeName,
		FromTier:    f.cfg.Tier,
		FromTags:    f.currentTags(),
		Digest:      f.routes.Digest(),
		PushRecords: push,
		Policy:      f.currentPolicy(),
		CRL:         f.routes.CRL(),
	}

	seedByAddr := map[string]string{}
	configuredSeedAddrs := map[string]bool{}
	for _, s := range f.currentSeeds() {
		for _, a := range s.EffectiveAddrs() {
			ca := canonicalPeerAddr(a)
			if ca == "" {
				continue
			}
			configuredSeedAddrs[ca] = true
			if s.PeerID != "" {
				seedByAddr[ca] = s.PeerID
			}
		}
	}
	for _, v := range f.routes.Views(nil) {
		if v.Tier == model.ClusterTierSeed {
			if v.ControlAddr != "" {
				seedByAddr[canonicalPeerAddr(v.ControlAddr)] = v.PeerID
			}
			for _, a := range v.ControlAddrs {
				seedByAddr[canonicalPeerAddr(a)] = v.PeerID
			}
		}
	}

	addrs := f.candidateSyncAddrs()
	if len(addrs) == 0 {
		return
	}
	rpcTimeout := f.controlRPCTimeout()

	var (
		seedResMu    sync.Mutex
		seedOK       = make(map[string]bool)
		seedFailInfo = make(map[string]struct {
			addr  string
			fails int
			err   error
		})
	)

	syncTarget := func(addr string) {
		dCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		var resp syncResp
		rpcStart := time.Now().UTC()
		connPID, _, err := f.pool.callRPC(dCtx, addr, rpcSync, req, &resp, immediate)
		rpcEnd := time.Now().UTC()
		cancel()
		if err != nil {
			if errors.Is(err, errPeerDialBackoff) {
				return
			}
			if pid := seedByAddr[addr]; pid != "" {
				fails := f.pool.consecFailures(addr)
				if immediate || fails >= seedAbsentFailureThreshold {
					seedResMu.Lock()
					seedFailInfo[pid] = struct {
						addr  string
						fails int
						err   error
					}{addr: addr, fails: fails, err: err}
					seedResMu.Unlock()
				} else {
					slog.Debug("cluster seed sync transient failure", "component", "cluster", "seedAddr", addr, "seedPeerId", pid, "consecFails", fails, "err", err)
				}
			} else if configuredSeedAddrs[addr] {
				fails := f.pool.consecFailures(addr)
				if immediate || fails >= seedAbsentFailureThreshold {
					if f.shouldLogSeedWarn(addr, time.Now()) {
						slog.Warn("cluster seed unreachable, retrying", "component", "cluster", "seedAddr", addr, "consecFails", fails, "err", err)
					}
				} else {
					slog.Debug("cluster seed sync transient failure", "component", "cluster", "seedAddr", addr, "consecFails", fails, "err", err)
				}
			} else {
				slog.Debug("cluster peer sync failed", "component", "cluster", "addr", addr, "err", err)
			}
			return
		}
		if pid := seedByAddr[addr]; pid != "" {
			seedResMu.Lock()
			seedOK[pid] = true
			seedResMu.Unlock()
		}
		if resp.PeerID != "" {
			seedResMu.Lock()
			seedOK[resp.PeerID] = true
			seedResMu.Unlock()
		}
		if resp.CRL != nil {
			_ = f.ApplyCRL(resp.CRL)
		}
		wasAbsent := false
		if resp.PeerID != "" {
			if prev, ok := f.routes.Get(resp.PeerID); ok && prev.Tier == model.ClusterTierSeed && prev.State == model.ClusterNodeAbsent {
				wasAbsent = true
			}
		}
		now := time.Now()
		for _, rec := range resp.Records {
			_, _ = f.routes.Merge(rec, now)
		}
		if resp.PeerID != "" {
			f.routes.TouchDirectPulse(resp.PeerID, now)
			hadWarn := f.clearSeedWarn(resp.PeerID, addr)
			if wasAbsent || hadWarn {
				slog.Info("cluster seed reconnected, restored online", "component", "cluster", "seedAddr", addr, "seedPeerId", resp.PeerID)
			}
		} else if f.clearSeedWarn("", addr) {
			slog.Info("cluster seed reconnected", "component", "cluster", "seedAddr", addr)
		}
		clockPID := connPID
		if clockPID == "" && f.caCert == nil {
			clockPID = resp.PeerID
		}
		if clockPID != "" && !resp.ServerTime.IsZero() {
			f.recordPeerClockSample(clockPID, resp.ServerTime, rpcStart, rpcEnd)
		}
		if resp.Policy != nil {
			f.applyPolicyBundle(resp.Policy)
		}
	}

	if len(addrs) == 1 {
		syncTarget(addrs[0])
	} else {
		// Bounded concurrent sync prevents one slow or dead peer from head-of-line blocking healthy seeds.
		sem := make(chan struct{}, maxSyncConcurrency)
		var wg sync.WaitGroup
		for _, addr := range addrs {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			target := addr
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				syncTarget(target)
			}()
		}
		wg.Wait()
	}

	// Only mark a dual-stack seed ABSENT if NONE of its addresses succeeded in this sync round.
	warnNow := time.Now()
	for pid, fi := range seedFailInfo {
		if seedOK[pid] {
			continue
		}
		if f.routes.MarkSeedAbsent(pid) {
			f.recordSeedWarn(pid, warnNow)
			slog.Warn("cluster seed unreachable, marked absent", "component", "cluster", "seedAddr", fi.addr, "seedPeerId", pid, "consecFails", fi.fails, "err", fi.err)
		} else if f.shouldLogSeedWarn(pid, warnNow) {
			slog.Warn("cluster seed still unreachable, retrying", "component", "cluster", "seedAddr", fi.addr, "seedPeerId", pid, "consecFails", fi.fails, "err", fi.err)
		} else {
			slog.Debug("cluster seed still unreachable", "component", "cluster", "seedAddr", fi.addr, "seedPeerId", pid, "consecFails", fi.fails, "err", fi.err)
		}
	}
}

func (f *FederationDriver) syncLeafOnce(ctx context.Context, immediate bool) {
	req := &syncReq{
		FromPeerID: f.id.PeerID,
		FromName:   f.cfg.NodeName,
		FromTier:   model.ClusterTierLeaf,
		FromTags:   f.currentTags(),
		CRL:        f.routes.CRL(),
	}
	rpcTimeout := f.controlRPCTimeout()
	var (
		lastErr  error
		lastAddr string
	)
	addrs := f.pool.orderAddrsByHealth(f.candidateLeafLandingAddrs())
	for idx, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		attemptTO := multiAttemptTimeout(ctx, rpcTimeout, idx, len(addrs), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		var resp syncResp
		rpcStart := time.Now().UTC()
		connPID, _, err := f.pool.callRPC(dCtx, addr, rpcSync, req, &resp, immediate)
		rpcEnd := time.Now().UTC()
		cancel()
		if err != nil {
			if !errors.Is(err, errPeerDialBackoff) {
				lastErr = err
				lastAddr = addr
				slog.Debug("cluster leaf sync failed", "component", "cluster", "addr", addr, "err", err)
			}
			continue
		}
		if resp.CRL != nil {
			_ = f.ApplyCRL(resp.CRL)
		}
		now := time.Now()
		f.routes.ReplaceScopedView(resp.ScopedRecords, now)
		clockPID := connPID
		if clockPID == "" && f.caCert == nil {
			clockPID = resp.PeerID
		}
		if clockPID != "" && !resp.ServerTime.IsZero() {
			f.recordPeerClockSample(clockPID, resp.ServerTime, rpcStart, rpcEnd)
		}
		if resp.Grant != nil {
			ttl := resp.Grant.ExpiresAt.Sub(resp.Grant.IssuedAt)
			if ttl <= 0 {
				ttl = time.Duration(f.currentGrantTTLSeconds()) * time.Second
			}
			if ttl <= 0 {
				ttl = 10 * time.Minute
			}
			f.grantMu.Lock()
			f.activeGrant = resp.Grant
			f.grantReceivedAt = now
			f.grantTTL = ttl
			f.grantMu.Unlock()
		}
		f.lastLeafAnchorOK.Store(now.UnixNano())
		f.evaluateSeedAnchor(now)
		if f.clearLeafSyncDown() {
			slog.Info("cluster leaf sync recovered", "component", "cluster", "addr", addr, "anchorPeerId", resp.PeerID)
		}
		// Renew temporary exports across the active anchor AND up to maxSyncAnchors distinct
		// candidate anchors so secondary/standby Seeds stay refreshed symmetrically.
		landingAddrs := f.candidateLeafLandingAddrs()
		orderedAddrs := make([]string, 0, len(landingAddrs)+1)
		orderedAddrs = append(orderedAddrs, addr)
		for _, a := range landingAddrs {
			if a != addr {
				orderedAddrs = append(orderedAddrs, a)
			}
		}
		f.syncLeafTempExportsToAddrs(ctx, orderedAddrs)
		return
	}
	if lastErr != nil && f.shouldLogLeafWarn(time.Now()) {
		slog.Warn("cluster leaf sync failed, retrying", "component", "cluster", "addr", lastAddr, "err", lastErr)
	}
}

func (f *FederationDriver) syncLoop() {
	defer f.wg.Done()
	curInterval := time.Duration(f.currentSyncIntervalSec()) * time.Second
	if curInterval < 200*time.Millisecond {
		curInterval = 200 * time.Millisecond
	}
	ticker := time.NewTicker(curInterval)
	defer ticker.Stop()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			seedLostTTL := time.Duration(f.currentSeedLostTTLSec()) * time.Second
			if f.cfg.Tier != model.ClusterTierLeaf {
				_ = f.refreshSelfRecord()
				f.routes.SweepLeasesWithSeedTTL(now, seedLostTTL)
			}
			if f.pool != nil {
				f.pool.sweepIdle(now)
			}
			if f.dataBus != nil {
				f.dataBus.sweepIdleMux(now)
			}
			f.sweepStaleState(now)
			f.syncWithSeedsOnce(f.ctx, false)
			if f.currentControlLinkPolicy().EffectiveFailback() {
				f.probeDegradedHigherPriorityAddrs(f.ctx)
			}
			f.evaluateSeedAnchor(time.Now())
			nextInterval := time.Duration(f.currentSyncIntervalSec()) * time.Second
			if nextInterval < 200*time.Millisecond {
				nextInterval = 200 * time.Millisecond
			}
			if nextInterval != curInterval {
				curInterval = nextInterval
				ticker.Reset(curInterval)
			}
		}
	}
}

const reconnectWarnInterval = 30 * time.Second

// probeDegradedHigherPriorityAddrs sends lightweight bounded cluster.ping probes to degraded
// higher-priority control addresses whose backoff expired so transient primary/TCP glitches
// automatically fail back once healthy without blocking syncLoop or live requests.
func (f *FederationDriver) probeDegradedHigherPriorityAddrs(ctx context.Context) {
	if f == nil || f.pool == nil || f.id == nil || ctx.Err() != nil {
		return
	}
	priorityAddrs := f.candidateSignalAddrs()
	if f.cfg.Tier == model.ClusterTierLeaf {
		priorityAddrs = f.candidateLeafLandingAddrs()
	}
	due := f.pool.failbackProbeAddrs(priorityAddrs)
	if len(due) == 0 {
		return
	}
	if len(due) > 2 {
		due = due[:2]
	}
	if !f.failbackProbeRunning.CompareAndSwap(false, true) {
		return
	}
	f.wg.Add(1)
	go func(targets []string) {
		defer f.wg.Done()
		defer f.failbackProbeRunning.Store(false)
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req := &pingReq{FromPeerID: f.id.PeerID}
		var wg sync.WaitGroup
		for _, target := range targets {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				var resp pingResp
				_, _, err := f.pool.callRPC(probeCtx, addr, rpcPing, req, &resp, true)
				if err == nil {
					slog.Info("cluster higher-priority control address recovered, failing back",
						"component", "cluster", "addr", addr, "peerId", resp.PeerID)
				}
			}(target)
		}
		wg.Wait()
	}(due)
}

func (f *FederationDriver) recordSeedWarn(key string, now time.Time) {
	if key == "" {
		return
	}
	f.syncLogMu.Lock()
	if f.lastSeedWarn == nil {
		f.lastSeedWarn = make(map[string]time.Time)
	}
	f.lastSeedWarn[key] = now
	f.syncLogMu.Unlock()
}

func (f *FederationDriver) shouldLogSeedWarn(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	f.syncLogMu.Lock()
	defer f.syncLogMu.Unlock()
	if f.lastSeedWarn == nil {
		f.lastSeedWarn = make(map[string]time.Time)
	}
	if last, ok := f.lastSeedWarn[key]; ok && now.Sub(last) < reconnectWarnInterval {
		return false
	}
	if len(f.lastSeedWarn) > 64 {
		for k, ts := range f.lastSeedWarn {
			if now.Sub(ts) >= reconnectWarnInterval {
				delete(f.lastSeedWarn, k)
			}
		}
	}
	f.lastSeedWarn[key] = now
	return true
}

func (f *FederationDriver) clearSeedWarn(pid, addr string) bool {
	f.syncLogMu.Lock()
	defer f.syncLogMu.Unlock()
	had := false
	if pid != "" {
		if _, ok := f.lastSeedWarn[pid]; ok {
			delete(f.lastSeedWarn, pid)
			had = true
		}
	}
	if addr != "" {
		if _, ok := f.lastSeedWarn[addr]; ok {
			delete(f.lastSeedWarn, addr)
			had = true
		}
	}
	return had
}

func (f *FederationDriver) shouldLogLeafWarn(now time.Time) bool {
	f.syncLogMu.Lock()
	defer f.syncLogMu.Unlock()
	f.leafSyncDown = true
	if !f.lastLeafWarn.IsZero() && now.Sub(f.lastLeafWarn) < reconnectWarnInterval {
		return false
	}
	f.lastLeafWarn = now
	return true
}

func (f *FederationDriver) clearLeafSyncDown() bool {
	f.syncLogMu.Lock()
	defer f.syncLogMu.Unlock()
	wasDown := f.leafSyncDown
	f.leafSyncDown = false
	f.lastLeafWarn = time.Time{}
	return wasDown
}
