package cluster

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

func (f *FederationDriver) startRPCServer() error {
	chanLn := newChanListener(nil)
	if err := f.startALPNListeners(chanLn); err != nil {
		_ = chanLn.Close()
		return err
	}

	rpcSrv, err := nxrpc.NewServer(&nxrpc.ServerConfig{
		Ctx:              f.ctx,
		KeepLive:         defaultControlKeepLive,
		HandshakeTimeout: defaultControlDialTimeout,
		CryptoList:       []*nxrpc.CryptoConfig{{Crypto: pcrypto.CryptoPlaintext}},
		SessionAuthCallback: func(info nxrpc.AuthInfo) (nxrpc.AuthInfo, error) {
			if f.caCert == nil && f.clusterToken != "" {
				got := info.Get(authKeyClusterToken)
				if subtle.ConstantTimeCompare([]byte(got), []byte(f.clusterToken)) != 1 {
					slog.Warn("cluster session rejected: invalid cluster token", "component", "cluster", "peerId", info.Get(authKeyPeerID))
					return nil, nxrpc.ErrAuthVerificationFailed
				}
			}
			verifiedPID := info.Get(nxrpc.VerifiedPeerID)
			claimedPID := info.Get(authKeyPeerID)
			if f.caCert != nil {
				if verifiedPID == "" {
					slog.Warn("cluster session rejected: missing verified mTLS peer identity", "component", "cluster")
					return nil, nxrpc.ErrAuthVerificationFailed
				}
				if claimedPID != "" && claimedPID != verifiedPID {
					slog.Warn("cluster session rejected: peerId spoofing detected", "component", "cluster", "claimed", claimedPID, "verified", verifiedPID)
					return nil, nxrpc.ErrAuthVerificationFailed
				}
			}
			pid := verifiedPID
			if pid == "" {
				pid = claimedPID
			}
			if pid != "" {
				if f.routes.IsRevoked(pid) {
					slog.Warn("cluster session rejected: peer revoked", "component", "cluster", "peerId", pid)
					return nil, ErrNodeRevoked
				}
				tier := info.Get(authKeyTier)
				var infra []string
				if c := f.getVerifiedClaims(pid); c != nil {
					if c.Tier != "" {
						tier = c.Tier
					}
					infra = c.Infra
				}
				dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
					Scope:        "cluster",
					PeerID:       pid,
					Tier:         tier,
					Infra:        infra,
					ClusterToken: info.Get(authKeyClusterToken),
				})
				if !dec.Allowed {
					slog.Warn("cluster session rejected by admission hook", "component", "cluster", "peerId", pid, "reason", dec.Reason)
					if dec.Reason != "" {
						return nil, fmt.Errorf("cluster admission denied: %s", dec.Reason)
					}
					return nil, nxrpc.ErrAuthVerificationFailed
				}
			}
			return nxrpc.AuthInfo{
				authKeyPeerID: f.id.PeerID,
				authKeyTier:   string(f.cfg.Tier),
			}, nil
		},
	})
	if err != nil {
		_ = chanLn.Close()
		return err
	}

	_ = rpcSrv.AddRpcHandler(rpcSync, f.handleRPCSync)
	_ = rpcSrv.AddRpcHandler(rpcPing, f.handleRPCPing)
	_ = rpcSrv.AddRpcHandler(rpcLeave, f.handleRPCLeave)
	_ = rpcSrv.AddRpcHandler(rpcQuery, f.handleRPCQuery)
	_ = rpcSrv.AddRpcHandler(rpcProxy, f.handleRPCProxy)
	_ = rpcSrv.AddRpcHandler(rpcGrant, f.handleRPCGrant)
	_ = rpcSrv.AddRpcHandler(rpcTempExport, f.handleRPCTempExport)
	_ = rpcSrv.AddRpcHandler(rpcConnectRequest, f.handleRPCConnectRequest)
	_ = rpcSrv.AddRpcHandler(rpcSessionOffer, f.handleRPCSessionOffer)
	_ = rpcSrv.AddRpcHandler(rpcPunchReady, f.handleRPCPunchReady)
	_ = rpcSrv.AddRpcHandler(rpcUpdateNATHint, f.handleRPCUpdateNATHint)
	_ = rpcSrv.AddRpcHandler(rpcKickPeer, f.handleRPCKickPeer)
	_ = rpcSrv.AddReverseRpcHandler(rpcReverse, f.handleReverseRPC)

	f.lnMu.Lock()
	f.ln = chanLn
	f.rpcSrv = rpcSrv
	f.lnMu.Unlock()

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		_ = rpcSrv.Serve(chanLn)
	}()
	return nil
}

// authenticatedCallerPeerID binds request-body peer identity to the transport-level mTLS
// VerifiedPeerID so an authenticated peer can never impersonate another PeerID over RPC.
func (f *FederationDriver) authenticatedCallerPeerID(ctx context.Context, claimedPeerID string) (string, error) {
	verified := nxrpc.GetSessionAuthInfo(ctx).Get(nxrpc.VerifiedPeerID)
	if verified != "" {
		if claimedPeerID != "" && claimedPeerID != verified {
			return "", fmt.Errorf("cluster: caller peerId mismatch (claimed=%s verified=%s)", claimedPeerID, verified)
		}
		return verified, nil
	}
	if f.caCert != nil {
		return "", fmt.Errorf("cluster: missing verified mTLS peer identity")
	}
	return claimedPeerID, nil
}

func (f *FederationDriver) handleRPCSync(ctx nxrpc.Rpc) (any, error) {
	var req syncReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.FromPeerID)
	if err != nil {
		return nil, err
	}
	req.FromPeerID = callerID
	if req.CRL != nil {
		_ = f.ApplyCRL(req.CRL)
	}
	callerTier, err := f.resolveCallerTier(req.FromPeerID, req.FromTier)
	if err != nil {
		return nil, err
	}

	// Untrusted leaf path: strictly isolated from global CRDT writes; returns scoped route view + seed-signed grant.
	if callerTier == model.ClusterTierLeaf {
		return f.handleLeafSync(ctx.Context(), &req)
	}

	// Backbone path (seed & member): enforce revocation & admission before accepting CRDT writes or returning directory.
	if req.FromPeerID != "" {
		if f.routes.IsRevoked(req.FromPeerID) {
			return nil, ErrNodeRevoked
		}
		if f.cfg.Tier != model.ClusterTierSeed && callerTier != model.ClusterTierSeed {
			if kerr := f.checkSeedKickAdmission(req.FromPeerID, "", time.Time{}, false); kerr != nil {
				return nil, kerr
			}
		}
		if err := f.checkPeerAdmission(req.FromPeerID, req.FromName, callerTier, nil); err != nil {
			return nil, err
		}
	}
	now := time.Now()
	for _, rec := range req.PushRecords {
		if rec == nil || rec.Tier == model.ClusterTierLeaf {
			continue
		}
		_, _ = f.routes.Merge(rec, now)
	}
	if req.FromPeerID != "" {
		f.routes.TouchDirectPulse(req.FromPeerID, now)
	}
	if req.Policy != nil {
		f.applyPolicyBundle(req.Policy)
	}
	f.evaluateSeedAnchor(now)

	return &syncResp{
		PeerID:     f.id.PeerID,
		ServerTime: time.Now().UTC().Round(0),
		Records:    f.routes.RecordsNewerThan(req.Digest),
		Policy:     f.currentPolicy(),
		CRL:        f.routes.CRL(),
	}, nil
}

func (f *FederationDriver) handleRPCPing(ctx nxrpc.Rpc) (any, error) {
	var req pingReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.FromPeerID)
	if err != nil {
		return nil, err
	}
	req.FromPeerID = callerID
	if req.FromPeerID != "" {
		if f.routes.IsRevoked(req.FromPeerID) {
			return nil, ErrNodeRevoked
		}
		if f.cfg.Tier != model.ClusterTierSeed && !f.isTrustedSeed(req.FromPeerID) {
			if kerr := f.checkSeedKickAdmission(req.FromPeerID, "", time.Time{}, false); kerr != nil {
				return nil, kerr
			}
		}
		if err := f.checkPeerAdmission(req.FromPeerID, "", "", nil); err != nil {
			return nil, err
		}
		f.routes.TouchDirectPulse(req.FromPeerID, time.Now())
	}
	return &pingResp{
		PeerID:     f.id.PeerID,
		ServerTime: time.Now().UTC().Round(0),
	}, nil
}

func (f *FederationDriver) handleLeafSync(ctx context.Context, req *syncReq) (*syncResp, error) {
	if !f.isLeafLandingEligible() {
		return nil, ErrLeafLandingDenied
	}
	if f.IsDegraded() {
		return nil, ErrClusterDegraded
	}
	if f.routes.IsRevoked(req.FromPeerID) {
		return nil, ErrNodeRevoked
	}
	if f.cfg.Tier != model.ClusterTierSeed {
		if kerr := f.checkSeedKickAdmission(req.FromPeerID, "", time.Time{}, false); kerr != nil {
			return nil, kerr
		}
	}
	req.FromName, req.FromTags = f.bindVerifiedLeafIdentity(req.FromPeerID, req.FromName, req.FromTags)
	if err := f.checkPeerAdmission(req.FromPeerID, req.FromName, model.ClusterTierLeaf, nil); err != nil {
		return nil, err
	}

	var acls []model.ClusterACLRule
	var policyVer uint64
	if p := f.currentPolicy(); p != nil {
		acls = p.ACLs
		policyVer = p.Version
	}

	if !CheckSignalAllowed(req.FromPeerID, req.FromName, req.FromTags, f.id.PeerID, f.cfg.NodeName, f.currentTags(), acls) {
		return nil, ErrLeafLandingDenied
	}

	now := time.Now().UTC()
	f.leafMu.Lock()
	tempRecs := f.activeTempExportRecordsLocked(now)
	f.leafMu.Unlock()

	backbone := f.routes.AllActiveRecords()
	scoped, allowExports, allowHops, quota := ScopeRecordsForLeaf(
		req.FromPeerID, req.FromName, req.FromTags, acls, backbone, tempRecs,
	)

	grant, err := f.obtainLeafGrant(ctx, req.FromPeerID, req.FromName, req.FromTags, policyVer, allowExports, allowHops, quota, tempRecs)
	if err != nil {
		return nil, err
	}

	// Record leaf metadata strictly in local leaf registry — NEVER write into global CRDT RouteTable.
	// Re-check admission right before recording so a concurrent blacklist/kick is not overwritten.
	if err := f.checkPeerAdmission(req.FromPeerID, req.FromName, model.ClusterTierLeaf, nil); err != nil {
		return nil, err
	}
	now = time.Now().UTC()
	f.leafMu.Lock()
	connectedAt := now
	if existing := f.leafPeers[req.FromPeerID]; existing != nil && !existing.ConnectedAt.IsZero() {
		connectedAt = existing.ConnectedAt
	}
	var grantExp time.Time
	if grant != nil {
		grantExp = grant.ExpiresAt
	}
	f.leafPeers[req.FromPeerID] = &leafSessionMeta{
		PeerID:            req.FromPeerID,
		NodeName:          req.FromName,
		Tags:              append([]string(nil), req.FromTags...),
		ConnectedAt:       connectedAt,
		LastSeen:          now,
		PolicyVersion:     policyVer,
		GrantExpiresAt:    grantExp,
		Quota:             quota,
		AuthorizedExports: formatGrantExports(allowExports),
	}
	f.leafMu.Unlock()

	return &syncResp{
		PeerID:        f.id.PeerID,
		ServerTime:    time.Now().UTC().Round(0),
		ScopedRecords: scoped,
		Grant:         grant,
		CRL:           f.routes.CRL(),
	}, nil
}

func (f *FederationDriver) obtainLeafGrant(
	ctx context.Context,
	leafPeerID, leafName string,
	leafTags []string,
	policyVer uint64,
	allowExports []model.ClusterGrantExport,
	allowHops []string,
	quota string,
	tempRecs []*model.ClusterRouteRecord,
) (*model.ClusterCapabilityGrant, error) {
	ttl := time.Duration(f.currentGrantTTLSeconds()) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if f.cfg.Tier == model.ClusterTierSeed {
		now := time.Now().UTC().Round(0)
		g := &model.ClusterCapabilityGrant{
			SubPeerID:     leafPeerID,
			ClusterName:   f.cfg.ClusterName,
			PolicyVersion: policyVer,
			AllowExports:  allowExports,
			AllowHops:     allowHops,
			Quota:         quota,
			IssuedAt:      now,
			ExpiresAt:     now.Add(ttl),
		}
		if err := SignCapabilityGrant(f.id, g); err != nil {
			return nil, err
		}
		return g, nil
	}

	// Healthy member(signal) proxies grant signing to an online seed so grants are always
	// cryptographically anchored to seed sovereignty (and automatically fail when seed is lost).
	greq := &grantReq{
		CallerPeerID: f.id.PeerID,
		LeafPeerID:   leafPeerID,
		LeafName:     leafName,
		LeafTags:     append([]string(nil), leafTags...),
		TempExports:  tempRecs,
	}
	for _, seedAddr := range f.candidateSeedAddrs() {
		dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		var gresp grantResp
		err := f.callPeerRPC(dCtx, seedAddr, rpcGrant, greq, &gresp)
		cancel()
		if err == nil && gresp.Grant != nil {
			return gresp.Grant, nil
		}
	}
	return nil, ErrClusterDegraded
}

func (f *FederationDriver) handleRPCGrant(ctx nxrpc.Rpc) (any, error) {
	if f.cfg.Tier != model.ClusterTierSeed {
		return nil, fmt.Errorf("cluster: only seed peers can issue capability grants")
	}
	var req grantReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.CallerPeerID)
	if err != nil {
		return nil, err
	}
	req.CallerPeerID = callerID
	callerTier, err := f.resolveCallerTier(req.CallerPeerID, model.ClusterTierMember)
	if err != nil {
		return nil, err
	}
	if callerTier == model.ClusterTierLeaf {
		return nil, ErrLeafLandingDenied
	}
	if callerTier != model.ClusterTierSeed && !f.callerHasSignalInfra(req.CallerPeerID) {
		return nil, ErrLeafLandingDenied
	}
	if req.CallerPeerID != "" {
		if f.routes.IsRevoked(req.CallerPeerID) {
			return nil, ErrNodeRevoked
		}
		if err := f.checkPeerAdmission(req.CallerPeerID, "", callerTier, nil); err != nil {
			return nil, err
		}
	}
	if f.routes.IsRevoked(req.LeafPeerID) {
		return nil, ErrNodeRevoked
	}
	if err := f.checkPeerAdmission(req.LeafPeerID, req.LeafName, model.ClusterTierLeaf, nil); err != nil {
		return nil, err
	}

	var acls []model.ClusterACLRule
	var policyVer uint64
	if p := f.currentPolicy(); p != nil {
		acls = p.ACLs
		policyVer = p.Version
	}
	// Validate caller-supplied temporary leaf exports so a compromised signal peer cannot
	// forge backbone PeerIDs or arbitrary EndpointKey aliases into a Seed-signed grant.
	validTempExports := make([]*model.ClusterRouteRecord, 0, len(req.TempExports))
	for _, te := range req.TempExports {
		if te == nil || te.PeerID == "" || te.Tier != model.ClusterTierLeaf {
			continue
		}
		if f.routes.IsRevoked(te.PeerID) {
			continue
		}
		if _, isBackbone := f.routes.Get(te.PeerID); isBackbone {
			continue
		}
		if !CheckTempExportAllowed(te.PeerID, te.NodeName, te.Tags, acls) {
			continue
		}
		sanitized := cloneRouteRecord(te)
		for i := range sanitized.Exports {
			if sanitized.Exports[i].Kind == "" {
				sanitized.Exports[i].Kind = model.ClusterExportService
			}
			sanitized.Exports[i].EndpointKey = string(sanitized.Exports[i].Kind) + ":" + strings.TrimSpace(sanitized.Exports[i].Name)
		}
		validTempExports = append(validTempExports, sanitized)
	}
	backbone := f.routes.AllActiveRecords()
	_, allowExports, allowHops, quota := ScopeRecordsForLeaf(
		req.LeafPeerID, req.LeafName, req.LeafTags, acls, backbone, validTempExports,
	)
	now := time.Now().UTC().Round(0)
	ttl := time.Duration(f.currentGrantTTLSeconds()) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	g := &model.ClusterCapabilityGrant{
		SubPeerID:     req.LeafPeerID,
		ClusterName:   f.cfg.ClusterName,
		PolicyVersion: policyVer,
		AllowExports:  allowExports,
		AllowHops:     allowHops,
		Quota:         quota,
		IssuedAt:      now,
		ExpiresAt:     now.Add(ttl),
	}
	if err := SignCapabilityGrant(f.id, g); err != nil {
		return nil, err
	}
	return &grantResp{Grant: g}, nil
}

func (f *FederationDriver) handleRPCTempExport(ctx nxrpc.Rpc) (any, error) {
	if !f.isLeafLandingEligible() {
		return nil, ErrLeafLandingDenied
	}
	if f.IsDegraded() {
		return nil, ErrClusterDegraded
	}
	var req tempExportReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.LeafPeerID)
	if err != nil {
		return nil, err
	}
	req.LeafPeerID = callerID
	if req.LeafPeerID == "" {
		return nil, fmt.Errorf("cluster: invalid temporary export request")
	}
	if f.routes.IsRevoked(req.LeafPeerID) {
		return nil, ErrNodeRevoked
	}
	if f.cfg.Tier != model.ClusterTierSeed {
		if kerr := f.checkSeedKickAdmission(req.LeafPeerID, "", time.Time{}, false); kerr != nil {
			return nil, kerr
		}
	}
	req.LeafName, req.LeafTags = f.bindVerifiedLeafIdentity(req.LeafPeerID, req.LeafName, req.LeafTags)
	if err := f.checkPeerAdmission(req.LeafPeerID, req.LeafName, model.ClusterTierLeaf, nil); err != nil {
		return nil, err
	}

	rawExports := make([]model.ClusterExport, 0, len(req.Exports)+1)
	rawExports = append(rawExports, req.Exports...)
	if strings.TrimSpace(req.Export.Name) != "" {
		rawExports = append(rawExports, req.Export)
	}
	if req.Replace && len(rawExports) == 0 {
		// Clearing own temporary exports is always permitted even if ACL later disabled allowTempExport.
		f.leafMu.Lock()
		delete(f.tempExports, req.LeafPeerID)
		f.leafMu.Unlock()
		return map[string]bool{"ok": true}, nil
	}
	if len(rawExports) == 0 {
		return nil, fmt.Errorf("cluster: invalid temporary export request")
	}

	var acls []model.ClusterACLRule
	if p := f.currentPolicy(); p != nil {
		acls = p.ACLs
	}
	if !CheckTempExportAllowed(req.LeafPeerID, req.LeafName, req.LeafTags, acls) {
		f.leafMu.Lock()
		delete(f.tempExports, req.LeafPeerID)
		f.leafMu.Unlock()
		return nil, ErrTempExportDenied
	}

	normalized := make([]model.ClusterExport, 0, len(rawExports))
	seenExp := make(map[string]bool, len(rawExports))
	for _, exp := range rawExports {
		exp.Name = strings.TrimSpace(exp.Name)
		if exp.Name == "" {
			continue
		}
		if exp.Kind == "" {
			exp.Kind = model.ClusterExportService
		}
		exp.EndpointKey = string(exp.Kind) + ":" + exp.Name
		if exp.TransportPolicy != nil {
			normTP, terr := exp.TransportPolicy.Normalize()
			if terr != nil {
				return nil, fmt.Errorf("cluster: invalid temporary export %q transportPolicy: %w", exp.EndpointKey, terr)
			}
			exp.TransportPolicy = normTP
		}
		k := strings.ToLower(exp.EndpointKey)
		if seenExp[k] {
			continue
		}
		seenExp[k] = true
		normalized = append(normalized, exp)
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("cluster: invalid temporary export request")
	}

	var normNodeTP *model.ClusterTransportPolicy
	if req.TransportPolicy != nil {
		var terr error
		normNodeTP, terr = req.TransportPolicy.Normalize()
		if terr != nil {
			return nil, fmt.Errorf("cluster: invalid temporary export transportPolicy: %w", terr)
		}
	}
	var normMux *model.ClusterMuxLimits
	if req.Mux != nil {
		m := model.NormalizeClusterMuxLimits(req.Mux)
		normMux = &m
	}

	now := time.Now().UTC()
	ttl := time.Duration(f.currentGrantTTLSeconds()) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}

	// Store ONLY in local proxy table (never enters global backbone CRDT RouteTable).
	f.leafMu.Lock()
	finalExports := normalized
	if !req.Replace {
		if prev, ok := f.tempExports[req.LeafPeerID]; ok && prev != nil && now.Before(prev.ExpiresAt) && prev.Record != nil {
			merged := make([]model.ClusterExport, 0, len(prev.Record.Exports)+len(normalized))
			for _, oldExp := range prev.Record.Exports {
				k := strings.ToLower(string(oldExp.Kind) + ":" + oldExp.Name)
				if !seenExp[k] {
					merged = append(merged, oldExp)
				}
			}
			merged = append(merged, normalized...)
			finalExports = merged
		}
	}
	proxyRec := &model.ClusterRouteRecord{
		PeerID:          req.LeafPeerID,
		ClusterName:     f.cfg.ClusterName,
		NodeName:        req.LeafName,
		Tier:            model.ClusterTierLeaf,
		Exports:         cloneExports(finalExports),
		Tags:            append([]string(nil), req.LeafTags...),
		Reachability:    "outbound_only",
		DataEndpoints:   append([]model.ClusterEndpoint(nil), req.DataEndpoints...),
		Mux:             normMux,
		TransportPolicy: normNodeTP,
		State:           model.ClusterNodeOnline,
		UpdatedAt:       now,
	}
	f.tempExports[req.LeafPeerID] = &tempExportEntry{
		LeafPeerID: req.LeafPeerID,
		Record:     proxyRec,
		ExpiresAt:  now.Add(ttl),
	}
	f.leafMu.Unlock()
	return map[string]bool{"ok": true}, nil
}

func (f *FederationDriver) activeTempExportRecordsLocked(now time.Time) []*model.ClusterRouteRecord {
	var out []*model.ClusterRouteRecord
	for pid, te := range f.tempExports {
		if now.After(te.ExpiresAt) || f.routes.IsRevoked(pid) {
			delete(f.tempExports, pid)
			continue
		}
		out = append(out, cloneRouteRecord(te.Record))
	}
	return out
}

func (f *FederationDriver) handleRPCLeave(ctx nxrpc.Rpc) (any, error) {
	var req leaveReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	if req.Record == nil || req.Record.State != model.ClusterNodeLeft {
		return nil, fmt.Errorf("cluster: invalid leave record")
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), req.Record.PeerID)
	if err != nil {
		return nil, err
	}
	if callerID != "" {
		if f.routes.IsRevoked(callerID) {
			return nil, ErrNodeRevoked
		}
		if err := f.checkPeerAdmission(callerID, req.Record.NodeName, req.Record.Tier, req.Record.Infra); err != nil {
			return nil, err
		}
	}
	if _, err := f.routes.Merge(req.Record, time.Now()); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}
