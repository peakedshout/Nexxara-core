package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func (f *FederationDriver) handleReverseRPC(rrc nxrpc.ReverseRpc) error {
	var rec model.ClusterRouteRecord
	if err := rrc.Bind(&rec); err != nil {
		return err
	}
	callerID, err := f.authenticatedCallerPeerID(rrc.Context(), rec.PeerID)
	if err != nil {
		return err
	}
	rec.PeerID = callerID
	callerTier, err := f.resolveCallerTier(rec.PeerID, rec.Tier)
	if err != nil {
		return err
	}
	pid := rec.PeerID
	if f.cfg.Tier != model.ClusterTierSeed {
		if kerr := f.checkSeedKickAdmission(pid, "", time.Time{}, false); kerr != nil {
			return kerr
		}
	}
	if err := f.checkPeerAdmission(pid, rec.NodeName, callerTier, rec.Infra); err != nil {
		return err
	}
	if callerTier == model.ClusterTierLeaf {
		if !f.isLeafLandingEligible() {
			return ErrLeafLandingDenied
		}
		if f.IsDegraded() {
			return ErrClusterDegraded
		}
		rec.NodeName, rec.Tags = f.bindVerifiedLeafIdentity(pid, rec.NodeName, rec.Tags)
		now := time.Now().UTC()
		f.leafMu.Lock()
		if existing := f.leafPeers[pid]; existing != nil {
			existing.NodeName = rec.NodeName
			existing.Tags = append([]string(nil), rec.Tags...)
			existing.LastSeen = now
		} else {
			f.leafPeers[pid] = &leafSessionMeta{
				PeerID:      pid,
				NodeName:    rec.NodeName,
				Tags:        append([]string(nil), rec.Tags...),
				ConnectedAt: now,
				LastSeen:    now,
			}
		}
		f.leafMu.Unlock()
	} else {
		now := time.Now()
		if _, err := f.routes.Merge(&rec, now); err != nil {
			return err
		}
		f.routes.TouchDirectPulse(pid, now)
	}

	transport := reverseTransportFromCtx(rrc.Context())
	slot := &reversePeerSlot{
		rrc:       rrc,
		transport: transport,
		kickCh:    make(chan struct{}),
		attached:  time.Now(),
	}
	var replaced []chan struct{}
	f.revMu.Lock()
	if callerTier == model.ClusterTierLeaf && f.IsDegraded() {
		f.revMu.Unlock()
		return ErrClusterDegraded
	}
	existing := f.reversePeers[pid]
	kept := make([]*reversePeerSlot, 0, maxReverseLinkSlots)
	for _, s := range existing {
		if s == nil {
			continue
		}
		// Replace any previous slot on the same transport (tcp/udp) while allowing a different
		// transport to coexist as an active/standby redundant ReverseRpc link.
		if s.transport == transport || s.rrc.Context().Err() != nil {
			replaced = append(replaced, s.kickCh)
			continue
		}
		kept = append(kept, s)
	}
	for len(kept) >= maxReverseLinkSlots {
		replaced = append(replaced, kept[0].kickCh)
		kept = kept[1:]
	}
	// Put the newest healthy slot first so primary calls use the freshest link while keeping
	// the standby transport immediately ready for zero-gap failover.
	nextSlots := make([]*reversePeerSlot, 0, len(kept)+1)
	nextSlots = append(nextSlots, slot)
	nextSlots = append(nextSlots, kept...)
	f.reversePeers[pid] = nextSlots
	slotCount := len(nextSlots)
	f.revMu.Unlock()
	for _, ch := range replaced {
		close(ch)
	}
	slog.Info("cluster outbound_only peer attached via ReverseRpc", "component", "cluster", "peerId", pid, "tier", callerTier, "nodeName", rec.NodeName, "transport", transport, "slots", slotCount)
	defer func() {
		remaining := 0
		f.revMu.Lock()
		if curSlots := f.reversePeers[pid]; len(curSlots) > 0 {
			out := curSlots[:0]
			for _, s := range curSlots {
				if s != slot {
					out = append(out, s)
				}
			}
			if len(out) == 0 {
				delete(f.reversePeers, pid)
			} else {
				clear(curSlots[len(out):])
				f.reversePeers[pid] = out
				remaining = len(out)
			}
		}
		f.revMu.Unlock()
		if callerTier == model.ClusterTierLeaf && remaining == 0 {
			// Automatically evict proxy-endorsed temporary exports only when all ReverseRpc slots detach.
			f.leafMu.Lock()
			delete(f.tempExports, pid)
			f.leafMu.Unlock()
		}
		slog.Info("cluster outbound_only peer detached", "component", "cluster", "peerId", pid, "tier", callerTier, "transport", transport, "remainingSlots", remaining)
	}()
	select {
	case <-rrc.Context().Done():
		return rrc.Context().Err()
	case <-slot.kickCh:
		return ErrPeerAdmissionDenied
	}
}

func (f *FederationDriver) handleRPCQuery(ctx nxrpc.Rpc) (any, error) {
	var req queryReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	callerID, err := f.authenticatedCallerPeerID(ctx.Context(), "")
	if err != nil {
		return nil, err
	}
	if callerID != "" {
		if f.routes.IsRevoked(callerID) {
			return nil, ErrNodeRevoked
		}
		callerTier, terr := f.resolveCallerTier(callerID, model.ClusterTierMember)
		if terr != nil {
			return nil, terr
		}
		if callerTier == model.ClusterTierLeaf {
			return nil, fmt.Errorf("cluster: leaf peers are not permitted to query node summaries")
		}
		if f.cfg.Tier != model.ClusterTierSeed {
			if kerr := f.checkSeedKickAdmission(callerID, "", time.Time{}, false); kerr != nil {
				return nil, kerr
			}
		}
		if aerr := f.checkPeerAdmission(callerID, "", callerTier, nil); aerr != nil {
			return nil, aerr
		}
	}
	if req.TargetPeerID == "" || req.TargetPeerID == f.id.PeerID {
		return f.buildLocalSummary()
	}
	return f.queryNodeSummary(ctx.Context(), req.TargetPeerID, req.Forwarded)
}

func (f *FederationDriver) effectiveStepUpTTLMinutes() int {
	if ttl := f.currentStepUpTTLMinutes(); ttl > 0 {
		return ttl
	}
	return 60
}

func (f *FederationDriver) effectiveStepUpIdleMinutes() int {
	if idle := f.currentStepUpIdleMinutes(); idle > 0 {
		return idle
	}
	return 15
}

func (f *FederationDriver) handleRPCProxy(ctx nxrpc.Rpc) (any, error) {
	var req proxyReq
	if err := ctx.Bind(&req); err != nil {
		return nil, err
	}
	if verified := nxrpc.GetSessionAuthInfo(ctx.Context()).Get(nxrpc.VerifiedPeerID); verified != "" {
		if f.cfg.Tier != model.ClusterTierSeed {
			if kerr := f.checkSeedKickAdmission(verified, "", time.Time{}, false); kerr != nil {
				return nil, kerr
			}
		}
		if aerr := f.checkPeerAdmission(verified, "", "", nil); aerr != nil {
			return nil, aerr
		}
		if req.CallerPeerID == "" || req.CallerPeerID == verified {
			req.CallerPeerID = verified
		} else {
			if !req.Forwarded {
				return nil, fmt.Errorf("cluster: proxy caller peerId mismatch (claimed=%s verified=%s)", req.CallerPeerID, verified)
			}
			fwdTier, err := f.resolveCallerTier(verified, model.ClusterTierMember)
			if err != nil || fwdTier != model.ClusterTierSeed {
				return nil, fmt.Errorf("cluster: unauthorized proxy forwarder %s", verified)
			}
		}
	} else if f.caCert != nil {
		return nil, fmt.Errorf("cluster: missing verified mTLS peer identity for proxy")
	}
	if req.CallerPeerID == "" && f.caCert != nil {
		return nil, fmt.Errorf("cluster: proxy request requires callerPeerId")
	}
	if req.CallerPeerID != "" && req.CallerPeerID != f.id.PeerID {
		if callerTier, err := f.resolveCallerTier(req.CallerPeerID, model.ClusterTierMember); err == nil {
			if callerTier == model.ClusterTierLeaf {
				return &ProxyResponse{
					Status: http.StatusForbidden,
					Headers: map[string]string{
						"Content-Type": "application/json; charset=utf-8",
					},
					Body: []byte(`{"code":"LEAF_PROXY_FORBIDDEN","message":"leaf peers are not permitted to invoke cluster management proxy"}`),
				}, nil
			}
			if f.cfg.Tier != model.ClusterTierSeed {
				if kerr := f.checkSeedKickAdmission(req.CallerPeerID, "", time.Time{}, false); kerr != nil {
					return nil, kerr
				}
			}
			if aerr := f.checkPeerAdmission(req.CallerPeerID, "", callerTier, nil); aerr != nil {
				return nil, aerr
			}
		} else if f.caCert != nil {
			return nil, err
		}
	}
	if req.TargetPeerID == "" || req.TargetPeerID == f.id.PeerID {
		return f.executeLocalProxy(ctx.Context(), &req)
	}
	return f.forwardProxy(ctx.Context(), &req)
}

// QueryNodeSummary performs an on-demand Tier-1 monitoring query against peerID.
func (f *FederationDriver) QueryNodeSummary(ctx context.Context, peerID string) (*model.ClusterNodeSummary, error) {
	return f.queryNodeSummary(ctx, peerID, false)
}

func (f *FederationDriver) queryNodeSummary(ctx context.Context, peerID string, forwarded bool) (*model.ClusterNodeSummary, error) {
	if peerID == "" || peerID == f.id.PeerID {
		return f.buildLocalSummary()
	}
	if f.routes.IsRevoked(peerID) {
		return nil, ErrNodeRevoked
	}

	var sum model.ClusterNodeSummary
	if handled, err := f.callReversePeerRPC(ctx, peerID, rpcQuery, &queryReq{TargetPeerID: peerID, Forwarded: true}, &sum); handled {
		if err != nil {
			return nil, err
		}
		return &sum, nil
	}

	if rec, ok := f.routes.Get(peerID); ok && rec.ControlAddr != "" && rec.Reachability != "outbound_only" {
		var sum model.ClusterNodeSummary
		if err := f.callPeerRPC(ctx, rec.ControlAddr, rpcQuery, &queryReq{TargetPeerID: peerID, Forwarded: true}, &sum); err != nil {
			return nil, err
		}
		return &sum, nil
	}

	if forwarded {
		return nil, fmt.Errorf("cluster: target peer %s is unreachable", peerID)
	}
	for _, seedAddr := range f.candidateSyncAddrs() {
		hopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var sum model.ClusterNodeSummary
		err := f.callPeerRPC(hopCtx, seedAddr, rpcQuery, &queryReq{TargetPeerID: peerID, Forwarded: true}, &sum)
		cancel()
		if err == nil {
			return &sum, nil
		}
	}
	return nil, fmt.Errorf("cluster: target peer %s is unreachable", peerID)
}

func proxyAdminSigningPayload(req *proxyReq) []byte {
	bodySum := sha256.Sum256(req.Body)
	return []byte(fmt.Sprintf("nexxara-admin-proxy/1\n%s\n%s\n%s\n%s\n%s\n%s\n%d",
		req.CallerPeerID, req.TargetPeerID, strings.ToUpper(req.Method), req.Subpath, req.RawQuery,
		hex.EncodeToString(bodySum[:]), req.SignedAtUnix))
}

func ed25519PubKeyFromCertPEM(certPEM []byte) (ed25519.PublicKey, bool) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, false
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	return pub, ok && len(pub) == ed25519.PublicKeySize
}

// ProxyHTTP forwards a Tier-2 Step-Up Auth (or Tier-3 Admin CA) HTTP API call to peerID.
func (f *FederationDriver) ProxyHTTP(ctx context.Context, peerID, method, subpath, rawQuery string, headers map[string]string, body []byte) (*ProxyResponse, error) {
	req := &proxyReq{
		TargetPeerID:  peerID,
		CallerPeerID:  f.id.PeerID,
		CallerCertPEM: append([]byte(nil), f.certPEM...),
		SignedAtUnix:  time.Now().UTC().Unix(),
		Method:        method,
		Subpath:       subpath,
		RawQuery:      rawQuery,
		Headers:       headers,
		Body:          body,
	}
	if len(f.id.PrivateKey) == ed25519.PrivateKeySize {
		req.CallerSig = ed25519.Sign(f.id.PrivateKey, proxyAdminSigningPayload(req))
	}
	if peerID == "" || peerID == f.id.PeerID {
		return f.executeLocalProxy(ctx, req)
	}
	return f.forwardProxy(ctx, req)
}

func (f *FederationDriver) forwardProxy(ctx context.Context, req *proxyReq) (*ProxyResponse, error) {
	if f.routes.IsRevoked(req.TargetPeerID) {
		return nil, ErrNodeRevoked
	}
	// Preserve req.Forwarded on direct/reverse hop-0 calls so the target verifies CallerPeerID == verified mTLS PeerID.
	// Only mark Forwarded=true when this node is relaying on behalf of another caller or fanning out via a Seed.
	outReq := *req
	if req.CallerPeerID != "" && req.CallerPeerID != f.id.PeerID {
		outReq.Forwarded = true
	}
	var resp ProxyResponse
	if handled, err := f.callReversePeerRPC(ctx, req.TargetPeerID, rpcProxy, &outReq, &resp); handled {
		if err != nil {
			return nil, err
		}
		return &resp, nil
	}
	if rec, ok := f.routes.Get(req.TargetPeerID); ok && rec.ControlAddr != "" && rec.Reachability != "outbound_only" {
		var resp ProxyResponse
		if err := f.callPeerRPC(ctx, rec.ControlAddr, rpcProxy, &outReq, &resp); err != nil {
			return nil, err
		}
		return &resp, nil
	}
	if req.Forwarded {
		return nil, fmt.Errorf("cluster: target peer %s is unreachable for proxy", req.TargetPeerID)
	}
	seedReq := *req
	seedReq.Forwarded = true
	for _, seedAddr := range f.candidateSyncAddrs() {
		hopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		var resp ProxyResponse
		err := f.callPeerRPC(hopCtx, seedAddr, rpcProxy, &seedReq, &resp)
		cancel()
		if err == nil {
			return &resp, nil
		}
	}
	return nil, fmt.Errorf("cluster: target peer %s is unreachable for proxy", req.TargetPeerID)
}

func (f *FederationDriver) buildLocalSummary() (*model.ClusterNodeSummary, error) {
	vis := strings.ToLower(strings.TrimSpace(f.currentVisibility()))
	if vis == "" {
		vis = "summary"
	}
	if vis == "none" {
		return nil, errors.New("VISIBILITY_DENIED: remote monitoring queries are disabled by target peer policy")
	}

	sum := &model.ClusterNodeSummary{
		PeerID:            f.id.PeerID,
		NodeName:          f.cfg.NodeName,
		Tier:              f.cfg.Tier,
		Infra:             f.currentInfra(),
		Exports:           f.effectiveExports(),
		Features:          kernel.DefaultRegistry().Features(),
		Visibility:        vis,
		StepUpTTLMinutes:  f.effectiveStepUpTTLMinutes(),
		StepUpIdleMinutes: f.effectiveStepUpIdleMinutes(),
		Degraded:          f.IsDegraded(),
		UptimeSec:         int64(time.Since(f.started).Seconds()),
		CollectedAt:       time.Now().UTC(),
	}
	if f.host != nil {
		if mv, err := f.host.ManageView(); err == nil && mv != nil {
			if mv.InMonitor != nil {
				sum.InRxBytes = mv.InMonitor.RCount
				sum.InTxBytes = mv.InMonitor.WCount
			}
			if mv.OutMonitor != nil {
				sum.OutRxBytes = mv.OutMonitor.RCount
				sum.OutTxBytes = mv.OutMonitor.WCount
			}
		}
		links := f.host.LinkView()
		sum.InstanceCount = len(links)
		if vis == "instances" {
			sum.Instances = make([]model.ClusterInstanceBrief, 0, len(links))
			for _, u := range links {
				sum.Instances = append(sum.Instances, model.ClusterInstanceBrief{
					ID:         u.Id,
					InstanceID: u.InstanceId,
					Path:       u.Path,
					Engine:     u.Engine,
					Status:     u.State,
				})
			}
		}
	}
	return sum, nil
}

func (f *FederationDriver) executeLocalProxy(ctx context.Context, req *proxyReq) (*ProxyResponse, error) {
	if f.host == nil {
		return &ProxyResponse{
			Status: http.StatusServiceUnavailable,
			Body:   []byte(`{"code":"HOST_UNAVAILABLE","message":"local management host is unavailable"}`),
		}, nil
	}
	if strings.ContainsAny(req.Subpath, "?#\r\n\\") {
		return &ProxyResponse{
			Status: http.StatusBadRequest,
			Headers: map[string]string{
				"Content-Type": "application/json; charset=utf-8",
			},
			Body: []byte(`{"code":"INVALID_SUBPATH","message":"proxy subpath must not contain query, fragment, backslash, or control characters"}`),
		}, nil
	}
	sub := path.Clean("/" + req.Subpath)
	if strings.HasPrefix(sub, "/cluster/nodes/") && (strings.HasSuffix(sub, "/proxy") || strings.Contains(sub, "/proxy/")) {
		return &ProxyResponse{
			Status: http.StatusBadRequest,
			Headers: map[string]string{
				"Content-Type": "application/json; charset=utf-8",
			},
			Body: []byte(`{"code":"PROXY_LOOP","message":"recursive cluster proxy calls are forbidden"}`),
		}, nil
	}
	isLogStream := (sub == "/logs" || strings.HasSuffix(sub, "/logs")) && isFollowQuery(req.RawQuery)
	if sub == "/events" || strings.HasSuffix(sub, "/events") || isLogStream {
		return &ProxyResponse{
			Status: http.StatusNotImplemented,
			Headers: map[string]string{
				"Content-Type": "application/json; charset=utf-8",
			},
			Body: []byte(`{"code":"STREAMING_NOT_SUPPORTED","message":"streaming endpoints (/events, /logs?follow=true) are not supported over synchronous cluster proxy; omit follow=true for log snapshots or connect directly to the target node management API"}`),
		}, nil
	}

	targetURL := "/api/v1" + sub
	if req.RawQuery != "" {
		targetURL += "?" + req.RawQuery
	}
	if req.TargetPeerID != "" && req.TargetPeerID != f.id.PeerID {
		return &ProxyResponse{
			Status: http.StatusForbidden,
			Headers: map[string]string{
				"Content-Type": "application/json; charset=utf-8",
			},
			Body: []byte(`{"code":"TARGET_MISMATCH","message":"proxy request targetPeerId does not match this node"}`),
		}, nil
	}
	synReq, err := http.NewRequestWithContext(ctx, req.Method, targetURL, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	callerKey := req.CallerPeerID
	if callerKey == "" {
		callerKey = "local"
	}
	synReq.RemoteAddr = "peer:" + callerKey
	for _, hdr := range []string{"Content-Type", "Content-Encoding", "X-Expected-SHA256", "X-Geo-Source", "X-Geo-Tags", "If-Match", "Accept"} {
		if v := req.Headers[hdr]; v != "" {
			synReq.Header.Set(hdr, v)
		}
	}

	// Tier 2 Step-Up Session Login: allow POST /proxy/auth/login to exchange target credentials
	// (username/password or bearerToken) for a server-enforced short-lived, idle-expiring,
	// revocable nxs1.* session token, protected by target's per-peer brute-force rate limiter.
	if sub == "/auth/login" && req.Method == http.MethodPost {
		synReq = synReq.WithContext(kernel.WithSessionLimits(synReq.Context(), kernel.SessionLimits{
			MaxTTL:         time.Duration(f.effectiveStepUpTTLMinutes()) * time.Minute,
			MaxIdleTimeout: time.Duration(f.effectiveStepUpIdleMinutes()) * time.Minute,
		}))
		rec := httptest.NewRecorder()
		f.host.HandleLocalAPI(rec, synReq)
		res := rec.Result()
		defer res.Body.Close()
		respHeaders := make(map[string]string)
		for _, hdr := range []string{"Content-Type", "Cache-Control"} {
			if v := res.Header.Get(hdr); v != "" {
				respHeaders[hdr] = v
			}
		}
		return &ProxyResponse{
			Status:  res.StatusCode,
			Headers: respHeaders,
			Body:    rec.Body.Bytes(),
		}, nil
	}

	// Tier 2 Step-Up Auth: caller passes target's own credentials (or short-lived nxs1.* Step-Up token) in X-Target-Authorization.
	// Reject Method=="none" so unauthenticated loopback-only nodes cannot be remotely administered via a dummy header.
	targetAuth := strings.TrimSpace(req.Headers["X-Target-Authorization"])
	authorized := false
	if targetAuth != "" {
		synReq.Header.Set("Authorization", targetAuth)
		if p, ok := f.host.AuthenticateRequest(synReq); ok && p.Method != "" && p.Method != "none" {
			authorized = true
		} else {
			return &ProxyResponse{
				Status: http.StatusUnauthorized,
				Headers: map[string]string{
					"Content-Type": "application/json; charset=utf-8",
				},
				Body: []byte(`{"code":"STEP_UP_AUTH_INVALID","message":"invalid target credentials in X-Target-Authorization"}`),
			}, nil
		}
	}

	// Tier 3 Optional Admin CA Consensus (disabled by default; requires explicit trustAdminCert: true,
	// strict TargetPeerID == self binding, anti-replay tracking, AND proof-of-possession Ed25519 signature).
	if !authorized && f.currentTrustAdminCert() && f.caCert != nil && req.TargetPeerID == f.id.PeerID && len(req.CallerCertPEM) > 0 && len(req.CallerSig) == ed25519.SignatureSize {
		claims, verr := identity.VerifyNodeCert(req.CallerCertPEM, f.caCert, f.routes.CRL())
		nowUnix := time.Now().UTC().Unix()
		skew := nowUnix - req.SignedAtUnix
		if skew < 0 {
			skew = -skew
		}
		if verr == nil && claims != nil && claims.Admin && claims.PeerID == req.CallerPeerID && skew <= 60 {
			if pub, ok := ed25519PubKeyFromCertPEM(req.CallerCertPEM); ok &&
				ed25519.Verify(pub, proxyAdminSigningPayload(req), req.CallerSig) &&
				f.recordAdminSigOnce(req.CallerSig, time.Now().UTC()) {
				synReq = synReq.WithContext(kernel.WithTrustedAdminCert(synReq.Context(), claims.PeerID))
				authorized = true
			}
		}
	}

	if !authorized {
		slog.Warn("cluster proxy rejected: step-up auth required", "component", "cluster", "callerPeerId", req.CallerPeerID, "subpath", sub)
		return &ProxyResponse{
			Status: http.StatusUnauthorized,
			Headers: map[string]string{
				"Content-Type": "application/json; charset=utf-8",
			},
			Body: []byte(`{"code":"STEP_UP_AUTH_REQUIRED","message":"cross-node management requires target credentials in X-Target-Authorization header"}`),
		}, nil
	}

	rec := httptest.NewRecorder()
	f.host.HandleLocalAPI(rec, synReq)
	res := rec.Result()
	defer res.Body.Close()

	respHeaders := make(map[string]string)
	for _, hdr := range []string{"Content-Type", "ETag", "X-Config-Path", "Cache-Control"} {
		if v := res.Header.Get(hdr); v != "" {
			respHeaders[hdr] = v
		}
	}
	return &ProxyResponse{
		Status:  res.StatusCode,
		Headers: respHeaders,
		Body:    rec.Body.Bytes(),
	}, nil
}

func isFollowQuery(rawQuery string) bool {
	if strings.TrimSpace(rawQuery) == "" {
		return false
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(vals.Get("follow")))
	return v == "true" || v == "1"
}
