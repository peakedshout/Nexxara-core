package cluster

import (
	"context"
	"errors"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// ReportNATHints publishes this peer's cached per-protocol NAT mapping hints (e.g. udp=cone,
// tcp=symmetric) to upstream Signal/Seed peers so future ConnectRequests can skip futile punches.
func (f *FederationDriver) ReportNATHints(ctx context.Context, hints map[string]string) error {
	if len(hints) == 0 {
		return nil
	}
	f.setLocalNATHints(hints)
	req := &natHintUpdateReq{
		PeerID:   f.id.PeerID,
		NATHints: hints,
	}
	var lastErr error
	addrs := f.pool.orderAddrsByHealth(f.candidateSignalAddrs())
	for idx, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		attemptTO := multiAttemptTimeout(ctx, f.controlRPCTimeout(), idx, len(addrs), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		err := f.callPeerRPC(dCtx, addr, rpcUpdateNATHint, req, nil)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

// RequestConnect sends a ConnectRequest over the authenticated cluster control plane to an
// upstream Seed/Signal peer and returns the resulting ConnectPlan and signed SessionTicket.
func (f *FederationDriver) RequestConnect(ctx context.Context, req ConnectRequest) (*ConnectPlan, error) {
	req.FromPeerID = f.id.PeerID
	if len(req.NATHints) == 0 {
		req.NATHints = f.getLocalNATHints()
	}
	if req.Mux == nil {
		lim := f.localMuxLimits()
		req.Mux = &lim
	}
	effTP := model.EffectiveTransportPolicy(f.currentTransportPolicy(), req.TransportPolicy)
	req.TransportPolicy = &effTP
	var lastErr error
	addrs := f.pool.orderAddrsByHealth(f.candidateSignalAddrs())
	for idx, addr := range addrs {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		attemptTO := multiAttemptTimeout(ctx, f.controlRPCTimeout(), idx, len(addrs), f.pool.consecFailures(addr))
		dCtx, cancel := context.WithTimeout(ctx, attemptTO)
		var plan ConnectPlan
		err := f.callPeerRPC(dCtx, addr, rpcConnectRequest, &req, &plan)
		cancel()
		if err == nil {
			return &plan, nil
		}
		lastErr = err
		if errors.Is(err, ErrDirectUnreachable) || errors.Is(err, ErrP2PFailed) || errors.Is(err, ErrRelayUnavailable) || errors.Is(err, ErrHopNotEnabled) || errors.Is(err, ErrPolicyDenied) || errors.Is(err, ErrPairwiseACLDenied) ||
			strings.Contains(err.Error(), ErrDirectUnreachable.Error()) ||
			strings.Contains(err.Error(), ErrP2PFailed.Error()) ||
			strings.Contains(err.Error(), ErrRelayUnavailable.Error()) ||
			strings.Contains(err.Error(), ErrHopNotEnabled.Error()) ||
			strings.Contains(err.Error(), ErrPolicyDenied.Error()) ||
			strings.Contains(err.Error(), ErrPairwiseACLDenied.Error()) {
			return nil, err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	if f.hasSignalCapability() {
		return f.processConnectRequest(ctx, f.id.PeerID, &req)
	}
	return nil, ErrSignalDisabled
}

func (f *FederationDriver) candidateSignalAddrs() []string {
	pol := f.currentControlLinkPolicy()
	seedSchemes := f.configuredSeedSchemes()
	seen := f.selfAddrSet()

	// Build a lookup of known route views so configured seeds keep their exact priority order
	// while skipping known seeds that explicitly do not advertise signal capability.
	views := f.routes.Views(nil)
	viewByPeer := make(map[string]model.ClusterNodeView, len(views))
	viewByAddr := make(map[string]model.ClusterNodeView, len(views))
	for _, v := range views {
		if v.PeerID != "" {
			viewByPeer[v.PeerID] = v
		}
		if ca := canonicalPeerAddr(v.ControlAddr); ca != "" {
			viewByAddr[ca] = v
		}
		for _, a := range v.ControlAddrs {
			if ca := canonicalPeerAddr(a); ca != "" {
				viewByAddr[ca] = v
			}
		}
	}

	var out []string
	var nonSignalSeeds []string
	add := func(a string, dst *[]string) {
		a = canonicalPeerAddr(a)
		if a == "" || seen[a] {
			return
		}
		seen[a] = true
		*dst = append(*dst, a)
	}

	// 1. Honor configured seeds[] priority order first.
	for _, s := range f.currentSeeds() {
		knownView, hasKnown := viewByPeer[s.PeerID]
		for _, raw := range s.EffectiveAddrs() {
			ca := canonicalPeerAddr(raw)
			if ca == "" {
				continue
			}
			v, ok := knownView, hasKnown
			if !ok {
				v, ok = viewByAddr[ca]
			}
			if ok && (v.State != model.ClusterNodeOnline || v.Reachability == "outbound_only") {
				add(ca, &nonSignalSeeds)
				continue
			}
			if ok && !hasStrFold(v.Infra, model.ClusterInfraSignal) {
				add(ca, &nonSignalSeeds)
				continue
			}
			add(ca, &out)
		}
	}

	// 2. Append discovered online Signal peers according to controlLink.{discoverAddrs, transport}.
	if pol.DiscoverAddrs != "off" {
		for _, v := range views {
			if v.IsSelf || v.State != model.ClusterNodeOnline || v.Reachability == "outbound_only" {
				continue
			}
			if hasStrFold(v.Infra, model.ClusterInfraSignal) {
				appendPeerControlAddrsFiltered(v, pol, seedSchemes, seen, &out)
			}
		}
	}

	// 3. Keep any remaining configured seed addresses as final fallback when no Signal view matched.
	if len(out) == 0 {
		out = append(out, nonSignalSeeds...)
	}
	return f.applyControlLinkPolicy(out)
}
