package cluster

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// ErrPolicyDenied is returned when a data-plane path or protocol is blocked by a node or export TransportPolicy.
var ErrPolicyDenied = errors.New("POLICY_DENIED")

const (
	protoMaskUDP uint8 = 1 << 0
	protoMaskTCP uint8 = 1 << 1
	protoMaskAll uint8 = protoMaskUDP | protoMaskTCP
)

var (
	staticProtosUDP    = []string{"udp"}
	staticProtosTCP    = []string{"tcp"}
	staticProtosUDPTCP = []string{"udp", "tcp"}
	staticProtosTCPUDP = []string{"tcp", "udp"}

	defaultDirectProtoOrder = staticProtosUDPTCP
	defaultP2PProtoOrder    = staticProtosUDPTCP
	defaultRelayProtoOrder  = staticProtosTCPUDP
)

// StageNegotiationResult captures the deterministic result of negotiating one data-plane stage
// (direct, p2p, or relay) between caller and receiver rules against available infrastructure protocols.
type StageNegotiationResult struct {
	Allowed   bool     // false when hard-denied by policy or when protocol sets do not intersect
	Protos    []string // ordered allowed protocols; Protos[0] is preferred when Allowed == true (read-only)
	Preferred string   // explicitly negotiated preference ("udp" | "tcp" | "" when both auto)
	Reason    string   // diagnostic reason when Allowed == false
}

func ruleAllowMask(r model.ClusterTransportRule) uint8 {
	switch r {
	case model.TransportRuleDeny:
		return 0
	case model.TransportRuleOnlyUDP:
		return protoMaskUDP
	case model.TransportRuleOnlyTCP:
		return protoMaskTCP
	default:
		return protoMaskAll
	}
}

func rulePreferProto(r model.ClusterTransportRule) string {
	switch r {
	case model.TransportRulePreferUDP, model.TransportRuleOnlyUDP:
		return "udp"
	case model.TransportRulePreferTCP, model.TransportRuleOnlyTCP:
		return "tcp"
	default:
		return ""
	}
}

func protoBit(proto string) uint8 {
	switch proto {
	case "udp", "quic":
		return protoMaskUDP
	case "tcp":
		return protoMaskTCP
	case "":
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp", "quic":
		return protoMaskUDP
	case "tcp":
		return protoMaskTCP
	default:
		return 0
	}
}

func protosToMask(protos []string) uint8 {
	var m uint8
	for _, p := range protos {
		m |= protoBit(p)
	}
	return m
}

func pathTransportToProto(pt string) string {
	switch pt {
	case "quic", "udp":
		return "udp"
	case "tcp":
		return "tcp"
	case "":
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(pt)) {
	case "quic", "udp":
		return "udp"
	case "tcp":
		return "tcp"
	default:
		return ""
	}
}

// ruleAllowsProto reports whether a single-stage transport rule permits the given protocol ("udp"/"tcp").
func ruleAllowsProto(r model.ClusterTransportRule, proto string) bool {
	bit := protoBit(proto)
	if bit == 0 {
		return r != model.TransportRuleDeny
	}
	return (ruleAllowMask(r) & bit) != 0
}

// NegotiateTransportStage evaluates caller and receiver rules for a single data-plane stage
// against the available infrastructure protocols. It is pure, stateless, and zero-allocation.
//
// Precedence:
//  1. Hard deny by either peer -> Allowed=false.
//  2. Intersection of allow sets and infrastructure protocols; empty -> Allowed=false.
//  3. When both udp and tcp remain allowed:
//     - matching preferences -> adopt shared preference
//     - single-sided preference -> adopt preferred side
//     - conflicting soft preferences -> defer to receiver (Responder)
//     - both auto -> keep defaultOrder
func NegotiateTransportStage(caller, receiver model.ClusterTransportRule, infraProtos, defaultOrder []string) StageNegotiationResult {
	if caller == model.TransportRuleDeny {
		return StageNegotiationResult{Allowed: false, Reason: "caller_denied"}
	}
	if receiver == model.TransportRuleDeny {
		return StageNegotiationResult{Allowed: false, Reason: "receiver_denied"}
	}

	pairMask := ruleAllowMask(caller) & ruleAllowMask(receiver)
	if pairMask == 0 {
		return StageNegotiationResult{Allowed: false, Reason: "proto_conflict"}
	}
	finalMask := pairMask & protosToMask(infraProtos)
	if finalMask == 0 {
		return StageNegotiationResult{Allowed: false, Reason: "infra_unsupported"}
	}
	if finalMask == protoMaskUDP {
		return StageNegotiationResult{Allowed: true, Protos: staticProtosUDP, Preferred: "udp"}
	}
	if finalMask == protoMaskTCP {
		return StageNegotiationResult{Allowed: true, Protos: staticProtosTCP, Preferred: "tcp"}
	}

	// Both udp and tcp are allowed. Resolve soft preference.
	pA := rulePreferProto(caller)
	pC := rulePreferProto(receiver)
	pref := ""
	switch {
	case pA != "" && pA == pC:
		pref = pA
	case pA != "" && pC == "":
		pref = pA
	case pA == "" && pC != "":
		pref = pC
	case pA != "" && pC != "" && pA != pC:
		// Soft preference conflict -> defer to receiver (Responder).
		pref = pC
	}

	if pref == "udp" {
		return StageNegotiationResult{Allowed: true, Protos: staticProtosUDPTCP, Preferred: "udp"}
	}
	if pref == "tcp" {
		return StageNegotiationResult{Allowed: true, Protos: staticProtosTCPUDP, Preferred: "tcp"}
	}
	if len(defaultOrder) > 0 && strings.EqualFold(defaultOrder[0], "tcp") {
		return StageNegotiationResult{Allowed: true, Protos: staticProtosTCPUDP}
	}
	return StageNegotiationResult{Allowed: true, Protos: staticProtosUDPTCP}
}

// orderURLsByProtos filters urls to those matching protos and orders them strictly by the
// preference order of protos (e.g. ["tcp", "udp"] places all tcp:// URLs before udp:// URLs).
func orderURLsByProtos(urls, protos []string) []string {
	if len(urls) == 0 || len(protos) == 0 {
		return nil
	}
	out := make([]string, 0, len(urls))
	for _, want := range protos {
		w := strings.ToLower(strings.TrimSpace(want))
		for _, raw := range urls {
			u, err := model.NormalizeEndpointURL(raw, "tcp")
			if err != nil {
				continue
			}
			if u.Scheme == w {
				out = append(out, u.String())
			}
		}
	}
	return out
}

// preferNonSymmetricProtosStable reorders protos to place non-double-symmetric protocols first
// while preserving the relative preference order negotiated by TransportPolicy.
func preferNonSymmetricProtosStable(protos []string, hintsA, hintsC map[string]string) []string {
	if len(protos) <= 1 {
		return append([]string(nil), protos...)
	}
	return preferNonSymmetricProtos(protos, hintsA, hintsC)
}

func matchExportEndpoint(ex *model.ClusterExport, ep string) bool {
	if strings.EqualFold(ex.EndpointKey, ep) || strings.EqualFold(ex.Name, ep) {
		return true
	}
	kLen := len(ex.Kind)
	return len(ep) == kLen+1+len(ex.Name) &&
		ep[kLen] == ':' &&
		strings.EqualFold(ep[:kLen], string(ex.Kind)) &&
		strings.EqualFold(ep[kLen+1:], ex.Name)
}

func exportPolicyForEndpoint(exports []model.ClusterExport, endpoint string) *model.ClusterTransportPolicy {
	ep := strings.TrimSpace(endpoint)
	if ep == "" || len(exports) == 0 {
		return nil
	}
	for i := range exports {
		ex := &exports[i]
		if ex.TransportPolicy == nil {
			continue
		}
		if matchExportEndpoint(ex, ep) {
			return ex.TransportPolicy
		}
	}
	return nil
}

func effectiveTargetTransportPolicy(rec *model.ClusterRouteRecord, endpoint string) model.ClusterTransportPolicy {
	if rec == nil {
		return model.EffectiveTransportPolicy(nil, nil)
	}
	return model.EffectiveTransportPolicy(rec.TransportPolicy, exportPolicyForEndpoint(rec.Exports, endpoint))
}

func (f *FederationDriver) currentTransportPolicy() *model.ClusterTransportPolicy {
	if f == nil {
		return nil
	}
	f.rtMu.RLock()
	p := f.rtCfg.TransportPolicy.Clone()
	f.rtMu.RUnlock()
	return p
}

// effectiveCallerTransportPolicy merges this node's runtime transport policy with an optional
// per-dial override without heap allocations.
func (f *FederationDriver) effectiveCallerTransportPolicy(override *model.ClusterTransportPolicy) model.ClusterTransportPolicy {
	if f == nil {
		return model.EffectiveTransportPolicy(nil, override)
	}
	f.rtMu.RLock()
	eff := model.EffectiveTransportPolicy(f.rtCfg.TransportPolicy, override)
	f.rtMu.RUnlock()
	return eff
}

func (f *FederationDriver) currentRelayTransportPolicy() model.ClusterTransportRule {
	if f == nil {
		return model.TransportRuleAuto
	}
	f.rtMu.RLock()
	var r model.ClusterTransportRule
	if f.rtCfg.Relay != nil {
		r = f.rtCfg.Relay.TransportPolicy
	}
	f.rtMu.RUnlock()
	if r == "" {
		return model.TransportRuleAuto
	}
	return r
}

func (f *FederationDriver) peerTransportPolicy(peerID string) *model.ClusterTransportPolicy {
	if f == nil || peerID == "" {
		return nil
	}
	if f.id != nil && peerID == f.id.PeerID {
		return f.currentTransportPolicy()
	}
	if f.routes != nil {
		if rec, ok := f.routes.Get(peerID); ok && rec != nil {
			return rec.TransportPolicy
		}
	}
	return nil
}

// effectiveLocalExportPolicy computes this node's effective inbound TransportPolicy for endpoint
// (merging node default runtime.transportPolicy with matching live or static export override).
func (f *FederationDriver) effectiveLocalExportPolicy(endpoint string) model.ClusterTransportPolicy {
	if f == nil {
		return model.EffectiveTransportPolicy(nil, nil)
	}
	f.rtMu.RLock()
	nodeDef := f.rtCfg.TransportPolicy
	var staticOverride *model.ClusterTransportPolicy
	if ep := strings.TrimSpace(endpoint); ep != "" {
		staticOverride = exportPolicyForEndpoint(f.rtCfg.Exports, ep)
	}
	eff := model.EffectiveTransportPolicy(nodeDef, staticOverride)
	f.rtMu.RUnlock()

	if ep := strings.TrimSpace(endpoint); ep != "" {
		f.liveMu.RLock()
		if liveExp, ok := f.liveExports[ep]; ok && liveExp.TransportPolicy != nil {
			eff = model.EffectiveTransportPolicy(&eff, liveExp.TransportPolicy)
		} else {
			for k := range f.liveExports {
				ex := f.liveExports[k]
				if ex.TransportPolicy == nil {
					continue
				}
				if matchExportEndpoint(&ex, ep) {
					eff = model.EffectiveTransportPolicy(&eff, ex.TransportPolicy)
					break
				}
			}
		}
		f.liveMu.RUnlock()
	}
	return eff
}

// selectRelayPeerWithPolicy selects a single online relay peer R whose relay transport policy and
// advertised URLs satisfy BOTH leg A (caller -> R) and leg C (receiver -> R) independently.
// Relay URLs returned for Peer A and Peer C are independently filtered and ordered by their
// respective negotiated protocol lists so cross-protocol bridging (e.g. TCP <-> R <-> UDP) works.
func (f *FederationDriver) selectRelayPeerWithPolicy(polA, polC model.ClusterTransportRule, excludeRelays []string) (relayPeerID string, urlsA, urlsC []string, deniedReason string) {
	if polA == model.TransportRuleDeny {
		return "", nil, nil, "caller_denied"
	}
	if polC == model.TransportRuleDeny {
		return "", nil, nil, "receiver_denied"
	}

	excluded := make(map[string]bool, len(excludeRelays))
	for _, pid := range excludeRelays {
		excluded[strings.TrimSpace(pid)] = true
	}

	evalRelay := func(rPolicy model.ClusterTransportRule, rawURLs []string) ([]string, []string, bool) {
		if rPolicy == "" {
			rPolicy = model.TransportRuleAuto
		}
		if rPolicy == model.TransportRuleDeny || len(rawURLs) == 0 {
			return nil, nil, false
		}
		rProtos := normalizeSupportedProtocols(rawURLs)
		legA := NegotiateTransportStage(polA, rPolicy, rProtos, defaultRelayProtoOrder)
		if !legA.Allowed {
			return nil, nil, false
		}
		legC := NegotiateTransportStage(polC, rPolicy, rProtos, defaultRelayProtoOrder)
		if !legC.Allowed {
			return nil, nil, false
		}
		uA := orderURLsByProtos(rawURLs, legA.Protos)
		uC := orderURLsByProtos(rawURLs, legC.Protos)
		if len(uA) == 0 || len(uC) == 0 {
			return nil, nil, false
		}
		return uA, uC, true
	}

	if f.hasRelayCapability() && !excluded[f.id.PeerID] {
		if uA, uC, ok := evalRelay(f.currentRelayTransportPolicy(), f.RelayURLs()); ok {
			return f.id.PeerID, uA, uC, ""
		}
	}

	type cand struct {
		peerID string
		rttMs  int64
		urlsA  []string
		urlsC  []string
	}
	var cands []cand
	for _, v := range f.routes.Views(nil) {
		if v.IsSelf || v.State != model.ClusterNodeOnline || excluded[v.PeerID] {
			continue
		}
		if !hasStrFold(v.Infra, model.ClusterInfraRelay) {
			continue
		}
		rawURLs := v.RelayURLs
		if len(rawURLs) == 0 {
			rawURLs = v.ControlAddrs
		}
		uA, uC, ok := evalRelay(v.RelayTransportPolicy, rawURLs)
		if !ok {
			continue
		}
		rtt := v.RTTMs
		if rtt <= 0 {
			rtt = 1000
		}
		cands = append(cands, cand{peerID: v.PeerID, rttMs: rtt, urlsA: uA, urlsC: uC})
	}
	if len(cands) == 0 {
		return "", nil, nil, ""
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].rttMs != cands[j].rttMs {
			return cands[i].rttMs < cands[j].rttMs
		}
		return cands[i].peerID < cands[j].peerID
	})
	return cands[0].peerID, cands[0].urlsA, cands[0].urlsC, ""
}

type nonDirectStagePlan struct {
	mode              string
	allowFallback     bool
	relayDeniedReason string
	natReason         string
	stageProtos       []string
	preferredProto    string
	relayPeerID       string
	relayURLsA        []string
	relayURLsC        []string
}

func isPolicyBlockReason(reason string) bool {
	return reason == "caller_denied" || reason == "receiver_denied" || reason == "proto_conflict"
}

func (f *FederationDriver) planNonDirectStages(
	reqMode string,
	polA, polC model.ClusterTransportPolicy,
	sigProtos, reqProtoFilter, excludeRelays []string,
	hintsA, hintsC map[string]string,
) (nonDirectStagePlan, error) {
	p2pRes := NegotiateTransportStage(polA.P2P, polC.P2P, sigProtos, defaultP2PProtoOrder)

	var (
		relayPeerID       string
		relayURLsA        []string
		relayURLsC        []string
		relayDeniedReason string
	)
	if reqMode != "p2p" {
		relayPeerID, relayURLsA, relayURLsC, relayDeniedReason = f.selectRelayPeerWithPolicy(polA.Relay, polC.Relay, excludeRelays)
		if len(reqProtoFilter) > 0 && relayPeerID != "" {
			relayURLsA = filterURLsMatchingProtos(relayURLsA, reqProtoFilter)
			relayURLsC = filterURLsMatchingProtos(relayURLsC, reqProtoFilter)
			if len(relayURLsA) == 0 || len(relayURLsC) == 0 {
				relayPeerID = ""
				relayURLsA = nil
				relayURLsC = nil
			}
		}
	}

	var out nonDirectStagePlan
	out.relayPeerID = relayPeerID
	out.relayURLsA = relayURLsA
	out.relayURLsC = relayURLsC
	out.relayDeniedReason = relayDeniedReason

	switch reqMode {
	case "relay":
		if relayDeniedReason != "" {
			return out, fmt.Errorf("%w: relay stage blocked (%s)", ErrPolicyDenied, relayDeniedReason)
		}
		if relayPeerID == "" || len(relayURLsA) == 0 || len(relayURLsC) == 0 {
			return out, fmt.Errorf("%w: no online relay peer matches transport policy", ErrRelayUnavailable)
		}
		out.mode = "relay"
		out.stageProtos = normalizeSupportedProtocols(relayURLsA)
		return out, nil

	case "p2p":
		if !p2pRes.Allowed {
			if isPolicyBlockReason(p2pRes.Reason) {
				return out, fmt.Errorf("%w: p2p stage blocked (%s)", ErrPolicyDenied, p2pRes.Reason)
			}
			return out, fmt.Errorf("%w: signal peer does not support required p2p protocol (%s)", ErrP2PFailed, p2pRes.Reason)
		}
		if allProtosDoubleSymmetric(p2pRes.Protos, hintsA, hintsC) {
			f.dataMetrics.recordSymmetricSkip(p2pRes.Protos)
			return out, fmt.Errorf("%w: double-symmetric NAT across all supported protocols %v", ErrP2PFailed, p2pRes.Protos)
		}
		out.mode = "p2p"
		out.stageProtos = preferNonSymmetricProtosStable(p2pRes.Protos, hintsA, hintsC)
		if p2pRes.Preferred != "" && len(out.stageProtos) > 0 && strings.EqualFold(out.stageProtos[0], p2pRes.Preferred) {
			out.preferredProto = p2pRes.Preferred
		}
		return out, nil

	default: // "auto"
		p2pDoubleSym := p2pRes.Allowed && allProtosDoubleSymmetric(p2pRes.Protos, hintsA, hintsC)
		if p2pDoubleSym {
			f.dataMetrics.recordSymmetricSkip(p2pRes.Protos)
		}
		if p2pRes.Allowed && !p2pDoubleSym {
			out.mode = "p2p"
			out.stageProtos = preferNonSymmetricProtosStable(p2pRes.Protos, hintsA, hintsC)
			if p2pRes.Preferred != "" && len(out.stageProtos) > 0 && strings.EqualFold(out.stageProtos[0], p2pRes.Preferred) {
				out.preferredProto = p2pRes.Preferred
			}
			out.allowFallback = relayPeerID != "" && len(relayURLsA) > 0 && len(relayURLsC) > 0
			return out, nil
		}
		if relayDeniedReason != "" {
			return out, fmt.Errorf("%w: relay fallback blocked (%s)", ErrPolicyDenied, relayDeniedReason)
		}
		if relayPeerID == "" || len(relayURLsA) == 0 || len(relayURLsC) == 0 {
			if !p2pRes.Allowed && isPolicyBlockReason(p2pRes.Reason) {
				return out, fmt.Errorf("%w: p2p stage blocked (%s) and no compatible relay available", ErrPolicyDenied, p2pRes.Reason)
			}
			return out, fmt.Errorf("%w: double-symmetric NAT or p2p unavailable and no relay peer available", ErrRelayUnavailable)
		}
		out.mode = "relay"
		out.stageProtos = normalizeSupportedProtocols(relayURLsA)
		if p2pDoubleSym {
			out.natReason = "double_symmetric_nat"
		} else {
			out.natReason = "p2p_" + p2pRes.Reason
		}
		return out, nil
	}
}
