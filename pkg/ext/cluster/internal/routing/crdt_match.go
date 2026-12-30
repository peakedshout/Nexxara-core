package routing

import (
	"fmt"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const DefaultDataEndpoint = "default"

// HasStrFold reports whether slice contains target case-insensitively.
func HasStrFold(slice []string, target string) bool {
	for _, item := range slice {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func hasEndpointTransport(eps []model.ClusterEndpoint, tr string) bool {
	for i := range eps {
		if strings.EqualFold(eps[i].Transport, tr) {
			return true
		}
	}
	return false
}

// Resolve selects a healthy online peer matching a canonical logical target:
//   - "egress:<name|tag|*|any>"
//   - "service:<name>"
//   - "hop:<tag|name|peer|*|any>"
//   - "signal:<tag|name|peer|*|any>"
//   - "relay:<tag|name|peer|*|any>"
//   - "tag:<tagName>"
//   - "peer:<peerId|nodeName>"
func (t *RouteTable) Resolve(target, selector string) (*model.ClusterRouteRecord, error) {
	chosen, _, err := t.resolve(target, selector, false)
	return chosen, err
}

// ResolveWithCandidates selects a healthy online peer matching target and also returns
// the deterministically sorted slice of online candidates evaluated by the selector.
func (t *RouteTable) ResolveWithCandidates(target, selector string) (*model.ClusterRouteRecord, []RouteCandidate, error) {
	return t.resolve(target, selector, true)
}

// ResolveTargetSummary resolves target using selector and returns ONLY the winning
// peerID and concrete endpoint without deep-cloning the ClusterRouteRecord (zero-alloc
// fast path for pooled 0ms data-bus stream opens).
func (t *RouteTable) ResolveTargetSummary(target, selector, explicitEndpoint string) (peerID, concreteEP string, err error) {
	rec, err := t.resolveFastRef(target, selector)
	if err != nil {
		return "", "", err
	}
	ep := explicitEndpoint
	if resolved := ResolveConcreteEndpointForRecord(rec, target, explicitEndpoint); resolved != "" {
		ep = resolved
	}
	return rec.PeerID, ep, nil
}

func (t *RouteTable) resolveFastRef(target, selector string) (*model.ClusterRouteRecord, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, ErrTargetNotFound
	}
	kind, val, ok := strings.Cut(target, ":")
	if !ok {
		return nil, ErrTargetNotFound
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	val = strings.TrimSpace(val)
	sel := strings.TrimSpace(selector)

	// Fast path 1: default lowest_rtt -> O(N) min-scan, zero slice alloc, zero sort.
	if !customLowestRTT.Load() && (sel == "" || strings.EqualFold(sel, "lowest_rtt")) {
		sorted := t.rlockSortedOnline()
		var (
			bestRec *model.ClusterRouteRecord
			bestRTT int64
		)
		for _, e := range sorted {
			if t.revoked[e.rec.PeerID] || e.effectiveState() != model.ClusterNodeOnline {
				continue
			}
			if !matchesLogicalTarget(e.rec, kind, val) {
				continue
			}
			if bestRec == nil {
				bestRec = e.rec
				bestRTT = e.rttMs
				continue
			}
			if e.rttMs > 0 && (bestRTT == 0 || e.rttMs < bestRTT) {
				bestRec = e.rec
				bestRTT = e.rttMs
			}
		}
		t.mu.RUnlock()
		if bestRec == nil {
			return nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
		}
		return bestRec, nil
	}

	// Fast path 2: default round_robin -> O(N) two-pass indexed pick over cached sorted online
	// slice, zero slice alloc and zero O(N log N) sort.
	if !customRoundRobin.Load() && strings.EqualFold(sel, "round_robin") {
		sorted := t.rlockSortedOnline()
		matched := 0
		for _, e := range sorted {
			if !t.revoked[e.rec.PeerID] && e.effectiveState() == model.ClusterNodeOnline && matchesLogicalTarget(e.rec, kind, val) {
				matched++
			}
		}
		if matched == 0 {
			t.mu.RUnlock()
			return nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
		}
		pick := int((t.rrCursor.Add(1) - 1) % uint64(matched))
		var chosen *model.ClusterRouteRecord
		seen := 0
		for _, e := range sorted {
			if !t.revoked[e.rec.PeerID] && e.effectiveState() == model.ClusterNodeOnline && matchesLogicalTarget(e.rec, kind, val) {
				if seen == pick {
					chosen = e.rec
					break
				}
				seen++
			}
		}
		t.mu.RUnlock()
		if chosen == nil {
			return nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
		}
		return chosen, nil
	}

	// Generic selector path: reuse cached sorted online slice (no O(N log N) sort needed).
	sorted := t.rlockSortedOnline()
	candidates := make([]RouteCandidate, 0, min(len(sorted), 16))
	for _, e := range sorted {
		if t.revoked[e.rec.PeerID] || e.effectiveState() != model.ClusterNodeOnline {
			continue
		}
		if matchesLogicalTarget(e.rec, kind, val) {
			candidates = append(candidates, RouteCandidate{
				Record: e.rec,
				RTTMs:  e.rttMs,
			})
		}
	}
	t.mu.RUnlock()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
	}
	chosen, err := runRouteSelector(selector, candidates, func() uint64 {
		return t.rrCursor.Add(1) - 1
	})
	if err != nil {
		return nil, err
	}
	return chosen.Record, nil
}

func (t *RouteTable) resolve(target, selector string, returnCandidates bool) (*model.ClusterRouteRecord, []RouteCandidate, error) {
	if !returnCandidates {
		rec, err := t.resolveFastRef(target, selector)
		if err != nil {
			return nil, nil, err
		}
		return CloneRouteRecord(rec), nil, nil
	}

	target = strings.TrimSpace(target)
	if target == "" {
		return nil, nil, ErrTargetNotFound
	}
	kind, val, ok := strings.Cut(target, ":")
	if !ok {
		return nil, nil, ErrTargetNotFound
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	val = strings.TrimSpace(val)

	sorted := t.rlockSortedOnline()
	candidates := make([]RouteCandidate, 0, min(len(sorted), 16))
	for _, e := range sorted {
		if t.revoked[e.rec.PeerID] || e.effectiveState() != model.ClusterNodeOnline {
			continue
		}
		if matchesLogicalTarget(e.rec, kind, val) {
			candidates = append(candidates, RouteCandidate{
				Record: e.rec,
				RTTMs:  e.rttMs,
			})
		}
	}
	t.mu.RUnlock()

	if len(candidates) == 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrTargetNotFound, target)
	}
	chosen, err := runRouteSelector(selector, candidates, func() uint64 {
		return t.rrCursor.Add(1) - 1
	})
	if err != nil {
		return nil, nil, err
	}
	cloned := make([]RouteCandidate, len(candidates))
	for i := range candidates {
		cloned[i] = RouteCandidate{
			Record: CloneRouteRecord(candidates[i].Record),
			RTTMs:  candidates[i].RTTMs,
		}
	}
	return CloneRouteRecord(chosen.Record), cloned, nil
}

func matchNameGlobFold(pattern, candidate string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "*" || strings.EqualFold(pattern, "any") {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.ToLower(strings.TrimSuffix(pattern, "*"))
		return strings.HasPrefix(strings.ToLower(candidate), prefix)
	}
	return strings.EqualFold(candidate, pattern)
}

func MatchExportForTarget(rec *model.ClusterRouteRecord, targetBase string) *model.ClusterExport {
	if rec == nil {
		return nil
	}
	kind, val, ok := strings.Cut(strings.TrimSpace(targetBase), ":")
	if !ok {
		return nil
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	val = strings.TrimSpace(val)
	switch kind {
	case "egress":
		for i := range rec.Exports {
			exp := &rec.Exports[i]
			if exp.Kind != model.ClusterExportEgress {
				continue
			}
			if matchNameGlobFold(val, exp.Name) || HasStrFold(exp.Tags, val) || HasStrFold(rec.Tags, val) {
				return exp
			}
		}
	case "service":
		for i := range rec.Exports {
			exp := &rec.Exports[i]
			if exp.Kind != model.ClusterExportService {
				continue
			}
			if matchNameGlobFold(val, exp.Name) {
				return exp
			}
		}
	}
	return nil
}

func IsWildcardEndpoint(ep string) bool {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return false
	}
	if strings.Contains(ep, "*") {
		return true
	}
	_, val, ok := strings.Cut(ep, ":")
	return ok && strings.EqualFold(strings.TrimSpace(val), "any")
}

func ConcreteEndpointFromExport(exp *model.ClusterExport) string {
	if exp == nil {
		return ""
	}
	if k := strings.TrimSpace(exp.EndpointKey); k != "" {
		return k
	}
	if exp.Kind != "" && exp.Name != "" {
		return string(exp.Kind) + ":" + exp.Name
	}
	return ""
}

func ResolveConcreteEndpointForRecord(rec *model.ClusterRouteRecord, baseTarget, explicitEndpoint string) string {
	ep := strings.TrimSpace(explicitEndpoint)
	if ep != "" && !IsWildcardEndpoint(ep) {
		return ep
	}
	if matched := MatchExportForTarget(rec, baseTarget); matched != nil {
		if concrete := ConcreteEndpointFromExport(matched); concrete != "" {
			return concrete
		}
	}
	baseLower := strings.ToLower(strings.TrimSpace(baseTarget))
	if (strings.HasPrefix(baseLower, "egress:") || strings.HasPrefix(baseLower, "service:")) && !IsWildcardEndpoint(baseTarget) {
		return strings.TrimSpace(baseTarget)
	}
	if rec != nil && len(rec.Exports) == 1 {
		if concrete := ConcreteEndpointFromExport(&rec.Exports[0]); concrete != "" {
			return concrete
		}
	}
	return DefaultDataEndpoint
}

func matchesLogicalTarget(rec *model.ClusterRouteRecord, kind, val string) bool {
	isWildcard := val == "" || val == "*" || strings.EqualFold(val, "any")
	switch kind {
	case "peer":
		return rec.PeerID == val || rec.NodeName == val
	case "egress":
		for _, exp := range rec.Exports {
			if exp.Kind != model.ClusterExportEgress {
				continue
			}
			if isWildcard || matchNameGlobFold(val, exp.Name) || HasStrFold(exp.Tags, val) || HasStrFold(rec.Tags, val) {
				return true
			}
		}
	case "service":
		for _, exp := range rec.Exports {
			if exp.Kind != model.ClusterExportService {
				continue
			}
			if isWildcard || matchNameGlobFold(val, exp.Name) {
				return true
			}
		}
	case "hop":
		if !HasStrFold(rec.Infra, model.ClusterInfraHop) {
			return false
		}
		return isWildcard || rec.PeerID == val || strings.EqualFold(rec.NodeName, val) || HasStrFold(rec.Tags, val)
	case "signal":
		if !HasStrFold(rec.Infra, model.ClusterInfraSignal) {
			return false
		}
		return isWildcard || rec.PeerID == val || strings.EqualFold(rec.NodeName, val) || HasStrFold(rec.Tags, val)
	case "relay":
		if !HasStrFold(rec.Infra, model.ClusterInfraRelay) {
			return false
		}
		return isWildcard || rec.PeerID == val || strings.EqualFold(rec.NodeName, val) || HasStrFold(rec.Tags, val)
	case "tag":
		if HasStrFold(rec.Tags, val) {
			return true
		}
		for _, exp := range rec.Exports {
			if HasStrFold(exp.Tags, val) {
				return true
			}
		}
	}
	return false
}

func compareVersion(e1 int64, s1 uint64, e2 int64, s2 uint64) int {
	if e1 != e2 {
		if e1 > e2 {
			return 1
		}
		return -1
	}
	if s1 != s2 {
		if s1 > s2 {
			return 1
		}
		return -1
	}
	return 0
}

func statePrecedence(st model.ClusterNodeState) int {
	switch st {
	case model.ClusterNodeRevoked:
		return 6
	case model.ClusterNodeLeft:
		return 5
	case model.ClusterNodeOnline:
		return 4
	case model.ClusterNodeDegraded:
		return 3
	case model.ClusterNodeAbsent:
		return 2
	case model.ClusterNodeOffline:
		return 1
	default:
		return 0
	}
}

func CloneExports(in []model.ClusterExport) []model.ClusterExport {
	if len(in) == 0 {
		return nil
	}
	out := make([]model.ClusterExport, len(in))
	for i, e := range in {
		cp := e
		cp.Tags = append([]string(nil), e.Tags...)
		cp.TransportPolicy = e.TransportPolicy.Clone()
		out[i] = cp
	}
	return out
}

func CloneRouteRecord(rec *model.ClusterRouteRecord) *model.ClusterRouteRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.PublicKey = append([]byte(nil), rec.PublicKey...)
	cp.CertPEM = append([]byte(nil), rec.CertPEM...)
	cp.Infra = append([]string(nil), rec.Infra...)
	cp.Exports = CloneExports(rec.Exports)
	cp.Tags = append([]string(nil), rec.Tags...)
	cp.Features = append([]string(nil), rec.Features...)
	cp.ControlAddrs = append([]string(nil), rec.ControlAddrs...)
	cp.AuxProbeURLs = append([]string(nil), rec.AuxProbeURLs...)
	cp.RelayURLs = append([]string(nil), rec.RelayURLs...)
	if rec.Mux != nil {
		m := *rec.Mux
		cp.Mux = &m
	}
	if rec.RelayMux != nil {
		rm := *rec.RelayMux
		cp.RelayMux = &rm
	}
	cp.TransportPolicy = rec.TransportPolicy.Clone()
	cp.DataEndpoints = append([]model.ClusterEndpoint(nil), rec.DataEndpoints...)
	cp.Signature = append([]byte(nil), rec.Signature...)
	return &cp
}
