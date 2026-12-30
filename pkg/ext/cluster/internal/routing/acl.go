package routing

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func policyBundleSigningPayload(b *model.ClusterPolicyBundle) ([]byte, error) {
	cp := *b
	cp.Signature = nil
	if !cp.IssuedAt.IsZero() {
		cp.IssuedAt = cp.IssuedAt.UTC().Truncate(time.Second)
	}
	return json.Marshal(&cp)
}

// SignPolicyBundle signs a versioned ACL policy bundle using a seed peer's Ed25519 identity.
func SignPolicyBundle(seedID *identity.Identity, b *model.ClusterPolicyBundle) error {
	if seedID == nil || len(seedID.PrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("cluster: invalid seed identity for policy signing")
	}
	if b == nil {
		return fmt.Errorf("cluster: nil policy bundle")
	}
	b.IssuerPeerID = seedID.PeerID
	b.IssuerPubKey = append([]byte(nil), seedID.PublicKey...)
	if b.IssuedAt.IsZero() {
		b.IssuedAt = time.Now().UTC().Truncate(time.Second)
	} else {
		b.IssuedAt = b.IssuedAt.UTC().Truncate(time.Second)
	}
	payload, err := policyBundleSigningPayload(b)
	if err != nil {
		return err
	}
	b.Signature = ed25519.Sign(seedID.PrivateKey, payload)
	return nil
}

// VerifyPolicyBundle validates that b is authentically signed by a trusted seed in trustedSeeds.
func VerifyPolicyBundle(b *model.ClusterPolicyBundle, trustedSeeds map[string]ed25519.PublicKey) error {
	if b == nil {
		return fmt.Errorf("cluster: nil policy bundle")
	}
	if len(b.IssuerPubKey) != ed25519.PublicKeySize || len(b.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("cluster: malformed policy bundle signature")
	}
	derived := identity.PeerIDFromPublicKey(ed25519.PublicKey(b.IssuerPubKey))
	if derived != b.IssuerPeerID {
		return fmt.Errorf("cluster: policy issuer %q does not match pubkey %q", b.IssuerPeerID, derived)
	}
	if len(trustedSeeds) == 0 {
		return fmt.Errorf("cluster: no trusted seed public keys available to verify policy bundle")
	}
	pub, ok := trustedSeeds[b.IssuerPeerID]
	if !ok || !ed25519.PublicKey(b.IssuerPubKey).Equal(pub) {
		return fmt.Errorf("cluster: policy issuer %s is not a trusted seed", b.IssuerPeerID)
	}
	payload, err := policyBundleSigningPayload(b)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(b.IssuerPubKey), payload, b.Signature) {
		return fmt.Errorf("cluster: invalid policy bundle signature from %s", b.IssuerPeerID)
	}
	return nil
}

// MatchACLForPeer returns all ACL rules applying to the given peer identity/name/tags.
func MatchACLForPeer(peerID, nodeName string, tags []string, acls []model.ClusterACLRule) []model.ClusterACLRule {
	var matched []model.ClusterACLRule
	for _, rule := range acls {
		if aclRuleMatchesSubject(rule, peerID, nodeName, tags) {
			matched = append(matched, rule)
		}
	}
	return matched
}

func aclRuleMatchesSubject(rule model.ClusterACLRule, peerID, nodeName string, tags []string) bool {
	if len(rule.SubjectPeers) == 0 && len(rule.SubjectTags) == 0 {
		return true
	}
	for _, sp := range rule.SubjectPeers {
		sp = strings.TrimSpace(sp)
		if sp == "*" || sp == peerID || (nodeName != "" && strings.EqualFold(sp, nodeName)) {
			return true
		}
	}
	for _, st := range rule.SubjectTags {
		st = strings.TrimSpace(st)
		if st == "*" || HasStrFold(tags, st) {
			return true
		}
	}
	return false
}

// CheckSignalAllowed verifies whether leaf is permitted to land on the given signal/seed landing peer.
// Returns true when no matched ACL restricts AllowSignals, or when at least one matched rule allows it.
func CheckSignalAllowed(leafPeerID, leafName string, leafTags []string, landingPeerID, landingName string, landingTags []string, acls []model.ClusterACLRule) bool {
	matched := MatchACLForPeer(leafPeerID, leafName, leafTags, acls)
	if len(matched) == 0 {
		return len(acls) == 0
	}
	hasRestriction := false
	for _, r := range matched {
		if len(r.AllowSignals) == 0 {
			return true
		}
		hasRestriction = true
		for _, c := range r.AllowSignals {
			if matchPeerPattern(c, landingPeerID, landingName, landingTags) {
				return true
			}
		}
	}
	return !hasRestriction
}

// CheckTempExportAllowed reports whether ACLs explicitly permit this leaf to register proxy-endorsed temporary exports.
func CheckTempExportAllowed(leafPeerID, leafName string, leafTags []string, acls []model.ClusterACLRule) bool {
	for _, r := range MatchACLForPeer(leafPeerID, leafName, leafTags, acls) {
		if r.AllowTempExport {
			return true
		}
	}
	return false
}

// ScopeRecordsForLeaf computes the minimal, policy-filtered route view for an untrusted leaf peer,
// along with the corresponding authorized export tuples, allowed hops, and quota tag for grant signing.
// Zero-trust default: if ACLs are empty, a leaf sees NO business exports and NO hops (default deny).
func ScopeRecordsForLeaf(
	leafPeerID, leafName string,
	leafTags []string,
	acls []model.ClusterACLRule,
	backbone []*model.ClusterRouteRecord,
	tempExports []*model.ClusterRouteRecord,
) (scoped []*model.ClusterRouteRecord, allowExports []model.ClusterGrantExport, allowHops []string, quota string) {
	matched := MatchACLForPeer(leafPeerID, leafName, leafTags, acls)
	if len(matched) == 0 {
		return nil, nil, nil, ""
	}

	var exportPatterns []string
	var hopPatterns []string
	var signalPatterns []string
	restrictSignal := true
	for _, r := range matched {
		exportPatterns = append(exportPatterns, r.AllowExports...)
		hopPatterns = append(hopPatterns, r.AllowHops...)
		if len(r.AllowSignals) == 0 {
			restrictSignal = false
		} else {
			signalPatterns = append(signalPatterns, r.AllowSignals...)
		}
		if quota == "" && strings.TrimSpace(r.Quota) != "" {
			quota = strings.TrimSpace(r.Quota)
		}
	}

	hopSet := make(map[string]struct{})
	seenExport := make(map[string]struct{})
	allCandidates := make([]*model.ClusterRouteRecord, 0, len(backbone)+len(tempExports))
	allCandidates = append(allCandidates, backbone...)
	allCandidates = append(allCandidates, tempExports...)

	for _, rec := range allCandidates {
		if rec == nil || rec.PeerID == "" || rec.PeerID == leafPeerID || rec.State != model.ClusterNodeOnline {
			continue
		}

		// Filter permitted exports (even within a multi-export peer, unauthorized exports are stripped).
		var keptExports []model.ClusterExport
		for _, exp := range rec.Exports {
			if matchExportPatterns(exportPatterns, rec, exp) {
				keptExports = append(keptExports, exp)
				ek := rec.PeerID + "|" + string(exp.Kind) + "|" + strings.ToLower(exp.Name) + "|" + exp.EndpointKey
				if _, dup := seenExport[ek]; !dup {
					seenExport[ek] = struct{}{}
					epKey := ConcreteEndpointFromExport(&exp)
					allowExports = append(allowExports, model.ClusterGrantExport{
						PeerID:      rec.PeerID,
						Kind:        exp.Kind,
						Name:        exp.Name,
						EndpointKey: epKey,
					})
				}
			}
		}

		// Filter permitted infra capabilities visible to this leaf.
		var keptInfra []string
		if HasStrFold(rec.Infra, model.ClusterInfraHop) && matchAnyPeerPattern(hopPatterns, rec.PeerID, rec.NodeName, rec.Tags) {
			keptInfra = append(keptInfra, model.ClusterInfraHop)
			hopSet[rec.PeerID] = struct{}{}
		}
		if HasStrFold(rec.Infra, model.ClusterInfraSignal) {
			if !restrictSignal || matchAnyPeerPattern(signalPatterns, rec.PeerID, rec.NodeName, rec.Tags) {
				keptInfra = append(keptInfra, model.ClusterInfraSignal)
			}
		}
		if HasStrFold(rec.Infra, model.ClusterInfraRelay) {
			if !restrictSignal || matchAnyPeerPattern(signalPatterns, rec.PeerID, rec.NodeName, rec.Tags) {
				keptInfra = append(keptInfra, model.ClusterInfraRelay)
			}
		}

		// Omit any peer that provides neither permitted exports nor permitted hop/signal/relay infra.
		if len(keptExports) == 0 && len(keptInfra) == 0 {
			continue
		}

		viewRec := CloneRouteRecord(rec)
		viewRec.Exports = CloneExports(keptExports)
		viewRec.Infra = keptInfra
		scoped = append(scoped, viewRec)
	}

	for pid := range hopSet {
		allowHops = append(allowHops, pid)
	}
	sort.Strings(allowHops)
	sort.Slice(scoped, func(i, j int) bool { return scoped[i].PeerID < scoped[j].PeerID })
	return scoped, allowExports, allowHops, quota
}

// CheckPairwiseDial evaluates signaling / P2P Pairwise ACL between fromPeer and toPeer.
// Backbone peers (seed/member) are permitted unless revoked; leaf peers may only dial peers
// authorized by ACL (via an allowed export, allowed hop, or allowed signal/relay peer).
func CheckPairwiseDial(
	fromPeerID string,
	fromTier model.ClusterTier,
	fromName string,
	fromTags []string,
	toRec *model.ClusterRouteRecord,
	acls []model.ClusterACLRule,
) error {
	return CheckPairwiseDialEndpoint(fromPeerID, fromTier, fromName, fromTags, toRec, "", acls)
}

// CheckPairwiseDialEndpoint evaluates signaling / P2P Pairwise ACL between fromPeer and toPeer
// and, when endpointKey is a concrete export endpoint ("egress:*" or "service:*"), requires that
// the leaf's ACL specifically authorizes that export rather than merely another export or infra role.
func CheckPairwiseDialEndpoint(
	fromPeerID string,
	fromTier model.ClusterTier,
	fromName string,
	fromTags []string,
	toRec *model.ClusterRouteRecord,
	endpointKey string,
	acls []model.ClusterACLRule,
) error {
	if fromTier == model.ClusterTierSeed || fromTier == model.ClusterTierMember {
		return nil
	}
	if toRec == nil {
		return fmt.Errorf("%w: target peer unknown", ErrPairwiseACLDenied)
	}
	// Never allow leaf-to-leaf unauthorized lateral dials unless explicitly backed by a proxy-endorsed export.
	scoped, allowExports, allowHops, _ := ScopeRecordsForLeaf(fromPeerID, fromName, fromTags, acls, []*model.ClusterRouteRecord{toRec}, nil)
	if len(scoped) == 0 {
		return fmt.Errorf("%w: leaf %s cannot dial %s", ErrPairwiseACLDenied, fromPeerID, toRec.PeerID)
	}
	ep := strings.TrimSpace(endpointKey)
	if ep == "" || ep == "default" {
		for _, h := range allowHops {
			if h == toRec.PeerID || h == "*" {
				return nil
			}
		}
		for _, ae := range allowExports {
			if ae.PeerID == toRec.PeerID {
				return nil
			}
		}
		return fmt.Errorf("%w: leaf %s has no export or hop authorization on %s", ErrPairwiseACLDenied, fromPeerID, toRec.PeerID)
	}
	for _, ae := range allowExports {
		if ae.PeerID != toRec.PeerID {
			continue
		}
		allowedEP := strings.TrimSpace(ae.EndpointKey)
		if allowedEP == "" && ae.Kind != "" && ae.Name != "" {
			allowedEP = string(ae.Kind) + ":" + ae.Name
		}
		if allowedEP != "" && strings.EqualFold(allowedEP, ep) {
			return nil
		}
		if !strings.Contains(ep, ":") && ae.Name != "" && strings.EqualFold(ae.Name, ep) {
			return nil
		}
	}
	return fmt.Errorf("%w: leaf %s is not authorized for endpoint %q on %s", ErrPairwiseACLDenied, fromPeerID, ep, toRec.PeerID)
}

func matchExportPatterns(patterns []string, rec *model.ClusterRouteRecord, exp model.ClusterExport) bool {
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		kind, val, hasColon := strings.Cut(p, ":")
		if !hasColon {
			if strings.EqualFold(exp.Name, p) {
				return true
			}
			continue
		}
		kind = strings.ToLower(strings.TrimSpace(kind))
		val = strings.TrimSpace(val)
		isWild := val == "" || val == "*" || strings.EqualFold(val, "any")
		switch kind {
		case "egress":
			if exp.Kind == model.ClusterExportEgress && (isWild || strings.EqualFold(exp.Name, val) || HasStrFold(exp.Tags, val) || HasStrFold(rec.Tags, val)) {
				return true
			}
		case "service":
			if exp.Kind == model.ClusterExportService && (isWild || strings.EqualFold(exp.Name, val)) {
				return true
			}
		case "tag":
			if HasStrFold(exp.Tags, val) || HasStrFold(rec.Tags, val) {
				return true
			}
		case "peer":
			if rec.PeerID == val || strings.EqualFold(rec.NodeName, val) {
				return true
			}
		}
	}
	return false
}

func matchAnyPeerPattern(patterns []string, peerID, nodeName string, tags []string) bool {
	for _, p := range patterns {
		if matchPeerPattern(p, peerID, nodeName, tags) {
			return true
		}
	}
	return false
}

func matchPeerPattern(pattern, peerID, nodeName string, tags []string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if p == "*" || p == peerID || (nodeName != "" && strings.EqualFold(p, nodeName)) {
		return true
	}
	if strings.HasPrefix(strings.ToLower(p), "tag:") {
		return HasStrFold(tags, strings.TrimSpace(p[4:]))
	}
	if strings.HasPrefix(strings.ToLower(p), "peer:") {
		v := strings.TrimSpace(p[5:])
		return v == peerID || (nodeName != "" && strings.EqualFold(v, nodeName))
	}
	return false
}
