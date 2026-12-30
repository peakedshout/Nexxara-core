package kernel

import (
	"sort"
	"strings"
)

// PeerAdmissionRequest carries verified peer identity and connection context when a peer
// attempts to join cluster signaling/relay/data or interact with the Cluster control plane.
type PeerAdmissionRequest struct {
	Scope        string            `json:"scope"` // "signal" | "cluster"
	PeerID       string            `json:"peerId"`
	NodeName     string            `json:"nodeName,omitempty"`
	Tier         string            `json:"tier,omitempty"`  // seed | member | leaf
	Infra        []string          `json:"infra,omitempty"` // signal, relay, hop
	ClusterToken string            `json:"clusterToken,omitempty"`
	RemoteAddr   string            `json:"remoteAddr,omitempty"`
	Attrs        map[string]string `json:"attrs,omitempty"`
}

// PeerAdmissionDecision is returned by a PeerAdmissionHook to admit or reject a peer
// and optionally attach per-peer quota or routing attributes (e.g. blacklist/whitelist, billing/VIP tier).
type PeerAdmissionDecision struct {
	Allowed      bool              `json:"allowed"`
	Reason       string            `json:"reason,omitempty"`
	RateLimitBps int64             `json:"rateLimitBps,omitempty"`
	Attrs        map[string]string `json:"attrs,omitempty"`
}

// PeerAdmissionHook evaluates dynamic device/node admission (blacklist, whitelist, account expiry,
// device quota, tenant membership, or VIP relay eligibility) without embedding policy logic in core
// or cluster routing protocol packages.
type PeerAdmissionHook func(req PeerAdmissionRequest) PeerAdmissionDecision

// DialPolicyHook evaluates whether fromPeerID is permitted to establish a signaling/relay
// session to toPeerID (Pairwise ACL enforced by cluster signaling).
type DialPolicyHook func(fromPeerID, toPeerID string) error

// PeerKickHook forcefully disconnects an active peer from a signaling/cluster subsystem
// so ReverseRpc streams and Control-Tethered P2P sessions tear down immediately.
type PeerKickHook func(peerID, reason string) bool

// RegisterPeerAdmission registers a dynamic device/node admission hook and returns an unregister function.
func (r *Registry) RegisterPeerAdmission(name string, fn PeerAdmissionHook) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.peerAdmissions[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.peerAdmissions, name)
		r.mu.Unlock()
	}
}

// AdmitPeer evaluates all registered PeerAdmissionHooks in deterministic name order.
// Returns Allowed=true immediately when no hooks are registered.
func (r *Registry) AdmitPeer(req PeerAdmissionRequest) PeerAdmissionDecision {
	r.mu.RLock()
	if len(r.peerAdmissions) == 0 {
		r.mu.RUnlock()
		return PeerAdmissionDecision{Allowed: true}
	}
	names := make([]string, 0, len(r.peerAdmissions))
	for k := range r.peerAdmissions {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]PeerAdmissionHook, 0, len(names))
	for _, k := range names {
		hooks = append(hooks, r.peerAdmissions[k])
	}
	r.mu.RUnlock()

	merged := PeerAdmissionDecision{Allowed: true}
	for _, fn := range hooks {
		dec := fn(req)
		if !dec.Allowed {
			return dec
		}
		if dec.RateLimitBps > 0 && (merged.RateLimitBps == 0 || dec.RateLimitBps < merged.RateLimitBps) {
			merged.RateLimitBps = dec.RateLimitBps
		}
		if len(dec.Attrs) > 0 {
			if merged.Attrs == nil {
				merged.Attrs = make(map[string]string, len(dec.Attrs))
			}
			for k, v := range dec.Attrs {
				merged.Attrs[k] = v
			}
		}
	}
	return merged
}

// RegisterDialPolicyHook registers a Pairwise ACL evaluator invoked by cluster signaling
// before forwarding P2P dial offers or allocating E2EE Relay sessions.
func (r *Registry) RegisterDialPolicyHook(name string, fn DialPolicyHook) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.dialPolicies[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.dialPolicies, name)
		r.mu.Unlock()
	}
}

// CheckDialPolicy evaluates all registered DialPolicyHooks in deterministic name order.
func (r *Registry) CheckDialPolicy(fromPeerID, toPeerID string) error {
	r.mu.RLock()
	if len(r.dialPolicies) == 0 {
		r.mu.RUnlock()
		return nil
	}
	names := make([]string, 0, len(r.dialPolicies))
	for k := range r.dialPolicies {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]DialPolicyHook, 0, len(names))
	for _, k := range names {
		hooks = append(hooks, r.dialPolicies[k])
	}
	r.mu.RUnlock()

	for _, fn := range hooks {
		if err := fn(fromPeerID, toPeerID); err != nil {
			return err
		}
	}
	return nil
}

// RegisterPeerKickHook registers a subsystem disconnect executor invoked when a peer is kicked,
// blacklisted, removed from a whitelist, or revoked by CRL, returning an unregister function.
func (r *Registry) RegisterPeerKickHook(name string, fn PeerKickHook) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.peerKickHooks[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.peerKickHooks, name)
		r.mu.Unlock()
	}
}

// KickPeer invokes all registered PeerKickHooks in deterministic order and reports whether any
// subsystem disconnected an active session for peerID.
func (r *Registry) KickPeer(peerID, reason string) bool {
	if strings.TrimSpace(peerID) == "" {
		return false
	}
	r.mu.RLock()
	if len(r.peerKickHooks) == 0 {
		r.mu.RUnlock()
		return false
	}
	names := make([]string, 0, len(r.peerKickHooks))
	for k := range r.peerKickHooks {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]PeerKickHook, 0, len(names))
	for _, k := range names {
		hooks = append(hooks, r.peerKickHooks[k])
	}
	r.mu.RUnlock()

	kicked := false
	for _, fn := range hooks {
		if fn(peerID, reason) {
			kicked = true
		}
	}
	return kicked
}
