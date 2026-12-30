package model

import (
	"fmt"
	"strings"
)

// ClusterTransportRule governs allowed data-plane transport protocols and preference for one
// stage (direct, p2p, or relay). Empty ("") inherits from the parent scope (node default -> auto).
type ClusterTransportRule string

const (
	TransportRuleInherit   ClusterTransportRule = ""
	TransportRuleAuto      ClusterTransportRule = "auto"
	TransportRulePreferUDP ClusterTransportRule = "prefer_udp"
	TransportRulePreferTCP ClusterTransportRule = "prefer_tcp"
	TransportRuleOnlyUDP   ClusterTransportRule = "only_udp"
	TransportRuleOnlyTCP   ClusterTransportRule = "only_tcp"
	TransportRuleDeny      ClusterTransportRule = "deny"
)

// NormalizeTransportRule validates and canonicalizes a single stage transport rule.
func NormalizeTransportRule(raw ClusterTransportRule) (ClusterTransportRule, error) {
	v := ClusterTransportRule(strings.ToLower(strings.TrimSpace(string(raw))))
	switch v {
	case TransportRuleInherit,
		TransportRuleAuto,
		TransportRulePreferUDP,
		TransportRulePreferTCP,
		TransportRuleOnlyUDP,
		TransportRuleOnlyTCP,
		TransportRuleDeny:
		return v, nil
	default:
		return "", fmt.Errorf("invalid transport policy rule %q (allowed: auto, prefer_udp, prefer_tcp, only_udp, only_tcp, deny)", raw)
	}
}

// ClusterTransportPolicy defines per-stage data-plane protocol preferences and hard restrictions.
// It applies strictly to data-plane stages and never affects cluster control-plane (Seed) connections.
type ClusterTransportPolicy struct {
	Direct ClusterTransportRule `json:"direct,omitempty" yaml:"direct,omitempty" toml:"direct,omitempty"`
	P2P    ClusterTransportRule `json:"p2p,omitempty" yaml:"p2p,omitempty" toml:"p2p,omitempty"`
	Relay  ClusterTransportRule `json:"relay,omitempty" yaml:"relay,omitempty" toml:"relay,omitempty"`
}

// IsZero reports whether p is nil or has no non-empty stage rules.
func (p *ClusterTransportPolicy) IsZero() bool {
	return p == nil || (p.Direct == "" && p.P2P == "" && p.Relay == "")
}

// Clone returns a shallow copy of p (or nil when p is nil).
func (p *ClusterTransportPolicy) Clone() *ClusterTransportPolicy {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

// Equal reports whether two optional policies are semantically identical.
func (p *ClusterTransportPolicy) Equal(other *ClusterTransportPolicy) bool {
	var a, b ClusterTransportPolicy
	if p != nil {
		a = *p
	}
	if other != nil {
		b = *other
	}
	return a == b
}

// Normalize validates and lowercases all stage rules on p. Returns nil if p is nil or all empty.
func (p *ClusterTransportPolicy) Normalize() (*ClusterTransportPolicy, error) {
	if p == nil {
		return nil, nil
	}
	d, err := NormalizeTransportRule(p.Direct)
	if err != nil {
		return nil, fmt.Errorf("transportPolicy.direct: %w", err)
	}
	p2p, err := NormalizeTransportRule(p.P2P)
	if err != nil {
		return nil, fmt.Errorf("transportPolicy.p2p: %w", err)
	}
	rel, err := NormalizeTransportRule(p.Relay)
	if err != nil {
		return nil, fmt.Errorf("transportPolicy.relay: %w", err)
	}
	if d == "" && p2p == "" && rel == "" {
		return nil, nil
	}
	return &ClusterTransportPolicy{
		Direct: d,
		P2P:    p2p,
		Relay:  rel,
	}, nil
}

// Validate checks that every configured stage rule is a supported value.
func (p *ClusterTransportPolicy) Validate() error {
	_, err := p.Normalize()
	return err
}

// EffectiveTransportPolicy merges an optional stage-level override onto a node default policy
// field-by-field. Any stage still unset defaults to TransportRuleAuto.
func EffectiveTransportPolicy(nodeDefault, override *ClusterTransportPolicy) ClusterTransportPolicy {
	out := ClusterTransportPolicy{
		Direct: TransportRuleAuto,
		P2P:    TransportRuleAuto,
		Relay:  TransportRuleAuto,
	}
	if nodeDefault != nil {
		if nodeDefault.Direct != "" {
			out.Direct = nodeDefault.Direct
		}
		if nodeDefault.P2P != "" {
			out.P2P = nodeDefault.P2P
		}
		if nodeDefault.Relay != "" {
			out.Relay = nodeDefault.Relay
		}
	}
	if override != nil {
		if override.Direct != "" {
			out.Direct = override.Direct
		}
		if override.P2P != "" {
			out.P2P = override.P2P
		}
		if override.Relay != "" {
			out.Relay = override.Relay
		}
	}
	return out
}

// RuleForStage returns the normalized rule for pathType ("direct", "p2p", or "relay").
func (p ClusterTransportPolicy) RuleForStage(pathType string) ClusterTransportRule {
	var r ClusterTransportRule
	switch pathType {
	case "direct":
		r = p.Direct
	case "p2p":
		r = p.P2P
	case "relay":
		r = p.Relay
	default:
		r = TransportRuleAuto
	}
	if r == "" {
		return TransportRuleAuto
	}
	return r
}

// Key returns a compact deterministic cache key representing all three stages.
func (p ClusterTransportPolicy) Key() string {
	d := p.Direct
	if d == "" {
		d = TransportRuleAuto
	}
	p2p := p.P2P
	if p2p == "" {
		p2p = TransportRuleAuto
	}
	r := p.Relay
	if r == "" {
		r = TransportRuleAuto
	}
	if d == TransportRuleAuto && p2p == TransportRuleAuto && r == TransportRuleAuto {
		return "auto"
	}
	return string(d) + "," + string(p2p) + "," + string(r)
}
