package model

import (
	"fmt"
	"strings"
)

// ClusterReverseLinkPolicy configures ReverseRpc active/standby control-link redundancy
// under <localDir>/runtime/cluster.yaml (hot-reloadable via /api/v1/cluster/config).
type ClusterReverseLinkPolicy struct {
	// Mode controls concurrent ReverseRpc control links:
	//   - "auto" (default): up to 2 links (cross-anchor HA first, else same-anchor TCP+QUIC dual-stack)
	//   - "dual":           explicitly maintain primary + standby dual-link (same selection as "auto")
	//   - "cross_anchor":   open standby link only when a distinct second Seed/Signal anchor exists
	//   - "single":         keep strictly 1 active ReverseRpc link (fail over on disconnect)
	Mode string `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty"`
	// PreferTransport optionally biases primary/standby transport on dual-stack anchors:
	//   - "auto" (default): preserve configured/discovered order
	//   - "tcp":            prefer tcp:// (TLS) as primary, udp:// (QUIC) as standby
	//   - "udp":            prefer udp:// (QUIC) as primary, tcp:// (TLS) as standby
	PreferTransport string `json:"preferTransport,omitempty" yaml:"preferTransport,omitempty" toml:"preferTransport,omitempty"`
}

// Normalize validates and normalizes ClusterReverseLinkPolicy fields.
func (p *ClusterReverseLinkPolicy) Normalize() (*ClusterReverseLinkPolicy, error) {
	if p == nil {
		return nil, nil
	}
	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	switch mode {
	case "", "auto", "dual", "cross_anchor", "single":
	default:
		return nil, fmt.Errorf("invalid reverseLink.mode %q (allowed: auto, dual, cross_anchor, single)", p.Mode)
	}
	pref := strings.ToLower(strings.TrimSpace(p.PreferTransport))
	switch pref {
	case "", "auto", "tcp", "udp":
	default:
		return nil, fmt.Errorf("invalid reverseLink.preferTransport %q (allowed: auto, tcp, udp)", p.PreferTransport)
	}
	if mode == "" && pref == "" {
		return nil, nil
	}
	return &ClusterReverseLinkPolicy{
		Mode:            mode,
		PreferTransport: pref,
	}, nil
}

// EffectiveReverseLinkPolicy returns the normalized active policy with defaults applied.
func EffectiveReverseLinkPolicy(p *ClusterReverseLinkPolicy) ClusterReverseLinkPolicy {
	out := ClusterReverseLinkPolicy{
		Mode:            "auto",
		PreferTransport: "auto",
	}
	if p == nil {
		return out
	}
	if m := strings.ToLower(strings.TrimSpace(p.Mode)); m != "" {
		out.Mode = m
	}
	if pref := strings.ToLower(strings.TrimSpace(p.PreferTransport)); pref != "" {
		out.PreferTransport = pref
	}
	return out
}

// Clone returns a deep copy of p.
func (p *ClusterReverseLinkPolicy) Clone() *ClusterReverseLinkPolicy {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

// Equal reports whether two reverse-link policies have identical effective settings.
func (p *ClusterReverseLinkPolicy) Equal(other *ClusterReverseLinkPolicy) bool {
	return EffectiveReverseLinkPolicy(p) == EffectiveReverseLinkPolicy(other)
}

// ClusterControlLinkPolicy configures control-plane transport constraints, automatic address
// discovery, and priority failback under <localDir>/runtime/cluster.yaml (hot-reloadable via
// /api/v1/cluster/config).
type ClusterControlLinkPolicy struct {
	// Transport constrains and prioritizes control-plane protocols:
	//   - "auto" (default): allow tcp:// and udp://, preserving configured seed priority order
	//   - "prefer_tcp":     allow both, prioritize tcp:// over udp:// within each anchor
	//   - "prefer_udp":     allow both, prioritize udp:// over tcp:// within each anchor
	//   - "tcp_only":       strictly allow tcp:// only (never dial udp://)
	//   - "udp_only":       strictly allow udp:// only (never dial tcp://)
	Transport string `json:"transport,omitempty" yaml:"transport,omitempty" toml:"transport,omitempty"`
	// DiscoverAddrs controls automatic discovery of extra control addresses from CRDT/ScopedRecords:
	//   - "same_scheme" (default): discover addresses matching schemes already present in configured seeds
	//     (so TCP-only seed configs never silently switch to UDP/QUIC)
	//   - "all":                   discover all tcp:// and udp:// ControlAddrs of online Seeds/Signals
	//   - "off":                   strictly use only the explicitly configured seeds[].addrs in order
	DiscoverAddrs string `json:"discoverAddrs,omitempty" yaml:"discoverAddrs,omitempty" toml:"discoverAddrs,omitempty"`
	// Failback controls whether temporarily degraded higher-priority seeds/transports are probed
	// in the background after backoff expires so control traffic automatically fails back once healthy.
	// Default: true.
	Failback *bool `json:"failback,omitempty" yaml:"failback,omitempty" toml:"failback,omitempty"`
}

// Normalize validates and normalizes ClusterControlLinkPolicy fields.
func (p *ClusterControlLinkPolicy) Normalize() (*ClusterControlLinkPolicy, error) {
	if p == nil {
		return nil, nil
	}
	tr := strings.ToLower(strings.TrimSpace(p.Transport))
	switch tr {
	case "", "auto", "prefer_tcp", "prefer_udp", "tcp_only", "udp_only":
	default:
		return nil, fmt.Errorf("invalid controlLink.transport %q (allowed: auto, prefer_tcp, prefer_udp, tcp_only, udp_only)", p.Transport)
	}
	disc := strings.ToLower(strings.TrimSpace(p.DiscoverAddrs))
	switch disc {
	case "", "same_scheme", "all", "off":
	default:
		return nil, fmt.Errorf("invalid controlLink.discoverAddrs %q (allowed: same_scheme, all, off)", p.DiscoverAddrs)
	}
	if tr == "" && disc == "" && p.Failback == nil {
		return nil, nil
	}
	out := &ClusterControlLinkPolicy{
		Transport:     tr,
		DiscoverAddrs: disc,
	}
	if p.Failback != nil {
		v := *p.Failback
		out.Failback = &v
	}
	return out, nil
}

// EffectiveControlLinkPolicy returns the normalized active policy with defaults applied.
func EffectiveControlLinkPolicy(p *ClusterControlLinkPolicy) ClusterControlLinkPolicy {
	defaultFailback := true
	out := ClusterControlLinkPolicy{
		Transport:     "auto",
		DiscoverAddrs: "same_scheme",
		Failback:      &defaultFailback,
	}
	if p == nil {
		return out
	}
	if tr := strings.ToLower(strings.TrimSpace(p.Transport)); tr != "" {
		out.Transport = tr
	}
	if disc := strings.ToLower(strings.TrimSpace(p.DiscoverAddrs)); disc != "" {
		out.DiscoverAddrs = disc
	}
	if p.Failback != nil {
		v := *p.Failback
		out.Failback = &v
	}
	return out
}

// EffectiveFailback reports whether priority failback probing is enabled (default true).
func (p ClusterControlLinkPolicy) EffectiveFailback() bool {
	return p.Failback == nil || *p.Failback
}

// Clone returns a deep copy of p.
func (p *ClusterControlLinkPolicy) Clone() *ClusterControlLinkPolicy {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Failback != nil {
		v := *p.Failback
		cp.Failback = &v
	}
	return &cp
}

// Equal reports whether two control-link policies have identical effective settings.
func (p *ClusterControlLinkPolicy) Equal(other *ClusterControlLinkPolicy) bool {
	a := EffectiveControlLinkPolicy(p)
	b := EffectiveControlLinkPolicy(other)
	return a.Transport == b.Transport &&
		a.DiscoverAddrs == b.DiscoverAddrs &&
		a.EffectiveFailback() == b.EffectiveFailback()
}
