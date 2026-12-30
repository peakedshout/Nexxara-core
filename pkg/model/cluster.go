package model

import (
	"strings"
	"time"
)

// ClusterTier defines the mutually exclusive governance & trust tier of a cluster peer.
// Bound cryptographically into Cluster CA certificates via urn:nexxara:tier:<tier>.
type ClusterTier string

const (
	ClusterTierSeed   ClusterTier = "seed"   // Permanent sovereignty core: ACLs, scoped views, short-lived grants, CRL
	ClusterTierMember ClusterTier = "member" // Trusted backbone member: CRDT sync, optional infra & exports, anchored to seed
	ClusterTierLeaf   ClusterTier = "leaf"   // Untrusted listener: read-only scoped view + signed grants, no CRDT writes or infra
)

// ClusterInfra defines allowed infrastructure supply capabilities (seed & member only).
const (
	ClusterInfraSignal = "signal" // Authenticated cluster signaling & NAT reflection capability
	ClusterInfraRelay  = "relay"  // Independent-connection E2EE data relay capability
	ClusterInfraHop    = "hop"    // Explicit opt-in for multi-hop chain forwarding
)

// ClusterExportKind classifies a routable business outlet exposed by a peer.
type ClusterExportKind string

const (
	ClusterExportEgress  ClusterExportKind = "egress"  // General internet egress outlet
	ClusterExportService ClusterExportKind = "service" // Fixed private/LAN or host-local service outlet
)

// ClusterConfig defines the IMMUTABLE bootstrap cluster settings stored in manager.yaml.
// Changes require a process restart. All hot-mutable operational settings (seeds, tags,
// reachability, exports, hop, mux, relay limits, visibility, acls, timers) live strictly
// in <localDir>/runtime/cluster.yaml (model.ClusterRuntimeConfig).
type ClusterConfig struct {
	Enable       bool                       `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`
	Driver       string                     `json:"driver,omitempty" yaml:"driver,omitempty" toml:"driver,omitempty"` // federation (default)
	ClusterName  string                     `json:"clusterName,omitempty" yaml:"clusterName,omitempty" toml:"clusterName,omitempty"`
	NodeName     string                     `json:"nodeName,omitempty" yaml:"nodeName,omitempty" toml:"nodeName,omitempty"`
	Tier         ClusterTier                `json:"tier,omitempty" yaml:"tier,omitempty" toml:"tier,omitempty"`                         // seed | member (default) | leaf
	Listen       []ListenEndpointConfig     `json:"listen,omitempty" yaml:"listen,omitempty" toml:"listen,omitempty"`                   // ordered URL listeners (tcp://, udp://) with positional advertise inheritance
	MPTCP        bool                       `json:"mptcp,omitempty" yaml:"mptcp,omitempty" toml:"mptcp,omitempty"`                      // enable Linux/Go Multipath TCP on cluster TCP listeners & dialers (auto-falls back to TCP)
	Capabilities *ClusterCapabilitiesConfig `json:"capabilities,omitempty" yaml:"capabilities,omitempty" toml:"capabilities,omitempty"` // explicit signal / relay port & service switches

	// Identity and Runtime are programmatic-only (never read from or written to manager.yaml).
	// On-disk nodes MUST configure ManagerConfig.Identity and <localDir>/runtime/cluster.yaml.
	Identity *IdentityConfig       `json:"-" yaml:"-" toml:"-"`
	Runtime  *ClusterRuntimeConfig `json:"-" yaml:"-" toml:"-"`
}

// ClusterCapabilitiesConfig explicitly configures optional bootstrap infrastructure services
// exposed by a cluster node on top of its authenticated cluster control plane.
type ClusterCapabilitiesConfig struct {
	Signal *ClusterSignalCapabilityConfig `json:"signal,omitempty" yaml:"signal,omitempty" toml:"signal,omitempty"`
	Relay  *ClusterRelayCapabilityConfig  `json:"relay,omitempty" yaml:"relay,omitempty" toml:"relay,omitempty"`
}

// ClusterSignalCapabilityConfig controls whether this node coordinates P2P connection requests
// and reflects NAT mapped addresses over independent probe connections.
type ClusterSignalCapabilityConfig struct {
	Enable   bool                   `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`
	AuxProbe []ListenEndpointConfig `json:"auxProbe,omitempty" yaml:"auxProbe,omitempty" toml:"auxProbe,omitempty"`
}

// ClusterRelayCapabilityConfig controls whether this node forwards end-to-end encrypted data
// streams over independent relay connections. Runtime relay limits (maxBytesPerSec, maxSessions,
// mux) are configured in <localDir>/runtime/cluster.yaml under relay:.
type ClusterRelayCapabilityConfig struct {
	Enable bool                   `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`
	Listen []ListenEndpointConfig `json:"listen,omitempty" yaml:"listen,omitempty" toml:"listen,omitempty"`
}

// ClusterMuxConfig tunes data-plane stream multiplexing concurrency, receive windows, and
// idle cleanup for smux (TCP Direct / TCP P2P / Relay E2EE) and QUIC (UDP Direct / UDP P2P).
// When omitted, nodes default to the low-overhead "balanced" profile.
// During connection setup, Direct/P2P paths negotiate min(A, C) while Relay paths negotiate
// min(A, Relay, C) so relays protect their memory/load while high-spec peers run at full speed.
type ClusterMuxConfig struct {
	Enable          *bool  `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`                            // default true when omitted; set false to disable multiplexing
	Profile         string `json:"profile,omitempty" yaml:"profile,omitempty" toml:"profile,omitempty"`                         // low | balanced (default) | high
	SmuxMaxStreams  int    `json:"smuxMaxStreams,omitempty" yaml:"smuxMaxStreams,omitempty" toml:"smuxMaxStreams,omitempty"`    // max concurrent streams per smux TCP/Relay session
	QuicMaxStreams  int    `json:"quicMaxStreams,omitempty" yaml:"quicMaxStreams,omitempty" toml:"quicMaxStreams,omitempty"`    // max concurrent streams per QUIC UDP session
	StreamBufferKB  int    `json:"streamBufferKB,omitempty" yaml:"streamBufferKB,omitempty" toml:"streamBufferKB,omitempty"`    // per-stream receive window in KiB
	SessionBufferKB int    `json:"sessionBufferKB,omitempty" yaml:"sessionBufferKB,omitempty" toml:"sessionBufferKB,omitempty"` // per-session total receive buffer cap in KiB
	IdleTimeoutSec  int    `json:"idleTimeoutSec,omitempty" yaml:"idleTimeoutSec,omitempty" toml:"idleTimeoutSec,omitempty"`    // idle pooled mux session reclamation timeout in seconds
}

// ClusterMuxLimits is the concrete, normalized, wire-advertised multiplexing parameter set
// exchanged in ClusterRouteRecord, ConnectRequest, and signed SessionTicket for multi-party
// minimum negotiation.
type ClusterMuxLimits struct {
	Disabled        bool `json:"disabled,omitempty" yaml:"disabled,omitempty" toml:"disabled,omitempty"`
	SmuxMaxStreams  int  `json:"smuxMaxStreams,omitempty" yaml:"smuxMaxStreams,omitempty" toml:"smuxMaxStreams,omitempty"`
	QuicMaxStreams  int  `json:"quicMaxStreams,omitempty" yaml:"quicMaxStreams,omitempty" toml:"quicMaxStreams,omitempty"`
	StreamBufferKB  int  `json:"streamBufferKB,omitempty" yaml:"streamBufferKB,omitempty" toml:"streamBufferKB,omitempty"`
	SessionBufferKB int  `json:"sessionBufferKB,omitempty" yaml:"sessionBufferKB,omitempty" toml:"sessionBufferKB,omitempty"`
	IdleTimeoutSec  int  `json:"idleTimeoutSec,omitempty" yaml:"idleTimeoutSec,omitempty" toml:"idleTimeoutSec,omitempty"`
}

// ResolveClusterMuxConfig resolves an optional ClusterMuxConfig (profile + field overrides)
// into clamped, concrete ClusterMuxLimits. Nil config defaults to the low-overhead "balanced" profile.
func ResolveClusterMuxConfig(cfg *ClusterMuxConfig) ClusterMuxLimits {
	// Default: "balanced" (low overhead & small blast radius, aligned with industry ~8 TCP streams/conn).
	lim := ClusterMuxLimits{
		SmuxMaxStreams:  8,
		QuicMaxStreams:  32,
		StreamBufferKB:  1024, // 1 MiB
		SessionBufferKB: 4096, // 4 MiB
		IdleTimeoutSec:  90,
	}
	if cfg == nil {
		return lim
	}
	if cfg.Enable != nil && !*cfg.Enable {
		return ClusterMuxLimits{
			Disabled:        true,
			SmuxMaxStreams:  1,
			QuicMaxStreams:  1,
			StreamBufferKB:  512,
			SessionBufferKB: 1024,
			IdleTimeoutSec:  30,
		}
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Profile)) {
	case "disabled", "off", "none":
		return ClusterMuxLimits{
			Disabled:        true,
			SmuxMaxStreams:  1,
			QuicMaxStreams:  1,
			StreamBufferKB:  512,
			SessionBufferKB: 1024,
			IdleTimeoutSec:  30,
		}
	case "low":
		lim = ClusterMuxLimits{
			SmuxMaxStreams:  4,
			QuicMaxStreams:  16,
			StreamBufferKB:  512,  // 512 KiB
			SessionBufferKB: 2048, // 2 MiB
			IdleTimeoutSec:  60,
		}
	case "high":
		lim = ClusterMuxLimits{
			SmuxMaxStreams:  32,
			QuicMaxStreams:  128,
			StreamBufferKB:  4096,  // 4 MiB
			SessionBufferKB: 16384, // 16 MiB
			IdleTimeoutSec:  120,
		}
	}
	if cfg.SmuxMaxStreams > 0 {
		lim.SmuxMaxStreams = cfg.SmuxMaxStreams
	}
	if cfg.QuicMaxStreams > 0 {
		lim.QuicMaxStreams = cfg.QuicMaxStreams
	}
	if cfg.StreamBufferKB > 0 {
		lim.StreamBufferKB = cfg.StreamBufferKB
	}
	if cfg.SessionBufferKB > 0 {
		lim.SessionBufferKB = cfg.SessionBufferKB
	}
	if cfg.IdleTimeoutSec > 0 {
		lim.IdleTimeoutSec = cfg.IdleTimeoutSec
	}
	return NormalizeClusterMuxLimits(&lim)
}

// NormalizeClusterMuxLimits fills omitted fields with "balanced" defaults and clamps every
// value into safe operational bounds, guaranteeing SessionBufferKB >= StreamBufferKB.
func NormalizeClusterMuxLimits(in *ClusterMuxLimits) ClusterMuxLimits {
	def := ResolveClusterMuxConfig(nil)
	if in == nil {
		return def
	}
	out := *in
	if out.Disabled {
		out.SmuxMaxStreams = 1
		out.QuicMaxStreams = 1
		if out.StreamBufferKB <= 0 {
			out.StreamBufferKB = 512
		}
		if out.SessionBufferKB <= 0 {
			out.SessionBufferKB = 1024
		}
		if out.IdleTimeoutSec <= 0 {
			out.IdleTimeoutSec = 30
		}
		out.StreamBufferKB = clampInt(out.StreamBufferKB, 64, 65536)
		out.SessionBufferKB = clampInt(out.SessionBufferKB, out.StreamBufferKB, 262144)
		out.IdleTimeoutSec = clampInt(out.IdleTimeoutSec, 10, 600)
		return out
	}
	if out.SmuxMaxStreams <= 0 {
		out.SmuxMaxStreams = def.SmuxMaxStreams
	}
	if out.QuicMaxStreams <= 0 {
		out.QuicMaxStreams = def.QuicMaxStreams
	}
	if out.StreamBufferKB <= 0 {
		out.StreamBufferKB = def.StreamBufferKB
	}
	if out.SessionBufferKB <= 0 {
		out.SessionBufferKB = def.SessionBufferKB
	}
	if out.IdleTimeoutSec <= 0 {
		out.IdleTimeoutSec = def.IdleTimeoutSec
	}
	out.SmuxMaxStreams = clampInt(out.SmuxMaxStreams, 1, 1024)
	out.QuicMaxStreams = clampInt(out.QuicMaxStreams, 1, 4096)
	out.StreamBufferKB = clampInt(out.StreamBufferKB, 64, 65536)
	out.SessionBufferKB = clampInt(out.SessionBufferKB, out.StreamBufferKB, 262144)
	out.IdleTimeoutSec = clampInt(out.IdleTimeoutSec, 10, 600)
	return out
}

// NegotiateClusterMux computes the conservative field-wise minimum across all participating
// peers (2-party min(A, C) for Direct/P2P; 3-party min(A, Relay, C) for Relay).
// If ANY participating peer disables multiplexing (Disabled == true), the negotiated result
// disables multiplexing for the path. Nil entries default to the "balanced" profile.
func NegotiateClusterMux(peers ...*ClusterMuxLimits) ClusterMuxLimits {
	if len(peers) == 0 {
		return ResolveClusterMuxConfig(nil)
	}
	eff := NormalizeClusterMuxLimits(peers[0])
	for _, p := range peers[1:] {
		cur := NormalizeClusterMuxLimits(p)
		if cur.Disabled {
			eff.Disabled = true
		}
		if cur.SmuxMaxStreams < eff.SmuxMaxStreams {
			eff.SmuxMaxStreams = cur.SmuxMaxStreams
		}
		if cur.QuicMaxStreams < eff.QuicMaxStreams {
			eff.QuicMaxStreams = cur.QuicMaxStreams
		}
		if cur.StreamBufferKB < eff.StreamBufferKB {
			eff.StreamBufferKB = cur.StreamBufferKB
		}
		if cur.SessionBufferKB < eff.SessionBufferKB {
			eff.SessionBufferKB = cur.SessionBufferKB
		}
		if cur.IdleTimeoutSec < eff.IdleTimeoutSec {
			eff.IdleTimeoutSec = cur.IdleTimeoutSec
		}
	}
	if eff.Disabled {
		eff.SmuxMaxStreams = 1
		eff.QuicMaxStreams = 1
	}
	if eff.SessionBufferKB < eff.StreamBufferKB {
		eff.SessionBufferKB = eff.StreamBufferKB
	}
	return eff
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ClusterHopCapabilityConfig controls whether this node accepts multi-hop chain forwarding.
type ClusterHopCapabilityConfig struct {
	Enable bool `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`
}

// ResolvedListenEndpoints resolves ClusterConfig.Listen into normalized local and advertised EndpointURL pairs.
func (c *ClusterConfig) ResolvedListenEndpoints() ([]ResolvedListenEndpoint, string, error) {
	if c == nil || len(c.Listen) == 0 {
		return nil, "", nil
	}
	return ResolveListenEndpoints(c.Listen, "")
}

// ClusterSeedSpec identifies an upstream bootstrap Seed peer via one or more endpoint URLs.
type ClusterSeedSpec struct {
	PeerID string   `json:"peerId,omitempty" yaml:"peerId,omitempty" toml:"peerId,omitempty"`
	Name   string   `json:"name,omitempty" yaml:"name,omitempty" toml:"name,omitempty"`
	Addrs  []string `json:"addrs,omitempty" yaml:"addrs,omitempty" toml:"addrs,omitempty"`
}

// EffectiveAddrs returns all configured seed endpoint URLs, deduplicated.
func (s ClusterSeedSpec) EffectiveAddrs() []string {
	seen := make(map[string]struct{}, len(s.Addrs))
	out := make([]string, 0, len(s.Addrs))
	for _, raw := range s.Addrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, ok := seen[raw]; ok {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	return out
}

// ClusterEndpoint advertises a data-plane transport endpoint exposed by a cluster peer.
type ClusterEndpoint struct {
	Name        string `json:"name" yaml:"name" toml:"name"`
	Transport   string `json:"transport" yaml:"transport" toml:"transport"` // cluster | nxrpc | nxrpc_reverse | xray
	Addr        string `json:"addr,omitempty" yaml:"addr,omitempty" toml:"addr,omitempty"`
	EndpointKey string `json:"endpointKey,omitempty" yaml:"endpointKey,omitempty" toml:"endpointKey,omitempty"`
}

// ClusterExport advertises one routable business outlet exposed by a peer (kind: egress | service).
type ClusterExport struct {
	Kind            ClusterExportKind       `json:"kind" yaml:"kind" toml:"kind"` // egress | service
	Name            string                  `json:"name" yaml:"name" toml:"name"`
	Protocol        string                  `json:"protocol,omitempty" yaml:"protocol,omitempty" toml:"protocol,omitempty"`
	EndpointKey     string                  `json:"endpointKey,omitempty" yaml:"endpointKey,omitempty" toml:"endpointKey,omitempty"`
	Address         string                  `json:"address,omitempty" yaml:"address,omitempty" toml:"address,omitempty"`
	Port            uint16                  `json:"port,omitempty" yaml:"port,omitempty" toml:"port,omitempty"`
	Tags            []string                `json:"tags,omitempty" yaml:"tags,omitempty" toml:"tags,omitempty"`
	TransportPolicy *ClusterTransportPolicy `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
}

// ClusterACLRule defines a cluster-wide governance rule authored on seed peers and enforced
// during leaf scoped route view generation, short-lived grant issuance, and signaling Pairwise ACLs.
type ClusterACLRule struct {
	ID              string   `json:"id,omitempty" yaml:"id,omitempty" toml:"id,omitempty"`
	SubjectPeers    []string `json:"subjectPeers,omitempty" yaml:"subjectPeers,omitempty" toml:"subjectPeers,omitempty"` // peerID, nodeName, or "*"
	SubjectTags     []string `json:"subjectTags,omitempty" yaml:"subjectTags,omitempty" toml:"subjectTags,omitempty"`
	AllowExports    []string `json:"allowExports,omitempty" yaml:"allowExports,omitempty" toml:"allowExports,omitempty"`          // e.g. "egress:hk", "egress:*", "service:nas", "tag:hk", "*"
	AllowHops       []string `json:"allowHops,omitempty" yaml:"allowHops,omitempty" toml:"allowHops,omitempty"`                   // peerID, nodeName, "tag:<t>", or "*"
	AllowSignals    []string `json:"allowSignals,omitempty" yaml:"allowSignals,omitempty" toml:"allowSignals,omitempty"`          // optional restriction on permitted signal/relay landing points
	AllowTempExport bool     `json:"allowTempExport,omitempty" yaml:"allowTempExport,omitempty" toml:"allowTempExport,omitempty"` // permit proxy-endorsed temporary leaf export registration
	Quota           string   `json:"quota,omitempty" yaml:"quota,omitempty" toml:"quota,omitempty"`                               // optional QoS/rate-limit profile tag carried inside capability grant
}

// ClusterPolicyBundle is a seed-signed versioned ACL policy snapshot synced across backbone peers.
type ClusterPolicyBundle struct {
	Version      uint64           `json:"version"`
	ClusterName  string           `json:"clusterName,omitempty"`
	IssuerPeerID string           `json:"issuerPeerId"`
	IssuerPubKey []byte           `json:"issuerPubKey"`
	ACLs         []ClusterACLRule `json:"acls,omitempty"`
	IssuedAt     time.Time        `json:"issuedAt"`
	Signature    []byte           `json:"signature,omitempty"`
}

// ClusterGrantExport identifies one authorized (targetPeerID, export) tuple inside a capability grant.
type ClusterGrantExport struct {
	PeerID      string            `json:"peerId"`
	Kind        ClusterExportKind `json:"kind"`
	Name        string            `json:"name"`
	EndpointKey string            `json:"endpointKey,omitempty"`
}

// ClusterCapabilityGrant is a short-lived Ed25519-signed authorization token issued by a seed
// to a leaf peer and verified statelessly offline by target member peers.
type ClusterCapabilityGrant struct {
	SubPeerID     string               `json:"subPeerId"`
	IssuerPeerID  string               `json:"issuerPeerId"`
	ClusterName   string               `json:"clusterName,omitempty"`
	PolicyVersion uint64               `json:"policyVersion"`
	AllowExports  []ClusterGrantExport `json:"allowExports,omitempty"`
	AllowHops     []string             `json:"allowHops,omitempty"`
	Quota         string               `json:"quota,omitempty"`
	IssuedAt      time.Time            `json:"issuedAt"`
	ExpiresAt     time.Time            `json:"expiresAt"`
	Signature     []byte               `json:"signature,omitempty"`
}

// ClusterNodeState represents a peer's cluster lifecycle state.
type ClusterNodeState string

const (
	ClusterNodeOnline   ClusterNodeState = "online"
	ClusterNodeAbsent   ClusterNodeState = "absent"   // Seed temporarily unreachable during partition (never auto-evicted)
	ClusterNodeDegraded ClusterNodeState = "degraded" // Member lost fresh seed liveness pulse beyond SeedLostTTL
	ClusterNodeOffline  ClusterNodeState = "offline"
	ClusterNodeLeft     ClusterNodeState = "left"    // Graceful leave tombstone
	ClusterNodeRevoked  ClusterNodeState = "revoked" // Revoked via Cluster CA Signed CRL
)

// ClusterRouteRecord is a self-signed Ed25519 CRDT directory entry synced across backbone peers (seed & member).
// Leaf peers never enter the global CRDT directory.
type ClusterRouteRecord struct {
	PeerID               string                  `json:"peerId"`
	PublicKey            []byte                  `json:"publicKey"`         // Ed25519 public key bytes (32B)
	CertPEM              []byte                  `json:"certPem,omitempty"` // Cluster CA-signed X.509 node certificate binding PeerID, Tier, and Infra
	ClusterName          string                  `json:"clusterName,omitempty"`
	NodeName             string                  `json:"nodeName,omitempty"`
	Tier                 ClusterTier             `json:"tier"`                   // seed | member (leaf rejected by global CRDT)
	Infra                []string                `json:"infra,omitempty"`        // signal, relay, hop
	Exports              []ClusterExport         `json:"exports,omitempty"`      // routable business outlets (egress / service)
	Tags                 []string                `json:"tags,omitempty"`         // ops/routing labels
	Features             []string                `json:"features,omitempty"`     // read-only compiled engine features from kernel.Registry
	Reachability         string                  `json:"reachability,omitempty"` // public | nat | outbound_only
	NATType              string                  `json:"natType,omitempty"`      // public | cone | symmetric | unknown
	ControlAddr          string                  `json:"controlAddr,omitempty"`
	ControlAddrs         []string                `json:"controlAddrs,omitempty"`         // advertised multi-protocol cluster URLs (tcp://..., udp://...)
	AuxProbeURLs         []string                `json:"auxProbeUrls,omitempty"`         // optional secondary probe URLs (same-IP dual-port NAT mapping)
	RelayURLs            []string                `json:"relayUrls,omitempty"`            // advertised independent-connection relay URLs
	Mux                  *ClusterMuxLimits       `json:"mux,omitempty"`                  // advertised data-plane mux limits for Direct/P2P 2-party negotiation
	RelayMux             *ClusterMuxLimits       `json:"relayMux,omitempty"`             // optional relay-forwarding mux ceiling for Relay 3-party negotiation
	TransportPolicy      *ClusterTransportPolicy `json:"transportPolicy,omitempty"`      // advertised node-default data-plane transport policy
	RelayTransportPolicy ClusterTransportRule    `json:"relayTransportPolicy,omitempty"` // optional relay-server forwarding protocol rule
	Visibility           string                  `json:"visibility,omitempty"`           // none | summary | instances
	DataEndpoints        []ClusterEndpoint       `json:"dataEndpoints,omitempty"`
	Epoch                int64                   `json:"epoch"` // monotonic startup/state epoch (unix nanos)
	Seq                  uint64                  `json:"seq"`   // monotonic per-peer sequence counter
	LeaseTTLSec          int                     `json:"leaseTtlSec"`
	State                ClusterNodeState        `json:"state"`
	UpdatedAt            time.Time               `json:"updatedAt"`
	Signature            []byte                  `json:"signature,omitempty"`
}

// ClusterNodeView is the API representation of one peer in the cluster directory.
type ClusterNodeView struct {
	PeerID               string                  `json:"peerId"`
	NodeName             string                  `json:"nodeName,omitempty"`
	Tier                 ClusterTier             `json:"tier"`
	Infra                []string                `json:"infra,omitempty"`
	Exports              []ClusterExport         `json:"exports,omitempty"`
	Tags                 []string                `json:"tags,omitempty"`
	Features             []string                `json:"features,omitempty"`
	Reachability         string                  `json:"reachability"`
	NATType              string                  `json:"natType,omitempty"`
	ControlAddr          string                  `json:"controlAddr,omitempty"`
	ControlAddrs         []string                `json:"controlAddrs,omitempty"`
	AuxProbeURLs         []string                `json:"auxProbeUrls,omitempty"`
	RelayURLs            []string                `json:"relayUrls,omitempty"`
	Mux                  *ClusterMuxLimits       `json:"mux,omitempty"`
	RelayMux             *ClusterMuxLimits       `json:"relayMux,omitempty"`
	TransportPolicy      *ClusterTransportPolicy `json:"transportPolicy,omitempty"`
	RelayTransportPolicy ClusterTransportRule    `json:"relayTransportPolicy,omitempty"`
	Visibility           string                  `json:"visibility"`
	State                ClusterNodeState        `json:"state"`
	ViaReverseRPC        bool                    `json:"viaReverseRpc,omitempty"`
	Epoch                int64                   `json:"epoch"`
	Seq                  uint64                  `json:"seq"`
	RTTMs                int64                   `json:"rttMs,omitempty"`
	LastSeen             time.Time               `json:"lastSeen"`
	DataEndpoints        []ClusterEndpoint       `json:"dataEndpoints,omitempty"`
	IsSelf               bool                    `json:"isSelf,omitempty"`
}

// ClusterStatusView summarizes local cluster membership, governance state, and CRL version.
type ClusterStatusView struct {
	Enabled           bool        `json:"enabled"`
	Driver            string      `json:"driver"`
	ClusterName       string      `json:"clusterName,omitempty"`
	LocalPeerID       string      `json:"localPeerId,omitempty"`
	NodeName          string      `json:"nodeName,omitempty"`
	Tier              ClusterTier `json:"tier,omitempty"`
	Infra             []string    `json:"infra,omitempty"`
	Reachability      string      `json:"reachability"`
	NATType           string      `json:"natType,omitempty"`
	Visibility        string      `json:"visibility"`
	StepUpTTLMinutes  int         `json:"stepUpTtlMinutes,omitempty"`
	StepUpIdleMinutes int         `json:"stepUpIdleMinutes,omitempty"`
	ControlAddr       string      `json:"controlAddr,omitempty"`
	TotalNodes        int         `json:"totalNodes"`
	OnlineNodes       int         `json:"onlineNodes"`
	AbsentSeeds       int         `json:"absentSeeds"`
	ReversePeers      int         `json:"reversePeers"`
	LeafPeers         int         `json:"leafPeers"`
	Partitioned       bool        `json:"partitioned"`
	Degraded          bool        `json:"degraded"`
	PolicyVersion     uint64      `json:"policyVersion,omitempty"`
	HasGrant          bool        `json:"hasGrant,omitempty"`
	CRLVersion        uint64      `json:"crlVersion,omitempty"`
	RevokedCount      int         `json:"revokedCount,omitempty"`
}

// ClusterNodeSummary is returned by on-demand Tier-1 monitoring queries (GET /api/v1/cluster/nodes/{peerId}/summary).
// Strictly governed by the target peer's local cluster.visibility setting; never contains secrets or 5-tuple sessions.
type ClusterNodeSummary struct {
	PeerID            string                 `json:"peerId"`
	NodeName          string                 `json:"nodeName,omitempty"`
	Tier              ClusterTier            `json:"tier,omitempty"`
	Infra             []string               `json:"infra,omitempty"`
	Exports           []ClusterExport        `json:"exports,omitempty"`
	Features          []string               `json:"features,omitempty"`
	Visibility        string                 `json:"visibility"`
	StepUpTTLMinutes  int                    `json:"stepUpTtlMinutes,omitempty"`
	StepUpIdleMinutes int                    `json:"stepUpIdleMinutes,omitempty"`
	Degraded          bool                   `json:"degraded,omitempty"`
	UptimeSec         int64                  `json:"uptimeSec"`
	InstanceCount     int                    `json:"instanceCount"`
	InRxBytes         uint64                 `json:"inRxBytes"`
	InTxBytes         uint64                 `json:"inTxBytes"`
	OutRxBytes        uint64                 `json:"outRxBytes"`
	OutTxBytes        uint64                 `json:"outTxBytes"`
	Instances         []ClusterInstanceBrief `json:"instances,omitempty"` // populated only when visibility == "instances"
	CollectedAt       time.Time              `json:"collectedAt"`
}

// ClusterInstanceBrief is a privacy-safe per-instance summary exposed when visibility == "instances".
type ClusterInstanceBrief struct {
	ID         string `json:"id"`
	InstanceID string `json:"instanceId,omitempty"`
	Path       string `json:"path"`
	Engine     string `json:"engine"`
	Status     string `json:"status"`
}

// ClusterPolicyView is the read-only API view of the active cluster ACL policy bundle.
type ClusterPolicyView struct {
	Version      uint64           `json:"version"`
	ClusterName  string           `json:"clusterName,omitempty"`
	IssuerPeerID string           `json:"issuerPeerId,omitempty"`
	IssuedAt     time.Time        `json:"issuedAt,omitempty"`
	ACLs         []ClusterACLRule `json:"acls"`
}

// ClusterLeafSessionView describes one currently attached untrusted leaf peer managed by a seed
// or member(signal) landing point without entering the global CRDT directory.
type ClusterLeafSessionView struct {
	PeerID            string          `json:"peerId"`
	NodeName          string          `json:"nodeName,omitempty"`
	Tags              []string        `json:"tags,omitempty"`
	ConnectedAt       time.Time       `json:"connectedAt"`
	LastSeen          time.Time       `json:"lastSeen"`
	ViaReverseRPC     bool            `json:"viaReverseRpc,omitempty"`
	PolicyVersion     uint64          `json:"policyVersion,omitempty"`
	GrantExpiresAt    time.Time       `json:"grantExpiresAt,omitempty"`
	Quota             string          `json:"quota,omitempty"`
	AuthorizedExports []string        `json:"authorizedExports,omitempty"`
	TempExports       []ClusterExport `json:"tempExports,omitempty"`
}

// ClusterResolveCandidate summarizes one online candidate peer evaluated during logical resolution.
type ClusterResolveCandidate struct {
	PeerID       string      `json:"peerId"`
	NodeName     string      `json:"nodeName,omitempty"`
	Tier         ClusterTier `json:"tier,omitempty"`
	Reachability string      `json:"reachability,omitempty"`
	RTTMs        int64       `json:"rttMs"`
	Tags         []string    `json:"tags,omitempty"`
	Selected     bool        `json:"selected"`
}

// ClusterResolveDetail provides structured logical resolution diagnostics when detail=true.
type ClusterResolveDetail struct {
	Target        string                    `json:"target"`
	Selector      string                    `json:"selector"`
	Selected      *ClusterRouteRecord       `json:"selected"`
	MatchedExport *ClusterExport            `json:"matchedExport,omitempty"`
	InferredMode  string                    `json:"inferredMode,omitempty"`
	Candidates    []ClusterResolveCandidate `json:"candidates"`
}

// ClusterInviteRequest defines parameters for creating a short-lived Join Token on a Seed peer.
type ClusterInviteRequest struct {
	Tier        ClusterTier `json:"tier,omitempty"`        // member | leaf (default: leaf)
	NodeName    string      `json:"nodeName,omitempty"`    // optional default nodeName for joining peer
	Infra       []string    `json:"infra,omitempty"`       // optional infra capabilities (member only)
	Tags        []string    `json:"tags,omitempty"`        // optional default tags
	TTLSeconds  int         `json:"ttlSeconds,omitempty"`  // token validity window (default: 3600s)
	MaxUses     int         `json:"maxUses,omitempty"`     // max enrollments allowed (default: 1)
	CertTTLDays int         `json:"certTtlDays,omitempty"` // issued node cert validity in days (default: 90)
}

// ClusterInviteView describes one active or newly minted Join Token enrollment invitation.
// JoinToken is populated only on initial creation and never returned by list endpoints.
type ClusterInviteView struct {
	TokenID       string      `json:"tokenId"`
	JoinToken     string      `json:"joinToken,omitempty"`
	ClusterName   string      `json:"clusterName,omitempty"`
	Tier          ClusterTier `json:"tier"`
	NodeName      string      `json:"nodeName,omitempty"`
	Infra         []string    `json:"infra,omitempty"`
	Tags          []string    `json:"tags,omitempty"`
	SeedAddrs     []string    `json:"seedAddrs,omitempty"`
	CAFingerprint string      `json:"caFingerprint,omitempty"`
	MaxUses       int         `json:"maxUses"`
	RemainingUses int         `json:"remainingUses"`
	CertTTLDays   int         `json:"certTtlDays"`
	CreatedAt     time.Time   `json:"createdAt"`
	ExpiresAt     time.Time   `json:"expiresAt"`
}

// ClusterRelayRuntimeConfig holds hot-mutable relay governance limits stored under
// <localDir>/runtime/cluster.yaml (separate from immutable relay port bindings in manager.yaml).
type ClusterRelayRuntimeConfig struct {
	MaxBytesPerSec  int64                `json:"maxBytesPerSec,omitempty" yaml:"maxBytesPerSec,omitempty" toml:"maxBytesPerSec,omitempty"`
	MaxSessions     int                  `json:"maxSessions,omitempty" yaml:"maxSessions,omitempty" toml:"maxSessions,omitempty"`
	Mux             *ClusterMuxConfig    `json:"mux,omitempty" yaml:"mux,omitempty" toml:"mux,omitempty"`
	TransportPolicy ClusterTransportRule `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
}

// ClusterRuntimeConfig defines the hot-mutable operational cluster configuration persisted
// under <localDir>/runtime/cluster.yaml and editable live via /api/v1/cluster/config without
// restarting the daemon.
type ClusterRuntimeConfig struct {
	Seeds             []ClusterSeedSpec           `json:"seeds,omitempty" yaml:"seeds,omitempty" toml:"seeds,omitempty"`
	Tags              []string                    `json:"tags,omitempty" yaml:"tags,omitempty" toml:"tags,omitempty"`
	Reachability      string                      `json:"reachability,omitempty" yaml:"reachability,omitempty" toml:"reachability,omitempty"`
	Exports           []ClusterExport             `json:"exports,omitempty" yaml:"exports,omitempty" toml:"exports,omitempty"`
	DataEndpoints     []ClusterEndpoint           `json:"dataEndpoints,omitempty" yaml:"dataEndpoints,omitempty" toml:"dataEndpoints,omitempty"`
	ACLs              []ClusterACLRule            `json:"acls,omitempty" yaml:"acls,omitempty" toml:"acls,omitempty"`
	Mux               *ClusterMuxConfig           `json:"mux,omitempty" yaml:"mux,omitempty" toml:"mux,omitempty"`
	TransportPolicy   *ClusterTransportPolicy     `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
	ReverseLink       *ClusterReverseLinkPolicy   `json:"reverseLink,omitempty" yaml:"reverseLink,omitempty" toml:"reverseLink,omitempty"`
	ControlLink       *ClusterControlLinkPolicy   `json:"controlLink,omitempty" yaml:"controlLink,omitempty" toml:"controlLink,omitempty"`
	Relay             *ClusterRelayRuntimeConfig  `json:"relay,omitempty" yaml:"relay,omitempty" toml:"relay,omitempty"`
	Hop               *ClusterHopCapabilityConfig `json:"hop,omitempty" yaml:"hop,omitempty" toml:"hop,omitempty"`
	Visibility        string                      `json:"visibility,omitempty" yaml:"visibility,omitempty" toml:"visibility,omitempty"`
	TrustAdminCert    *bool                       `json:"trustAdminCert,omitempty" yaml:"trustAdminCert,omitempty" toml:"trustAdminCert,omitempty"`
	StepUpTTLMinutes  int                         `json:"stepUpTtlMinutes,omitempty" yaml:"stepUpTtlMinutes,omitempty" toml:"stepUpTtlMinutes,omitempty"`
	StepUpIdleMinutes int                         `json:"stepUpIdleMinutes,omitempty" yaml:"stepUpIdleMinutes,omitempty" toml:"stepUpIdleMinutes,omitempty"`
	LeaseTTLSeconds   int                         `json:"leaseTtlSeconds,omitempty" yaml:"leaseTtlSeconds,omitempty" toml:"leaseTtlSeconds,omitempty"`
	SyncIntervalSec   int                         `json:"syncIntervalSec,omitempty" yaml:"syncIntervalSec,omitempty" toml:"syncIntervalSec,omitempty"`
	SeedLostTTLSec    int                         `json:"seedLostTtlSec,omitempty" yaml:"seedLostTtlSec,omitempty" toml:"seedLostTtlSec,omitempty"`
	GrantTTLSeconds   int                         `json:"grantTtlSeconds,omitempty" yaml:"grantTtlSeconds,omitempty" toml:"grantTtlSeconds,omitempty"`
}

// ClusterBootConfigView presents the immutable bootstrap cluster fields from manager.yaml.
type ClusterBootConfigView struct {
	Driver       string                 `json:"driver"`
	ClusterName  string                 `json:"clusterName"`
	NodeName     string                 `json:"nodeName"`
	Tier         ClusterTier            `json:"tier"`
	Listen       []ListenEndpointConfig `json:"listen,omitempty"`
	MPTCP        bool                   `json:"mptcp,omitempty"`
	SignalEnable bool                   `json:"signalEnable,omitempty"`
	RelayEnable  bool                   `json:"relayEnable,omitempty"`
}

// ClusterConfigView combines immutable boot settings and hot-mutable runtime settings
// returned by GET/PUT/PATCH /api/v1/cluster/config.
type ClusterConfigView struct {
	Boot        ClusterBootConfigView `json:"boot" yaml:"boot"`
	Runtime     ClusterRuntimeConfig  `json:"runtime" yaml:"runtime"`
	RuntimeFile string                `json:"runtimeFile,omitempty" yaml:"runtimeFile,omitempty"`
	Warnings    []string              `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// ClusterNATProtoProbeResult describes an on-demand NAT reflection probe for one transport
// protocol ("udp" or "tcp") against a Signal peer's primary and optional auxProbe endpoints.
type ClusterNATProtoProbeResult struct {
	Proto           string `json:"proto" yaml:"proto"`
	Supported       bool   `json:"supported" yaml:"supported"`
	PrimaryURL      string `json:"primaryUrl,omitempty" yaml:"primaryUrl,omitempty"`
	AuxURL          string `json:"auxUrl,omitempty" yaml:"auxUrl,omitempty"`
	LocalAddr       string `json:"localAddr,omitempty" yaml:"localAddr,omitempty"`
	ObservedPrimary string `json:"observedPrimary,omitempty" yaml:"observedPrimary,omitempty"`
	ObservedAux     string `json:"observedAux,omitempty" yaml:"observedAux,omitempty"`
	NATType         string `json:"natType" yaml:"natType"`
	P2PCapable      string `json:"p2pCapable" yaml:"p2pCapable"`
	LatencyMs       int64  `json:"latencyMs,omitempty" yaml:"latencyMs,omitempty"`
	Error           string `json:"error,omitempty" yaml:"error,omitempty"`
}

// ClusterNATProbeResult summarizes an on-demand NAT/P2P capability probe returned by
// POST /api/v1/cluster/nat/probe.
type ClusterNATProbeResult struct {
	PeerID         string                      `json:"peerId" yaml:"peerId"`
	Reachability   string                      `json:"reachability" yaml:"reachability"`
	SignalPeerID   string                      `json:"signalPeerId,omitempty" yaml:"signalPeerId,omitempty"`
	SignalNodeName string                      `json:"signalNodeName,omitempty" yaml:"signalNodeName,omitempty"`
	HasAuxProbe    bool                        `json:"hasAuxProbe" yaml:"hasAuxProbe"`
	UDP            *ClusterNATProtoProbeResult `json:"udp,omitempty" yaml:"udp,omitempty"`
	TCP            *ClusterNATProtoProbeResult `json:"tcp,omitempty" yaml:"tcp,omitempty"`
	P2PReady       string                      `json:"p2pReady" yaml:"p2pReady"`
	Summary        string                      `json:"summary" yaml:"summary"`
	Warnings       []string                    `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	ProbedAt       time.Time                   `json:"probedAt" yaml:"probedAt"`
}

// CloneClusterRuntimeConfig returns a deep copy of a ClusterRuntimeConfig.
func CloneClusterRuntimeConfig(in ClusterRuntimeConfig) ClusterRuntimeConfig {
	out := in
	if len(in.Seeds) > 0 {
		out.Seeds = make([]ClusterSeedSpec, len(in.Seeds))
		for i, s := range in.Seeds {
			out.Seeds[i] = ClusterSeedSpec{
				Name:   s.Name,
				PeerID: s.PeerID,
				Addrs:  append([]string(nil), s.Addrs...),
			}
		}
	} else {
		out.Seeds = nil
	}
	if len(in.Tags) > 0 {
		out.Tags = append([]string(nil), in.Tags...)
	} else {
		out.Tags = nil
	}
	if len(in.Exports) > 0 {
		out.Exports = make([]ClusterExport, len(in.Exports))
		for i, e := range in.Exports {
			ec := e
			if len(e.Tags) > 0 {
				ec.Tags = append([]string(nil), e.Tags...)
			}
			ec.TransportPolicy = e.TransportPolicy.Clone()
			out.Exports[i] = ec
		}
	} else {
		out.Exports = nil
	}
	if len(in.DataEndpoints) > 0 {
		out.DataEndpoints = append([]ClusterEndpoint(nil), in.DataEndpoints...)
	} else {
		out.DataEndpoints = nil
	}
	if len(in.ACLs) > 0 {
		out.ACLs = make([]ClusterACLRule, len(in.ACLs))
		for i, r := range in.ACLs {
			rc := r
			rc.SubjectTags = append([]string(nil), r.SubjectTags...)
			rc.SubjectPeers = append([]string(nil), r.SubjectPeers...)
			rc.AllowExports = append([]string(nil), r.AllowExports...)
			rc.AllowHops = append([]string(nil), r.AllowHops...)
			out.ACLs[i] = rc
		}
	} else {
		out.ACLs = nil
	}
	if in.Mux != nil {
		mc := *in.Mux
		if in.Mux.Enable != nil {
			v := *in.Mux.Enable
			mc.Enable = &v
		}
		out.Mux = &mc
	}
	out.TransportPolicy = in.TransportPolicy.Clone()
	out.ReverseLink = in.ReverseLink.Clone()
	out.ControlLink = in.ControlLink.Clone()
	if in.Relay != nil {
		rc := *in.Relay
		if in.Relay.Mux != nil {
			mc := *in.Relay.Mux
			if in.Relay.Mux.Enable != nil {
				v := *in.Relay.Mux.Enable
				mc.Enable = &v
			}
			rc.Mux = &mc
		}
		out.Relay = &rc
	}
	if in.Hop != nil {
		hc := *in.Hop
		out.Hop = &hc
	}
	if in.TrustAdminCert != nil {
		v := *in.TrustAdminCert
		out.TrustAdminCert = &v
	}
	return out
}
