package model

import (
	"fmt"
	"net"
	"strings"
)

const (
	// EngineForward selects the native zero-VLESS L4 TCP/UDP port-forwarding engine.
	EngineForward = "forward"
)

// ForwardConfig is the typed view of a `engine: forward` ServiceConfig's top-level
// inbounds, outbounds, and optional routing table.
type ForwardConfig struct {
	Inbounds  []ForwardInboundConfig  `json:"inbounds" yaml:"inbounds" toml:"inbounds"`
	Outbounds []ForwardOutboundConfig `json:"outbounds" yaml:"outbounds" toml:"outbounds"`
	Routing   *ForwardRoutingConfig   `json:"routing,omitempty" yaml:"routing,omitempty" toml:"routing,omitempty"`
}

// ForwardInboundConfig defines a named L4 inbound entrypoint:
//   - "listen": accepts local TCP/UDP connections on Listen (host:port)
//   - "cluster" / "transport": exposes Endpoint on the Nexxara cluster bus or an instance-local transport
type ForwardInboundConfig struct {
	Tag             string                  `json:"tag" yaml:"tag" toml:"tag"`
	Protocol        string                  `json:"protocol" yaml:"protocol" toml:"protocol"` // listen | cluster | transport
	Listen          string                  `json:"listen,omitempty" yaml:"listen,omitempty" toml:"listen,omitempty"`
	Endpoint        string                  `json:"endpoint,omitempty" yaml:"endpoint,omitempty" toml:"endpoint,omitempty"`
	Backend         string                  `json:"backend,omitempty" yaml:"backend,omitempty" toml:"backend,omitempty"`
	TransportPolicy *ClusterTransportPolicy `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
	Networks        []string                `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"`
	DefaultOutbound string                  `json:"defaultOutbound,omitempty" yaml:"defaultOutbound,omitempty" toml:"defaultOutbound,omitempty"`
	IdleTimeoutSec  int                     `json:"idleTimeoutSec,omitempty" yaml:"idleTimeoutSec,omitempty" toml:"idleTimeoutSec,omitempty"`
}

// ForwardOutboundConfig defines a named L4 outbound target:
//   - "direct": dials a fixed local/LAN TCP/UDP host:port
//   - "cluster": dials a Nexxara logical target (e.g. "service:nas", "egress:hk", "peer:node-c")
//   - "transport": dials Target over a named instance-local transport backend (e.g. ssh_forward, nxrpc_forward)
type ForwardOutboundConfig struct {
	Tag             string                  `json:"tag" yaml:"tag" toml:"tag"`
	Protocol        string                  `json:"protocol" yaml:"protocol" toml:"protocol"` // direct | cluster | transport
	Target          string                  `json:"target" yaml:"target" toml:"target"`
	Endpoint        string                  `json:"endpoint,omitempty" yaml:"endpoint,omitempty" toml:"endpoint,omitempty"`
	Backend         string                  `json:"backend,omitempty" yaml:"backend,omitempty" toml:"backend,omitempty"`
	Mode            string                  `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty"`
	Selector        string                  `json:"selector,omitempty" yaml:"selector,omitempty" toml:"selector,omitempty"`
	TransportPolicy *ClusterTransportPolicy `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
}

// ForwardRoutingConfig defines L4 routing across declared forward inbounds and networks.
type ForwardRoutingConfig struct {
	DefaultOutbound string             `json:"defaultOutbound,omitempty" yaml:"defaultOutbound,omitempty" toml:"defaultOutbound,omitempty"`
	Rules           []ForwardRouteRule `json:"rules,omitempty" yaml:"rules,omitempty" toml:"rules,omitempty"`
}

// ForwardRouteRule matches L4 sessions using AND across non-empty dimensions and OR within each slice.
type ForwardRouteRule struct {
	Inbounds []string `json:"inbounds,omitempty" yaml:"inbounds,omitempty" toml:"inbounds,omitempty"`
	Networks []string `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"` // tcp | udp
	Outbound string   `json:"outbound" yaml:"outbound" toml:"outbound"`
}

// EffectiveForwardNetworks returns normalized deduplicated L4 networks (defaults to ["tcp"]).
func EffectiveForwardNetworks(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{"tcp"}, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, n := range raw {
		v := strings.ToLower(strings.TrimSpace(n))
		if v == "" {
			continue
		}
		if v != "tcp" && v != "udp" {
			return nil, fmt.Errorf("unsupported forward network %q (expected tcp or udp)", n)
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{"tcp"}, nil
	}
	return out, nil
}

// NormalizeForwardInboundProtocol normalizes and validates a forward inbound protocol.
func NormalizeForwardInboundProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "listen", "cluster", "transport":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported forward inbound protocol %q (expected listen, cluster, or transport)", raw)
	}
}

// NormalizeForwardOutboundProtocol normalizes and validates a forward outbound protocol.
func NormalizeForwardOutboundProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "direct", "cluster", "transport":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported forward outbound protocol %q (expected direct, cluster, or transport)", raw)
	}
}

// Validate validates ForwardConfig inbounds, outbounds, and routing rules strictly.
func (fc *ForwardConfig) Validate() error {
	if fc == nil {
		return fmt.Errorf("forward config is required when engine is %q", EngineForward)
	}
	if len(fc.Inbounds) == 0 {
		return fmt.Errorf("forward config requires at least one inbound")
	}
	if len(fc.Outbounds) == 0 {
		return fmt.Errorf("forward config requires at least one outbound")
	}

	knownOutbounds := make(map[string]bool, len(fc.Outbounds))
	for i, ob := range fc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			return fmt.Errorf("outbounds[%d]: tag is required", i)
		}
		if knownOutbounds[tag] {
			return fmt.Errorf("outbounds[%d]: duplicate outbound tag %q", i, tag)
		}
		knownOutbounds[tag] = true

		proto, err := NormalizeForwardOutboundProtocol(ob.Protocol)
		if err != nil {
			return fmt.Errorf("outbounds[%d]: %w", i, err)
		}
		target := strings.TrimSpace(ob.Target)
		if target == "" {
			return fmt.Errorf("outbounds[%d]: target is required", i)
		}
		switch proto {
		case "direct":
			if _, _, err := net.SplitHostPort(target); err != nil {
				return fmt.Errorf("outbounds[%d]: invalid direct target %q: %w", i, target, err)
			}
		case "cluster":
			if m := strings.ToLower(strings.TrimSpace(ob.Mode)); m != "" {
				switch m {
				case "auto", "hybrid", "direct", "p2p", "p2p_only", "relay", "relay_only", "nxrpc", "nxrpc_reverse", "ssh", "ssh_reverse":
				default:
					return fmt.Errorf("outbounds[%d]: unsupported mode %q", i, ob.Mode)
				}
			}
		case "transport":
			if strings.TrimSpace(ob.Backend) == "" {
				return fmt.Errorf("outbounds[%d]: backend is required for transport outbound", i)
			}
		}
		if err := ob.TransportPolicy.Validate(); err != nil {
			return fmt.Errorf("outbounds[%d]: %w", i, err)
		}
	}

	seenTag := make(map[string]bool, len(fc.Inbounds))
	seenListen := make(map[string]bool, len(fc.Inbounds)*2)
	seenEndpoint := make(map[string]bool, len(fc.Inbounds))
	for i, in := range fc.Inbounds {
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			return fmt.Errorf("inbounds[%d]: tag is required", i)
		}
		if seenTag[tag] {
			return fmt.Errorf("inbounds[%d]: duplicate inbound tag %q", i, tag)
		}
		seenTag[tag] = true

		proto, err := NormalizeForwardInboundProtocol(in.Protocol)
		if err != nil {
			return fmt.Errorf("inbounds[%d]: %w", i, err)
		}
		nets, err := EffectiveForwardNetworks(in.Networks)
		if err != nil {
			return fmt.Errorf("inbounds[%d]: %w", i, err)
		}
		switch proto {
		case "listen":
			listen := strings.TrimSpace(in.Listen)
			if listen == "" {
				return fmt.Errorf("inbounds[%d]: listen address is required for listen inbound", i)
			}
			if _, _, err := net.SplitHostPort(listen); err != nil {
				return fmt.Errorf("inbounds[%d]: invalid listen address %q: %w", i, listen, err)
			}
			for _, nw := range nets {
				key := nw + "://" + listen
				if seenListen[key] {
					return fmt.Errorf("inbounds[%d]: duplicate listen %s", i, key)
				}
				seenListen[key] = true
			}
		case "cluster", "transport":
			ep := strings.TrimSpace(in.Endpoint)
			if ep == "" {
				return fmt.Errorf("inbounds[%d]: endpoint is required for %s inbound", i, proto)
			}
			if seenEndpoint[ep] {
				return fmt.Errorf("inbounds[%d]: duplicate endpoint %q", i, ep)
			}
			seenEndpoint[ep] = true
			if proto == "transport" && strings.TrimSpace(in.Backend) == "" {
				return fmt.Errorf("inbounds[%d]: backend is required for transport inbound", i)
			}
		}
		if obTag := strings.TrimSpace(in.DefaultOutbound); obTag != "" && !knownOutbounds[obTag] {
			return fmt.Errorf("inbounds[%d]: unknown defaultOutbound %q (must be declared in outbounds)", i, obTag)
		}
		if in.IdleTimeoutSec < 0 {
			return fmt.Errorf("inbounds[%d]: idleTimeoutSec must be >= 0", i)
		}
		if err := in.TransportPolicy.Validate(); err != nil {
			return fmt.Errorf("inbounds[%d]: %w", i, err)
		}
	}

	if fc.Routing != nil {
		if def := strings.TrimSpace(fc.Routing.DefaultOutbound); def != "" && !knownOutbounds[def] {
			return fmt.Errorf("routing.defaultOutbound: unknown outbound %q (must be declared in outbounds)", def)
		}
		for i, rule := range fc.Routing.Rules {
			out := strings.TrimSpace(rule.Outbound)
			if out == "" {
				return fmt.Errorf("routing.rules[%d]: outbound is required", i)
			}
			if !knownOutbounds[out] {
				return fmt.Errorf("routing.rules[%d]: unknown outbound %q (must be declared in outbounds)", i, out)
			}
			for _, inTag := range rule.Inbounds {
				s := strings.TrimSpace(inTag)
				if s != "" && !seenTag[s] {
					return fmt.Errorf("routing.rules[%d]: unknown inbound %q", i, s)
				}
			}
			for _, nw := range rule.Networks {
				v := strings.ToLower(strings.TrimSpace(nw))
				if v != "" && v != "tcp" && v != "udp" {
					return fmt.Errorf("routing.rules[%d]: unsupported network %q (expected tcp or udp)", i, nw)
				}
			}
		}
	}
	return nil
}

// DecodeForwardConfig decodes top-level ServiceConfig inbounds/outbounds/routing into a
// strictly validated ForwardConfig (rejecting unknown fields).
func (sc *ServiceConfig) DecodeForwardConfig() (*ForwardConfig, error) {
	if sc == nil {
		return nil, fmt.Errorf("service config is nil")
	}
	if len(sc.Xray) > 0 || strings.TrimSpace(sc.XrayFile) != "" {
		return nil, fmt.Errorf("engine %q does not accept xray or xrayFile extensions", EngineForward)
	}
	payload := map[string]any{
		"inbounds":  sc.Inbounds,
		"outbounds": sc.Outbounds,
	}
	if len(sc.Routing) > 0 {
		payload["routing"] = sc.Routing
	}
	var fc ForwardConfig
	if err := decodeStrictMap(payload, &fc); err != nil {
		return nil, fmt.Errorf("decode forward config: %w", err)
	}
	if err := fc.Validate(); err != nil {
		return nil, err
	}
	return &fc, nil
}

// SetForwardConfig populates top-level ServiceConfig fields from a typed ForwardConfig.
func (sc *ServiceConfig) SetForwardConfig(fc *ForwardConfig) error {
	if sc == nil || fc == nil {
		return fmt.Errorf("service or forward config is nil")
	}
	sc.Engine = EngineForward
	ins, outs, rt, err := encodePipelineMaps(fc.Inbounds, fc.Outbounds, fc.Routing)
	if err != nil {
		return err
	}
	sc.Inbounds = ins
	sc.Outbounds = outs
	sc.Routing = rt
	return nil
}
