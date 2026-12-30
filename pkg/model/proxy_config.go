package model

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// EngineProxy selects the native lightweight proxy engine (mixed/socks5/http + sniffing + routing + cluster egress).
	EngineProxy = "proxy"
)

// ProxyConfig declares a native zero-VLESS proxy service with explicit inbounds and outbounds,
// executed directly over Nexxara transports or direct egress.
type ProxyConfig struct {
	Inbounds  []ProxyInboundConfig  `json:"inbounds" yaml:"inbounds" toml:"inbounds"`
	Outbounds []ProxyOutboundConfig `json:"outbounds" yaml:"outbounds" toml:"outbounds"`
	Routing   *ProxyRoutingConfig   `json:"routing,omitempty" yaml:"routing,omitempty" toml:"routing,omitempty"`
}

// ProxyAuthConfig configures optional username/password authentication for SOCKS5 and HTTP proxies.
type ProxyAuthConfig struct {
	Username string `json:"username,omitempty" yaml:"username,omitempty" toml:"username,omitempty"`
	Password string `json:"password,omitempty" yaml:"password,omitempty" toml:"password,omitempty"`
}

// ProxySniffingConfig configures lightweight first-packet TLS SNI and HTTP Host sniffing.
type ProxySniffingConfig struct {
	Enable    bool `json:"enable,omitempty" yaml:"enable,omitempty" toml:"enable,omitempty"`
	RouteOnly bool `json:"routeOnly,omitempty" yaml:"routeOnly,omitempty" toml:"routeOnly,omitempty"`
}

// ProxyInboundConfig defines a named proxy inbound:
//   - "mixed" | "socks5" | "http": listens locally on Listen (host:port)
//   - "cluster" | "transport": listens for dynamic-target proxy streams on Endpoint via the Nexxara bus or local transport
type ProxyInboundConfig struct {
	Tag             string                  `json:"tag" yaml:"tag" toml:"tag"`
	Protocol        string                  `json:"protocol" yaml:"protocol" toml:"protocol"` // mixed | socks5 | http | cluster | transport
	Listen          string                  `json:"listen,omitempty" yaml:"listen,omitempty" toml:"listen,omitempty"`
	Endpoint        string                  `json:"endpoint,omitempty" yaml:"endpoint,omitempty" toml:"endpoint,omitempty"`
	Backend         string                  `json:"backend,omitempty" yaml:"backend,omitempty" toml:"backend,omitempty"`
	Networks        []string                `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"`
	TransportPolicy *ClusterTransportPolicy `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
	UDP             *bool                   `json:"udp,omitempty" yaml:"udp,omitempty" toml:"udp,omitempty"`
	Auth            *ProxyAuthConfig        `json:"auth,omitempty" yaml:"auth,omitempty" toml:"auth,omitempty"`
	Sniffing        *ProxySniffingConfig    `json:"sniffing,omitempty" yaml:"sniffing,omitempty" toml:"sniffing,omitempty"`
	DefaultOutbound string                  `json:"defaultOutbound,omitempty" yaml:"defaultOutbound,omitempty" toml:"defaultOutbound,omitempty"`
	IdleTimeoutSec  int                     `json:"idleTimeoutSec,omitempty" yaml:"idleTimeoutSec,omitempty" toml:"idleTimeoutSec,omitempty"`
}

// ProxyOutboundConfig defines a named outbound target: direct, block, cluster, or transport.
type ProxyOutboundConfig struct {
	Tag             string                  `json:"tag" yaml:"tag" toml:"tag"`
	Protocol        string                  `json:"protocol" yaml:"protocol" toml:"protocol"` // direct | block | cluster | transport
	Target          string                  `json:"target,omitempty" yaml:"target,omitempty" toml:"target,omitempty"`
	Endpoint        string                  `json:"endpoint,omitempty" yaml:"endpoint,omitempty" toml:"endpoint,omitempty"`
	Backend         string                  `json:"backend,omitempty" yaml:"backend,omitempty" toml:"backend,omitempty"`
	Mode            string                  `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty"`
	Selector        string                  `json:"selector,omitempty" yaml:"selector,omitempty" toml:"selector,omitempty"`
	TransportPolicy *ClusterTransportPolicy `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
	BlockPrivate    bool                    `json:"blockPrivate,omitempty" yaml:"blockPrivate,omitempty" toml:"blockPrivate,omitempty"`
	AllowedDomains  []string                `json:"allowedDomains,omitempty" yaml:"allowedDomains,omitempty" toml:"allowedDomains,omitempty"`
	BlockedDomains  []string                `json:"blockedDomains,omitempty" yaml:"blockedDomains,omitempty" toml:"blockedDomains,omitempty"`
	DialTimeoutSec  int                     `json:"dialTimeoutSec,omitempty" yaml:"dialTimeoutSec,omitempty" toml:"dialTimeoutSec,omitempty"`
}

// ProxyRoutingConfig defines lightweight domain/CIDR/port/protocol split-routing rules.
// DomainStrategy controls how CIDR/geoip rules treat domain destinations:
//   - "" or "AsIs" (default): match IP destinations only (no implicit DNS lookup)
//   - "IPOnDemand": resolve domain destinations on demand when evaluating CIDR/geoip rules
type ProxyRoutingConfig struct {
	DefaultOutbound string           `json:"defaultOutbound,omitempty" yaml:"defaultOutbound,omitempty" toml:"defaultOutbound,omitempty"`
	DomainStrategy  string           `json:"domainStrategy,omitempty" yaml:"domainStrategy,omitempty" toml:"domainStrategy,omitempty"`
	Rules           []ProxyRouteRule `json:"rules,omitempty" yaml:"rules,omitempty" toml:"rules,omitempty"`
}

// ProxyRouteRule matches connections using AND across non-empty dimensions and OR within each slice.
type ProxyRouteRule struct {
	Inbounds  []string `json:"inbounds,omitempty" yaml:"inbounds,omitempty" toml:"inbounds,omitempty"`
	Networks  []string `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"`
	Protocols []string `json:"protocols,omitempty" yaml:"protocols,omitempty" toml:"protocols,omitempty"` // tls | http
	Domains   []string `json:"domains,omitempty" yaml:"domains,omitempty" toml:"domains,omitempty"`       // exact: | full: | suffix: | domain: | keyword: | regexp: | geosite: | ext: | bare domain
	CIDRs     []string `json:"cidrs,omitempty" yaml:"cidrs,omitempty" toml:"cidrs,omitempty"`             // CIDR | IP | geoip: | !geoip: | ext:
	Ports     []string `json:"ports,omitempty" yaml:"ports,omitempty" toml:"ports,omitempty"`             // "443" or "8000-8080"
	Outbound  string   `json:"outbound" yaml:"outbound" toml:"outbound"`
}

// EffectiveProxyNetworks returns normalized L4 networks for a cluster/transport proxy inbound (defaults to ["tcp", "udp"]).
func EffectiveProxyNetworks(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{"tcp", "udp"}, nil
	}
	return EffectiveForwardNetworks(raw)
}

// NormalizeProxyInboundProtocol normalizes and validates an inbound proxy protocol.
func NormalizeProxyInboundProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "mixed", "socks5", "http", "cluster", "transport":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported proxy inbound protocol %q (expected mixed, socks5, http, cluster, or transport)", raw)
	}
}

// NormalizeProxyOutboundProtocol normalizes and validates an outbound proxy protocol.
func NormalizeProxyOutboundProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "direct", "block", "cluster", "transport":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported proxy outbound protocol %q (expected direct, block, cluster, or transport)", raw)
	}
}

// Validate validates ProxyConfig strictly: both inbounds and outbounds are mandatory,
// and every outbound reference must match an explicitly declared outbound tag.
func (pc *ProxyConfig) Validate() error {
	if pc == nil {
		return fmt.Errorf("proxy config is required when engine is %q", EngineProxy)
	}
	if len(pc.Inbounds) == 0 {
		return fmt.Errorf("proxy config requires at least one inbound")
	}
	if len(pc.Outbounds) == 0 {
		return fmt.Errorf("proxy config requires at least one outbound")
	}

	knownOutbounds := make(map[string]bool, len(pc.Outbounds))
	for i, ob := range pc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			return fmt.Errorf("outbounds[%d]: tag is required", i)
		}
		if knownOutbounds[tag] {
			return fmt.Errorf("outbounds[%d]: duplicate outbound tag %q", i, tag)
		}
		knownOutbounds[tag] = true

		proto, err := NormalizeProxyOutboundProtocol(ob.Protocol)
		if err != nil {
			return fmt.Errorf("outbounds[%d]: %w", i, err)
		}
		switch proto {
		case "cluster":
			if strings.TrimSpace(ob.Target) == "" {
				return fmt.Errorf("outbounds[%d]: target is required for cluster outbound", i)
			}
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
		if ob.DialTimeoutSec < 0 {
			return fmt.Errorf("outbounds[%d]: dialTimeoutSec must be >= 0", i)
		}
		if err := ob.TransportPolicy.Validate(); err != nil {
			return fmt.Errorf("outbounds[%d]: %w", i, err)
		}
	}

	seenListen := make(map[string]bool, len(pc.Inbounds))
	seenEndpoint := make(map[string]bool, len(pc.Inbounds))
	seenInboundTag := make(map[string]bool, len(pc.Inbounds))
	for i, in := range pc.Inbounds {
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			return fmt.Errorf("inbounds[%d]: tag is required", i)
		}
		if seenInboundTag[tag] {
			return fmt.Errorf("inbounds[%d]: duplicate inbound tag %q", i, tag)
		}
		seenInboundTag[tag] = true

		proto, err := NormalizeProxyInboundProtocol(in.Protocol)
		if err != nil {
			return fmt.Errorf("inbounds[%d]: %w", i, err)
		}
		switch proto {
		case "mixed", "socks5", "http":
			listen := strings.TrimSpace(in.Listen)
			if listen == "" {
				return fmt.Errorf("inbounds[%d]: listen address is required", i)
			}
			if _, _, err := net.SplitHostPort(listen); err != nil {
				return fmt.Errorf("inbounds[%d]: invalid listen address %q: %w", i, listen, err)
			}
			if seenListen[listen] {
				return fmt.Errorf("inbounds[%d]: duplicate listen address %q", i, listen)
			}
			seenListen[listen] = true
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
			if _, err := EffectiveProxyNetworks(in.Networks); err != nil {
				return fmt.Errorf("inbounds[%d]: %w", i, err)
			}
		}
		if def := strings.TrimSpace(in.DefaultOutbound); def != "" && !knownOutbounds[def] {
			return fmt.Errorf("inbounds[%d]: unknown defaultOutbound %q (must be declared in outbounds)", i, def)
		}
		if in.IdleTimeoutSec < 0 {
			return fmt.Errorf("inbounds[%d]: idleTimeoutSec must be >= 0", i)
		}
		if err := in.TransportPolicy.Validate(); err != nil {
			return fmt.Errorf("inbounds[%d]: %w", i, err)
		}
	}

	if pc.Routing != nil {
		if def := strings.TrimSpace(pc.Routing.DefaultOutbound); def != "" && !knownOutbounds[def] {
			return fmt.Errorf("routing.defaultOutbound: unknown outbound %q (must be declared in outbounds)", def)
		}
		switch ds := strings.TrimSpace(pc.Routing.DomainStrategy); ds {
		case "", "AsIs", "IPOnDemand":
		default:
			return fmt.Errorf("routing.domainStrategy: unsupported strategy %q (expected AsIs or IPOnDemand)", pc.Routing.DomainStrategy)
		}
		for i, rule := range pc.Routing.Rules {
			out := strings.TrimSpace(rule.Outbound)
			if out == "" {
				return fmt.Errorf("routing.rules[%d]: outbound is required", i)
			}
			if !knownOutbounds[out] {
				return fmt.Errorf("routing.rules[%d]: unknown outbound %q (must be declared in outbounds)", i, out)
			}
			for _, inTag := range rule.Inbounds {
				s := strings.TrimSpace(inTag)
				if s != "" && !seenInboundTag[s] {
					return fmt.Errorf("routing.rules[%d]: unknown inbound %q", i, s)
				}
			}
			for _, nw := range rule.Networks {
				v := strings.ToLower(strings.TrimSpace(nw))
				if v != "" && v != "tcp" && v != "udp" {
					return fmt.Errorf("routing.rules[%d]: unsupported network %q", i, nw)
				}
			}
			for _, pr := range rule.Protocols {
				v := strings.ToLower(strings.TrimSpace(pr))
				if v != "" && v != "tls" && v != "http" {
					return fmt.Errorf("routing.rules[%d]: unsupported protocol %q (expected tls or http)", i, pr)
				}
			}
			for _, d := range rule.Domains {
				if err := validateProxyDomainRule(d); err != nil {
					return fmt.Errorf("routing.rules[%d]: %w", i, err)
				}
			}
			for _, c := range rule.CIDRs {
				if err := validateProxyCIDR(c); err != nil {
					return fmt.Errorf("routing.rules[%d]: %w", i, err)
				}
			}
			for _, ps := range rule.Ports {
				if err := validateProxyPortSpec(ps); err != nil {
					return fmt.Errorf("routing.rules[%d]: %w", i, err)
				}
			}
		}
	}
	return nil
}

func isSafeGeoDatName(name string) bool {
	if len(name) < 5 || len(name) > 68 || !strings.HasSuffix(name, ".dat") || strings.Contains(name, "..") {
		return false
	}
	base := name[:len(name)-4]
	if len(base) == 0 || len(base) > 64 {
		return false
	}
	c0 := base[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < 'A' || c0 > 'Z') && (c0 < '0' || c0 > '9') {
		return false
	}
	for i := 0; i < len(base); i++ {
		c := base[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validateProxyDomainRule(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	lower := strings.ToLower(s)
	var file, codeWithAttrs string
	switch {
	case strings.HasPrefix(lower, "geosite:"):
		file = "geosite.dat"
		codeWithAttrs = s[len("geosite:"):]
	case strings.HasPrefix(lower, "ext:"):
		f, c, ok := strings.Cut(s[len("ext:"):], ":")
		if !ok {
			return fmt.Errorf("invalid geosite ext reference %q", raw)
		}
		file, codeWithAttrs = f, c
	case strings.HasPrefix(lower, "ext-domain:"):
		f, c, ok := strings.Cut(s[len("ext-domain:"):], ":")
		if !ok {
			return fmt.Errorf("invalid geosite ext-domain reference %q", raw)
		}
		file, codeWithAttrs = f, c
	case strings.HasPrefix(lower, "ext-site:"):
		f, c, ok := strings.Cut(s[len("ext-site:"):], ":")
		if !ok {
			return fmt.Errorf("invalid geosite ext-site reference %q", raw)
		}
		file, codeWithAttrs = f, c
	default:
		return nil
	}
	if !isSafeGeoDatName(file) {
		return fmt.Errorf("invalid geo asset filename %q in %q", file, raw)
	}
	codeWithAttrs = strings.TrimSpace(codeWithAttrs)
	if strings.HasSuffix(codeWithAttrs, "@") || strings.Contains(codeWithAttrs, "@@") {
		return fmt.Errorf("empty geosite attribute in %q", raw)
	}
	code, _, _ := strings.Cut(codeWithAttrs, "@")
	if code == "" {
		return fmt.Errorf("empty geosite code in %q", raw)
	}
	return nil
}

func validateProxyCIDR(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	body := strings.TrimLeft(s, "!")
	lower := strings.ToLower(body)
	var file, code string
	isGeo := false
	switch {
	case strings.HasPrefix(lower, "geoip:"):
		isGeo = true
		file = "geoip.dat"
		code = body[len("geoip:"):]
	case strings.HasPrefix(lower, "ext:"):
		isGeo = true
		f, c, ok := strings.Cut(body[len("ext:"):], ":")
		if !ok {
			return fmt.Errorf("invalid geoip ext reference %q", raw)
		}
		file, code = f, c
	case strings.HasPrefix(lower, "ext-ip:"):
		isGeo = true
		f, c, ok := strings.Cut(body[len("ext-ip:"):], ":")
		if !ok {
			return fmt.Errorf("invalid geoip ext-ip reference %q", raw)
		}
		file, code = f, c
	}
	if isGeo {
		if !isSafeGeoDatName(file) {
			return fmt.Errorf("invalid geo asset filename %q in %q", file, raw)
		}
		if strings.TrimLeft(strings.TrimSpace(code), "!") == "" {
			return fmt.Errorf("empty geoip code in %q", raw)
		}
		return nil
	}
	if strings.Contains(s, "/") {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return fmt.Errorf("invalid IP/CIDR %q: %w", raw, err)
	}
	return nil
}

func validateProxyPortSpec(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return fmt.Errorf("invalid port range %q", raw)
		}
		return nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port %q", raw)
	}
	return nil
}

// DecodeProxyConfig decodes top-level ServiceConfig inbounds/outbounds/routing into a
// strictly validated ProxyConfig (rejecting unknown fields).
func (sc *ServiceConfig) DecodeProxyConfig() (*ProxyConfig, error) {
	if sc == nil {
		return nil, fmt.Errorf("service config is nil")
	}
	if len(sc.Xray) > 0 || strings.TrimSpace(sc.XrayFile) != "" {
		return nil, fmt.Errorf("engine %q does not accept xray or xrayFile extensions", EngineProxy)
	}
	payload := map[string]any{
		"inbounds":  sc.Inbounds,
		"outbounds": sc.Outbounds,
	}
	if len(sc.Routing) > 0 {
		payload["routing"] = sc.Routing
	}
	var pc ProxyConfig
	if err := decodeStrictMap(payload, &pc); err != nil {
		return nil, fmt.Errorf("decode proxy config: %w", err)
	}
	if err := pc.Validate(); err != nil {
		return nil, err
	}
	return &pc, nil
}

// SetProxyConfig populates top-level ServiceConfig fields from a typed ProxyConfig.
func (sc *ServiceConfig) SetProxyConfig(pc *ProxyConfig) error {
	if sc == nil || pc == nil {
		return fmt.Errorf("service or proxy config is nil")
	}
	sc.Engine = EngineProxy
	ins, outs, rt, err := encodePipelineMaps(pc.Inbounds, pc.Outbounds, pc.Routing)
	if err != nil {
		return err
	}
	sc.Inbounds = ins
	sc.Outbounds = outs
	sc.Routing = rt
	return nil
}
