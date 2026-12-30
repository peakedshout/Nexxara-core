package xrayadapter

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	httpproxy "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// InstanceSpec is the Xray-agnostic declarative configuration for one Xray instance.
// One instance supports multiple inbounds, multiple outbounds, and internal routing.
type InstanceSpec struct {
	InstanceID string         `json:"instanceId" yaml:"instanceId" toml:"instanceId"`
	Inbounds   []InboundSpec  `json:"inbounds" yaml:"inbounds" toml:"inbounds"`
	Outbounds  []OutboundSpec `json:"outbounds" yaml:"outbounds" toml:"outbounds"`
	Routing    *RoutingSpec   `json:"routing,omitempty" yaml:"routing,omitempty" toml:"routing,omitempty"`
}

// NexxaraTransportSpec configures the custom "nexxara" network layer plugin.
type NexxaraTransportSpec struct {
	Backend         string                        `json:"backend,omitempty" yaml:"backend,omitempty" toml:"backend,omitempty"`
	EndpointKey     string                        `json:"endpointKey,omitempty" yaml:"endpointKey,omitempty" toml:"endpointKey,omitempty"`
	Target          string                        `json:"target,omitempty" yaml:"target,omitempty" toml:"target,omitempty"`
	Mode            nxtransport.Mode              `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty"`
	Selector        string                        `json:"selector,omitempty" yaml:"selector,omitempty" toml:"selector,omitempty"`
	Shortcut        *bool                         `json:"shortcut,omitempty" yaml:"shortcut,omitempty" toml:"shortcut,omitempty"`
	TransportPolicy *model.ClusterTransportPolicy `json:"transportPolicy,omitempty" yaml:"transportPolicy,omitempty" toml:"transportPolicy,omitempty"`
}

// InboundSpec defines one inbound listener inside an Xray instance.
type InboundSpec struct {
	Tag           string                `json:"tag" yaml:"tag" toml:"tag"`
	Protocol      string                `json:"protocol" yaml:"protocol" toml:"protocol"` // socks | http | dokodemo | vless
	Listen        string                `json:"listen,omitempty" yaml:"listen,omitempty" toml:"listen,omitempty"`
	Port          uint32                `json:"port,omitempty" yaml:"port,omitempty" toml:"port,omitempty"`
	UDPEnabled    bool                  `json:"udpEnabled,omitempty" yaml:"udpEnabled,omitempty" toml:"udpEnabled,omitempty"`
	TargetAddress string                `json:"targetAddress,omitempty" yaml:"targetAddress,omitempty" toml:"targetAddress,omitempty"`
	TargetPort    uint32                `json:"targetPort,omitempty" yaml:"targetPort,omitempty" toml:"targetPort,omitempty"`
	Networks      []string              `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"`
	Clients       []string              `json:"clients,omitempty" yaml:"clients,omitempty" toml:"clients,omitempty"` // VLESS UUIDs
	Nexxara       *NexxaraTransportSpec `json:"nexxara,omitempty" yaml:"nexxara,omitempty" toml:"nexxara,omitempty"`
}

// OutboundSpec defines one outbound handler inside an Xray instance.
type OutboundSpec struct {
	Tag             string                `json:"tag" yaml:"tag" toml:"tag"`
	Protocol        string                `json:"protocol" yaml:"protocol" toml:"protocol"` // freedom | blackhole | vless
	Address         string                `json:"address,omitempty" yaml:"address,omitempty" toml:"address,omitempty"`
	Port            uint32                `json:"port,omitempty" yaml:"port,omitempty" toml:"port,omitempty"`
	UserID          string                `json:"userId,omitempty" yaml:"userId,omitempty" toml:"userId,omitempty"` // VLESS UUID
	RedirectAddress string                `json:"redirectAddress,omitempty" yaml:"redirectAddress,omitempty" toml:"redirectAddress,omitempty"`
	RedirectPort    uint32                `json:"redirectPort,omitempty" yaml:"redirectPort,omitempty" toml:"redirectPort,omitempty"`
	Nexxara         *NexxaraTransportSpec `json:"nexxara,omitempty" yaml:"nexxara,omitempty" toml:"nexxara,omitempty"`
}

// RoutingSpec defines internal instance routing rules and default-deny behavior.
type RoutingSpec struct {
	// DefaultBlackhole ensures unknown traffic is dropped by a catch-all blackhole rule.
	DefaultBlackhole bool          `json:"defaultBlackhole,omitempty" yaml:"defaultBlackhole,omitempty" toml:"defaultBlackhole,omitempty"`
	Rules            []RoutingRule `json:"rules,omitempty" yaml:"rules,omitempty" toml:"rules,omitempty"`
}

// RoutingRule routes matching traffic to OutboundTag.
type RoutingRule struct {
	RuleTag     string   `json:"ruleTag,omitempty" yaml:"ruleTag,omitempty" toml:"ruleTag,omitempty"`
	InboundTags []string `json:"inboundTags,omitempty" yaml:"inboundTags,omitempty" toml:"inboundTags,omitempty"`
	Domains     []string `json:"domains,omitempty" yaml:"domains,omitempty" toml:"domains,omitempty"`
	IPs         []string `json:"ips,omitempty" yaml:"ips,omitempty" toml:"ips,omitempty"`
	Ports       string   `json:"ports,omitempty" yaml:"ports,omitempty" toml:"ports,omitempty"` // e.g. "22,80,8000-8080"
	Networks    []string `json:"networks,omitempty" yaml:"networks,omitempty" toml:"networks,omitempty"`
	OutboundTag string   `json:"outboundTag" yaml:"outboundTag" toml:"outboundTag"`
}

const defaultBlackholeTag = "blackhole"

// BuildCoreConfig compiles a declarative InstanceSpec into an Xray-core *core.Config.
func BuildCoreConfig(spec InstanceSpec) (*core.Config, error) {
	if len(spec.Inbounds) == 0 {
		return nil, fmt.Errorf("xrayadapter: instance %q requires at least one inbound", spec.InstanceID)
	}
	if len(spec.Outbounds) == 0 {
		return nil, fmt.Errorf("xrayadapter: instance %q requires at least one outbound", spec.InstanceID)
	}

	inbounds := make([]*core.InboundHandlerConfig, 0, len(spec.Inbounds))
	for i, in := range spec.Inbounds {
		cfg, err := buildInbound(spec.InstanceID, in)
		if err != nil {
			return nil, fmt.Errorf("xrayadapter: inbound[%d] %q: %w", i, in.Tag, err)
		}
		inbounds = append(inbounds, cfg)
	}

	outbounds := make([]*core.OutboundHandlerConfig, 0, len(spec.Outbounds)+1)
	hasBlackhole := false
	for i, out := range spec.Outbounds {
		if out.Tag == defaultBlackholeTag {
			hasBlackhole = true
		}
		cfg, err := buildOutbound(spec.InstanceID, out)
		if err != nil {
			return nil, fmt.Errorf("xrayadapter: outbound[%d] %q: %w", i, out.Tag, err)
		}
		outbounds = append(outbounds, cfg)
	}

	apps := []*serial.TypedMessage{
		serial.ToTypedMessage(&appstats.Config{}),
		serial.ToTypedMessage(&policy.Config{
			System: &policy.SystemPolicy{
				Stats: &policy.SystemPolicy_Stats{
					InboundUplink:    true,
					InboundDownlink:  true,
					OutboundUplink:   true,
					OutboundDownlink: true,
				},
			},
		}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}

	if spec.Routing != nil && (len(spec.Routing.Rules) > 0 || spec.Routing.DefaultBlackhole) {
		if spec.Routing.DefaultBlackhole && !hasBlackhole {
			bh, err := buildOutbound(spec.InstanceID, OutboundSpec{
				Tag:      defaultBlackholeTag,
				Protocol: "blackhole",
			})
			if err != nil {
				return nil, err
			}
			outbounds = append(outbounds, bh)
		}
		rcfg, err := buildRouterConfig(spec.Routing)
		if err != nil {
			return nil, fmt.Errorf("xrayadapter: routing: %w", err)
		}
		apps = append(apps, serial.ToTypedMessage(rcfg))
	}

	return &core.Config{
		App:      apps,
		Inbound:  inbounds,
		Outbound: outbounds,
	}, nil
}

func buildInbound(instanceID string, in InboundSpec) (*core.InboundHandlerConfig, error) {
	listenAddr := in.Listen
	listenPort := in.Port
	var streamCfg *internet.StreamConfig
	var err error

	if in.Nexxara != nil {
		// Xray's ListenTCP rejects domain listen addresses; our "nexxara" listener
		// dispatches solely by StreamConfig settings and binds no OS port.
		if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}
		if listenPort == 0 {
			listenPort = 1
		}
		streamCfg, err = buildNexxaraStreamConfig(instanceID, in.Nexxara)
		if err != nil {
			return nil, err
		}
	} else {
		if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}
		if listenPort == 0 {
			return nil, fmt.Errorf("port is required for non-nexxara inbound")
		}
	}

	var proxyMsg *serial.TypedMessage
	switch strings.ToLower(in.Protocol) {
	case "socks":
		proxyMsg = serial.ToTypedMessage(&socks.ServerConfig{
			AuthType:   socks.AuthType_NO_AUTH,
			Address:    xnet.NewIPOrDomain(xnet.ParseAddress(listenAddr)),
			UdpEnabled: in.UDPEnabled,
		})
	case "http":
		proxyMsg = serial.ToTypedMessage(&httpproxy.ServerConfig{})
	case "dokodemo", "dokodemo-door":
		if in.TargetAddress == "" || in.TargetPort == 0 {
			return nil, fmt.Errorf("dokodemo requires targetAddress and targetPort")
		}
		nets, err := parseNetworks(in.Networks)
		if err != nil {
			return nil, err
		}
		proxyMsg = serial.ToTypedMessage(&dokodemo.Config{
			RewriteAddress:  xnet.NewIPOrDomain(xnet.ParseAddress(in.TargetAddress)),
			RewritePort:     in.TargetPort,
			AllowedNetworks: nets,
		})
	case "vless":
		if len(in.Clients) == 0 {
			return nil, fmt.Errorf("vless inbound requires at least one client UUID")
		}
		users := make([]*protocol.User, 0, len(in.Clients))
		for _, id := range in.Clients {
			users = append(users, &protocol.User{
				Account: serial.ToTypedMessage(&vless.Account{
					Id:         id,
					Encryption: "none",
				}),
			})
		}
		proxyMsg = serial.ToTypedMessage(&vlessinbound.Config{
			Users:      users,
			Decryption: "none",
		})
	default:
		return nil, fmt.Errorf("unsupported inbound protocol %q", in.Protocol)
	}

	recvCfg := &proxyman.ReceiverConfig{
		PortList: &xnet.PortList{
			Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(listenPort))},
		},
		Listen:         xnet.NewIPOrDomain(xnet.ParseAddress(listenAddr)),
		StreamSettings: streamCfg,
	}

	return &core.InboundHandlerConfig{
		Tag:              in.Tag,
		ReceiverSettings: serial.ToTypedMessage(recvCfg),
		ProxySettings:    proxyMsg,
	}, nil
}

func buildOutbound(instanceID string, out OutboundSpec) (*core.OutboundHandlerConfig, error) {
	var senderCfg *proxyman.SenderConfig
	if out.Nexxara != nil {
		streamCfg, err := buildNexxaraStreamConfig(instanceID, out.Nexxara)
		if err != nil {
			return nil, err
		}
		senderCfg = &proxyman.SenderConfig{
			StreamSettings: streamCfg,
		}
	}

	var proxyMsg *serial.TypedMessage
	switch strings.ToLower(out.Protocol) {
	case "freedom":
		fcfg := &freedom.Config{
			// Allow private/intranet targets forwarded from authenticated Nexxara tunnel inbounds;
			// access control is enforced by Nexxara routing allowlists and defaultBlackhole rules.
			FinalRules: []*freedom.FinalRuleConfig{
				{
					Action:   freedom.RuleAction_Allow,
					Networks: []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
				},
			},
		}
		if out.RedirectAddress != "" || out.RedirectPort != 0 {
			override := &freedom.DestinationOverride{
				Server: &protocol.ServerEndpoint{
					Port: out.RedirectPort,
				},
			}
			if out.RedirectAddress != "" {
				override.Server.Address = xnet.NewIPOrDomain(xnet.ParseAddress(out.RedirectAddress))
			}
			fcfg.DestinationOverride = override
		}
		proxyMsg = serial.ToTypedMessage(fcfg)
	case "blackhole":
		proxyMsg = serial.ToTypedMessage(&blackhole.Config{})
	case "vless":
		if out.UserID == "" {
			return nil, fmt.Errorf("vless outbound requires userId")
		}
		addr := out.Address
		if addr == "" && out.Nexxara != nil {
			addr = out.Nexxara.Target
		}
		if addr == "" {
			return nil, fmt.Errorf("vless outbound requires address or nexxara.target")
		}
		port := out.Port
		if port == 0 {
			port = 443
		}
		proxyMsg = serial.ToTypedMessage(&vlessoutbound.Config{
			Vnext: &protocol.ServerEndpoint{
				Address: xnet.NewIPOrDomain(xnet.ParseAddress(addr)),
				Port:    port,
				User: &protocol.User{
					Account: serial.ToTypedMessage(&vless.Account{
						Id:         out.UserID,
						Encryption: "none",
					}),
				},
			},
		})
	default:
		return nil, fmt.Errorf("unsupported outbound protocol %q", out.Protocol)
	}

	var senderMsg *serial.TypedMessage
	if senderCfg != nil {
		senderMsg = serial.ToTypedMessage(senderCfg)
	}
	return &core.OutboundHandlerConfig{
		Tag:            out.Tag,
		SenderSettings: senderMsg,
		ProxySettings:  proxyMsg,
	}, nil
}

func buildRouterConfig(spec *RoutingSpec) (*router.Config, error) {
	rules := make([]*router.RoutingRule, 0, len(spec.Rules)+1)
	for i, r := range spec.Rules {
		if r.OutboundTag == "" {
			return nil, fmt.Errorf("rule[%d] missing outboundTag", i)
		}
		rr := &router.RoutingRule{
			RuleTag:    r.RuleTag,
			InboundTag: r.InboundTags,
			TargetTag:  &router.RoutingRule_Tag{Tag: r.OutboundTag},
		}
		if len(r.Domains) > 0 {
			domainRules, err := geodata.ParseDomainRules(r.Domains, geodata.Domain_Substr)
			if err != nil {
				return nil, fmt.Errorf("rule[%d] domains: %w", i, err)
			}
			rr.Domain = domainRules
		}
		if len(r.IPs) > 0 {
			ipRules, err := geodata.ParseIPRules(r.IPs)
			if err != nil {
				return nil, fmt.Errorf("rule[%d] ips: %w", i, err)
			}
			rr.Ip = ipRules
		}
		if r.Ports != "" {
			pl, err := parsePortList(r.Ports)
			if err != nil {
				return nil, fmt.Errorf("rule[%d] ports: %w", i, err)
			}
			rr.PortList = pl
		}
		if len(r.Networks) > 0 {
			nets, err := parseNetworks(r.Networks)
			if err != nil {
				return nil, fmt.Errorf("rule[%d] networks: %w", i, err)
			}
			rr.Networks = nets
		}
		rules = append(rules, rr)
	}

	if spec.DefaultBlackhole {
		rules = append(rules, &router.RoutingRule{
			RuleTag:   "nexxara-default-blackhole",
			Networks:  []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
			TargetTag: &router.RoutingRule_Tag{Tag: defaultBlackholeTag},
		})
	}

	return &router.Config{
		DomainStrategy: router.Config_AsIs,
		Rule:           rules,
	}, nil
}

func parsePortList(spec string) (*xnet.PortList, error) {
	parts := strings.Split(spec, ",")
	ranges := make([]*xnet.PortRange, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if fromStr, toStr, ok := strings.Cut(p, "-"); ok {
			from, err := strconv.ParseUint(strings.TrimSpace(fromStr), 10, 16)
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", p, err)
			}
			to, err := strconv.ParseUint(strings.TrimSpace(toStr), 10, 16)
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", p, err)
			}
			ranges = append(ranges, &xnet.PortRange{From: uint32(from), To: uint32(to)})
		} else {
			port, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", p, err)
			}
			ranges = append(ranges, xnet.SinglePortRange(xnet.Port(port)))
		}
	}
	return &xnet.PortList{Range: ranges}, nil
}

func parseNetworks(list []string) ([]xnet.Network, error) {
	if len(list) == 0 {
		return []xnet.Network{xnet.Network_TCP}, nil
	}
	out := make([]xnet.Network, 0, len(list))
	for _, n := range list {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "tcp":
			out = append(out, xnet.Network_TCP)
		case "udp":
			out = append(out, xnet.Network_UDP)
		default:
			return nil, fmt.Errorf("unsupported network %q", n)
		}
	}
	return out, nil
}
