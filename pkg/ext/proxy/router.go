package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

type domainMatcherKind int

const (
	domainExact domainMatcherKind = iota
	domainSuffix
	domainKeyword
)

type domainMatcher struct {
	kind  domainMatcherKind
	value string
}

func compileDomainMatchers(raw []string) []domainMatcher {
	out := make([]domainMatcher, 0, len(raw))
	for _, r := range raw {
		s := strings.ToLower(strings.TrimSpace(r))
		if s == "" {
			continue
		}
		switch {
		case strings.HasPrefix(s, "exact:"):
			v := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(s, "exact:")), ".")
			if v != "" {
				out = append(out, domainMatcher{kind: domainExact, value: v})
			}
		case strings.HasPrefix(s, "full:"):
			v := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(s, "full:")), ".")
			if v != "" {
				out = append(out, domainMatcher{kind: domainExact, value: v})
			}
		case strings.HasPrefix(s, "suffix:"):
			v := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(s, "suffix:")), "."), ".")
			if v != "" {
				out = append(out, domainMatcher{kind: domainSuffix, value: v})
			}
		case strings.HasPrefix(s, "domain:"):
			v := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(s, "domain:")), "."), ".")
			if v != "" {
				out = append(out, domainMatcher{kind: domainSuffix, value: v})
			}
		case strings.HasPrefix(s, "keyword:"):
			v := strings.TrimSpace(strings.TrimPrefix(s, "keyword:"))
			if v != "" {
				out = append(out, domainMatcher{kind: domainKeyword, value: v})
			}
		case strings.HasPrefix(s, "."):
			v := strings.TrimPrefix(strings.TrimSuffix(s, "."), ".")
			if v != "" {
				out = append(out, domainMatcher{kind: domainSuffix, value: v})
			}
		default:
			v := strings.TrimSuffix(s, ".")
			if v != "" {
				out = append(out, domainMatcher{kind: domainSuffix, value: v})
			}
		}
	}
	return out
}

func (m domainMatcher) match(host string) bool {
	if host == "" {
		return false
	}
	switch m.kind {
	case domainExact:
		return host == m.value
	case domainSuffix:
		return host == m.value || (len(host) > len(m.value) && host[len(host)-len(m.value)-1] == '.' && strings.HasSuffix(host, m.value))
	case domainKeyword:
		return strings.Contains(host, m.value)
	default:
		return false
	}
}

func normalizeHostASCII(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func toLowerASCIIFast(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func isIPLike(host string) bool {
	if len(host) == 0 {
		return false
	}
	if strings.IndexByte(host, ':') >= 0 {
		return true
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func matchAnyDomainNormalized(matchers []domainMatcher, normalizedHost string) bool {
	if normalizedHost == "" {
		return false
	}
	for i := range matchers {
		if matchers[i].match(normalizedHost) {
			return true
		}
	}
	return false
}

func matchAnyDomain(matchers []domainMatcher, host string) bool {
	return matchAnyDomainNormalized(matchers, normalizeHostASCII(host))
}

type portRange struct {
	lo uint16
	hi uint16
}

func compilePortRanges(raw []string) []portRange {
	out := make([]portRange, 0, len(raw))
	for _, r := range raw {
		s := strings.TrimSpace(r)
		if s == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(s, "-"); ok {
			a, err1 := strconv.Atoi(strings.TrimSpace(lo))
			b, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 == nil && err2 == nil && a >= 1 && b <= 65535 && a <= b {
				out = append(out, portRange{lo: uint16(a), hi: uint16(b)})
			}
			continue
		}
		if p, err := strconv.Atoi(s); err == nil && p >= 1 && p <= 65535 {
			out = append(out, portRange{lo: uint16(p), hi: uint16(p)})
		}
	}
	return out
}

type compiledRouteRule struct {
	inbounds      map[string]bool
	networks      map[string]bool
	protocols     map[string]bool
	inlineDomains *geodata.DomainSet
	geoDomains    []*geodata.DomainSet
	hasDomains    bool
	inlineIPs     *geodata.IPSet
	posGeoIPs     []*geodata.IPSet // positive geoip: matchers (OR'd with inlineIPs)
	negGeoIPs     []*geodata.IPSet // negated !geoip: matchers (AND'd together when present)
	hasCIDRs      bool
	ports         []portRange
	outbound      string
}

type routeContext struct {
	Inbound  string
	Network  string // "tcp" | "udp"
	Protocol string // "tls" | "http" | ""
	Host     string // domain or IP (post-sniffing when enabled)
	RawHost  string // original destination host before sniffing override
	Port     uint16
}

type dnsCacheEntry struct {
	ips       []netip.Addr
	expiresAt time.Time
}

type proxyRouter struct {
	defaultOutbound string
	domainStrategy  string // "AsIs" | "IPOnDemand"
	rules           []compiledRouteRule
	dnsMu           sync.RWMutex
	dnsCache        map[string]dnsCacheEntry
}

func compileProxyRouter(cfg *model.ProxyConfig) *proxyRouter {
	r, _ := compileProxyRouterWithBaseDir(cfg, "")
	if r == nil {
		return &proxyRouter{defaultOutbound: "direct", domainStrategy: "AsIs"}
	}
	return r
}

func parseInlineDomainEntry(raw string) (geodata.DomainEntry, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return geodata.DomainEntry{}, false
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "regexp:"):
		expr := strings.TrimSpace(s[len("regexp:"):])
		if expr == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainRegex, Value: expr}, true
	case strings.HasPrefix(lower, "exact:"):
		v := strings.TrimSuffix(strings.TrimSpace(lower[len("exact:"):]), ".")
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainFull, Value: v}, true
	case strings.HasPrefix(lower, "full:"):
		v := strings.TrimSuffix(strings.TrimSpace(lower[len("full:"):]), ".")
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainFull, Value: v}, true
	case strings.HasPrefix(lower, "suffix:"):
		v := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(lower[len("suffix:"):]), "."), ".")
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainRoot, Value: v}, true
	case strings.HasPrefix(lower, "domain:"):
		v := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(lower[len("domain:"):]), "."), ".")
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainRoot, Value: v}, true
	case strings.HasPrefix(lower, "keyword:"):
		v := strings.TrimSpace(lower[len("keyword:"):])
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainSubstr, Value: v}, true
	case strings.HasPrefix(lower, "."):
		v := strings.TrimPrefix(strings.TrimSuffix(lower, "."), ".")
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainRoot, Value: v}, true
	default:
		v := strings.TrimSuffix(lower, ".")
		if v == "" {
			return geodata.DomainEntry{}, false
		}
		return geodata.DomainEntry{Type: geodata.DomainRoot, Value: v}, true
	}
}

func compileProxyRouterWithBaseDir(cfg *model.ProxyConfig, baseDir string) (*proxyRouter, error) {
	r := &proxyRouter{defaultOutbound: "direct", domainStrategy: "AsIs"}
	if cfg == nil {
		return r, nil
	}
	if len(cfg.Outbounds) > 0 {
		r.defaultOutbound = strings.TrimSpace(cfg.Outbounds[0].Tag)
	}
	if cfg.Routing == nil {
		return r, nil
	}
	if def := strings.TrimSpace(cfg.Routing.DefaultOutbound); def != "" {
		r.defaultOutbound = def
	}
	if ds := strings.TrimSpace(cfg.Routing.DomainStrategy); ds != "" {
		r.domainStrategy = ds
	}
	for idx, rule := range cfg.Routing.Rules {
		cr := compiledRouteRule{
			ports:    compilePortRanges(rule.Ports),
			outbound: strings.TrimSpace(rule.Outbound),
		}
		if len(rule.Inbounds) > 0 {
			cr.inbounds = make(map[string]bool, len(rule.Inbounds))
			for _, v := range rule.Inbounds {
				if s := strings.TrimSpace(v); s != "" {
					cr.inbounds[s] = true
				}
			}
		}
		if len(rule.Networks) > 0 {
			cr.networks = make(map[string]bool, len(rule.Networks))
			for _, v := range rule.Networks {
				if s := strings.ToLower(strings.TrimSpace(v)); s != "" {
					cr.networks[s] = true
				}
			}
		}
		if len(rule.Protocols) > 0 {
			cr.protocols = make(map[string]bool, len(rule.Protocols))
			for _, v := range rule.Protocols {
				if s := strings.ToLower(strings.TrimSpace(v)); s != "" {
					cr.protocols[s] = true
				}
			}
		}

		var inlineDomains []geodata.DomainEntry
		for _, rawDom := range rule.Domains {
			s := strings.TrimSpace(rawDom)
			if s == "" {
				continue
			}
			if ref, ok, err := geodata.ParseGeoSiteRef(s); ok {
				if err != nil {
					return nil, fmt.Errorf("ext/proxy: routing.rules[%d]: %w", idx, err)
				}
				ds, lerr := geodata.LoadDomainSet(baseDir, ref.File, ref.Code, ref.Attrs)
				if lerr != nil {
					if errors.Is(lerr, geodata.ErrGeoAssetMissing) {
						return nil, fmt.Errorf("ext/proxy: GEO_ASSET_MISSING routing.rules[%d] (%s): %w", idx, rawDom, lerr)
					}
					return nil, fmt.Errorf("ext/proxy: routing.rules[%d] (%s): %w", idx, rawDom, lerr)
				}
				cr.geoDomains = append(cr.geoDomains, ds)
				cr.hasDomains = true
				continue
			}
			if entry, ok := parseInlineDomainEntry(s); ok {
				inlineDomains = append(inlineDomains, entry)
			}
		}
		if len(inlineDomains) > 0 {
			ds, derr := geodata.NewDomainSetStrict(inlineDomains)
			if derr != nil {
				return nil, fmt.Errorf("ext/proxy: routing.rules[%d]: invalid domain regex: %w", idx, derr)
			}
			cr.inlineDomains = ds
			cr.hasDomains = true
		}

		var inlinePrefixes []netip.Prefix
		for _, c := range rule.CIDRs {
			s := strings.TrimSpace(c)
			if s == "" {
				continue
			}
			if ref, ok, err := geodata.ParseGeoIPRef(s); ok {
				if err != nil {
					return nil, fmt.Errorf("ext/proxy: routing.rules[%d]: %w", idx, err)
				}
				ipSet, entryRev, lerr := geodata.LoadIPSet(baseDir, ref.File, ref.Code)
				if lerr != nil {
					if errors.Is(lerr, geodata.ErrGeoAssetMissing) {
						return nil, fmt.Errorf("ext/proxy: GEO_ASSET_MISSING routing.rules[%d] (%s): %w", idx, c, lerr)
					}
					return nil, fmt.Errorf("ext/proxy: routing.rules[%d] (%s): %w", idx, c, lerr)
				}
				if ref.Reverse != entryRev {
					cr.negGeoIPs = append(cr.negGeoIPs, ipSet)
				} else {
					cr.posGeoIPs = append(cr.posGeoIPs, ipSet)
				}
				cr.hasCIDRs = true
				continue
			}
			if strings.Contains(s, "/") {
				if pfx, err := netip.ParsePrefix(s); err == nil {
					inlinePrefixes = append(inlinePrefixes, pfx)
				}
			} else if ip, err := netip.ParseAddr(s); err == nil {
				inlinePrefixes = append(inlinePrefixes, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			}
		}
		if len(inlinePrefixes) > 0 {
			cr.inlineIPs = geodata.NewIPSet(inlinePrefixes)
			cr.hasCIDRs = true
		}

		r.rules = append(r.rules, cr)
	}
	return r, nil
}

func (rule *compiledRouteRule) matchDomain(host, rawHost string) bool {
	if rule.inlineDomains != nil {
		if rule.inlineDomains.Match(host) || (rawHost != "" && rawHost != host && rule.inlineDomains.Match(rawHost)) {
			return true
		}
	}
	for _, ds := range rule.geoDomains {
		if ds.Match(host) || (rawHost != "" && rawHost != host && ds.Match(rawHost)) {
			return true
		}
	}
	return false
}

func (rule *compiledRouteRule) matchIP(ip netip.Addr) bool {
	// Positive matchers (inline CIDRs + geoip:) are OR'd.
	if rule.inlineIPs != nil && rule.inlineIPs.Match(ip) {
		return true
	}
	for _, set := range rule.posGeoIPs {
		if set.Match(ip) {
			return true
		}
	}
	// Negated matchers (!geoip:) are AND'd so ["!geoip:cn", "!geoip:private"] means
	// "neither CN nor private" instead of a tautological OR.
	if len(rule.negGeoIPs) > 0 {
		for _, set := range rule.negGeoIPs {
			if set.Match(ip) {
				return false
			}
		}
		return true
	}
	return false
}

// matchResolvedIPs evaluates a slice of DNS-resolved IPs (possibly dual-stack A + AAAA):
// positive matchers match if ANY IP matches; pure negated matchers match only if ALL
// resolved IPs satisfy every negated set (preventing AAAA records from bypassing !geoip:cn).
func (rule *compiledRouteRule) matchResolvedIPs(ips []netip.Addr) bool {
	if len(ips) == 0 {
		return false
	}
	for _, a := range ips {
		if rule.inlineIPs != nil && rule.inlineIPs.Match(a) {
			return true
		}
		for _, set := range rule.posGeoIPs {
			if set.Match(a) {
				return true
			}
		}
	}
	if len(rule.negGeoIPs) > 0 {
		for _, a := range ips {
			for _, set := range rule.negGeoIPs {
				if set.Match(a) {
					return false
				}
			}
		}
		return true
	}
	return false
}

func (r *proxyRouter) lookupCachedIPs(ctx context.Context, host string) []netip.Addr {
	now := time.Now()
	r.dnsMu.RLock()
	if ent, ok := r.dnsCache[host]; ok && now.Before(ent.expiresAt) {
		ips := ent.ips
		r.dnsMu.RUnlock()
		return ips
	}
	r.dnsMu.RUnlock()

	if ctx == nil {
		ctx = context.Background()
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	addrs, err := net.DefaultResolver.LookupNetIP(dnsCtx, "ip", host)
	cancel()
	if err != nil || len(addrs) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap().WithZone(""))
	}
	r.dnsMu.Lock()
	if r.dnsCache == nil {
		r.dnsCache = make(map[string]dnsCacheEntry, 32)
	}
	if len(r.dnsCache) >= 256 {
		clear(r.dnsCache)
	}
	r.dnsCache[host] = dnsCacheEntry{ips: out, expiresAt: now.Add(30 * time.Second)}
	r.dnsMu.Unlock()
	return out
}

func (r *proxyRouter) selectOutbound(rc routeContext, inboundDefault string) string {
	return r.selectOutboundContext(context.Background(), rc, inboundDefault)
}

func (r *proxyRouter) selectOutboundContext(ctx context.Context, rc routeContext, inboundDefault string) string {
	host := normalizeHostASCII(rc.Host)
	rawHost := host
	if rc.RawHost != rc.Host {
		rawHost = normalizeHostASCII(rc.RawHost)
	}
	netLower := toLowerASCIIFast(rc.Network)
	protoLower := toLowerASCIIFast(rc.Protocol)

	var parsedIP netip.Addr
	hasIP := false
	if isIPLike(host) {
		if ip, err := netip.ParseAddr(host); err == nil {
			parsedIP = ip.Unmap().WithZone("")
			hasIP = true
		}
	}
	if !hasIP && rawHost != host && isIPLike(rawHost) {
		if ip, err := netip.ParseAddr(rawHost); err == nil {
			parsedIP = ip.Unmap().WithZone("")
			hasIP = true
		}
	}
	var resolvedIPs []netip.Addr
	dnsTried := false

	for i := range r.rules {
		rule := &r.rules[i]
		if len(rule.inbounds) > 0 && !rule.inbounds[rc.Inbound] {
			continue
		}
		if len(rule.networks) > 0 && !rule.networks[netLower] {
			continue
		}
		if len(rule.protocols) > 0 && !rule.protocols[protoLower] {
			continue
		}
		if len(rule.ports) > 0 {
			matched := false
			for j := range rule.ports {
				pr := rule.ports[j]
				if rc.Port >= pr.lo && rc.Port <= pr.hi {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if rule.hasDomains {
			if !rule.matchDomain(host, rawHost) {
				continue
			}
		}
		if rule.hasCIDRs {
			if hasIP {
				if !rule.matchIP(parsedIP) {
					continue
				}
			} else if r.domainStrategy == "IPOnDemand" && host != "" {
				if !dnsTried {
					dnsTried = true
					resolvedIPs = r.lookupCachedIPs(ctx, host)
				}
				if !rule.matchResolvedIPs(resolvedIPs) {
					continue
				}
			} else {
				continue
			}
		}
		return rule.outbound
	}
	if trimmed := strings.TrimSpace(inboundDefault); trimmed != "" {
		return trimmed
	}
	return r.defaultOutbound
}

var extraReservedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",       // "this network" (RFC 1122)
		"100.64.0.0/10",   // Carrier-Grade NAT (RFC 6598)
		"192.0.0.0/24",    // IETF Protocol Assignments (RFC 6890)
		"192.88.99.0/24",  // 6to4 Relay Anycast (RFC 3068)
		"198.18.0.0/15",   // Benchmarking (RFC 2544)
		"240.0.0.0/4",     // Reserved & broadcast 255.255.255.255/32
		"::/96",           // Deprecated IPv4-compatible IPv6
		"::ffff:0:0:0/96", // SIIT IPv4-translated (RFC 2765)
		"64:ff9b::/96",    // NAT64 well-known prefix (RFC 6052)
		"64:ff9b:1::/48",  // NAT64 local-use prefix (RFC 8215)
		"100::/64",        // Discard-Only (RFC 6666)
		"2001::/32",       // Teredo tunneling (RFC 4380)
		"2002::/16",       // 6to4 tunneling (RFC 3056)
		"fec0::/10",       // Deprecated IPv6 site-local
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

// isPrivateOrReservedIP reports whether ip is loopback, private RFC1918/ULA, link-local,
// multicast, unspecified, CGNAT, NAT64, zoned (host-local interface scope), or any IANA
// special-purpose reserved range to defend egress nodes against SSRF.
func isPrivateOrReservedIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, pfx := range extraReservedPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// dialDirectChecked resolves and dials network ("tcp" or "udp") to dst while optionally
// enforcing SSRF protection (blocking private/loopback/link-local/reserved IPs both literally
// and after DNS resolution) under a bounded timeout covering both DNS and connect phases.
func dialDirectChecked(ctx context.Context, network string, dst targetAddr, blockPrivate bool, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = defaultProxyDialWait
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := &net.Dialer{Timeout: timeout}
	if !blockPrivate {
		return d.DialContext(dialCtx, network, dst.String())
	}
	if ip, err := netip.ParseAddr(dst.Host); err == nil {
		if isPrivateOrReservedIP(ip) {
			return nil, fmt.Errorf("ext/proxy: destination %s blocked by private IP policy", dst.Host)
		}
		return d.DialContext(dialCtx, network, dst.String())
	}
	addrs, err := net.DefaultResolver.LookupNetIP(dialCtx, "ip", dst.Host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("ext/proxy: no IP resolved for %q", dst.Host)
	}
	var allowed []netip.Addr
	for _, a := range addrs {
		if isPrivateOrReservedIP(a) {
			return nil, fmt.Errorf("ext/proxy: resolved destination %s (%s) blocked by private IP policy", dst.Host, a.String())
		}
		allowed = append(allowed, a)
	}
	var lastErr error
	for _, a := range allowed {
		conn, derr := d.DialContext(dialCtx, network, net.JoinHostPort(a.String(), strconv.Itoa(int(dst.Port))))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}
