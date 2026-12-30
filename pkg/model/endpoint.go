package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

// EndpointURL represents a parsed, normalized Nexxara network endpoint URL
// such as "tcp://0.0.0.0:5203", "udp://[::]:5203", or "wss://example.com:443/cluster".
type EndpointURL struct {
	Raw    string `json:"raw" yaml:"raw" toml:"raw"`
	Scheme string `json:"scheme" yaml:"scheme" toml:"scheme"` // tcp | udp | ws | wss
	Host   string `json:"host" yaml:"host" toml:"host"`       // IPv4, domain, or unbracketed IPv6
	Port   uint16 `json:"port" yaml:"port" toml:"port"`
	Path   string `json:"path,omitempty" yaml:"path,omitempty" toml:"path,omitempty"`
}

// String returns the canonical formatted URL string.
func (e EndpointURL) String() string {
	if e.Raw != "" {
		return e.Raw
	}
	return FormatEndpointURL(e.Scheme, e.Host, e.Port, e.Path)
}

// HostPort returns the net.JoinHostPort representation (properly bracketing IPv6).
func (e EndpointURL) HostPort() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// IsWildcard reports whether Host is an unspecified bind address (0.0.0.0, ::, or empty).
func (e EndpointURL) IsWildcard() bool {
	return isWildcardHost(e.Host)
}

// FormatEndpointURL formats a normalized scheme://host:port[path] URL with proper IPv6 bracketing.
func FormatEndpointURL(scheme, host string, port uint16, path string) string {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	host = stripIPv6Brackets(strings.TrimSpace(host))
	hp := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return scheme + "://" + hp + path
}

// ParseEndpointURL strictly parses a full network endpoint URL (scheme://host:port[path]).
// Allowed schemes are tcp, udp, ws, and wss.
func ParseEndpointURL(raw string) (EndpointURL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return EndpointURL{}, fmt.Errorf("endpoint URL is empty")
	}
	if !strings.Contains(raw, "://") {
		return EndpointURL{}, fmt.Errorf("endpoint URL %q must include scheme (e.g. tcp://host:port or udp://host:port)", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return EndpointURL{}, fmt.Errorf("invalid endpoint URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "tcp", "udp", "ws", "wss":
	default:
		return EndpointURL{}, fmt.Errorf("unsupported endpoint URL scheme %q in %q (allowed: tcp, udp, ws, wss)", scheme, raw)
	}
	host := u.Hostname()
	portStr := u.Port()
	if portStr == "" {
		switch scheme {
		case "ws":
			portStr = "80"
		case "wss":
			portStr = "443"
		default:
			return EndpointURL{}, fmt.Errorf("endpoint URL %q must specify an explicit port", raw)
		}
	}
	port, err := parsePortStrict(portStr, raw)
	if err != nil {
		return EndpointURL{}, err
	}
	if host == "" {
		host = "0.0.0.0"
	}
	if scheme == "tcp" || scheme == "udp" {
		if u.Path != "" && u.Path != "/" {
			return EndpointURL{}, fmt.Errorf("%s endpoint URL %q must not contain a path %q", scheme, raw, u.Path)
		}
	}
	path := ""
	if scheme == "ws" || scheme == "wss" {
		path = u.Path
	}
	return EndpointURL{
		Raw:    FormatEndpointURL(scheme, host, port, path),
		Scheme: scheme,
		Host:   host,
		Port:   port,
		Path:   path,
	}, nil
}

// NormalizeEndpointURL parses raw as a full EndpointURL, or if raw has no scheme
// (e.g. legacy "host:port"), prepends defaultScheme (defaults to "tcp").
func NormalizeEndpointURL(raw, defaultScheme string) (EndpointURL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return EndpointURL{}, fmt.Errorf("endpoint URL is empty")
	}
	if !strings.Contains(raw, "://") {
		if strings.TrimSpace(defaultScheme) == "" {
			defaultScheme = "tcp"
		}
		raw = strings.ToLower(strings.TrimSpace(defaultScheme)) + "://" + raw
	}
	return ParseEndpointURL(raw)
}

// ListenEndpointConfig pairs a local bind URL with an optional externally advertised address.
// In YAML and JSON it supports both full object form ({addr, advertise}) and string shorthand ("udp://0.0.0.0:5203").
type ListenEndpointConfig struct {
	Addr      string `json:"addr" yaml:"addr" toml:"addr"`
	Advertise string `json:"advertise,omitempty" yaml:"advertise,omitempty" toml:"advertise,omitempty"`
}

// UnmarshalJSON accepts either a JSON string shorthand or a full ListenEndpointConfig object.
func (c *ListenEndpointConfig) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		c.Addr = strings.TrimSpace(s)
		c.Advertise = ""
		return nil
	}
	type alias ListenEndpointConfig
	var a alias
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return err
	}
	*c = ListenEndpointConfig(a)
	return nil
}

// UnmarshalYAML accepts either a YAML scalar string shorthand or a mapping node.
func (c *ListenEndpointConfig) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	if value.Kind == yaml.ScalarNode {
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		c.Addr = strings.TrimSpace(s)
		c.Advertise = ""
		return nil
	}
	type alias ListenEndpointConfig
	var a alias
	if err := value.Decode(&a); err != nil {
		return err
	}
	*c = ListenEndpointConfig(a)
	return nil
}

// ResolvedListenEndpoint holds the normalized local bind URL and its resolved external advertise URL.
type ResolvedListenEndpoint struct {
	Listen              EndpointURL `json:"listen"`
	Advertise           EndpointURL `json:"advertise"`
	WildcardNoAdvertise bool        `json:"wildcardNoAdvertise,omitempty"`
}

// ResolveListenEndpoints validates a list of ListenEndpointConfig items and resolves each entry's
// advertised EndpointURL using deterministic positional host inheritance:
//   - Full URL in advertise: used directly, updates inherited host.
//   - host:port in advertise: fills scheme from listen.Addr, updates inherited host.
//   - Host/domain/IP only in advertise: fills scheme and port from listen.Addr, updates inherited host.
//   - ":port" in advertise: reuses inherited host with listen.Addr's scheme and explicit port.
//   - Empty advertise: inherits previous entry's advertised host (or initialHost) combined with
//     this entry's own scheme and port. If no inherited host exists and listen.Addr is concrete
//     (non-wildcard), uses listen.Addr directly; otherwise flags WildcardNoAdvertise=true.
func ResolveListenEndpoints(items []ListenEndpointConfig, initialHost string) ([]ResolvedListenEndpoint, string, error) {
	lastHost := stripIPv6Brackets(strings.TrimSpace(initialHost))
	out := make([]ResolvedListenEndpoint, 0, len(items))

	for i, item := range items {
		listenURL, err := ParseEndpointURL(item.Addr)
		if err != nil {
			return nil, "", fmt.Errorf("listen[%d].addr: %w", i, err)
		}

		advRaw := strings.TrimSpace(item.Advertise)
		var (
			advURL     EndpointURL
			wildcardNo bool
		)
		switch {
		case advRaw == "":
			if lastHost != "" {
				advURL = EndpointURL{
					Raw:    FormatEndpointURL(listenURL.Scheme, lastHost, listenURL.Port, listenURL.Path),
					Scheme: listenURL.Scheme,
					Host:   lastHost,
					Port:   listenURL.Port,
					Path:   listenURL.Path,
				}
			} else if !listenURL.IsWildcard() {
				advURL = listenURL
				lastHost = listenURL.Host
			} else {
				advURL = listenURL
				wildcardNo = true
			}

		case strings.Contains(advRaw, "://"):
			parsed, perr := ParseEndpointURL(advRaw)
			if perr != nil {
				return nil, "", fmt.Errorf("listen[%d].advertise: %w", i, perr)
			}
			advURL = parsed
			if !parsed.IsWildcard() {
				lastHost = parsed.Host
			}

		case strings.HasPrefix(advRaw, ":"):
			port, perr := parsePortStrict(advRaw[1:], advRaw)
			if perr != nil {
				return nil, "", fmt.Errorf("listen[%d].advertise: %w", i, perr)
			}
			host := lastHost
			if host == "" {
				if !listenURL.IsWildcard() {
					host = listenURL.Host
				} else {
					return nil, "", fmt.Errorf("listen[%d].advertise %q specifies port only without a prior advertise host", i, advRaw)
				}
			}
			advURL = EndpointURL{
				Raw:    FormatEndpointURL(listenURL.Scheme, host, port, listenURL.Path),
				Scheme: listenURL.Scheme,
				Host:   host,
				Port:   port,
				Path:   listenURL.Path,
			}

		default:
			host, port, hasPort, perr := splitHostOptionalPort(advRaw, listenURL.Port)
			if perr != nil {
				return nil, "", fmt.Errorf("listen[%d].advertise: %w", i, perr)
			}
			if !hasPort {
				port = listenURL.Port
			}
			advURL = EndpointURL{
				Raw:    FormatEndpointURL(listenURL.Scheme, host, port, listenURL.Path),
				Scheme: listenURL.Scheme,
				Host:   host,
				Port:   port,
				Path:   listenURL.Path,
			}
			if !advURL.IsWildcard() {
				lastHost = host
			}
		}

		out = append(out, ResolvedListenEndpoint{
			Listen:              listenURL,
			Advertise:           advURL,
			WildcardNoAdvertise: wildcardNo,
		})
	}
	return out, lastHost, nil
}

func splitHostOptionalPort(raw string, defaultPort uint16) (string, uint16, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false, fmt.Errorf("empty advertise host")
	}
	if strings.ContainsAny(raw, "/?#@ \t\r\n") {
		return "", 0, false, fmt.Errorf("invalid advertise host %q (use full scheme://host:port/path for URLs with paths)", raw)
	}
	// Bracketed IPv6: either "[2001:db8::1]" or "[2001:db8::1]:15203".
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			host := stripIPv6Brackets(raw)
			if net.ParseIP(host) == nil {
				return "", 0, false, fmt.Errorf("invalid IPv6 host %q", raw)
			}
			return host, defaultPort, false, nil
		}
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false, fmt.Errorf("invalid IPv6 host:port %q: %w", raw, err)
		}
		p, err := parsePortStrict(pStr, raw)
		if err != nil {
			return "", 0, false, err
		}
		return stripIPv6Brackets(h), p, true, nil
	}
	// Bare IPv6 literal (contains multiple colons) -> treat as host-only.
	if strings.Count(raw, ":") > 1 {
		if net.ParseIP(raw) == nil {
			return "", 0, false, fmt.Errorf("invalid IPv6 host %q", raw)
		}
		return raw, defaultPort, false, nil
	}
	// Single colon -> host:port.
	if strings.Contains(raw, ":") {
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false, fmt.Errorf("invalid host:port %q: %w", raw, err)
		}
		if strings.TrimSpace(h) == "" {
			return "", 0, false, fmt.Errorf("missing host in %q", raw)
		}
		p, err := parsePortStrict(pStr, raw)
		if err != nil {
			return "", 0, false, err
		}
		return strings.TrimSpace(h), p, true, nil
	}
	return raw, defaultPort, false, nil
}

func parsePortStrict(portStr, ctxRaw string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q in %q", portStr, ctxRaw)
	}
	return uint16(n), nil
}

func stripIPv6Brackets(h string) string {
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return h[1 : len(h)-1]
	}
	return h
}

func isWildcardHost(h string) bool {
	h = stripIPv6Brackets(strings.TrimSpace(h))
	if h == "" || h == "0.0.0.0" || h == "::" || h == "*" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsUnspecified() {
		return true
	}
	return false
}
