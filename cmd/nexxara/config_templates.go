package main

import (
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// formatYAMLScalar renders a single-line YAML string scalar. Safe plain values stay clean
// and unquoted, while values containing YAML-special characters or ambiguous types are quoted.
func formatYAMLScalar(s string) string {
	bs, err := yaml.Marshal(s)
	if err != nil {
		return strconv.Quote(s)
	}
	out := strings.TrimSuffix(string(bs), "\n")
	if out == "" || strings.ContainsAny(out, "\r\n") {
		return strconv.Quote(s)
	}
	return out
}

type managerTemplateOptions struct {
	Role           string // standalone | seed | member | leaf | full
	APIListen      string
	Username       string
	Password       string
	BearerToken    string
	ClusterName    string
	NodeName       string
	ClusterListen  string
	AdvertiseAddr  string
	SeedAddr       string
	SeedAddrs      []string
	ExportEgress   string
	Tags           []string
	Infra          []string
	Reachability   string
	EnableSignal   bool
	EnableRelay    bool
	EnableHop      bool
	EnableOnlineCA bool
	NeedColor      bool
	IncludeSecrets bool
}

func normalizeTemplateURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		return s
	}
	return "tcp://" + s
}

func renderListenYAMLBlock(listenCSV, advertise string) string {
	var rawList []string
	for _, p := range strings.Split(listenCSV, ",") {
		if s := strings.TrimSpace(p); s != "" {
			rawList = append(rawList, normalizeTemplateURL(s))
		}
	}
	if len(rawList) == 0 {
		rawList = []string{"tcp://" + model.DefaultClusterListenAddr, "udp://" + model.DefaultClusterListenAddr}
	}
	var sb strings.Builder
	sb.WriteString("  listen:\n")
	adv := strings.TrimSpace(advertise)
	for i, u := range rawList {
		fmt.Fprintf(&sb, "    - addr: %s\n", formatYAMLScalar(u))
		if i == 0 && adv != "" {
			fmt.Fprintf(&sb, "      advertise: %s\n", formatYAMLScalar(adv))
		}
	}
	return sb.String()
}

func renderRuntimeSeedsYAMLBlock(seedName string, seedAddrs []string, fallback string) string {
	var urls []string
	seen := map[string]bool{}
	for _, a := range seedAddrs {
		u := normalizeTemplateURL(a)
		if u != "" && !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 && strings.TrimSpace(fallback) != "" {
		urls = append(urls, normalizeTemplateURL(fallback))
	}
	var sb strings.Builder
	sb.WriteString("seeds:\n")
	fmt.Fprintf(&sb, "  - name: %s\n", formatYAMLScalar(nonEmptyOr(seedName, "seed-1")))
	sb.WriteString("    addrs:\n")
	for _, u := range urls {
		fmt.Fprintf(&sb, "      - %s\n", formatYAMLScalar(u))
	}
	return sb.String()
}

func renderManagerTemplate(opts managerTemplateOptions) (string, error) {
	role := strings.ToLower(strings.TrimSpace(opts.Role))
	if role == "" {
		role = "standalone"
	}
	listen := nonEmptyOr(opts.APIListen, model.DefaultAPIListenAddr)
	user := nonEmptyOr(opts.Username, "admin")
	pass := opts.Password
	tok := opts.BearerToken
	key := idgen.NewHex(16)
	if opts.IncludeSecrets {
		if pass == "" {
			pass = idgen.NewToken(18)
		}
		if tok == "" {
			tok = idgen.NewToken(24)
		}
	} else {
		if pass == "" {
			pass = "change-me-strong-password"
		}
		if tok == "" {
			tok = "change-me-bearer-token"
		}
		key = "change-me-32-hex-chars-internal-key"
	}
	clusterName := nonEmptyOr(opts.ClusterName, "prod-mesh")

	header := fmt.Sprintf(`_nexxara: manager
localDir: .
# Internal Manager <-> Servant nxrpc bind address (only used when linkMode: 1)
addr: 127.0.0.1:0
key: %s
timeout: 3000
# linkMode: 0 = builtin in-process (recommended, zero internal TCP sockets)
# linkMode: 1 = subprocess isolation (nexxara __servant)
linkMode: 0

api:
  listenAddr: %s
  # tls: false
  # certFile: ./certs/api.crt
  # keyFile: ./certs/api.key
  username: %s
  password: %s
  bearerToken: %s
  sessionTtlMinutes: 720
  sessionIdleMinutes: 60
  metricsPublic: false
  corsOrigins:
    - http://localhost:3000
    - http://127.0.0.1:3000
`, formatYAMLScalar(key), formatYAMLScalar(listen), formatYAMLScalar(user), formatYAMLScalar(pass), formatYAMLScalar(tok))

	loggerSec := fmt.Sprintf(`
logger:
  logLevel: INFO
  needColor: %v
`, opts.NeedColor)

	switch role {
	case "standalone":
		return header + `
# Standalone node: add service/*.yaml configs or manage via the REST /api/v1 management API.
# Run 'nexxara config check -c manager.yaml' to inspect effective settings before starting.
` + loggerSec, nil

	case "seed":
		nodeName := nonEmptyOr(opts.NodeName, "seed-1")
		clListen := nonEmptyOr(opts.ClusterListen, "tcp://"+model.DefaultClusterListenAddr+",udp://"+model.DefaultClusterListenAddr)
		advAddr := nonEmptyOr(opts.AdvertiseAddr, "seed1.example.com:5203")
		sigEnabled := opts.EnableSignal
		relEnabled := opts.EnableRelay
		if !opts.EnableSignal && !opts.EnableRelay && opts.ClusterListen == "" && opts.NodeName == "" {
			sigEnabled = true
			relEnabled = true
		}
		caKeyLine := "  # caKeyPath: ./ca.key # optional: enable online 'nexxara cluster invite' Join Token signing"
		if opts.EnableOnlineCA {
			caKeyLine = "  caKeyPath: ./ca.key"
		}
		listenBlock := renderListenYAMLBlock(clListen, advAddr)
		return header + fmt.Sprintf(`
# Single authoritative Ed25519 identity & Cluster CA/CRL trust store shared across all subsystems.
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
%s
  crlPath: ./crl.json

# Seed infrastructure node (immutable boot settings; mutable runtime settings live in runtime/cluster.yaml).
cluster:
  enable: true
  driver: federation
  clusterName: %s
  nodeName: %s
  tier: seed
%s  capabilities:
    signal:
      enable: %v
      # auxProbe: # optional secondary probe port(s) for Cone vs Symmetric NAT classification
      #   - addr: tcp://0.0.0.0:5205
      #   - addr: udp://0.0.0.0:5205
    relay:
      enable: %v

admission:
  enable: true
  mode: denylist
  filePath: runtime/admission.json
`, caKeyLine, formatYAMLScalar(clusterName), formatYAMLScalar(nodeName), listenBlock, sigEnabled, relEnabled) + loggerSec, nil

	case "member":
		nodeName := nonEmptyOr(opts.NodeName, "edge-member-1")
		reach := nonEmptyOr(opts.Reachability, "outbound_only")
		listenBlock := "  # listen: # required only when reachability is public\n  #   - addr: tcp://0.0.0.0:5203\n  #     advertise: edge1.example.com:5203\n"
		if reach == "public" {
			clListen := nonEmptyOr(opts.ClusterListen, "tcp://"+model.DefaultClusterListenAddr)
			listenBlock = renderListenYAMLBlock(clListen, opts.AdvertiseAddr)
		}
		capsBlock := ""
		if opts.EnableSignal || opts.EnableRelay {
			capsBlock = fmt.Sprintf("  capabilities:\n    signal:\n      enable: %v\n    relay:\n      enable: %v\n", opts.EnableSignal, opts.EnableRelay)
		}
		return header + fmt.Sprintf(`
# Single authoritative Ed25519 identity & Cluster CA/CRL trust store.
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
  crlPath: ./crl.json

# Cluster backbone member node (immutable boot settings; mutable runtime settings live in runtime/cluster.yaml).
cluster:
  enable: true
  driver: federation
  clusterName: %s
  nodeName: %s
  tier: member
%s%s`, formatYAMLScalar(clusterName), formatYAMLScalar(nodeName), listenBlock, capsBlock) + loggerSec, nil

	case "leaf":
		nodeName := nonEmptyOr(opts.NodeName, "leaf-client-1")
		return header + fmt.Sprintf(`
# Single authoritative Ed25519 identity & Cluster CA trust store.
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
  crlPath: ./crl.json

# Cluster leaf client (immutable boot settings; mutable runtime settings live in runtime/cluster.yaml).
cluster:
  enable: true
  driver: federation
  clusterName: %s
  nodeName: %s
  tier: leaf
`, formatYAMLScalar(clusterName), formatYAMLScalar(nodeName)) + loggerSec, nil

	case "full":
		return header + `
# Single authoritative node identity & Cluster CA/CRL trust store
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
  # caKeyPath: ./ca.key # optional on seed nodes to enable 'nexxara cluster invite'
  crlPath: ./crl.json

# Optional Loose Federation Cluster membership (immutable boot settings; mutable settings live in runtime/cluster.yaml)
cluster:
  enable: false
  driver: federation
  clusterName: prod-mesh
  nodeName: node-1
  tier: member
  listen:
    - addr: tcp://0.0.0.0:5203
      advertise: node1.example.com:5203
    - addr: udp://0.0.0.0:5203
  mptcp: false
  capabilities:
    signal:
      enable: false
    relay:
      enable: false

# Optional Dynamic Peer Admission plugin (denylist | allowlist, TTL, /api/v1/admission/*)
admission:
  enable: false
  mode: denylist
  scopeTiers: []
  filePath: runtime/admission.json
` + loggerSec, nil

	default:
		return "", fmt.Errorf("unknown role/template %q (expected: standalone, seed, member, leaf, full)", role)
	}
}

// renderClusterRuntimeTemplate renders the mutable operational cluster configuration stored
// under <localDir>/runtime/cluster.yaml (hot-editable via API/CLI without restarting).
func renderClusterRuntimeTemplate(opts managerTemplateOptions) (string, bool) {
	role := strings.ToLower(strings.TrimSpace(opts.Role))
	seedAddr := nonEmptyOr(opts.SeedAddr, "tcp://seed1.example.com:5203")

	const header = "# Nexxara mutable cluster runtime configuration (hot-reloadable via /api/v1/cluster/config)\n"
	switch role {
	case "seed":
		tags := opts.Tags
		if len(tags) == 0 {
			tags = []string{"core"}
		}
		return header + fmt.Sprintf(`tags: %s
reachability: public
visibility: summary
stepUpTtlMinutes: 60
stepUpIdleMinutes: 15
# mux:
#   enable: true
#   profile: balanced
# relay:
#   maxBytesPerSec: 0
#   maxSessions: 0
# acls: []
`, formatYAMLStringList(tags)), true

	case "member":
		reach := nonEmptyOr(opts.Reachability, "outbound_only")
		egressName := nonEmptyOr(opts.ExportEgress, "default")
		tags := opts.Tags
		if len(tags) == 0 {
			tags = []string{"edge"}
		}
		hopEnable := opts.EnableHop || hasStrFoldCLI(opts.Infra, model.ClusterInfraHop)
		seedsBlock := renderRuntimeSeedsYAMLBlock("seed-1", opts.SeedAddrs, seedAddr)
		return header + fmt.Sprintf(`tags: %s
reachability: %s
%shop:
  enable: %v
exports:
  - kind: egress
    name: %s
visibility: summary
stepUpTtlMinutes: 60
stepUpIdleMinutes: 15
# mux:
#   enable: true
#   profile: balanced
`, formatYAMLStringList(tags), formatYAMLScalar(reach), seedsBlock, hopEnable, formatYAMLScalar(egressName)), true

	case "leaf":
		tags := opts.Tags
		if len(tags) == 0 {
			tags = []string{"client"}
		}
		seedsBlock := renderRuntimeSeedsYAMLBlock("seed-1", opts.SeedAddrs, seedAddr)
		return header + fmt.Sprintf(`tags: %s
reachability: outbound_only
%svisibility: none
# mux:
#   enable: true
#   profile: balanced
`, formatYAMLStringList(tags), seedsBlock), true

	case "full":
		return header + `tags: ["edge"]
reachability: outbound_only
seeds:
  - name: seed-1
    addrs:
      - tcp://seed1.example.com:5203
      - udp://seed1.example.com:5203
exports: []
visibility: summary
stepUpTtlMinutes: 60
stepUpIdleMinutes: 15
# mux:
#   enable: true
#   profile: balanced
`, true

	default:
		return "", false
	}
}

func hasStrFoldCLI(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), target) {
			return true
		}
	}
	return false
}

// templateRequiredInfra returns the infrastructure capabilities enabled by manager/runtime templates
// so `nexxara init` can remind operators which --infra flags are required when signing node certs.
func templateRequiredInfra(opts managerTemplateOptions) []string {
	role := strings.ToLower(strings.TrimSpace(opts.Role))
	var out []string
	switch role {
	case "seed":
		sigEnabled := opts.EnableSignal
		relEnabled := opts.EnableRelay
		if !opts.EnableSignal && !opts.EnableRelay && opts.ClusterListen == "" && opts.NodeName == "" {
			sigEnabled = true
			relEnabled = true
		}
		if sigEnabled {
			out = append(out, model.ClusterInfraSignal)
		}
		if relEnabled {
			out = append(out, model.ClusterInfraRelay)
		}
	case "member":
		if opts.EnableSignal {
			out = append(out, model.ClusterInfraSignal)
		}
		if opts.EnableRelay {
			out = append(out, model.ClusterInfraRelay)
		}
		if opts.EnableHop || hasStrFoldCLI(opts.Infra, model.ClusterInfraHop) {
			out = append(out, model.ClusterInfraHop)
		}
	}
	return out
}

func presetServiceYAML(preset string) (string, string, error) {
	switch preset {
	case "forward":
		return `_nexxara: service
enable: true
instanceId: forward-client
engine: xray
# Uses the node-shared cluster nxtransport data bus (zero keys or signal URLs needed here).
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 5208
    settings:
      udp: true
    sniffing:
      enabled: true
      destOverride: [http, tls]
  - tag: http-in
    protocol: http
    listen: 127.0.0.1
    port: 5209
outbounds:
  - tag: to-exit
    protocol: vless
    settings:
      vnext:
        - address: nexxara.local
          port: 1
          users:
            - id: 11111111-2222-3333-4444-555555555555
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        target: "egress:default"
        mode: auto
        selector: lowest_rtt
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`, "forward.yaml", nil

	case "exit":
		return `_nexxara: service
enable: true
instanceId: exit-server
engine: xray
# Listening on endpoint "egress:default" automatically publishes live cluster export on startup.
inbounds:
  - tag: vless-in
    protocol: vless
    settings:
      clients:
        - id: 11111111-2222-3333-4444-555555555555
      decryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: "egress:default"
outbounds:
  - tag: direct
    protocol: freedom
  - tag: block
    protocol: blackhole
xray:
  log:
    loglevel: warning
`, "exit.yaml", nil

	case "reverse":
		return `_nexxara: service
enable: true
instanceId: reverse-nas
engine: xray
# Listening on endpoint "service:nas" automatically publishes live cluster service export on startup.
inbounds:
  - tag: vless-in
    protocol: vless
    settings:
      clients:
        - id: 22222222-3333-4444-5555-666666666666
      decryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: "service:nas"
outbounds:
  - tag: lan-direct
    protocol: freedom
  - tag: block
    protocol: blackhole
routing:
  domainStrategy: AsIs
  rules:
    - type: field
      inboundTag: [vless-in]
      ip: ["192.168.1.10/32"]
      port: "22,8080"
      outboundTag: lan-direct
    - type: field
      network: "tcp,udp"
      outboundTag: block
xray:
  log:
    loglevel: warning
`, "reverse.yaml", nil

	case "nxrpc":
		return `_nexxara: service
enable: true
instanceId: nxrpc-reverse-agent
engine: xray
transports:
  - name: corp-tunnel
    type: nxrpc_reverse_client
    mode: nxrpc_reverse
    nodeName: nas-01
    networks:
      - network: tcp
        address: 203.0.113.10:5207
    cryptos:
      - crypto: aes256gcm
        keyRaws:
          - 0123456789abcdef0123456789abcdef
inbounds:
  - tag: vless-in
    protocol: vless
    settings:
      clients:
        - id: 33333333-4444-5555-6666-777777777777
      decryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: corp-tunnel
        backend: nxrpc
outbounds:
  - tag: lan-direct
    protocol: freedom
  - tag: block
    protocol: blackhole
xray:
  log:
    loglevel: warning
`, "nxrpc.yaml", nil

	default:
		return "", "", fmt.Errorf("unknown preset %q (expected forward|exit|reverse|nxrpc|none)", preset)
	}
}

func formatYAMLStringList(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, formatYAMLScalar(item))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
