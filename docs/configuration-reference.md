# Nexxara-core Configuration Reference

**English** | [中文](configuration-reference_CN.md)

Nexxara configuration loaders support **YAML (`.yaml` / `.yml`)**, **JSON (`.json`)**, and **TOML (`.toml`)**. Every config file carries a strict `_nexxara` tag (`manager` or `service`) validated at load time.

> **Workspace Sandbox (`os.Root`)**: All relative file paths referenced by `manager.yaml` and `service.yaml` (such as `xrayFile`, `keyPath`, `certPath`, `caCertPath`, `crlPath`, and config editor CRUD paths) are strictly jailed inside `localDir` via Go 1.27 `os.OpenRoot`. Path traversal (`../`), absolute escapes, and escaping symlinks are rejected at the kernel level.

---

## 1. Node Manager Configuration (`manager.yaml`)

```yaml
_nexxara: manager

localDir: ./workspace                     # Workspace root jailed by os.Root
addr: 127.0.0.1:0                         # Internal Manager <-> Servant nxrpc bind addr (only used when linkMode == 1; linkMode == 0 uses zero-socket in-process calls)
key: "<32-hex-chars-aes256-key>"          # Internal Manager <-> Servant AES-256-GCM key (auto-generated if empty)
timeout: 3000                             # Instance launch timeout in ms
linkMode: 0                               # 0 = Builtin in-process (zero internal TCP sockets; required for mobile/embedded), 1 = Subprocess (`nexxara __servant`)
servantBin: ""                            # Optional explicit path to nexxara binary when linkMode == 1

# Management HTTP/HTTPS REST + SSE + Prometheus API (/api/v1/*, /metrics)
api:
  listenAddr: 127.0.0.1:5202              # Management HTTP/HTTPS bind address (default 127.0.0.1:5202; CLI -e / NEXXARA_ENDPOINT takes precedence)
  tls: false                              # Enable HTTPS on listenAddr (auto-enabled when certFile/keyFile are set; CLI --tls/--cert/--key override)
  certFile: ""                            # Optional TLS certificate path (relative paths resolve against localDir)
  keyFile: ""                             # Optional TLS private key path (relative paths resolve against localDir)
  username: admin                         # Enables POST /api/v1/auth/login & BasicAuth
  password: "argon2id:$argon2id$..."      # Supports argon2id:<phc> (recommended), bcrypt:<hash>, sha256:<hex>, plain:<val>, or plaintext (`nexxara config hash`)
  bearerToken: "sha256:<64-hex>"          # Static Authorization: Bearer <token> (supports sha256:<hex>, argon2id:, bcrypt:, plain:, or plaintext)
  sessionSecret: ""                       # HMAC-SHA256 signing key for login sessions (random if empty)
  sessionTtlMinutes: 720                  # Session absolute TTL cap (default 12h)
  sessionIdleMinutes: 0                   # Optional server-enforced sliding idle revocation in minutes (0 = disabled; permanently revokes jti on inactivity)
  corsOrigins:                            # Allowed browser origins (supports Authorization & X-Target-Authorization)
    - https://ui.example.com
  metricsPublic: false                    # If false (default), /metrics requires authentication
  allowInsecureNoAuth: false              # Non-loopback bind refuses to start unless auth is configured or this is true

# Structured Logging (Go stdlib log/slog)
logger:
  logLevel: INFO                          # ALL | DEBUG | INFO | WARN | LOG | ERROR | FATAL | OFF
  format: text                            # text (default) | json
  needStack: false                        # Attach goroutine stack trace to log records
  needColor: true
  logFile: ""                             # Optional file sink (mode 0600; auto-rotated by size)
  maxSizeMb: 20                           # Max single log file size in MB before rotation (default 20, max 1024)
  maxBackups: 5                           # Number of rotated backup files retained (e.g. .1 .. .5; default 5)
  bufferLines: 2000                       # In-memory structured log ring buffer capacity for /api/v1/logs (default 2000 node / 1000 instance)
  clear: false                            # If true, truncates logFile on initial open; if false, appends safely

# Optional Peer Admission Governance Extension (ext/admission; opt-out via -tags no_admission)
# Governs dynamic denylist (blacklist) / allowlist (whitelist) across Cluster control, signal, relay, and data planes.
# Managed via /api/v1/admission/* and `nexxara admission`; never bypasses offline CA SignedCRL.
admission:
  enable: false
  mode: denylist                          # denylist (default, block listed peers) | allowlist (permit only listed peers)
  scopeTiers: []                          # Optional tier filter (e.g. [leaf]); empty applies to all tiers
  filePath: runtime/admission.json        # os.Root-sandboxed persistence file inside <localDir>/runtime/
  blacklist: []                           # Initial static denylist entries ({ peerId, reason, expiresAt })
  whitelist: []                           # Initial static allowlist entries ({ peerId, reason, expiresAt })

# Single authoritative node identity & Cluster CA/CRL trust store (shared across control, signal, relay, and Xray data bus)
identity:
  keyPath: ./node.key                     # Ed25519 peer identity key inside workspace localDir
  certPath: ./node.crt                    # Cluster CA-signed peer X.509 certificate
  caCertPath: ./ca.crt                    # Cluster root CA public certificate
  caKeyPath: ""                           # Optional: only on Seed peers enabling online 'nexxara cluster invite' Join Tokens
  crlPath: ./crl.json                     # Optional CA-signed CRL (propagated atomically across all subsystems)
  clusterToken: ""                        # Dev-mode fallback when CA is not configured

# Optional Loose Federation Cluster Control Plane — IMMUTABLE BOOT SETTINGS in manager.yaml (restart required to change).
# Hot-mutable operational settings (seeds, tags, reachability, exports, hop, mux, relay limits, visibility, acls, timers)
# live in <localDir>/runtime/cluster.yaml and can be edited live via GET/PUT/PATCH /api/v1/cluster/config or `nexxara cluster config`.
cluster:
  enable: false
  driver: federation                      # federation (built-in AP)
  clusterName: prod-mesh
  nodeName: hk-01
  tier: member                            # seed | member (default) | leaf (CA cert urn:nexxara:tier: overrides local value)
  listen:                                 # URL listen endpoints (tcp:// and/or udp://; omitted advertise inherits previous host)
    - addr: tcp://0.0.0.0:5203
      advertise: hk-01.example.com:5203
    - addr: udp://0.0.0.0:5203
  mptcp: false                            # Optional Linux/Go Multipath TCP for cluster TCP control/direct/relay links (auto-falls back to TCP if OS/peer/middlebox unsupported; P2P hole-punch & NAT probe stay plain TCP)
  capabilities:                           # Explicit infrastructure capability port/service toggles (isolated from control-plane traffic)
    signal:
      enable: false                       # Authenticated cluster signaling & NAT address reflection (ALPN: nexxara-probe/1)
      # auxProbe:                         # Optional secondary probe port(s) for per-protocol Cone vs Symmetric NAT probing
      #   - addr: tcp://0.0.0.0:5205
      #   - addr: udp://0.0.0.0:5205
    relay:
      enable: false                       # Independent-connection E2EE data relay (ALPN: nexxara-relay/1, zero redirects)
```

### 1.1 Mutable Cluster Runtime Configuration (`<localDir>/runtime/cluster.yaml`)

All operational cluster knobs live under `<localDir>/runtime/cluster.yaml` (strictly `os.Root`-sandboxed inside `localDir`), keeping `manager.yaml` read-only in production. Changes apply immediately without restarting the daemon via `GET/PUT/PATCH /api/v1/cluster/config`, `POST /api/v1/cluster/config/reload`, or `nexxara cluster config get|patch|reload`:

```yaml
tags: [hk, cn2]                           # Freeform ops/routing labels
reachability: public                      # public | nat | outbound_only
hop:
  enable: true                            # Explicit opt-in for multi-hop chain forwarding (forbidden on leaf)
mux:                                      # Optional data-plane mux tuning (Direct/P2P negotiates 2-party min(A, C))
  enable: true                            # Default true; set false to refuse multiplexing (single-stream non-mux mode)
  profile: balanced                       # low (4/16 streams, 512K/2M) | balanced (default: 8/32, 1M/4M) | high (32/128, 4M/16M)
  # smuxMaxStreams: 8
  # quicMaxStreams: 32
  # streamBufferKB: 1024
  # sessionBufferKB: 4096
  # idleTimeoutSec: 90
# transportPolicy:                        # Optional node-default data-plane protocol policy (never affects Seed control plane)
#   direct: auto                          # auto | prefer_udp | prefer_tcp | only_udp | only_tcp | deny
#   p2p: auto                             # e.g. only_tcp avoids UDP QoS throttling; prefer_tcp gives TCP a 150ms head start
#   relay: auto                           # e.g. deny forbids all relay traffic for this node
# reverseLink:                            # Optional active/standby ReverseRpc control-link redundancy policy (hot-mutable)
#   mode: auto                            # auto | dual | cross_anchor | single (default: auto = cross-anchor HA or TCP+QUIC dual-stack)
#   preferTransport: auto                 # auto | tcp | udp (preferred Primary transport on dual-stack anchors)
# controlLink:                            # Optional control-plane transport, discovery & failback policy (hot-mutable)
#   transport: auto                       # auto | prefer_tcp | prefer_udp | tcp_only | udp_only (never cross-switches under tcp_only/udp_only)
#   discoverAddrs: same_scheme            # same_scheme (default: never silently add UDP to TCP-only seeds) | all (auto-discover dual-stack) | off (configured seeds only)
#   failback: true                        # true (default: background-probe degraded higher-priority seed/protocol to fail back once recovered) | false
relay:                                    # Optional hot-mutable relay governance limits (when relay capability is enabled)
  maxBytesPerSec: 0                       # Bandwidth cap (bytes/sec, 0 = unlimited)
  maxSessions: 0                          # Concurrent relay session cap (0 = default 256)
  # transportPolicy: auto                 # Optional relay-server forwarding rule (auto|prefer_udp|prefer_tcp|only_udp|only_tcp|deny)
  # mux:                                  # Optional relay-specific mux cap for 3-party min(A, Relay, C) negotiation
  #   enable: true
  #   profile: low
visibility: summary                       # Tier-1 remote query policy: none | summary (default) | instances
trustAdminCert: false                     # Tier-3 optional Admin CA consensus (false = require X-Target-Authorization)
stepUpTtlMinutes: 60                      # Tier-2 server-enforced max TTL for /proxy/auth/login Step-Up sessions
stepUpIdleMinutes: 15                     # Tier-2 server-enforced sliding idle revocation for Step-Up sessions
leaseTtlSeconds: 30
syncIntervalSec: 5
seedLostTtlSec: 60                        # Member degrades when no fresh seed pulse is observed within TTL
grantTtlSeconds: 600                      # Short-lived seed-signed capability grant TTL for leaf peers
seeds:
  - name: seed-1
    addrs:
      - tcp://seed1.example.com:5203
      - udp://seed1.example.com:5203
exports:                                  # Static business outlets (service inbounds also live-sync)
  - kind: egress                          # egress | service
    name: hk-isp
    tags: [hk]
acls:                                     # Authored on seed peers only; signed and replicated to backbone peers
  - id: dev-access
    subjectTags: [dev]
    allowExports: ["egress:hk-isp", "service:internal-nas"]
    allowHops: ["tag:hk"]
    allowTempExport: false                # Set true to let matching leaf peers auto-register temporary service/egress exports via service/*.yaml
    quota: "std-100m"
```

---

## 2. Xray Service Configuration (`service/*.yaml`)

Nexxara supports **100% native upstream Xray-core configuration** either via top-level `inbounds` / `outbounds` / `routing` (with optional `xray:` extras) or referenced externally via `xrayFile: ./xray.json` (jailed inside `localDir`).

### 2.1 Transport Backends (`transports[]`)

| `type` | Required Extension | Description |
| :--- | :--- | :--- |
| `cluster` (implicit) | `ext/cluster` | Node-shared unified ALPN cluster data bus (`nexxara-data/1`, E2EE Relay fallback + P2P upgrade); referenced directly via `nexxaraSettings.backend: "cluster"` without per-service `transports:` entries |
| `nxrpc_forward` | `ext/nxrpc` | Direct `nxrpc` forward data-plane stream over `tcp`/`tls`/`ws`/`wss`/`quic` |
| `nxrpc_reverse_server` | `ext/nxrpc` | Public ingress side accepting reverse `nxrpc` agent connections |
| `nxrpc_reverse_client` | `ext/nxrpc` | Inner NAT/one-way agent dialing out to `nxrpc_reverse_server` |
| `ssh_forward` | `ext/ssh` | Bidirectional SSH `direct-tcpip` transport (dials stock `sshd` or Nexxara `ssh_forward` listener; forwarding-only server strictly rejects shell/exec) |
| `ssh_reverse_server` | `ext/ssh` | Public forwarding-only SSH server accepting `tcpip-forward` (`ssh -R` / `ssh_reverse_client`) and dialing `forwarded-tcpip` back into inner NAT nodes |
| `ssh_reverse_client` | `ext/ssh` | Inner NAT agent dialing out to `ssh_reverse_server` or stock `sshd` with auto-reconnecting `tcpip-forward` |

Example `ssh` transport entry inside `transports[]` (`keyPath` / `privateKey` and/or `password`, with strict host-key verification via `hostKey` / `knownHostsPath`):

```yaml
transports:
  - name: corp-ssh
    type: ssh_forward              # ssh_forward | ssh_reverse_server | ssh_reverse_client
    ssh:
      address: 203.0.113.10:2222   # Server dial address (client) or bind listen address (server)
      user: nexxara
      keyPath: ./ssh_id_ed25519    # Optional client private key (or hostKeyPath on server)
      password: ""                 # Optional password auth (supported on both client and server)
      hostKey: "ssh-ed25519 AAAAC3..." # Pinned server host key (or knownHostsPath)
      authorizedKeysPath: ./authorized_keys # Server-side client public keys (forwarding-only; shell/exec disabled)
      keepaliveSec: 15
```

### 2.2 Non-Invasive `streamSettings.network: "nexxara"` Bridge

Inside any native Xray `inbound` or `outbound`:

```yaml
_nexxara: service
enable: true
instanceId: entry-gateway
engine: xray

inbounds:
  # Standard upstream Xray clients (VLESS/VMess/Trojan/SOCKS/HTTP) remain first-class ingress citizens!
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 1080
    settings:
      udp: true
    sniffing:
      enabled: true
      destOverride: [http, tls]
outbounds:
  - tag: to-exit-pool
    protocol: vless
    settings:
      vnext:
        - address: role.exit.internal
          port: 443
          users:
            - id: "11111111-2222-3333-4444-555555555555"
              encryption: none            # Underlying nexxara stream is already TLS 1.3 mTLS encrypted
    streamSettings:
      network: nexxara
      nexxaraSettings:
        backend: cluster
        endpoint: mesh
        target: "egress:*"                # Dynamic target: egress:<name|*> | service:<name> | hop:<spec> | signal:<spec> | relay:<spec> | tag:<t> | peer:<id> | PeerID | chain:<hop1>-><hop2>->...
        mode: ""                          # "" = auto-adapt (hybrid / relay_only / nxrpc / nxrpc_reverse)
xray:                                     # Optional Xray-core extras (log, dns, policy, fakedns, stats, api, etc.)
  log:
    loglevel: warning
```

> **Declarative Multi-Hop & Dynamic P2P Overlay Shortcuts (`chain:`)**:
> Set `target: "chain:hop:s1->hop:s2->egress:*"` (or raw PeerIDs `chain:<s1>,<s2>,<c2>`), sign intermediate peers (`S1`, `S2`) with CA `infra: hop`, and enable `hop: { enable: true }` in `<localDir>/runtime/cluster.yaml`. Intermediate hops forward raw L4 streams over the cluster data bus without running Xray. In `hybrid` mode, `C1` establishes immediate multi-hop reachability while probing downstream hops (`C2`, `S2`) via P2P-only in the background — collapsing automatically into `C1 -p2p- S2 -relay- C2`, `C1 -p2p- S2 -p2p- C2`, or `C1 -p2p- C2` when direct UDP/IPv6 paths succeed, and falling back to the full chain if QUIC degrades.

### 2.3 External Native Xray Config (`xrayFile`)

```yaml
_nexxara: service
enable: true
instanceId: external-xray
engine: xray
xrayFile: ./xray-configs/edge.json        # Loaded via os.Root inside localDir
```

### 2.4 Native Zero-VLESS Port Forwarding (`engine: forward`)

Works in both `nexxara` and Xray-less `nexxara-seed` (opt-out via `-tags no_forward`). Shares the exact same top-level `inbounds` + `outbounds` + `routing` pipeline schema as `proxy` and `xray`.

```yaml
_nexxara: service
enable: true
instanceId: nas-forward
engine: forward
inbounds:
  - tag: nas-in                           # Entry side: local TCP/UDP listener
    protocol: listen                      # listen | cluster | transport
    listen: "127.0.0.1:15000"
    networks: ["tcp", "udp"]
  - tag: nas-ep                           # Exit side: publish service endpoint on cluster bus
    protocol: cluster
    endpoint: "service:nas"
    networks: ["tcp", "udp"]
outbounds:
  - tag: nas-out                          # Dial cluster service/egress/peer target
    protocol: cluster                     # direct | cluster | transport
    target: "service:nas"
    mode: auto                            # auto | direct | p2p | relay
  - tag: local-nas                        # Dial fixed local/LAN destination
    protocol: direct
    target: "127.0.0.1:5000"
routing:
  defaultOutbound: nas-out
  rules:
    - inbounds: ["nas-ep"]
      networks: ["tcp", "udp"]
      outbound: local-nas
```

### 2.5 Native Lightweight Proxy, Sniffing & Split Routing (`engine: proxy`)

Works in both `nexxara` and Xray-less `nexxara-seed` (opt-out via `-tags no_proxy`). Supports `mixed` / `socks5` (TCP + UDP ASSOCIATE) / `http` + HTTPS `CONNECT`, `cluster`/`transport` dynamic egress inbounds, optional auth, non-destructive TLS SNI & HTTP Host sniffing, domain/CIDR/port/protocol routing, Linux `splice(2)` direct zero-copy, and SSRF-guarded freedom outbounds. Shares the unified top-level `inbounds` + `outbounds` + `routing` schema (every referenced outbound must be explicitly declared).

```yaml
_nexxara: service
enable: true
instanceId: edge-proxy
engine: proxy
inbounds:
  - tag: local
    protocol: mixed                       # mixed | socks5 | http | cluster | transport
    listen: "127.0.0.1:10808"
    sniffing:
      enable: true
      routeOnly: false                    # true = sniff for routing/logs only, keep original IP for dial
  - tag: hk-egress-in                     # Exit side: accept cluster proxy streams on egress:hk
    protocol: cluster
    endpoint: "egress:hk"
    networks: ["tcp", "udp"]
    defaultOutbound: direct
outbounds:
  - tag: hk
    protocol: cluster
    target: "egress:hk"
    mode: auto
  - tag: direct
    protocol: direct                      # freedom egress (optional blockPrivate / allowedDomains / blockedDomains)
    blockPrivate: true                    # SSRF guard (blocks private/loopback IPs & DNS rebinding)
  - tag: block
    protocol: block
routing:
  defaultOutbound: hk
  domainStrategy: AsIs                    # AsIs (default, no implicit DNS) | IPOnDemand (resolve domain for CIDR/geoip rules)
  rules:
    - inbounds: ["local"]
      cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "geoip:private", "geoip:cn"]
      outbound: direct
    - domains: ["geosite:cn", "ext:corp.dat:internal"]
      outbound: direct
    - domains: ["keyword:ads", "geosite:category-ads-all"]
      outbound: block
```

### 2.6 Node-Level Geo Assets (`<workspace>/geodata/`)

Both `engine: xray` and native `engine: proxy` (including Xray-less `nexxara-seed`) share node-level standard V2Ray/Xray `.dat` rule files stored strictly inside `<workspace>/geodata/` (`os.Root` confined).
- **Binary profile & capability discovery**: `/api/v1/assets/geo*` is a Layer 3 extension capability available whenever `proxy` or `xray` is compiled (`nexxara` and `nexxara-seed`) and advertised via `"geo-routing"` in `GET /api/v1/info`. Minimal `nexxara-core` (`no_xray` + `no_proxy`) omits `/api/v1/assets/geo*` (`404`).
- **Fresh-node prerequisites & `domainStrategy`**: All `geoip:` (including `geoip:private`), `geosite:`, and `ext:` references require the corresponding `.dat` file to be uploaded into `<workspace>/geodata/` before enabling the service (disabled draft configs save without `.dat` files). Under the default `domainStrategy: AsIs`, domain-based requests (SOCKS5 hostname / HTTP `CONNECT` domain) skip `cidrs`/`geoip:` rules without DNS lookups; set `domainStrategy: IPOnDemand` if you want `geoip:` / CIDR rules to resolve domains on demand (note the local DNS latency/leak tradeoff).
- **Offline-only security boundary**: Nexxara-core never downloads Geo files from the internet (native Xray's external `"geodata"` downloader block is explicitly disallowed). Push or update `.dat` files via `PUT /api/v1/assets/geo/{name}` (single-shot binary, supports `Content-Encoding: gzip`, `X-Expected-SHA256`, optional `X-Geo-Source` / `X-Geo-Tags`, up to 32 MiB decompressed) or via chunked uploads (`POST /api/v1/assets/geo/{name}/uploads` with optional `source` / `tags` → `PUT ...?part=N` → `POST .../commit?reload=true`, default `1.5 MiB` chunks for seamless pushing through `/api/v1/cluster/nodes/{peerId}/proxy`'s 4 MiB per-request cap). Optional provenance `source` and custom `tags` are stored in `<workspace>/geodata/.meta.json` (bound to the asset SHA-256 and editable in place via `PATCH /api/v1/assets/geo/{name}`) so any control plane can read them without local cache state.
- **Supported syntax**:
  - `engine: proxy`: `domains` accepts `exact:`, `full:`, `suffix:`, `domain:`, `keyword:`, `regexp:`, `geosite:<code>[@attr]`, `ext:<file.dat>:<code>[@attr]` (and `ext-domain:` / `ext-site:`); `cidrs` accepts IP/CIDR, `geoip:<code>`, `!geoip:<code>`, `geoip:!<code>`, `ext:<file.dat>:<code>` (and `ext-ip:`), using Exact Map + reversed-label Suffix Trie + merged-interval binary-search `IPSet` for zero-alloc matching.
  - `engine: xray`: binds `geoip:`, `geosite:`, and `ext:` references strictly to `<workspace>/geodata/` (exact lowercase prefixes; failing explicitly with `GEO_ASSET_MISSING` when absent rather than falling back to host system paths).

---

## 3. Environment Variables & CLI Flags

| Environment Variable | CLI Flag | Purpose |
| :--- | :--- | :--- |
| `NEXXARA_LANG` / `LANG` | `--lang` / `-L` | CLI language (`en` \| `zh`) |
| `NEXXARA_ENDPOINT` | `--endpoint` / `-e` | Management API `host:port` (default `127.0.0.1:5202`) |
| `NEXXARA_TOKEN` | `--token` | Bearer / Session token for `/api/v1/*` |
| `NEXXARA_USER` / `NEXXARA_PASS` | `--user` / `--pass` | BasicAuth credentials |
