# Nexxara-core Security, Cluster PKI, Push Telemetry & Visual Graph Design

**English** | [中文](security-and-topology-design_CN.md)

> **Core Principles**: **Zero-Trust · Node Sovereignty · Least Privilege · Kernel-Enforced `os.Root` Sandbox · Non-Invasive `Xray-core` (MPL-2.0 Compliant)**

---

## 1. Trust Boundaries & Four-Plane Permission Isolation

Joining the same cluster (sharing signaling, hole-punching, or federation routing infrastructure) **never** grants administrative control over another node. Nexxara-core strictly isolates four orthogonal planes while keeping **standard upstream Xray clients** as first-class ingress citizens:

- **Seamless Standard Xray Client Access**: Because Nexxara-core embeds unmodified upstream `Xray-core` inside `pkg/dataplane/xrayadapter`, any standard Xray client (`v2rayN`, `Shadowrocket`, `mihomo`, native `xray`) connects directly to standard Xray inbounds (`vless+reality+tcp`, `vless+ws+tls`, `trojan`, `vmess`, `socks`, `http`). From there, Nexxara routes traffic either directly (`freedom`) or across `"nexxara"` tunnels to NAT-behind exits or internal NAS nodes. Standard Xray clients require zero Nexxara plugins.

| Plane | Transport Channel | Authorization Mechanism | Capability Boundary |
| :--- | :--- | :--- | :--- |
| **Business Data Plane** | Tunnel v1 `0x01 Data` / `0x05 ChainForward` / `0x06 EndpointForward` | Target `allowedPeers` / `allowedRoles` + `PeerAdmissionHook` + `StreamInterceptor` + Xray protocol auth (VLESS UUID, etc.) | Forwards business streams only; cannot read/write configs or query node status. |
| **Status Telemetry Plane** | Tunnel v1 `0x04 Telemetry` + Signal Heartbeat summary | **Push-only**: sender's local `telemetry.level` strictly controls shared granularity | Unidirectional status declaration; **never accepts external queries or control commands**. |
| **Local Management Plane** | Local HTTP/HTTPS `/api/v1/*` + `/metrics` | Pluggable `Authenticator` / `Authorizer` / `AuditSink` (built-in HMAC Session Bearer, static Bearer token, BasicAuth) | Manages local instances, configs, logs, local 5-tuple sessions, telemetry, and graphs. |
| **Cross-NAT Management Plane** | Tunnel v1 `0x02 Admin Stream` + Cluster Tier-2 `X-Target-Authorization` | **Disabled by default**; requires explicit `adminPeers` or separate `adminCaCert` + Step-Up Auth | Role-scoped read/write; **remote modification of local trust roots** (`adminPeers`, `adminCaCert`, auth credentials, bind address) is permanently forbidden. |

### Coordinator Positioning (Low-Trust Infrastructure Role)
- The Coordinator (`nexxara-seed`) is **NOT** a super-administrator and **never holds the Cluster CA private key (`ca.key`)** — only the public `ca.crt`.
- Even if a public Coordinator is fully compromised:
  1. It cannot decrypt any business traffic (Relay is end-to-end encrypted TLS 1.3 mTLS);
  2. It cannot forge valid node identities into the cluster (it lacks `ca.key`);
  3. It cannot push configs or control commands to any internal node (`adminPeers` does not trust the Coordinator).
- Seed / Signal / Relay nodes expose their own authenticated cluster observability API (`/api/v1/cluster/*`, `/api/v1/graph/cluster`, `/api/v1/events`, `/api/v1/logs`, and `/metrics`) for cluster membership, NAT probing, and on-demand Tier-1/2/3 summaries.

---

## 2. Multi-Algorithm Cluster PKI & Signed CRL

Built on TLS 1.3 mTLS, Nexxara-core supports smooth progression from local development to enterprise PKI:
- **Fast Dev Mode (no `caCert`)**: self-signed Ed25519 node keys + `clusterToken` for instant bootstrapping.
- **Production Cluster Mode (recommended)**: X.509 mTLS backed by an offline Root CA and monotonically versioned Signed CRLs, eliminating shared static cluster secrets.

### 2.1 Supported Cryptographic Algorithms (Multi-Algorithm CA & External OpenSSL)
- **Root CA & CRL Signing Algorithms**:
  - **`Ed25519`** (default — compact, constant-time, modern security baseline);
  - **`ECDSA` (`P-256` / `P-384`)** (NIST/enterprise HSM/PKI interoperability);
  - **External OpenSSL `RSA` (`>= 2048-bit`, PKCS#1 v1.5 / PSS)** — bring your existing enterprise OpenSSL RSA Root CA directly. Weak RSA keys (`< 2048-bit`) are rejected at load time.
- **Node Identity Keys**: `PeerID` is derived deterministically from the node's Ed25519 public key (`Base58(SHA256(pub)[:20])`) and bound into X.509 **URI SAN** claims:
  - `urn:nexxara:cluster:<clusterId>`
  - `urn:nexxara:peer:<peerId>`
  - `urn:nexxara:name:<nodeName>`
  - `urn:nexxara:tier:<tier>` (mutually exclusive: `seed` | `member` | `leaf`)
  - `urn:nexxara:infra:<cap>` (optional, `seed` / `member` only: `coordinator`, `hop`; forbidden on `leaf`)
  - `urn:nexxara:admin:true` (optional orthogonal management-plane admin claim)
- **Optional Separate Admin CA**: nodes may configure an independent `adminTunnel.adminCaCert`, physically separating data-plane cluster membership issuance from operator administrative issuance.
- **Monotonic Signed CRL (`crl.json`)**:
  - `nexxara ca revoke --ca-cert ca.crt --ca-key ca.key --crl crl.json --peers <peerId>` generates a monotonically versioned, CA-signed revocation list `{ version, issuedAt, revokedPeers[], signature }`.
  - Validated against any supported CA key algorithm (`Ed25519` / `ECDSA` / `RSA >= 2048`). Propagated automatically across Coordinator and cluster Seeds; higher valid CRL versions always supersede lower versions and immediately terminate revoked peers.

---

## 3. Management API Hardening, Pluggable Auth & `os.Root` Sandbox

`/api/v1/*` is the sole management protocol across CLI, SDK, remote operators, and external Web/Desktop/Mobile hosts.

### 3.1 Built-In & Pluggable Multi-Tenant Auth (`Authenticator` / `Authorizer` / `AuditSink`)
- **Built-in Auth**:
  - `POST /api/v1/auth/login`: verifies `ManagerConfig.API.Username` and password (constant-time compare, per-IP token-bucket brute-force rate limiter) and issues an **HMAC-SHA256 signed Session Bearer Token** (`sub`, `role`, `jti`, `exp`, default TTL 12h).
  - `POST /api/v1/auth/logout` (server-side `jti` revocation), `GET /api/v1/auth/me`.
  - Static `api.bearerToken` (for CLI/automation) validated via `Authorization: Bearer <token>` (browser `EventSource` SSE also supports `?token=`).
- **Pluggable Multi-Tenant / Enterprise IAM**:
  - Register custom **`kernel.Authenticator`** (OIDC/JWT, multi-tenant API keys, external IdP returning `kernel.Principal` with `Subject`, `TenantID`, `Roles`, `Groups`, `Scopes`), **`kernel.Authorizer`** (fine-grained RBAC/ABAC), and **`kernel.AuditSink`** (immutable compliance audit stream).
- **Network Admission & Data-Plane Governance**:
  - Register **`kernel.PeerAdmissionHook`** (`Scope: "signal" | "cluster"`) for dynamic device authorization, subscription/billing checks, or tenant admission without polluting core PKI.
  - Register **`nxtransport.StreamInterceptor`** for per-stream metering, bandwidth rate limiting, VIP QoS, and quota enforcement without adding wire stream types.
- **Secure-by-Default Endpoint Hardening**:
  - `nexxara init` generates strong random credentials by default.
  - Non-loopback API bindings refuse to start without configured auth unless `api.allowInsecureNoAuth: true` is explicitly set.
  - `/metrics` requires authentication by default (`api.metricsPublic: true` explicitly opens it for internal Prometheus scrapers).
  - `GET /api/v1/node/config` redacts secrets (`key`, `api.password`, `api.bearerToken`, `adminTunnel.clusterToken`).
  - Security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`) and explicit CORS origin allowlists are enforced uniformly.

### 3.2 Kernel-Enforced Workspace Sandbox (`os.Root`) & SSRF Defense
- All workspace file I/O (`editor` CRUD, `ServiceConfig.xrayFile`, managed `certs/` TLS assets, managed `geodata/` Geo `.dat` assets, and `keyPath`/`certPath`/`caCertPath`/`crlPath`) runs through Go 1.27 stdlib **`os.OpenRoot(localDir)`**, blocking `../` path traversal and symlink escapes inside the OS kernel.
- Remote `http://` / `https://` config loading (`model.LoadUrlData`) and native Xray's external `"geodata"` downloader block are disabled to prevent SSRF against cloud metadata or internal services; Geo `.dat` files are strictly uploaded offline or chunk-pushed from the control plane via `/api/v1/assets/geo` (with streaming anti-gzip-bomb 32 MiB cap, SHA-256 verification, and zero-dependency protobuf validation before atomic commit).

---

## 4. Zero-Intrusion Push Telemetry & Local-Only 5-Tuple Sessions

Nexxara-core never invades exit/edge nodes to scrape private traffic tables. Instead, cross-network telemetry is strictly **voluntary and push-only**:

### 4.1 Two Push Channels
1. **Peer-to-Peer Tunnel Telemetry (`0x04 Telemetry Stream`)**:
   - Bound to the active P2P QUIC or E2EE Relay session; exchanges compact frames periodically with aggregate `rxBps`, `txBps`, node alias, active path, and health — **strictly unidirectional, never accepting queries or commands**.
2. **Node → Coordinator Heartbeat Summary**:
   - Piggybacks on the existing WSS `/api/v1/signal` heartbeat according to the node's local `telemetry.reportToCoordinator` setting.

### 4.2 Cross-Network Telemetry Granularity (Zero 5-Tuple Leakage)
Cross-network telemetry (`0x04 Telemetry` and Signal heartbeats) **never transmits 5-tuples, client source IPs, or destination domains/IPs**:

| Level | Visible to Peer / Coordinator | Contains 5-Tuple / Destinations? | Recommended Default |
| :--- | :--- | :---: | :--- |
| `none` | Online status & NAT type only | No | Maximum-privacy nodes |
| `basic` | Node alias, instance count, aggregate `rxBps`/`txBps`, path (Direct/Relay) & RTT | No | **Default for `0x04` & Coordinator** |
| `detailed` | Adds per-instance name, state, per-instance rate, and active connection **counts** | No | Internal monitoring fleets |

### 4.3 Local-Only Active Sessions & 5-Tuple Inspector
- Active 5-tuple metadata (`proto`, `srcAddr`, `dstAddr`, `inboundTag`, `outboundTag`, `peerId`, `activePath`, `rxBytes`/`txBytes`, `startedAt`) is collected non-invasively inside `pkg/dataplane/xrayadapter` (via `xray-core` access log handler + `nexxara` stream wrapper) in a bounded ring buffer (default 256 active + 256 recent).
- Exposed **only** via the node's own authenticated local management API (`GET /api/v1/sessions`) — **never pushed to Seed or other peers**.

---

## 5. Bi-Directional Visual Graph Engine (`pkg/ext/graph`)

Uses a standard JSON graph schema directly compatible with React Flow, Vue Flow, AntV G6, and Cytoscape:

```json
{
  "version": "1",
  "scope": "node | instance | cluster",
  "nodes": [
    {
      "id": "inst:service/forward.yaml:in:socks-in",
      "kind": "node | coordinator | instance | inbound | router | outbound | transport | peer",
      "parentId": "inst:service/forward.yaml",
      "label": "socks-in (:1080)",
      "status": "ready | degraded | stopped | error",
      "position": { "x": 120, "y": 80 },
      "spec": {},
      "metrics": { "rxBps": 120400, "txBps": 45200, "activeSessions": 12 }
    }
  ],
  "edges": [
    {
      "id": "edge:service/forward.yaml:socks-in->to-exit",
      "source": "inst:service/forward.yaml:in:socks-in",
      "target": "inst:service/forward.yaml:out:to-exit",
      "kind": "route | bind | tunnel | signal",
      "label": "direct · 14ms",
      "state": "active | fallback | down",
      "spec": {},
      "metrics": { "activePath": "direct", "directRttMs": 14, "relayRttMs": 62 }
    }
  ]
}
```

### 5.1 Read-Only Runtime Topology
- Node side: `GET /api/v1/graph/topology`, `GET /api/v1/graph/instances/{path}`, SSE `/api/v1/events?topics=metrics,instance,tunnel,graph,sessions`. Enriched via `kernel.GraphContributor` hooks.
- Cluster side: `GET /api/v1/graph/cluster` + SSE `/api/v1/events?topics=cluster,graph`.

### 5.2 Visual Authoring & Compilation (Graph → Validated Native Xray YAML)
- **Single-Node Instance Authoring**:
  - `POST /api/v1/graph/compile`: compiles `{ nodes, edges }` into native Xray + Nexxara `ServiceConfig` YAML and runs official Xray `infra/conf` pre-validation.
  - `PUT /api/v1/graph/instances/{path}?reload=true`: compiles → validates → atomically saves via `os.Root` + updates `.nexxara-layout.json` → optional hot reload with rollback on failure.
  - `GET / PUT /api/v1/graph/layout`: persists canvas positions, groups, and annotations separately without polluting business YAML.
- **Multi-Node Mesh Compilation (Zero Privilege Escalation)**:
  - `POST /api/v1/graph/mesh/compile`: splits a cross-node `MeshGraphSpec` into matched per-node native Xray YAML bundles (auto-paired VLESS UUIDs, target PeerIDs, `allowedPeers` allowlists, and reverse-tunnel default `blackhole` rules) and validates every bundle offline.
  - **Delivery Modes**:
    1. **Offline Export**: returns per-node bundles for each node administrator to apply independently (zero cross-node privileges required).
    2. **Explicit Authorized Push**: only when the caller holds credentials explicitly trusted by the target node (`X-Target-Authorization` or `0x02 Admin Stream` `adminPeers`/`adminCaCert`); unauthorized nodes unconditionally reject with `403`.
