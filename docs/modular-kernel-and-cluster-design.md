# Nexxara Modular Microkernel & Loose Federation Cluster Design

**English** | [中文](modular-kernel-and-cluster-design_CN.md)

## 1. Architectural Overview: 4-Layer Microkernel + Compile-Time & Runtime Plugins

Nexxara separates its runtime into a **2-layer minimal microkernel** plus **optional compile-time extensions** controlled via opt-out Go build tags (`no_*`). **Default builds compile all layers and extensions** (`go build ./cmd/nexxara`), while specialized profiles (minimal management kernel, Xray-less Coordinator node, forward/reverse proxy without P2P, etc.) selectively strip unused layers at compile time with zero runtime overhead.

```text
+-----------------------------------------------------------------------+
|  Optional Extensions (Compile-time plugins, opt-out via -tags no_*)   |
|  - ext/cluster     (-tags no_cluster)     Unified ALPN Federation/PKI |
|  - ext/admission   (-tags no_admission)   Dynamic Denylist/Allowlist  |
|  - ext/graph       (-tags no_graph)       Topology & Visual Compiler  |
+-----------------------------------------------------------------------+
|  Layer 3: Data-Plane Engines & Transports                             |
|  - ext/forward     (-tags no_forward)     Native L4 TCP/UDP Forward   |
|  - ext/proxy       (-tags no_proxy)       Mixed/SOCKS5/HTTP/Sniff/Rte |
|  - ext/ssh         (-tags no_ssh)         SSH Forward/Reverse Backend |
|  - ext/xray        (-tags no_xray)        Embedded Xray-core (MPL2)   |
|  - ext/nxrpc       (-tags no_nxrpc)       nxrpc Forward/Reverse Bus   |
+=======================================================================+
|  Layer 2: Management & Auth Host (Always compiled, ZERO Xray/Cluster) |
|  - REST /api/v1/* + SSE /api/v1/events + Prometheus /metrics          |
|  - Pluggable auth chain (login HMAC session / Bearer / Basic /        |
|    Cluster Tier-1..3), os.Root config sandbox, extension discovery    |
+-----------------------------------------------------------------------+
|  Layer 1: Minimal Microkernel (Always compiled, ZERO Xray/Cluster)    |
|  - Manager / Servant lifecycle (linkMode 0/1), config loader,         |
|    pkg/kernel registries (Engine, Transport, API, Metrics, Graph,     |
|    Lifecycle hooks), EventBus                                         |
+-----------------------------------------------------------------------+
```

### Build Tag Matrix

| Build Tag (`-tags ...`) | Excluded Capability | Typical Profile |
| :--- | :--- | :--- |
| *(none, default)* | None (Full Build) | Standard `nexxara` all-in-one binary (~40 MB) |
| `no_xray` | Embedded Xray engine & Xray presets/keygen | Xray-less `nexxara-seed` (~15 MB) with native `forward`/`proxy` |
| `no_nxrpc` | `nxrpc` data-plane transport backend | Cluster-only or native-engine node |
| `no_forward` | Native L4 TCP/UDP port-forwarding engine (`engine: forward`) | Minimal kernel or Xray-only node |
| `no_proxy` | Native lightweight proxy/sniffing/routing engine (`engine: proxy`) | Minimal kernel or Xray-only node |
| `no_ssh` | Bidirectional `ssh_forward` / `ssh_reverse_*` transport backend & `ssh_ed25519` keygen | Minimal kernel without SSH tunnel support |
| `no_cluster` | Unified ALPN federation cluster driver & `/api/v1/cluster/*` | Standalone single-node deployment |
| `no_admission` | Dynamic peer denylist/allowlist plugin `/api/v1/admission/*` & `nexxara admission` | Custom external `PeerAdmissionHook` or minimal profile |
| `no_graph` | Visual topology & graph compiler `/api/v1/graph/*` (`pkg/ext/graph`) | Headless minimal footprint |

### Strict AST Dependency & Responsibility Boundaries
Enforced automatically by unit tests (`pkg/kernel/boundary_guard_test.go`):
1. `github.com/xtls/xray-core` may ONLY be imported by `pkg/dataplane/xrayadapter` (MPL-2.0 non-invasive compliance).
2. Layer 1 + Layer 2 (`pkg/kernel`, `pkg/model`, `pkg/controlplane/*`) MUST NEVER directly import `pkg/dataplane/*`, `pkg/transport/nxtransport/nxrpcbackend`, or `pkg/ext/*`, and MUST NEVER hardcode extension routes, protocol-specific keygen/templates, or extension lifecycles.
3. Optional extensions live strictly under `pkg/ext/*` with **zero sibling cross-extension imports** (`pkg/ext/<A>` never imports `pkg/ext/<B>`); all cross-extension coordination flows through `pkg/kernel` hooks (`AdmitPeer`, `KickPeer`, `CheckDialPolicy`, `GraphContributor`, `PeerIDProvider`, `PeerStatusProvider`).
4. **No responsibility conflation**: Cluster CA `SignedCRL` is the immutable cryptographic floor; `ext/cluster` owns routing/signaling/relay/data-bus and pure disconnect primitives (`PeerKickHook`) with zero embedded ban state; dynamic denylist/allowlist/TTL governance belongs strictly to `ext/admission` (or external SDK plugins via `PeerAdmissionHook`); Management API auth (`kernel/auth.go`) governs human/token RBAC independently.
5. The `nexxara-seed` build profile (`-tags "no_xray no_nxrpc"`) and all seed-eligible extensions (`pkg/ext/cluster`, `pkg/ext/admission`, `pkg/ext/graph`, `pkg/ext/forward`, `pkg/ext/proxy`) MUST NEVER import `pkg/dataplane/xrayadapter` or `github.com/xtls/xray-core`.

---

## 2. Coordinator (`coord`) as a Special Xray-Less Cluster Node

Conceptually, **Coordinator (`coord`)** remains a distinct **special infrastructure node role** (Signal + E2EE Relay + UDP Reflector + Permanent Seed), while architecturally it runs on the exact same Layer 1 + Layer 2 microkernel, authentication, monitoring, and cluster control plane (`ext/cluster`), differing only in that it omits the Xray data-plane engine (built cleanly from the single `cmd/nexxara` entrypoint as `bin/nexxara-seed` via `make build-seed` / `-tags "no_xray no_nxrpc"`).

- Holds its own Cluster CA Ed25519 certificate (`urn:nexxara:tier:seed` or `urn:nexxara:tier:member`, plus `urn:nexxara:infra:signal` / `urn:nexxara:infra:relay`).
- Joins the cluster over the exact same `nxrpc` mTLS control plane, advertising `tier: seed|member`, `infra: ["signal", "relay"]`, `exports: []`, and engine `features` without `"xray"`.
- Appears natively in `/api/v1/cluster/nodes`, `/api/v1/graph/topology`, and supports the same `visibility` + Step-Up Auth monitoring model.
- Naturally acts as a `seed` (or regional `member` extended root) in multi-region deployments. See [Cluster Identity Tiers, Supply Model & Client Governance](cluster-identity-and-governance-design.md) for the complete 3-tier (`seed` / `member` / `leaf`) specification.

---

## 3. Inter-Cluster Protocols: Control Plane vs Data Plane

### 3.1 Control Plane: `nxrpc` over TLS 1.3 mTLS (Zero Xray Dependency)
Cluster control traffic NEVER relies on Xray so a misconfigured or crashed proxy instance cannot partition or take down cluster management.

- **Protocol**: Self-developed `pkg/network/nxrpc` (binary `msgpack` framing, multiplexed single connection, built-in `KeepLive` & `GetDelay()`).
- **Security**: Outer transport uses **TLS 1.3 mTLS** verified against the Cluster CA certificate and Signed CRL (no double encryption: inner `nxrpc` uses plaintext framing inside TLS 1.3). Optional transport variants: `tls` (default), `wss` (443/CDN friendly), `quic` (lossy networks).
- **RPC Primitives**:
  - `Rpc`: `cluster.join`, `cluster.leave`, `cluster.heartbeat`, `cluster.sync` (CRDT digest + delta), `cluster.query` (on-demand node summary/instances), `cluster.proxy` (Tier 2 Step-Up Auth HTTP passthrough).
  - `ReverseRpc`: Solves **one-way (`outbound_only`) inner -> outer networks**. An inner node dials a Permanent Seed outbound and registers a `ReverseRpc` handler channel; Seeds/entry nodes invoke `cluster.query` / `cluster.proxy` back into the inner node over that exact outbound connection without requiring any inbound port on the inner node.

### 3.2 Data Plane: Xray `streamSettings.network = "nexxara"` + `TargetResolver`
Business proxy traffic between cluster nodes NEVER flows over the cluster control RPC connection:

- Xray outbounds reference **logical targets** in `nexxaraSettings.target` instead of hardcoded IPs/PeerIDs:
  - `egress:<name|*>`, `service:<name>`, `hop:<spec>`, `signal:<spec> / relay:<spec>`, `tag:<tag>`, `peer:<peerId>`, or multi-hop `chain:hop:sg->egress:us`.
  - Selection policy: `lowest_rtt` | `weighted` | `tag_affinity` | `round_robin` | `random` | `failover` (pluggable via `RegisterRouteSelector`).
- `ext/cluster` registers a `TargetResolver` hook on `pkg/transport/nxtransport.DefaultRegistry()`. Every new Xray stream resolves the logical target in real time from the local CRDT RouteTable (automatically skipping `absent`, `offline`, or CRL-revoked nodes) — **zero Xray restarts or config edits when nodes dynamically join or leave**.
- **Adaptive Data-Plane Transport Selection**:
  - Public/LAN peer: direct `ModeNxRPC` (TLS 1.3 mTLS) or P2P.
  - NAT-behind peer (with Layer 4 `trimode`): `ModeHybrid` (Coordinator signal -> P2P QUIC direct -> automatic E2EE Relay fallback).
  - Strictly one-way `outbound_only` provider: `ModeRelayOnly` (with `trimode`) or `ModeNxRPCReverse` (Layer 3 only).
  - Standard upstream Xray clients remain first-class ingress citizens on entry nodes.

---

## 4. Loose Federation Cluster Design (`ext/cluster`)

`ext/cluster` defines a pluggable `ClusterDriver` interface:
- **`federation` (primary built-in driver)**: Loose, autonomous, AP-first federation with zero external database dependencies.
- **`central` (interface reserved)**: Future pluggable strong-consistency backend (e.g., etcd / Raft).

### 4.1 Three-Tier Membership (`seed` / `member` / `leaf`) & Supply Model
Backbone peers (`seed` and `member`) publish a **self-signed Ed25519 `RouteRecord`** containing:
`PeerID`, `NodeName`, `Tier`, `Infra` (`coordinator`, `hop`), `Exports` (`[]Export{kind: egress|service}`), `Tags`, `Features`, `Reachability` (`public|nat|outbound_only`), `ControlAddr`, `DataEndpoints`, `Visibility`, `Epoch`, `Seq`, `LeaseTTL`, `State`, and `Signature`. Untrusted `leaf` peers never write into the global CRDT directory and receive ACL-filtered scoped views plus short-lived `seed`-signed capability grants (see [Cluster Identity & Governance Specification](cluster-identity-and-governance-design.md)).

| Behavior | Backbone Member (`tier: member`) | Sovereignty Core (`tier: seed`) |
| :--- | :--- | :--- |
| **Graceful Leave** | Broadcasts signed `left` tombstone -> immediately removed from active routing | Explicitly marked `left` only on explicit leave |
| **Network Loss / Timeout** | Lease TTL expires -> marked `offline` and pruned after grace window | Marked **`absent`** (never auto-evicted); retained in Seed roster for automatic reconnection |
| **Permanent Eviction** | Lease expiry or Cluster CA **Signed CRL** | ONLY via Cluster CA **Signed CRL** or explicit operator config change |

### 4.2 Multi-Seed Partition (Split-Brain) & Automatic Convergence
Suppose 3 Permanent Seeds (`S1`, `S2`, `S3`) experience a network partition splitting `{S1, S2}` from `{S3}`:
1. **AP Availability**: Both `{S1, S2}` and `{S3}` continue operating independently as working sub-clusters. Each side marks the unreachable Seed(s) as `absent` (NOT kicked out) and routes around them.
2. **Deterministic Anti-Entropy Merge on Heal**: When connectivity restores, Seeds exchange compact `(PeerID -> Epoch, Seq, State)` digests over `nxrpc` `cluster.sync`:
   - Records are merged deterministically using **Last-Write-Wins on `(Epoch, Seq)`**, after verifying each record's **Ed25519 signature** (preventing a stale or compromised Seed from forging another node's state).
   - **Signed CRL Monotonic Precedence**: The highest-version valid CA-signed CRL always wins; any node revoked in either partition is immediately evicted across the merged federation.
   - Conflicting `absent` markers clear immediately once the returning Seed presents a fresh higher-`(Epoch, Seq)` signed heartbeat.

### 4.3 One-Way Network Resilience (`outbound_only`)
- Nodes behind strict corporate/NAT firewalls set `reachability: outbound_only` and dial one or more Permanent Seeds outbound.
- Control queries and Step-Up proxy calls reach them via `nxrpc.ReverseRpc` on that outbound session (with exponential backoff reconnect across backup Seeds).
- Their `RouteRecord` advertises `reachability: outbound_only` so peers never waste time attempting direct inbound TCP dials to them.

### 4.4 Three-Tier Security & On-Demand Monitoring Model
Nodes do **NOT** broadcast high-frequency monitoring metrics to every peer (only compact `RouteRecord` routing/directory metadata is synced):

1. **Tier 1 — Cluster Membership Read (Pull-on-Demand, Opt-in Visibility)**
   - Connecting to any entry node gives a cluster overview (`GET /api/v1/cluster/nodes`).
   - Viewing another node's runtime metrics (`GET /api/v1/cluster/nodes/{peerId}/summary`) triggers an **on-demand RPC** from the entry node to the target node (direct `nxrpc` or via Seed `ReverseRpc`).
   - The target node strictly enforces its own local `cluster.visibility` policy:
     - `none`: refuses all remote monitoring queries (returns `403`).
     - `summary` (default): returns safe aggregate metrics (uptime, instance count, traffic totals, capabilities) — never configs or secrets.
     - `instances`: also includes per-instance status list (still never config contents, secrets, or local 5-tuple sessions).
2. **Tier 2 — Step-Up Auth for Cross-Node Control & Inspection**
   - Modifying another node's config, starting/stopping its instances, or reading its detailed configs via an entry node (`ANY /api/v1/cluster/nodes/{peerId}/proxy/{subpath}`) requires passing the **target node's own credentials** in `X-Target-Authorization` (Bearer token, session token, or Basic auth).
   - For browser/UI sessions, clients should exchange target credentials via `POST /api/v1/cluster/nodes/{peerId}/proxy/auth/login` (accepting `{username, password}` or `{bearerToken}`, rate-limited per caller PeerID, and blocked for `leaf` peers) to obtain a short-lived, server-enforced idle-expiring `nxs1.*` Step-Up session token bounded by the target's `cluster.stepUpTtlMinutes` (default `60m`) and `cluster.stepUpIdleMinutes` (default `15m`), and revoke it cleanly on exit via `POST .../proxy/auth/logout`.
   - The entry node acts strictly as a stateless zero-knowledge forwarder (never stores or logs target passwords); the target node verifies `X-Target-Authorization` against its own Layer 2 authenticator before executing.
3. **Tier 3 — Optional Cluster Admin CA Consensus**
   - If the target node explicitly sets `cluster.trustAdminCert: true`, a peer presenting a valid Cluster CA certificate with `role=admin` (not in CRL) may perform administrative actions without per-node Step-Up passwords. Disabled (`false`) by default for strict zero-privilege-escalation safety.

---

## 5. 9-Surface Runtime & Compile-Time Extension Model

To support multi-tenant SaaS control planes, billing/quota platforms, custom routing schedulers, and enterprise IAM without bloating or forking the microkernel, `Nexxara-core` exposes nine orthogonal extension hooks:

1. **Compile-Time Extensions (`pkg/ext/*` + `-tags no_*`)**: `EngineFactory`, `TransportFactory`, `APIRegistrar`, `MetricsProvider`, `LifecycleHook`.
2. **`kernel.Authenticator`**: pluggable management API authentication (OIDC/JWT, multi-tenant API keys, database sessions) producing `kernel.Principal`.
3. **`kernel.Authorizer`**: pluggable RBAC/ABAC/multi-tenant access control on management API actions and resources.
4. **`kernel.AuditSink`**: structured security & operational audit event delivery.
5. **`kernel.PeerAdmissionHook`**: dynamic network admission gate for `signal` (Coordinator) and `cluster` (`nxrpc` mTLS) handshakes (built-in `ext/admission` denylist/allowlist + TTL, or external device registry, quota, billing status, VIP tier tagging).
6. **`nxtransport.StreamInterceptor`**: dial/accept data-plane stream middleware chain (metering, rate limiting, VIP QoS, circuit breaking) keeping Tunnel v1 wire stream types minimal (`0x01`–`0x06`, RFC-gated).
7. **`nxtransport.RouteSelector`**: pluggable parameterizable candidate selection (`lowest_rtt`, `weighted`, `tag_affinity`, `round_robin`, `random`, `failover`, or custom).
8. **`nxtransport.TargetResolver`**: dynamic resolution of logical targets (`egress:`, `service:`, `hop:`, `signal:`, `relay:`, `tag:`, `peer:`, plus `#<endpoint>` for `0x06` single-node multi-outlet routing).
9. **`ClusterDriver` & `kernel.GraphContributor`**: pluggable cluster control plane (`federation` AP vs. external strong-consistency backend) and custom topology graph enrichment.
