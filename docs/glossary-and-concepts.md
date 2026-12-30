# Nexxara-core Glossary, Architecture Concepts & Configuration Mental Model

**English** | [中文](glossary-and-concepts_CN.md)

This handbook defines the core terminology, capability boundaries, node identity model, **`tier` vs. `infra`/`exports` vs. `tags`** boundaries, **Tunnel v1** protocol baseline & extension policy, **9-surface plugin architecture**, multi-algorithm PKI, and single-node vs. cluster configuration workflows of **Nexxara-core** (`github.com/peakedshout/Nexxara-core`).

---

## 1. Capability Boundaries: Routing, DNS & OS Integration

Nexxara-core intentionally separates traffic handling into three orthogonal layers:

| Layer | Owner | Status in Nexxara-core | Responsibility |
| :--- | :--- | :---: | :--- |
| **Application-Layer Routing & DNS / FakeDNS** | Embedded Xray-core (`xray:` / `xrayFile:`) | **Supported (Native)** | Full upstream `app/router`, `app/dns`, `app/dns/fakedns`, and `proxy/dns` are compiled into `pkg/dataplane/xrayadapter`. Decides *which outbound* a flow takes (`direct` / `blackhole` / upstream Xray / `nexxara` mesh). |
| **Overlay Mesh Routing & Multi-Hop** | Nexxara-core (`nxtransport` / `cluster`) | **Owned by Core** | Resolves logical targets (`egress:`, `service:`, `hop:`, `signal:`, `relay:`, `tag:`, `peer:`, `chain:`) via pluggable `RouteSelector` algorithms, selects Direct/P2P/Relay paths, and manages dynamic overlay shortcuts & failover. |
| **OS-Level Transparent Interception** | External Client Shell / Host Gateway | **Intentionally External** | TUN virtual NICs (`Wintun`, `VpnService`, `NetworkExtension`), OS routing tables, and system DNS hijacking are OS- and privilege-specific. External hosts or Linux `iptables`/`nftables` `TPROXY` rules intercept OS traffic and hand it to Nexxara-core (`socks`, `http`, `dokodemo-door`, or `fakedns`). |

---

## 2. Node Identity Model: How Nodes Are Uniquely Identified

A Nexxara node is **never** uniquely identified by a mutable name, tag, IP address, or random UUID alone:

| Identifier | Scope & Nature | Unique? | Purpose |
| :--- | :--- | :---: | :--- |
| **`PeerID`** | **Cryptographic Primary Key**: `Base58(SHA256(Ed25519PublicKey)[:20])` derived deterministically from `node.key` (`pkg/transport/identity`) | **Globally Unique & Unforgeable** | Permanent node identity across IP/NAT changes. Verified in TLS 1.3 mTLS handshakes, Cluster CA certificates, CRDT `RouteRecord` signatures, `AllowedPeers`/`AdminPeers` ACLs, and CRL revocations. |
| **`nodeName`** | Human-readable label (e.g. `hk-exit-01`) | Optional (recommended unique, not cryptographic) | Display name in CLI, Graph UI, and logs; also usable as a convenience alias in `peer:<nodeName>` lookups. |
| **`tier`** | Cluster membership tier (`seed` \| `member` \| `leaf`) | Single, mutually exclusive | **Trust & governance boundary**: signed by Cluster CA into X.509 URI SAN (`urn:nexxara:tier:<tier>`); governs CRDT write rights, scoped view filtering, and sovereignty. |
| **`infra[]`** | Infrastructure supply (`coordinator`, `hop`) | Multi-select (`seed`/`member` only) | **Connectivity supply**: declares whether this peer provides signaling/relay coordination (`coordinator`) or explicit `0x05` multi-hop forwarding (`hop`). |
| **`exports[]`** | Business outlet supply (`egress` / `service`) | One-to-many | **Routable supply table (`map[PeerID][]Export`)**: declares exposed public exits (`egress:<name>`) or targeted private services (`service:<name>`). |
| **`tags[]`** | Operational / attribute labels (e.g. `["hk", "bgp", "vip", "entry"]`) | Many-to-many | **Flexible scheduling metadata**: peer-declared labels used for affinity, filtering, and weighted selection (`tag:hk`, `selector=tag_affinity?prefer_tag=hk`). |
| **`instanceId`** | Per-service instance ID inside one peer's `service/*.yaml` | Unique within one peer | Distinguishes multiple Xray service instances managed by the same `Manager` process. |

> **Key takeaway**: Think of **`PeerID`** as an unforgeable cryptographic fingerprint, **`tier`** as the governance trust level, **`infra` + `exports`** as objective supplies, and **`tags`** as routing/ops labels (see [Cluster Identity Tiers, Supply Model & Client Governance](cluster-identity-and-governance-design.md)).

### 2.1 Orthogonal Boundaries: `tier` vs. `infra`/`exports` vs. `tags`

| Dimension | `tier` (Membership Tier) | `infra` / `exports` (Supplies) | `tags` (Ops Labels) |
| :--- | :--- | :--- | :--- |
| **Core Question Answered** | *"What trust level & authority do you hold?"* | *"What infra or business outlets do you expose?"* | *"Where are you / which group do you belong to?"* |
| **Canonical Values** | `seed`, `member`, `leaf` | `infra`: `coordinator`, `hop`<br>`exports`: `egress:hk`, `service:nas` | `hk`, `us-west`, `cn2`, `entry`, `dev` |
| **Trust & Cryptography** | **CA-signed** (`urn:nexxara:tier:<tier>`); self-escalation is impossible. | `leaf` cannot declare `infra`; temporary `leaf` exports require upstream proxy endorsement. | **Self-declared metadata** in `manager.yaml`; freely updated without re-signing certs. |

### 2.2 Multi-Peer Outlet Pool vs. Single-Peer Multi-Outlet Routing

When modeling a business outlet (e.g. `C1 -> C2`), Nexxara-core cleanly separates two real-world patterns:

1. **Multi-Peer Outlet Pool (Multiple `member` Peers Expose `C2`)**:
   - Multiple `member` peers declare matching `exports` (e.g. `egress:hk` or `service:c2-api`).
   - `C1` dials a logical target such as `egress:*?selector=lowest_rtt` or `service:c2-api?selector=weighted&prefer_tag=hk`.
   - `ext/cluster`'s `TargetResolver` dynamically picks the optimal healthy peer from the CRDT directory (or scoped `leaf` view) and fails over automatically without restarting Xray.
2. **Single-Peer Multi-Outlet Endpoints (One Physical `member` Exposes Multiple Outlets)**:
   - A single multi-homed peer can host multiple named endpoints on **one shared `trimode` tunnel** using **Tunnel v1 `0x06 EndpointForward`**.
   - Each Xray inbound listens on a distinct `endpointKey` (e.g. `exit-isp-a`, `exit-isp-b`) referenced in `exports`, and `C1` targets `egress:hk-isp-a` or `<peerID>#exit-isp-a`.
   - Zero extra UDP ports or duplicate P2P handshakes are needed: `0x06` multiplexes named endpoints over the exact same encrypted tunnel session.

---

## 3. Transport Choices & Tunnel v1 Protocol Baseline

Nexxara-core's `trimode` NAT-traversal P2P hole puncher (`pkg/transport/p2p`) uses **single-socket UDP + QUIC (TLS 1.3 mTLS, ALPN `nexxara-p2p-v1`)** rather than TCP Simultaneous Open:

- **Why UDP/QUIC for NAT Hole Punching?**
  - **Higher NAT traversal success rate**: UDP hole punching works reliably across Full/Restricted/Port-Restricted Cone NATs on one shared UDP socket (`DemuxPacketConn` multiplexes Reflector probes, Punch probes, and QUIC frames on the exact same NAT port mapping). TCP Simultaneous Open is widely dropped by stateful firewalls and requires `SO_REUSEPORT` tricks that behave inconsistently across OSes.
  - **Native multiplexing without Head-of-Line (HoL) blocking**: QUIC carries thousands of independent encrypted streams over one punched port with fast loss recovery.
- **Where TCP IS First-Class in Nexxara-core**:
  - **Zero-trust `trimode` E2EE Relay fallback** (`relay_only` / `hybrid` fallback): runs over TCP/WebSocket + TLS 1.3 + `smux`, guaranteeing instant connectivity whenever UDP/QUIC is blocked or both sides are behind Symmetric NAT.
  - **`nxrpc_forward` & `nxrpc_reverse`**: runs directly over TCP / TLS / WebSocket / QUIC (~450 MB/s with AES-256-GCM and ~600 MB/s plaintext on loopback), ideal for public-to-public direct links and strict TCP-only outbound firewalls (`outbound_only`).
  - **Standard upstream Xray protocols**: native TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP, and Reality remain first-class ingress/egress citizens.

### 3.1 Tunnel v1 (`0x01`–`0x06`) Stream Baseline & RFC Extension Policy

Nexxara-core starts cleanly at **v1** with a deliberately minimal, orthogonal wire stream baseline:

| Stream Type | Name | Responsibility |
| :---: | :--- | :--- |
| `0x01` | **Data** | Default business data stream (Xray `streamSettings.network = "nexxara"`). |
| `0x02` | **Admin** | Fault-isolated cross-NAT control-plane API channel bypassing Xray (ACL-gated by `adminPeers` / `adminCaCert`). |
| `0x03` | **Ping** | Lightweight RTT & liveness probe for path health and anti-flapping decisions. |
| `0x04` | **Telemetry** | Voluntary push-only privacy-safe peer status frame (never accepts remote queries or commands). |
| `0x05` | **ChainForward** | Opt-in zero-Xray L4 multi-hop stream relay (`hop.enable: true` in `runtime/cluster.yaml`). |
| `0x06` | **EndpointForward** | Single-node multi-outlet endpoint multiplexer (`<target>#<endpoint>`), routing streams to a specific named local listener over one shared tunnel. |

> **Tunnel v1 Governance Policy (Preventing Protocol Sprawl)**:
> - **Wire stream types are frozen at `0x01`–`0x06` for Tunnel v1**. Any new wire-level stream type requires a formal RFC design review demonstrating that the requirement **cannot** be satisfied cleanly at a higher layer and delivers high architectural return.
> - **Cross-cutting business capabilities** — such as traffic metering, billing/quota enforcement, VIP QoS/rate limiting, circuit breaking, or tenant accounting — MUST be implemented via **`nxtransport.StreamInterceptor`** middleware and **`kernel.PeerAdmissionHook`**, NOT by inventing new wire stream types.

---

## 4. Configuration Mental Model: Single Node vs. Cluster

Every Nexxara node follows the exact same two-level workspace layout:

```text
workspace/
├── manager.yaml          # Control plane: HTTP API, auth, linkMode, optional coordinator/cluster/adminTunnel
└── service/
    └── *.yaml            # Data plane: 0..N service instances (transports[] + native xray: or xrayFile:)
```

### 4.1 Single-Node Setup (2 files, zero PKI required)
1. **`manager.yaml`**: set `localDir`, `addr` (default `127.0.0.1:5202`), `key`, `linkMode: 0`, and optional `api.bearerToken`.
2. **`service/edge.yaml`**: write standard native Xray config inline under `xray:` (or reference an existing `xrayFile: ./xray.json`).
3. Start: `nexxara serve -c ./workspace/manager.yaml`.
   - Zero Coordinator, zero Cluster CA, zero `cluster:` block needed.

### 4.2 Cluster Federation Setup (adds offline PKI + `cluster:` block)
Only two things are added on top of the single-node layout:
1. **Offline PKI bootstrap (one-time, multi-algorithm)**:
   - Generate an offline Cluster CA (`nexxara ca init --alg ed25519|ecdsa-p256|ecdsa-p384|rsa-2048|rsa-4096`) or bring an **existing external OpenSSL RSA (>= 2048-bit) / ECDSA / Ed25519 CA**.
   - Sign each peer's tier certificate (`nexxara ca sign --tier seed|member|leaf --infra signal,relay,hop ...`), or onboard dynamically via Join Tokens (`nexxara cluster invite` / `nexxara join`).
   - Each peer receives its own `node.key`, signed `node.crt`, and public `ca.crt` (the CA private key stays offline!).
2. **Split immutable boot (`manager.yaml`) and mutable runtime (`<localDir>/runtime/cluster.yaml`)**:
   - **Seed core** (`nexxara-seed`, no `service/*.yaml` needed): `manager.yaml` holds immutable boot fields `cluster: { enable: true, clusterName: "prod-mesh", nodeName: "seed-1", tier: "seed", listen: [{ addr: "tcp://0.0.0.0:5203", advertise: "seed1.example.com:5203" }, { addr: "udp://0.0.0.0:5203" }], capabilities: { signal: { enable: true }, relay: { enable: true } } }`; `<localDir>/runtime/cluster.yaml` holds hot-mutable `reachability: public`, `tags`, `seeds`, `acls`, `mux`, and `visibility`. Including self in a shared `seeds` list is completely safe — self is skipped automatically.
   - **Backbone Member**: `manager.yaml` sets `cluster: { enable: true, clusterName: "prod-mesh", nodeName: "hk-01", tier: "member" }` (plus `listen`/`capabilities` if public/infra); `<localDir>/runtime/cluster.yaml` sets `hop: { enable: true }`, `exports: [{ kind: "egress", name: "hk" }, { kind: "service", name: "nas" }]`, `tags: ["hk"]`, `seeds: [...]`, `reachability: "public" | "outbound_only"`, and `visibility: "none" | "summary" | "instances"`.
   - **Untrusted Leaf**: `manager.yaml` sets `cluster: { enable: true, clusterName: "prod-mesh", nodeName: "leaf-c1", tier: "leaf" }`; `<localDir>/runtime/cluster.yaml` sets `tags: ["dev"]`, `reachability: "outbound_only"`, `seeds: [...]`, and `visibility: "none"` — receives only ACL-scoped route views and short-lived `seed`-signed capability grants.
3. **Service configs become topology-independent**:
   - Instead of hardcoding peer IPs/PeerIDs, `service/*.yaml` points to logical targets like `target: "egress:*"`, `target: "service:nas"`, or `target: "chain:hop:s1->hop:s2->egress:*?selector=weighted&prefer_tag=hk"`.

See runnable, CI-validated templates for both modes in **[examples/](../examples/README.md)**.

---

## 5. 9-Surface Orthogonal Plugin Architecture

To keep the core lean while allowing external distributions (SaaS control planes, multi-tenant gateways, billing/quota platforms, custom schedulers, or enterprise PKI/IAM integrations) to extend every layer cleanly without forking `Nexxara-core`, the runtime exposes **9 orthogonal plugin surfaces**:

| # | Plugin Surface | Package / Registration | Purpose & Typical External Extensions |
| :---: | :--- | :--- | :--- |
| 1 | **Compile-Time Extensions (`no_*`)** | `pkg/ext/*` + `pkg/kernel` | Opt-out build tags (`no_xray`, `no_nxrpc`, `no_ssh`, `no_forward`, `no_proxy`, `no_cluster`, `no_admission`, `no_graph`) + custom `EngineFactory`, `TransportFactory`, `APIRegistrar`, `MetricsProvider`, `LifecycleHook`. |
| 2 | **Management `Authenticator`** | `kernel.RegisterAuthenticator` | Custom HTTP/SSE/Admin API authentication (JWT/OIDC, LDAP, multi-tenant API keys, database sessions) returning a `kernel.Principal` (`Subject`, `TenantID`, `Roles`, `Groups`, `Scopes`). |
| 3 | **Management `Authorizer`** | `kernel.RegisterAuthorizer` | Fine-grained RBAC / ABAC / multi-tenant policy engine (`Principal` + `Action` + `Resource` -> `Allow`/`Deny`). |
| 4 | **`AuditSink`** | `kernel.RegisterAuditSink` | Structured compliance/audit event stream (SIEM, Kafka, Postgres, webhook) capturing every auth & control-plane action. |
| 5 | **Network `PeerAdmissionHook`** | `kernel.RegisterPeerAdmission` + `kernel.KickPeer` | Dynamic peer admission gate on both `signal` (Coordinator) and `cluster` (`nxrpc` mTLS) handshakes & reused-connection RPCs — built-in `ext/admission` (`/api/v1/admission/*`, `nexxara admission`) provides denylist/allowlist + TTL, and external plugins can wire device registries, billing, or tenant quotas. |
| 6 | **Data-Plane `StreamInterceptor`** | `nxtransport.RegisterInterceptor` | Dial/Accept stream middleware chain wrapping `net.Conn` for traffic metering, bandwidth rate limiting, VIP QoS, circuit breaking, and billing counters — without adding wire stream types. |
| 7 | **Routing `RouteSelector`** | `nxtransport.RegisterRouteSelector` | Pluggable, parameterizable candidate selection algorithms (`lowest_rtt`, `weighted`, `tag_affinity`, `round_robin`, `random`, `failover`, or custom ML/cost/GeoIP selectors). |
| 8 | **Target Resolution (`TargetResolver`)** | `nxtransport.SetTargetResolver` | Translates logical names (`egress:`, `service:`, `hop:`, `signal:`, `relay:`, `tag:`, `peer:`) into concrete reachable endpoints (built-in `ext/cluster` federation, or external Consul/K8s/DNS resolvers). |
| 9 | **`ClusterDriver` & `GraphContributor`** | `pkg/ext/cluster`, `kernel.RegisterGraphContributor` | Swap the cluster control plane (`federation` AP vs. external `central`/etcd/Raft) and contribute custom nodes/edges to `/api/v1/graph/topology`. |

---

## 6. Comprehensive Terminology Glossary

### Architecture & Node Roles
| Term | Definition |
| :--- | :--- |
| **Layer 1+2 Microkernel (`nexxara-core`)** | Minimal management kernel with zero Xray, P2P, Coordinator, Cluster, Admission, or Graph dependencies (enforced by AST tests). Provides `Manager`/`Servant`, `/api/v1/*`, SSE `/api/v1/events`, `/metrics`, auth/plugin registries, and `os.Root` workspace sandboxing. |
| **Compile-Time Extension (`pkg/ext/*`)** | Optional capability modules enabled by default and stripped via `-tags no_xray\|no_nxrpc\|no_ssh\|no_forward\|no_proxy\|no_cluster\|no_admission\|no_graph`. |
| **Manager / Servant** | Control-plane host (`Manager`) and data-plane worker (`Servant`). Runs in-process (`linkMode: 0`, ideal for embedded SDK) or as isolated child processes (`linkMode: 1`, `nexxara __servant`). |
| **Coordinator (`nexxara-seed`)** | Xray-less infrastructure node providing Signal, UDP Reflector, and zero-trust E2EE Relay. Participates as a first-class cluster node and Permanent Seed. |
| **Permanent Seed vs. Ephemeral Member** | Seeds are marked `ABSENT` (never evicted) during network partitions so split clusters self-heal on reconnection; ephemeral members expire to `OFFLINE` and are garbage-collected after `2 * leaseTTL`. |

### Transport & Stream Multiplexing
| Term | Definition |
| :--- | :--- |
| **`nexxara` Transport Plugin** | Non-invasive Xray transport registered under `streamSettings.network: "nexxara"`, delegating dial/listen to `nxtransport.Registry` without modifying Xray-core source (MPL-2.0 compliant). |
| **`trimode` Tunnel (Tunnel v1)** | Unified NAT-traversal transport supporting `p2p_only` (direct QUIC `nexxara-p2p-v1`), `hybrid` (instant E2EE Relay + background QUIC P2P upgrade & fallback), and `relay_only` (forced E2EE Relay). |
| **DemuxPacketConn** | Single-UDP-socket O(1) packet demultiplexer sharing one NAT port mapping across Reflector (`0x01`), Punch (`0x02`), and QUIC (`fixed bit 0x40 = 1`) traffic. |
| **Reflector / Signal** | Dual-port anti-amplification UDP NAT-type/address probe server (Reflector) and WebSocket candidate/punch-sync broker (Signal). |
| **E2EE Relay** | Zero-trust TCP/WebSocket + TLS 1.3 + `smux` fallback relay hosted on Coordinator. Peers authenticate end-to-end via mTLS; Coordinator forwards opaque ciphertext only. |
| **`nxrpc` (`nxrpc_forward` / `nxrpc_reverse`)** | Multiplexed RPC and byte-stream transport (`nexxara_v1_*` headers, supporting `aes-256-gcm` / TLS). Powers cluster mTLS control planes, high-throughput forward data links, and one-way firewall reverse tunnels. |
| **Tunnel v1 Stream Types (`0x01`–`0x06`)** | `0x01 Data`, `0x02 Admin` (cross-NAT control API bypassing Xray), `0x03 Ping`, `0x04 Telemetry` (push-only privacy-safe status), `0x05 ChainForward` (zero-Xray L4 multi-hop), `0x06 EndpointForward` (single-node multi-outlet routing). |

### Routing, Multi-Hop & Acceleration
| Term | Definition |
| :--- | :--- |
| **Logical Target** | Dynamic cluster-resolved target syntax: `egress:<name\|*>`, `service:<name>`, `hop:<name\|*>`, `signal:<name\|*>`, `relay:<name\|*>`, `tag:<t>`, `peer:<id\|name>`, plus optional `#<endpoint>` suffix for `0x06` multi-outlet routing. |
| **RouteSelector** | Pluggable, parameterizable node-selection algorithm (`lowest_rtt`, `weighted`, `tag_affinity`, `round_robin`, `random`, `failover`, or custom via `RegisterRouteSelector`). Supports inline query parameters (e.g. `weighted?rtt_weight=0.7&prefer_tag=hk&max_rtt_ms=150`). |
| **Declarative Chain (`chain:`)** | Source-routed multi-hop syntax (`chain:hop1->hop2->hop3`) supporting logical targets and per-hop selectors; intermediate nodes forward raw `0x05` L4 streams when `allowChainForward: true`. |
| **Overlay Shortcut** | Opportunistic hop-collapsing in `chain:` mode: background zero-relay `p2p_only` probes discover direct paths to downstream hops, collapsing `C1-S1-S2-S3-C2` into `C1 -p2p- S2 -relay- C2` or `C1 -p2p- C2`, and auto-reverting to the full chain if UDP degrades. |
| **Anti-Flapping Backoff** | Exponential backoff preventing P2P/Relay oscillation on flaky links; cleared immediately upon OS interface roaming via `NotifyNetworkChange()`. |

### Cluster Governance, Security & Embedding
| Term | Definition |
| :--- | :--- |
| **Loose AP Federation** | Decentralized, eventually consistent cluster control plane over `nxrpc` TLS 1.3 mTLS + `ReverseRpc` (for `outbound_only` nodes). Every partition remains autonomously routable during split-brain. |
| **CRDT LWW `(Epoch, Seq)`** | Conflict-free Last-Write-Wins state convergence for signed `ClusterRouteRecord` updates, with tombstone precedence (`REVOKED > LEFT > ONLINE > ABSENT > OFFLINE`). |
| **Multi-Algorithm Cluster CA & Signed CRL** | Offline Root CA supporting `Ed25519` (default), `ECDSA` (`P-256`/`P-384`), and external OpenSSL `RSA` (`>= 2048-bit`, rejecting weak keys), issuing node certificates and monotonically versioned Signed CRLs (`crl.json`). |
| **3-Tier Zero-Trust Governance** | **Tier 1** (`visibility`: `none\|summary\|instances`, pull-on-demand read-only summary); **Tier 2** (Step-Up Auth via `POST /proxy/auth/login` short-lived idle-expiring `nxs1.*` tokens bounded by `stepUpTtlMinutes`/`stepUpIdleMinutes`, or stateless `X-Target-Authorization` passthrough); **Tier 3** (optional Admin CA consensus when target enables `trustAdminCert`). Single-node sessions likewise enforce `api.sessionIdleMinutes`. |
| **`os.Root` Sandbox** | Go stdlib kernel-enforced filesystem handle restricting all config reads/writes/deletes strictly inside `localDir` against path traversal and symlink escapes. |
| **`GraphDocument` / `MeshGraphSpec`** | Bi-directional visual topology and configuration authoring schema compiling single-node graphs and multi-node mesh blueprints into validated native Xray YAML bundles. |
| **`sdk/` & `examples.FS`** | Public framework-agnostic Go & JSON-handle embedding SDK (`node.Handler()`, `StartNodeJSON`) and optional `embed.FS` catalog of CI-validated deployment scenarios. |
