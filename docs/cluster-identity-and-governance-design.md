# Nexxara-core Cluster Identity Tiers, Supply Model & Client Governance Specification

**English** | [中文](cluster-identity-and-governance-design_CN.md)

> **Status**: Canonical Cluster Baseline (v1.0)  
> **Core Principles**: **5-Axis Orthogonal Modeling · 3-Tier Sovereignty · Least Visibility · Zero-Trust Leaf Governance · Seed-Anchored Liveness · Direct Data Plane (Seed Bypass) · Node Sovereignty**

---

## 1. Architecture Positioning & Canonical Naming

Nexxara-core's cluster control plane unifies a **trusted infrastructure backbone** and **untrusted end-user leaf access** under a single zero-trust model:
- Backbone members run high-availability decentralized CRDT route sync with multi-Seed split-brain self-healing.
- End-user clients join under the `leaf` tier, strictly governed by scoped route views, short-lived signed capability grants, and signaling Pairwise ACL gates.
- Authorized data-plane streams flow directly between peers (P2P / `nxrpc` / authorized multi-hop chains) without detouring through `seed` nodes.

### Canonical Naming Rules
- **Any Nexxara instance participating in the network**: generically referred to as a **`Peer`** (1:1 with `PeerID`).
- **Middle governance tier**: strictly named **`member`**.
- **End-user / edge listener tier**: strictly named **`leaf`** (`endpoint` exclusively denotes transport data endpoints `DataEndpoints` / `EndpointKey`).
- **Standard proxy clients** (e.g. v2rayN, Shadowrocket, mihomo dialing native Xray inbounds) are termed **`external`** — outside all cluster tiers.

---

## 2. Five-Axis Orthogonal Peer Model

Every cluster `Peer` is fully specified by **5 strictly orthogonal axes**:

| Axis | Canonical Field | Question Answered | Trust Source & Constraint | Values |
| :--- | :--- | :--- | :--- | :--- |
| **1. Membership Tier** | `tier` *(single)* | **"What trust level and authority do you hold?"** | **Hard-signed by Cluster CA** (`urn:nexxara:tier:<tier>`); self-escalation is rejected | `seed` \| `member` \| `leaf` |
| **2. Infrastructure Supply** | `infra` *(multi)* | **"What control/connectivity infra do you provide?"** | Allowed only on `seed` / `member`; CA binds `urn:nexxara:infra:<cap>` | `signal`, `relay`, `hop` |
| **3. Business Export Supply** | `exports` *(list)* | **"What routable outlets/services do you expose?"** | Declared from local outbounds/services; `leaf` auto-renewing temp exports require ACL `allowTempExport: true` | `[]Export` (`kind: egress \| service`) |
| **4. Network Reachability** | `reachability` *(single)* | **"Can peers physically dial you directly?"** | Network topology config / probing | `public` \| `nat` \| `outbound_only` |
| **5. Ops Tags & Engine Features** | `tags` / `features` | **"Where/which group?"** & **"Which modules are compiled?"** | `tags` are freeform routing/ops labels; `features` are read-only from `kernel.Registry` | `tags`: `hk`, `home`, `entry`...<br>`features`: `xray`, `forward`, `proxy`, `ssh`, `cluster`... |

> [!IMPORTANT]
> **Key Decoupling Invariants**
> 1. **`reachability` ≠ `tier`**: A trusted NAS behind strict NAT has `reachability: outbound_only` yet remains a trusted **`member`**, using active/standby `ReverseRpc` and P2P/Relay traversal rather than being demoted to an untrusted `leaf`.
> 2. **Ingress gateways and pure consumers require no protocol role**: Opening local inbounds for `external` clients is a local config choice (taggable with `tag:entry` for inventory); peers exposing no business outlets simply declare `exports: []`.
> 3. **Management sovereignty is orthogonal to cluster tier**: Joining a cluster — even as `seed` — never grants administrative control over another peer; remote administration is solely governed by each target peer's local `adminPeers`, independent `adminCaCert`, or Tier-2 Step-Up Auth.

---

## 3. Three-Tier Cluster Membership (`tier`)

Cluster membership is partitioned into **3 mutually exclusive tiers**:

| Tier | Organizational Role | Directory View & Propagation | Supply Constraints | Sovereignty & Governance |
| :--- | :--- | :--- | :--- | :--- |
| **`seed`** | **Core Council** | Holds full directory; backbone CRDT sync; computes **scoped views** for `leaf` | Optional `infra`; optional `exports` (**not required to carry business traffic**) | Permanent anchor (`absent` on unreachable, never auto-evicted), anti-split-brain, signs liveness pulses / ACL policy bundles / short-lived capability grants / `PeerKickNotice` broadcasts, propagates CRL |
| **`member`** | **Full Member** | Holds full directory; participates in backbone CRDT sync & propagation | Optional `infra` (`signal`, `relay`, `hop`); publishes `exports` directly | Trusted backbone peer; **anchored to `seed` pulses**, cannot fork cluster sovereignty or alter global ACLs |
| **`leaf`** | **Badged Listener** | **Read-only subscription to scoped route subset**; **strictly forbidden from writing/propagating global CRDT** | **All `infra` forbidden**; `exports: []` by default (live temp exports require ACL `allowTempExport: true`) | Untrusted by default; may land only on healthy `seed` / `member(signal)`; data-plane access requires signed capability grant |

### 3.1 Composing `seed`, `signal`, and `relay`
- **Recommended Production Core**: `tier: seed` + `infra: ["signal", "relay"]` + `exports: []` (Xray-less `nexxara-seed`). Isolates control-plane heartbeats from business proxy load while guaranteeing signaling and E2EE fallback relay.
- **Regional Extended Root**: `tier: member` + `infra: ["signal", "relay"]` + `exports: []`. Scales NAT traversal, Relay, and scoped `leaf` distribution across regions without granting cluster-forking sovereignty.
- **Compact All-in-One**: `tier: seed` + `infra: ["signal", "relay", "hop"]` + `exports: [egress:...]` on a single VPS.

### 3.2 Seed-Anchored Liveness, Strict Fail-Closed Degraded Mode & Anti-Escape Enforcement
When physical network isolation or Seed outage severs control-plane governance, Nexxara enforces **strict, non-configurable control-tethered anti-escape** across both `member` and `leaf` tiers:
1. **Short Restart HA (`< SeedLostTTL`, default `60s`)**: Brief Seed restarts or transient flaps do not interrupt existing P2P/Direct data streams, keeping high availability intact.
2. **Strict Fail-Closed `degraded` Teardown (`> SeedLostTTL`)**: Once a `member` (including `member(signal)`) or `leaf` loses all fresh Seed anchors beyond `SeedLostTTL` (or a `leaf`'s local relative grant TTL expires), it enters **`degraded` state** and immediately executes `enforceDegradedTeardown()`:
   - **All active data-plane streams, pooled/inbound P2P/Direct/Relay mux sessions, active relay pairs, and attached `leaf` ReverseRpc sessions & temp exports are forcibly terminated**;
   - **All outbound dials, inbound data streams, P2P offers/punch coordination, Relay joins, and `leaf` subscriptions/grants are rejected with `CLUSTER_DEGRADED`**;
   - Normal operation recovers automatically once a fresh admitted Seed pulse is observed (pre-admission transport reconnects never refresh liveness anchors).
3. **Seed-Signed Cluster-Wide Kick Broadcast (`cluster.kick_peer` / `PeerKickNotice`)**: When a Seed kicks or blacklists a peer, it signs a non-replayable `PeerKickNotice` and broadcasts it to all online peers (public RPC + NAT-behind `ReverseRpc`, plus best-effort self-teardown to the target). Receivers immediately tear down active sessions with the kicked peer and block direct no-ticket bypasses, pre-kick tickets, and cross-Seed tickets until the kicking Seed issues a fresh post-kick `SessionTicket`/`CapabilityGrant` (or the local relative notice TTL expires).
4. **Per-Issuer Clock-Skew Hardening**: Low-RTT `rpcSync`/`rpcPing` `ServerTime` samples track per-issuer clock offsets (capped at `±15m` with `WARN` alerts past `10s`) so short-lived tickets, grants, kick notices, and `leaf` grant lifetimes remain both accurate and immune to cross-node wall-clock skew.

---

## 4. Two Objective Supply Models (`infra` & `exports`)

### 4.1 Infrastructure Supply (`infra`)
Connectivity and control capabilities (**`seed` and `member` only**):
1. **`signal`**: Provides P2P signaling, NAT reflection probing (`auxProbe`), Pairwise ACL signaling gates, and scoped route distribution for `leaf` peers. Never holds the Cluster CA private key unless co-located on a `seed`.
2. **`relay`**: Provides independent-connection E2EE fallback Relay (`nexxara-relay/1` / `nexxara-e2ee-mux/1`, zero payload decryption).
3. **`hop`**: Explicitly opts a peer into accepting `0x05 ChainForward` requests as an intermediate hop in `chain:` routes (`hop.enable: true` in `runtime/cluster.yaml`, requires `--infra hop` in CA cert). **Disabled by default** to prevent unauthorized stepping-stone abuse.

### 4.2 Business Outlet Supply (`exports` — `map[PeerID][]Export`)
The business routing table is **`PeerID -> []Export`**. A peer exposes 0, 1, or multiple independent outlets:

```yaml
exports:
  - kind: egress          # Public internet outlet
    name: hk-residential
    endpointKey: out-hk1  # Maps to local Xray outbound / 0x06 EndpointForward
    tags: ["hk", "isp-hkt"]

  - kind: egress
    name: hk-datacenter
    endpointKey: out-hk2
    tags: ["hk", "dc"]

  - kind: service         # Private/LAN application service
    name: nas
    protocol: tcp
    endpointKey: svc-nas
    address: 192.168.1.10
    port: 5000
    tags: ["home", "lan"]
```

- **Logical Routing Syntax**:
  - `egress:<name>` (exact export name) or `egress:*` / `egress:any` (any `kind: egress` export, combinable with selectors such as `egress:*?selector=weighted&prefer_tag=hk`)
  - `service:<name>` (matches `kind: service` and propagates `targetEndpoint`)
  - `hop:<tag|name|peer|*>` (matches only online peers declaring `infra: ["hop"]`)
  - `signal:<tag|name|peer|*>` / `relay:<tag|name|peer|*>` (matches online peers declaring `infra: ["signal"]` or `infra: ["relay"]`)
  - `tag:<tag>`, `peer:<peerID|nodeName>`
  - Multi-hop `chain:hop:sg->egress:us` (every intermediate hop is strictly verified to declare `infra: ["hop"]`)

---

## 5. Strong `leaf` Governance & End-to-End Enforcement

```mermaid
flowchart TB
    subgraph Control["Core Sovereignty (tier: seed)"]
        S["tier: seed · infra: [signal, relay]<br/>Full CRDT · Signed Pulses · ACL Policy · Short-Lived Grants · CRL"]
    end

    subgraph Backbone["Cluster Backbone (tier: member)"]
        C["Extended Root<br/>tier: member · infra: [signal, relay]<br/>Degrades on Seed Loss · Pairwise ACL Gate · Scoped View Proxy"]
        H["Hop Peer<br/>tier: member · infra: [hop]<br/>Explicit 0x05 ChainForward"]
        E["Outlet Peer<br/>tier: member · exports: [egress:hk, service:nas]<br/>Stateless Offline Grant Verification"]
    end

    subgraph Edge["Untrusted Edge (tier: leaf)"]
        L["Client c1<br/>tier: leaf · infra: [] · exports: []<br/>Scoped View + Seed-Signed Grant"]
    end

    S <-->|"Backbone CRDT + Signed Policy Bundle + CRL"| C
    S <-->|"Backbone CRDT + CRL"| H
    S <-->|"Backbone CRDT + CRL"| E

    C -->|"1. Scoped Route Subset + Seed-Signed Grant<br/>(Rejects leaf global CRDT writes)"| L
    L -.->|"2. Signaling Pairwise ACL Gate"| C
    L ==>|"3. Direct Data Plane with Signed Grant<br/>(Bypasses Seed)"| E
    L ==>|"Or Authorized Multi-Hop Chain"| H
    H ==> E
```

### 5.1 `leaf` Landing Point Restriction
- **Only `seed` and healthy `member` peers declaring `infra: ["signal", "relay"]` accept `leaf` route subscriptions**.
- Pure business `member` peers unconditionally reject `leaf` `cluster.sync` / `cluster.reverse` calls.
- Among all healthy eligible landing points, a `leaf` may freely select the lowest-latency peer and fail over seamlessly. Because every `member(signal)` enforces the same `seed`-signed `ClusterPolicyBundle` and proxies grant issuance from an online `seed`, switching landing points never weakens policy enforcement. ACLs may also specify `allowSignals` to pin sensitive `leaf` groups to specific landing points.

### 5.2 Three Hard Governance Defenses
1. **Defense 1: Certificate-Bound Tier & CRDT Write Isolation**
   - Cluster CA embeds `urn:nexxara:tier:seed|member|leaf` and optional `urn:nexxara:infra:signal|relay|hop` URI SANs.
   - mTLS handshakes extract the authoritative `tier` from the verified peer certificate; `cluster.sync` unconditionally drops any global CRDT writes pushed by a `leaf`.
2. **Defense 2: Policy-Driven Scoped Route Views**
   - `seed` authors and signs `ClusterPolicyBundle` (versioned ACL list signed with `seed`'s Ed25519 key).
   - When answering `leaf` sync requests, the server filters records down to only authorized `exports` (pruning unauthorized exports even within a multi-export `member`), authorized `hop` peers, and authorized `coordinator` peers — completely hiding all unauthorized `member` peers and other `leaf` clients.
3. **Defense 3: Mandatory Data-Plane Authorization & Instant Teardown**
   - **Short-Lived Signed Capability Grants (`ClusterCapabilityGrant`)**: Signed by `seed`'s Ed25519 key (default TTL 10 minutes, auto-renewed on sync; `member(signal)` proxies grant requests to an online `seed`, naturally halting issuance when degraded). Contains `subPeerId`, `allowExports`, `allowHops`, `quota`, `policyVersion`, `expiresAt`, and signature. Target `member` peers verify grants **offline and statelessly** against the verified `PublicKey` of `tier == seed` records already present in their CRDT directory.
   - **Coordinator Signaling Pairwise ACL + Control-Tethered P2P**: `coordinator` enforces Pairwise ACLs before forwarding hole-punch signaling or allocating E2EE Relay streams. Policy changes or newer `SignedCRL` versions sever the revoked `leaf`'s control channel, triggering fail-closed teardown of active P2P/Relay tunnels within seconds.
   - **Separation of Kick, Dynamic Admission, and Cryptographic Revocation**: `DELETE /api/v1/cluster/leaves/{peerId}` is a **pure disconnect primitive** (evicts temporary exports and triggers `kernel.KickPeer` across Cluster & Coordinator). Dynamic reconnect blocking (`denylist`/`blacklist`, `allowlist`/`whitelist`, optional TTL, workspace persistence) is strictly decoupled into the pluggable `ext/admission` extension (`/api/v1/admission/*` & `nexxara admission`) via `kernel.PeerAdmissionHook` + `kernel.KickPeer`, while offline CA `SignedCRL` remains the immutable cryptographic floor.

### 5.3 Proxy-Endorsed Temporary `leaf` Exports
When ACL explicitly grants `allowTempExport: true` to a `leaf`:
1. The `leaf` sends a temporary export registration request to its healthy `seed` / `member(signal)`.
2. The upstream stores the temporary `Export` in a **local proxy table** (never polluting global backbone CRDT), bound strictly to the `leaf`'s active control session (auto-evicted on disconnect).
3. The temporary `Export` is injected only into scoped views of explicitly authorized consumers.

---

## 6. Reference Deployment Profiles

| Physical Machine | `tier` | `infra` | `exports` | `reachability` | Suggested `tags` | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Core Control / Coord** (`nexxara-seed`) | `seed` | `["coordinator"]` | `[]` | `public` | `["core", "region-a"]` | Pure control + signaling + E2EE fallback, zero Xray load (production recommended) |
| **Regional Extended Root** (`nexxara-seed`) | `member` | `["coordinator"]` | `[]` | `public` | `["ap-east"]` | Scales regional traversal, Relay & scoped `leaf` sync; degrades on seed loss |
| **External Ingress Gateway** | `member` | `[]` | `[]` | `public` | `["entry", "cn"]` | Local native Xray inbound for `external` clients; consumes cluster `exports` |
| **Dedicated Transit Hop** | `member` | `["hop"]` | `[]` | `public` | `["iepl", "sg"]` | Dedicated `chain:` intermediate hop / inspection choke point |
| **HK Egress Server** | `member` | `["hop"]` | `[egress:hk-home, egress:hk-dc]` | `public` | `["hk"]` | Hop-capable peer exposing two distinct public internet exits |
| **Home / Office Private NAS** | `member` | `[]` | `[service:nas, service:git]` | `outbound_only` | `["home", "lan"]` | Trusted `member` despite no public IP; exposes private services via traversal |
| **End-User Client `c1`** | `leaf` | `[]` | `[]` | `nat` / `outbound_only` | `["dev-team"]` | Untrusted leaf receiving scoped view + `seed`-signed short-lived grants |
| **Single-VPS All-in-One** | `seed` | `["coordinator", "hop"]` | `[egress:default]` | `public` | `["all-in-one"]` | Compact deployment combining all supplies on one host |
