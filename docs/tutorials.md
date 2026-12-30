# Nexxara-core Tutorials & Integration Guide

**English** | [中文](tutorials_CN.md)

This guide walks through the six most common Nexxara workflows, from single-node deployment to multi-Seed PKI federations and embedding `Nexxara-core/sdk` into external Web or cross-platform hosts.

---

## Tutorial 1: Build Multi-Profile Binaries

Nexxara-core compiles from a single entrypoint (`cmd/nexxara`) into tailored profiles using opt-out `no_*` build tags:

```bash
# Build all three standard profiles into ./bin/
make build-all

# Individual profiles:
make build        # bin/nexxara      (~41 MB) Full node: Layer 1+2 + Xray + nxrpc + SSH + Forward + Proxy + Cluster + Admission + Graph
make build-seed   # bin/nexxara-seed (~16 MB) Xray-less Cluster Seed / Signal / Relay + Native Forward/Proxy/SSH + Admission + Graph
make build-core   # bin/nexxara-core (~12 MB) Minimal Layer 1+2 microkernel
```

### Install as an OS Service (Linux systemd/OpenRC, macOS launchd, Windows Service)

```bash
# Interactive wizard (auto-detects local binaries or downloads GitHub Releases with SHA256 verification)
sudo sh deploy/install.sh -i --local ./bin/nexxara

# Unattended offline install + systemd/OpenRC service registration + custom api.listenAddr
sudo sh deploy/install.sh --local ./bin/nexxara --service --api-listen 127.0.0.1:5202 -y

# Or directly from any installed binary without external scripts
sudo nexxara service install -i
```

---

## Tutorial 2: Single-Node Native Xray Proxy

```bash
# 1. Initialize workspace interactively (-i) or by role (--role standalone|seed|member|leaf)
./bin/nexxara init ./workspace -i
# Or non-interactive:
./bin/nexxara init ./workspace --role standalone --listen 127.0.0.1:5202 --preset none

# Print commented reference templates or edit manager.yaml incrementally without touching existing secrets:
./bin/nexxara config template full
./bin/nexxara config edit -c ./workspace/manager.yaml
./bin/nexxara config hash --algo argon2id

# 2. Strictly validate manager.yaml + services (unknown fields, hashes, TLS/certs, ports) & preview effective startup intent
./bin/nexxara config check -c ./workspace/manager.yaml
./bin/nexxara config validate --local ./workspace

# 3. Start the node manager (uses api.listenAddr from manager.yaml; override anytime with -e or --tls/--cert/--key)
./bin/nexxara serve -c ./workspace/manager.yaml

# 4. Log in with username/password and store a signed session Bearer token into a CLI context
./bin/nexxara login --endpoint 127.0.0.1:5202 --user admin --pass "<password>" --save-ctx local

# 5. Inspect instances, local 5-tuple sessions, and live SSE metrics
./bin/nexxara --ctx local instance ls
./bin/nexxara --ctx local node status
./bin/nexxara --ctx local node watch --topics metrics,instance
```

---

## Tutorial 3: Xray-less Public Cluster Seed Hub (`nexxara-seed`)

Deploy a lightweight **Cluster Seed** hub (`bin/nexxara-seed`, zero Xray) serving unified single-port TLS 1.3 / QUIC ALPN (`nexxara-cluster/1`, `nexxara-probe/1`, `nexxara-relay/1`, `nexxara-enroll/1`):

```bash
# On a public server: initialize Seed workspace (creates CA + Seed cert + capabilities.signal/relay)
./bin/nexxara-seed init -i ./seed-ws --role seed
./bin/nexxara-seed config check -c ./seed-ws/manager.yaml
./bin/nexxara-seed serve -c ./seed-ws/manager.yaml
```

Inspect remote cluster nodes and perform Tier-2 Step-Up management over the cluster control plane:

```bash
./bin/nexxara cluster status
./bin/nexxara cluster nodes
./bin/nexxara cluster resolve "egress:*"
```

---

## Tutorial 4: Production Loose Federation Cluster (One-Command Join Token / Offline CA + Multi-Seed)

### Option A: Zero-MITM Join Token Onboarding (Recommended)

When a Seed enables `identity.caKeyPath` (or bootstraps it via `nexxara init -i` with role `seed`), new Member or Leaf nodes can join in a single command over the unified cluster port (`ALPN: nexxara-enroll/1` with CA SHA-256 fingerprint pinning — private keys never leave the joining node):

```bash
# 1. Initialize & start the Seed node (pick 2=seed in the wizard and confirm CA bootstrap, or run non-interactively):
./bin/nexxara-seed init ./seed-ws --role seed --listen 127.0.0.1:5202 --advertise seed.example.com:5203
./bin/nexxara-seed serve -c ./seed-ws/manager.yaml

# 2. Mint a short-lived Join Token on the Seed:
./bin/nexxara --ctx seed cluster invite --tier member --name hk-exit-01 --ttl 3600 --uses 1
./bin/nexxara --ctx seed cluster invite --tier leaf --name laptop-01 --ttl 3600 --uses 1

# 3. Enroll the new node in one command (auto-generates node.key, fetches signed node.crt + ca.crt, writes manager.yaml + runtime/cluster.yaml):
./bin/nexxara join nxj1.<token> ./member-ws --preset exit
./bin/nexxara serve -c ./member-ws/manager.yaml
```

### Option B: Air-Gapped Offline Cluster CA (Never store `ca.key` on any Seed)

#### Step 1: Initialize an Offline Cluster CA (Keep `ca.key` Offline!)

Supports default `Ed25519`, enterprise `ECDSA (P-256/P-384)`, and external OpenSSL `RSA (>= 2048-bit)` CAs:

```bash
./bin/nexxara ca init --cluster prod-mesh --out ./offline-ca --ttl-days 3650

# Sign tier-bound certificates for Seeds, Backbone Members, and Untrusted Leaf clients
./bin/nexxara ca sign --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --key ./seed1.key --name seed-1 --tier seed --infra signal,relay --ttl-days 365 --out ./seed1.crt

./bin/nexxara ca sign --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --key ./egress-hk.key --name egress-hk --tier member --infra hop --ttl-days 365 --out ./egress-hk.crt

./bin/nexxara ca sign --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --key ./leaf-c1.key --name leaf-c1 --tier leaf --ttl-days 90 --out ./leaf-c1.crt
```

#### Step 2: Run 3 Cluster Seeds (`nexxara-seed serve -c manager.yaml`)
- Distribute only `ca.crt` + each peer's `.key` and `.crt` (never `ca.key`).
- Configure immutable boot settings (`cluster.tier: seed`, `cluster.listen: [...]`, `cluster.capabilities.{signal,relay}.enable: true`) in `manager.yaml`, and mutable runtime settings (`seeds`, `acls`, `reachability: public`) in `<localDir>/runtime/cluster.yaml` on all 3 Seeds pointing `seeds` at each other.
- During a network partition (`{S1, S2}` vs `{S3}`), both halves keep serving traffic autonomously and mark unreachable Seeds as `absent` (never evicting them). When connectivity returns, CRDT LWW `(Epoch, Seq)` + monotonic CA Signed CRL automatically converges all nodes.

### Common Operations: Inner Nodes, Cross-Node Control & Multi-Hop

#### Join an Inner One-Way (`outbound_only`) Node
Set `reachability: outbound_only` in `<localDir>/runtime/cluster.yaml` and omit `cluster.listen` in `manager.yaml`. The node dials the Seeds outbound and opens an active/standby `nxrpc.ReverseRpc` channel — zero inbound ports required on the corporate firewall!

#### Operate the Federation via Entry Node

```bash
# View cluster health, partition state, and CRL version
./bin/nexxara --ctx entry cluster status
./bin/nexxara --ctx entry cluster nodes

# Tier-1: On-demand monitoring summary (obeys target's cluster.visibility: none|summary|instances)
./bin/nexxara --ctx entry cluster summary <target-peer-id>

# Resolve logical Xray routing target (dynamically skips absent/left/revoked peers)
./bin/nexxara --ctx entry cluster resolve egress:* --selector lowest_rtt

# Tier-2: Exchange target credentials for a short-lived idle-expiring Step-Up session token
STEPUP_TOKEN=$(curl -sS -X POST \
     -H "Authorization: Bearer <entry-token>" \
     -H "Content-Type: application/json" \
     -d '{"bearerToken":"<target-node-token>"}' \
     http://127.0.0.1:5202/api/v1/cluster/nodes/<target-peer-id>/proxy/auth/login | jq -r '.token')

# Use the Step-Up token for cross-node management, then revoke on exit
curl -H "Authorization: Bearer <entry-token>" \
     -H "X-Target-Authorization: Bearer ${STEPUP_TOKEN}" \
     http://127.0.0.1:5202/api/v1/cluster/nodes/<target-peer-id>/proxy/node/status
curl -X POST -H "Authorization: Bearer <entry-token>" \
     -H "X-Target-Authorization: Bearer ${STEPUP_TOKEN}" \
     http://127.0.0.1:5202/api/v1/cluster/nodes/<target-peer-id>/proxy/auth/logout

# Dynamic peer admission governance (quarantine / denylist / allowlist with immediate kick)
./bin/nexxara --ctx entry admission blacklist add <peer-id> --ttl 1h --reason "rate abuse"
./bin/nexxara --ctx entry admission blacklist ls
./bin/nexxara --ctx entry admission blacklist rm <peer-id>

# Revoke a compromised node offline and distribute crl.json to any single Seed (propagates monotonically)
./bin/nexxara ca revoke --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --crl ./crl.json --peers <compromised-peer-id>
```

#### Declarative Multi-Hop Chains & Automatic P2P Overlay Shortcuts

To route `C1 -> S1 -> S2 -> S3 -> C2` with **zero Xray instances on intermediate hops (`S1..S3`)**:
1. Sign each intermediate peer (`S1`, `S2`, `S3`) with CA `infra: hop` and enable `hop: { enable: true }` in its `<localDir>/runtime/cluster.yaml`.
2. Point `C1`'s Xray outbound `nexxaraSettings.target` to `"chain:hop:s1->hop:s2->hop:s3->egress:*"` (or explicit PeerIDs).
3. In `mode: hybrid`, `C1` immediately routes through the full fallback chain, probes downstream hops (`C2`, `S3`, `S2`) using zero-relay P2P-only probes in the background, and automatically collapses streams into partial (`C1 -p2p- S2 -> C2`) or full (`C1 -p2p- C2`) shortcuts — seamlessly falling back to the full chain whenever direct P2P degrades.

---

## Tutorial 5: Bi-Directional Visual Graph Authoring

```bash
# Pull full runtime topology (includes standard Xray clients, local instances, Signal/Relay & cluster nodes)
./bin/nexxara --ctx entry graph topology -o json

# Compile and validate an authored single-instance graph offline
./bin/nexxara graph compile -f ./instance-graph.json -o json

# Compile a multi-node MeshGraphSpec into per-node native Xray YAML bundles (zero privilege escalation)
./bin/nexxara graph mesh-compile -f ./mesh-graph.json -o json
```

---

## Tutorial 6: Embedding `Nexxara-core/sdk` in External Hosts

`github.com/peakedshout/Nexxara-core/sdk` provides two clean, framework-agnostic embedding patterns without pulling any frontend or cross-language toolchain into `Nexxara-core`:

### 6.1 Pattern A — Go HTTP Server Embedding (`node.Handler()`)

Any external Go web server (e.g. a dedicated Web UI distribution) imports `sdk` plus only the `pkg/ext/*` plugins it wants, mounts `node.Handler()` on `/api/v1/` and `/metrics`, and serves its own static/embedded frontend on `/` on the exact same port:

```go
package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"net/http"

	"github.com/peakedshout/Nexxara-core/sdk"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/admission"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/forward"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/nxrpc"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/proxy"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/ssh"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
)

//go:embed web/dist/*
var webDist embed.FS

func main() {
	node, err := sdk.NewNode(sdk.NodeOptions{
		ConfigPath:   "./workspace/manager.yaml",
		ForceBuiltin: true, // in-process mode
		// ListenAddr omitted -> pure http.Handler() embedding!
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := node.Start(context.Background()); err != nil {
		log.Fatal(err)
	}
	defer node.Stop()

	subFS, _ := fs.Sub(webDist, "web/dist")
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", node.Handler())
	mux.Handle("/metrics", node.Handler())
	mux.Handle("/", http.FileServer(http.FS(subFS)))

	log.Println("Nexxara web host listening on 127.0.0.1:8080")
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", mux))
}
```

On startup, the frontend calls `GET /api/v1/info` and inspects `apiVersion`, `minApiVersion`, `features[]`, and `extensions[]` to verify compatibility and toggle UI panels dynamically.

### 6.2 Pattern B — Cross-Language Handle-Based JSON Bridge (`sdk/bridge.go`)

Sandboxed or cross-language hosts (e.g. `cgo` `-buildmode=c-shared` `.so`/`.dylib`/`.dll`, `gomobile` Android AAR / iOS XCFramework, or desktop/mobile wrappers) often cannot spawn subprocesses (`linkMode: 1`) and prefer passing only simple strings across language boundaries.

`sdk/bridge.go` exposes 5 pure-Go JSON/string lifecycle functions (`StartNodeJSON`, `StopNode`, `NodeInfoJSON`, `NodeStatusJSON`, `ValidateConfigJSON`) that any external `cgo` / `gomobile` wrapper can export in ~20 lines:

```go
// StartNodeJSON forces ForceBuiltin=true (linkMode=0) and binds 127.0.0.1:0 when listenAddr is omitted.
respJSON, err := sdk.StartNodeJSON(`{
  "configPath": "/app/data/manager.yaml"
}`)
// respJSON => {"handleId":"<uuid>","info":{"apiVersion":"1.0","addr":"127.0.0.1:43127","extensions":[...]}}
```

Once started, the host communicates with `http://127.0.0.1:43127/api/v1/*` and SSE `/api/v1/events` — **reusing 100% of the exact same OpenAPI HTTP/SSE client across local embedded runtimes, LAN nodes, and remote Web deployments without duplicating per-endpoint native bindings**.
