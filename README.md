# Nexxara-core

**English** | [中文](README_CN.md)

**Nexxara-core** (`github.com/peakedshout/Nexxara-core`) is a modular Go `1.27+` network proxy, cross-NAT P2P/Relay overlay mesh, and 3-tier federation cluster runtime. Run it standalone as a multi-engine proxy/forwarding node, or connect nodes across NATs into an mTLS-authenticated mesh with logical routing (`egress:`, `service:`, `chain:`) and zero-trust admission control.

## Choosing a Binary Profile

| Binary | Build Tags | Typical Size | Best For |
| :--- | :--- | :--- | :--- |
| **`nexxara`** | *(default full)* | ~41 MB | Full-featured edge/gateway/exit nodes (embedded native Xray + `nxrpc` + `ssh` + `forward` + `proxy` + Cluster + Admission + Graph) |
| **`nexxara-seed`** | `-tags "no_xray no_nxrpc"` | ~19 MB | Public Cluster Seed / Signal / E2EE Relay hubs and lightweight Xray-less `forward` / `proxy` / `ssh` mesh nodes (zero GPL/MPL dependencies) |
| **`nexxara-core`** | `-tags "no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy"` | ~14 MB | Minimal Layer 1+2 microkernel host for custom SDK / plugin compositions |

## Quick Start

### Option A: Prebuilt Release / Interactive Installer

Download archives from [GitHub Releases](https://github.com/peakedshout/Nexxara-core/releases) or run the interactive installer (Linux / macOS):

```bash
curl -fsSL https://raw.githubusercontent.com/peakedshout/Nexxara-core/master/deploy/install.sh | sudo sh -s -- -i
```

On Windows (PowerShell), download and run [`deploy/install.ps1`](deploy/install.ps1).

### Option B: Build from Source (Go 1.27+)

```bash
# 1. Build all 3 profiles
make build-all

# 2. Initialize a workspace, validate config, and start serving
./bin/nexxara init -i ./workspace
./bin/nexxara config check -c ./workspace/manager.yaml
./bin/nexxara serve -c ./workspace/manager.yaml

# 3. Verify the running node (in another terminal)
./bin/nexxara node status
# Or bootstrap a Seed node non-interactively with auto-generated Cluster CA:
./bin/nexxara-seed init ./seed-ws --role seed --listen 127.0.0.1:5202 --advertise seed.example.com:5203
./bin/nexxara-seed config check -c ./seed-ws/manager.yaml
```

For production OS service installation (`systemd` / `openrc` / `launchd` / Windows SCM), run `sudo ./bin/nexxara service install -i` or use `deploy/install.sh` / `deploy/install.ps1`.

## Core Capabilities

- **Modular Microkernel + Compile-Time `no_*` Plugins** ([design doc](docs/modular-kernel-and-cluster-design.md)):
  - **Layer 1+2 Microkernel** (`pkg/kernel`, `pkg/controlplane/*`): strictly decoupled from all extensions. Multi-instance `Manager`/`Servant` (`linkMode: 0` in-process & `linkMode: 1` subprocess), single top-level `identity:` + live `TrustStore`, `/api/v1/*` REST + SSE `/api/v1/events` + structured node/instance `/api/v1/logs` + Prometheus `/metrics`, sliding idle session revocation (`api.sessionIdleMinutes`), `os.Root` workspace sandbox, and runtime hooks (`Authenticator`, `Authorizer`, `AuditSink`, `PeerAdmissionHook`, `StreamInterceptor`, `RouteSelector`).
  - **Native Zero-VLESS Engines & SSH Backend** (`pkg/ext/forward`, `pkg/ext/proxy`, `pkg/ext/ssh`): pure-Go engines compiled into both `nexxara` and `nexxara-seed` — `engine: forward` for L4 TCP/UDP forwarding, `engine: proxy` for `mixed`/`socks5`/`http` + TLS SNI/HTTP Host sniffing + split routing + Linux `splice(2)` zero-copy + SSRF-guarded `egress`, and bidirectional `ssh_forward`/`ssh_reverse_*` transports with key & password auth and strict host-key verification.
  - **Embedded Native Xray + `nxrpc`** (`pkg/ext/xray`, `pkg/ext/nxrpc`): non-invasive MPL-2.0 isolated `Xray-core` engine (`pkg/dataplane/xrayadapter`) with top-level `inbounds`/`outbounds`/`routing` (or external `xrayFile:`), local-only `/api/v1/sessions`, and `streamSettings.network = "nexxara"`.
  - **Unified Single-Port ALPN 3-Tier Cluster** (`pkg/ext/cluster`): `seed`/`member`/`leaf` federation over single-port TLS 1.3 / QUIC ALPN mux (`nexxara-cluster/1`, `nexxara-probe/1`, `nexxara-relay/1`, `nexxara-data/1`, `nexxara-data-mux/1`, `nexxara-e2ee/1`, `nexxara-e2ee-mux/1`, `nexxara-enroll/1`). Clean boot (`manager.yaml`) vs. hot-reloadable runtime (`runtime/cluster.yaml`) separation, `reverseLink` active/standby control-link redundancy, per-stage `transportPolicy` (`direct`/`p2p`/`relay`), CA-pinned Join Token onboarding (`nexxara cluster invite` / `nexxara join`), auto-renewing multi-export `leaf` temp-exports, strict fail-closed `degraded` teardown past `seedLostTtlSec`, Seed-signed `PeerKickNotice` broadcast, per-issuer clock-skew compensation, and Tier-1/2/3 cross-node observability & Step-Up Auth.
  - **Pluggable Admission Governance** (`pkg/ext/admission`): dynamic denylist/allowlist, tier scoping, TTL quarantine, `os.Root` persistence, `/api/v1/admission/*`, and `nexxara admission` CLI.
  - **Bi-Directional Visual Graph Engine** (`pkg/ext/graph`): live topology inspection, editable pipeline compilation, and multi-node `MeshGraphSpec` compilation.
- **Public Embedding SDK (`sdk/`)**: Go `http.Handler` mounting and language-agnostic JSON handle bridge (`cgo` / `gomobile`).

## Repository Layout

```text
Nexxara-core/
├── api/openapi.yaml              # OpenAPI 3.0.3 contract for external Web/Desktop/Mobile hosts
├── cmd/nexxara/                  # Single bilingual CLI entrypoint (nexxara / nexxara-seed / nexxara-core)
├── sdk/                          # Public Go & JSON handle embedding SDK
├── examples/                     # CI-validated scenario catalog exposed via examples.FS
├── tests/e2e/                    # Full-stack E2E scenario test matrix & 3-binary black-box tests
├── configs/                      # Ready-to-use service & manager YAML templates
├── deploy/                       # Interactive installers (install.sh / install.ps1) and Dockerfile
├── docs/                         # Bilingual architecture, security, config reference & tutorials
├── Makefile                      # Multi-profile builds, lint, test, test-matrix, bench & release-dist
├── THIRD_PARTY_LICENSES.md       # MPL-2.0 & third-party dependency attribution
└── pkg/
    ├── kernel/                   # Microkernel plugin registries & AST dependency boundary guard
    ├── ext/                      # Compile-time plugins: xray, nxrpc, ssh, forward, proxy, cluster, admission, graph
    ├── controlplane/             # Layer 1+2 host: command, control, editor, operator, sdk
    ├── dataplane/                # xrayadapter (sole package allowed to import xray-core)
    ├── transport/                # identity (PKI/CA/CRL) and nxtransport (+ nxrpcbackend)
    ├── network/                  # nxcore, nxnet, nxquic, nxws, nxfakehttp, nxdummy, nxmsg, nxrpc, nxcmd
    ├── model/                    # Declarative configs, cluster models, events, API errors, os.Root sandbox
    └── misc/                     # Codecs (JSON/YAML/TOML), crypto, idgen, slog logger, xerror
```

## Verification Commands

```bash
make lint          # go vet + codebase quality gate (gofmt, file size, English comments, shell syntax)
make test          # core & protocol unit/integration suite (-race)
make test-matrix   # full-stack E2E scenario matrix (-race)
make bench         # data-plane & cluster microbenchmarks
make release-dist VERSION=v1.0.0   # cross-platform .tar.gz/.zip archives + SHA256SUMS
```

## Documentation

See **[docs/README.md](docs/README.md)** for the full index:
- [Tutorials & Deployment Guide](docs/tutorials.md)
- [Configuration Reference](docs/configuration-reference.md)
- [Glossary, Architecture Concepts & Config Mental Model](docs/glossary-and-concepts.md)
- [Runnable Scenario Examples (`examples.FS`)](examples/README.md)
- [Modular Microkernel & Loose Federation Design](docs/modular-kernel-and-cluster-design.md)
- [Cluster Identity Tiers, Supply Model & Client Governance](docs/cluster-identity-and-governance-design.md)
- [Security & Topology Design](docs/security-and-topology-design.md)
