# Nexxara-core Documentation Index

**English** | [中文](README_CN.md)

Welcome to the **Nexxara-core** documentation (`github.com/peakedshout/Nexxara-core`).

## Guides & References

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [Glossary, Architecture Concepts & Config Mental Model](glossary-and-concepts.md) | All Users & Translators | Complete terminology reference, Routing/DNS/OS boundaries, cryptographic `PeerID` identity model, UDP/QUIC vs. TCP transport design, and single-node vs. cluster setup comparison |
| [Tutorials & Deployment Guide](tutorials.md) | Operators & Integrators | Step-by-step walkthroughs: single-node native Xray, Xray-less `nexxara-seed` public hub, production multi-Seed federation cluster with Join Token / offline CA PKI, bi-directional visual graph authoring, embedding `sdk/` (Go `http.Handler` & generic JSON bridge for `cgo`/`gomobile`), and custom `no_*` compile-time builds |
| [Configuration Reference](configuration-reference.md) | Operators | Exhaustive schema for `manager.yaml`, `service.yaml` (inline native Xray, external `xrayFile`, `nexxaraSettings`, logical `egress:`/`service:`/`hop:`/`signal:`/`relay:`/`tag:`/`peer:`/`chain:` routing), `identity`, `cluster`, `admission`, `api`, `logger` (`log/slog`), and `os.Root` workspace sandboxing |
| [Modular Microkernel & Loose Federation Design](modular-kernel-and-cluster-design.md) | Core Developers | 4-Layer microkernel architecture, `no_*` build-tag plugin system, `seed`/`signal`/`relay`/`hop` infrastructure capabilities, `nxrpc` mTLS + `ReverseRpc` active/standby control plane, CRDT LWW `(Epoch, Seq)` split-brain auto-heal, and 3-tier cluster trust model |
| [Cluster Identity Tiers, Supply Model & Client Governance](cluster-identity-and-governance-design.md) | Architects & Core Developers | 5-axis orthogonal peer taxonomy, 3-tier membership (`seed`/`member`/`leaf`), objective `infra` (`signal`/`relay`/`hop`) & `exports` (`egress`/`service`) supply model, strict fail-closed `degraded` teardown, Seed-signed `PeerKickNotice`, clock-skew hardening, and 3-layer `leaf` governance |
| [Security & Topology Design](security-and-topology-design.md) | Security Auditors & UI Developers | Management API hardening, sliding idle session auth, `os.Root` path isolation, SSRF defense, Cluster CA PKI & Signed CRL, Tier-1/2/3 cross-node proxy, structured `/api/v1/logs`, local-only 5-tuple sessions, and bi-directional Graph authoring |
| [Runnable Scenario Examples (`examples.FS`)](../examples/README.md) | Operators & Host Integrators | 6 CI-validated deployment scenarios (single-node native Xray, tri-mode P2P mesh, NAT reverse proxy, cluster HA, multi-hop P2P shortcut, SDK embedding) exposed via optional `examples.FS` (`embed.FS`) + `manifest.json` |
| [OpenAPI 3.0.3 Specification](../api/openapi.yaml) | UI / SDK Developers | Complete HTTP REST + SSE `/api/v1/*` contract for Web, Desktop, Mobile, and custom SDK clients |
| [Third-Party Licenses](../THIRD_PARTY_LICENSES.md) | Compliance | MPL-2.0 non-invasive Xray-core isolation & third-party notices |
