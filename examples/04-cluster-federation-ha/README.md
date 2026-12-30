# 04 — 3-Tier Cluster Federation with Logical Egress Routing (`egress:*`)

**English** | [中文](README_CN.md)

```text
               ┌───────────────────────────────────────┐
               │   Cluster Seed Hub (no Xray)          │
               │   tier=seed, infra=[signal, relay] :5203│
               └─────────▲──────────────────▲──────────┘
                         │ CRDT + ACLs      │
  [ Gateway Member ] ────┘                  └──── [ Member-A (egress:hk) ]
  target: "egress:*"  ═════ cluster ═════►        [ Member-B (egress:sg) ]
  (zero config edit on Member-A failure; untrusted leaf peers receive scoped views + grants!)
```

## Key Properties
- **Control plane (unified TLS 1.3 / QUIC ALPN)** is decoupled from Xray: `nexxara-seed` runs with `tier: seed`, `infra: ["signal", "relay"]`, `exports: []` and survives Xray restarts.
- **Zero-config failover**: Outbound declares `target: "egress:*"`. When Member-A leaves or goes `offline`, the next connection resolves to Member-B automatically.
- **Strong leaf governance**: Seed-authored `acls` enforce scoped route views, short-lived Ed25519 capability grants, and Cluster signaling Pairwise ACLs.
