# 02 — Tri-Mode P2P / Hybrid / Relay Mesh

**English** | [中文](README_CN.md)

```text
                ┌───────────────────────────┐
                │   nexxara-seed (~16 MB)   │
                │ Signal + Reflector + Relay│
                └──────▲─────────────▲──────┘
                       │ (fallback)  │
   [ Entry Node ] ═════╪═══ QUIC P2P ╪═════► [ Exit Node ] ──► Internet
   (SOCKS5:5208)       (auto upgrade)        (VLESS -> freedom)
```

## How It Works
1. Run `nexxara-seed serve --config seed-manager.yaml` on a public host.
2. Start the Exit node with `exit-service.yaml` (it registers live export `egress:default`; you can also inspect its Ed25519 PeerID via `nexxara key id --key ./node.key`).
3. Start the Entry node with `entry-service.yaml` (routes to logical target `egress:default`, or pin a specific peer with `peer:<exit-peer-id>`).
4. In `mode: hybrid`, the first packet passes immediately via E2EE TLS 1.3 Relay (Relay node cannot decrypt), while direct UDP/QUIC and TCP hole-punching upgrades in parallel with zero dropped connections.
