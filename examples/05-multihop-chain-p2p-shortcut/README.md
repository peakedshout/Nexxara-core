# 05 — Declarative Multi-Hop Chain & Dynamic P2P Overlay Shortcuts

**English** | [中文](README_CN.md)

```text
Fallback full chain:   C1 ──► S1 (L4) ──► S2 (L4) ──► C2 (Exit)
Partial P2P shortcut:  C1 ═══ P2P ═══► S2 (L4) ──relay──► C2
Full P2P collapse:     C1 ═══════════ P2P ══════════════► C2
QUIC blocked fallback: automatically reverts to C1 -> S1 -> S2 -> C2
```

## How It Works
1. Intermediate hop peers (`S1`, `S2`) have `--infra hop` in their CA certificate and enable `hop: { enable: true }` in `<localDir>/runtime/cluster.yaml` — they forward raw `0x05` L4 streams over the cluster data bus without decrypting or re-encoding Xray VLESS traffic (~80% lower memory overhead than Xray-at-every-hop).
2. Initiator `C1` simply sets `target: "chain:hop:s1->hop:s2->egress:*"` with `mode: hybrid`.
3. First packet passes immediately through the full fallback chain while background zero-relay `P2POnly` probes discover direct shortcuts (`C2`, then `S2`). Subsequent flows automatically collapse to the shortest direct P2P hop and transparently revert if UDP/QUIC degrades.
