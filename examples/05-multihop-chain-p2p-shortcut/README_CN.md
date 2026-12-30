# 05 — 声明式多跳链与动态 P2P 覆盖网捷径

[English](README.md) | **中文**

```text
完整兜底多跳链：     C1 ──► S1 (L4) ──► S2 (L4) ──► C2 (Exit)
部分 P2P 捷径折叠：  C1 ═══ P2P ═══► S2 (L4) ──relay──► C2
全直连 P2P 折叠：    C1 ═══════════ P2P ══════════════► C2
QUIC 劣化自动回退：  自动无感回退至 C1 -> S1 -> S2 -> C2
```

## 工作原理
1. 中间中转节点（`S1`、`S2`）在 CA 证书中声明 `--infra hop` 并在 `<localDir>/runtime/cluster.yaml` 中启用 `hop: { enable: true }`——它们在集群数据总线上以 `0x05` 直接转发原始 L4 字节流，完全不运行 Xray（内存占用比逐跳跑 Xray 降低约 80%）。
2. 发起方 `C1` 只需配置 `target: "chain:hop:s1->hop:s2->egress:*"` 与 `mode: hybrid`。
3. 首包立即通过完整多跳链打通，同时后台以零中继 `P2POnly` 探测下游节点（优先 `C2`，其次 `S2`）；直连成功后后续流自动折叠为最短直连路径，UDP/QUIC 劣化时无缝回退。
