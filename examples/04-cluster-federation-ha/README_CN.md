# 04 — 三层席位集群与逻辑出口路由（`egress:*`）

[English](README.md) | **中文**

```text
               ┌───────────────────────────────────────┐
               │   Cluster Seed 核心节点（无 Xray）    │
               │   tier=seed, infra=[signal, relay] :5203│
               └─────────▲──────────────────▲──────────┘
                         │ CRDT + ACL 策略   │
  [ 入口网关 Member ] ───┘                  └──── [ Member-A (egress:hk) ]
  target: "egress:*"  ═════ cluster ═════►        [ Member-B (egress:sg) ]
  （Member-A 下线时零配置自动切换；leaf 客户端仅获得裁剪视图与短期签名票据！）
```

## 核心特性
- **控制面与 Xray 彻底解耦**：`nexxara-seed` 以 `tier: seed`、`infra: ["signal", "relay"]`、`exports: []` 运行于 unified TLS 1.3 / QUIC ALPN，不承载业务代理负载。
- **零配置故障转移**：出站仅声明 `target: "egress:*"`。当 `Member-A` 优雅退出或离线时，下一条连接自动切换到健康的 `Member-B`。
- **叶端强控治理**：`seed` 通过 `acls` 对 `leaf` 客户端下发裁剪路由视图与短期签名能力票据，并联动 集群信令 Pairwise ACL 闸门。
