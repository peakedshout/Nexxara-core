# 02 — 三模 P2P / Hybrid / Relay 跨 NAT 组网

[English](README.md) | **中文**

```text
                ┌───────────────────────────┐
                │   nexxara-seed (~16 MB)   │
                │ Signal + Reflector + Relay│
                └──────▲─────────────▲──────┘
                       │（兜底中继） │
   [ 入口节点 ] ═══════╪══ QUIC P2P ═╪══════► [ 出口节点 ] ──► 互联网
   (SOCKS5:5208)       （自动升级）            (VLESS -> freedom)
```

## 工作原理
1. 在公网服务器运行 `nexxara-seed serve --config seed-manager.yaml`。
2. 在出口节点启动 `exit-service.yaml`（自动注册动态出口 `egress:default`；如需查看节点 Ed25519 PeerID 可执行 `nexxara key id --key ./node.key`）。
3. 在入口节点启动 `entry-service.yaml`（默认指向逻辑目标 `egress:default`，也可使用 `peer:<exit-peer-id>` 固定指向特定节点）。
4. 在 `mode: hybrid` 模式下，首包立即经由端到端加密的 TLS 1.3 Relay 转发（中继节点无法解密），同时后台并行执行 UDP/QUIC 与 TCP 打洞升级，直连就绪后平滑切换、零断流。
