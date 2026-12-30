# 03 — NAT 反向穿透：`nxrpc_reverse` 与原生 Xray `reverse`

[English](README.md) | **中文**

面向严格仅允许出站（零入站端口）的内网环境，Nexxara-core 提供**两种互补的反向穿透方案**：

## 方案 A — 传输层 `nxrpc_reverse`（Nexxara 节点间推荐）
- `edge-nxrpc-reverse.yaml` 在公网 TCP `:9443` 监听（`type: nxrpc_reverse_server`），启用 `aes-256-gcm` 加密。
- `inner-nxrpc-reverse.yaml` 从内网主动外连注册（`type: nxrpc_reverse_client`），并严格白名单放行 `127.0.0.1:2222`（其余流量默认 `blackhole` 丢弃）。

## 方案 B — 上游原生 Xray `reverse`（`portal` / `bridge`）
- `xray-native-reverse-portal.json` 与 `xray-native-reverse-bridge.json` 100% 采用标准上游 Xray `reverse.portals` / `reverse.bridges`。
- 可直接通过 `xrayFile:` 加载，既可运行于原生 TCP/WS/gRPC，也可运行于 `streamSettings.network: "nexxara"`。
