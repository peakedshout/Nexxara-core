# 03 — NAT Penetration: `nxrpc_reverse` & Native Xray `reverse`

**English** | [中文](README_CN.md)

Nexxara-core supports **two complementary reverse-tunnel patterns** for strict outbound-only networks (zero open inbound ports):

## Option A — Transport-Layer `nxrpc_reverse` (Recommended for Nexxara Nodes)
- `edge-nxrpc-reverse.yaml` listens on public TCP `:9443` (`type: nxrpc_reverse_server`) with `aes-256-gcm`.
- `inner-nxrpc-reverse.yaml` dials out (`type: nxrpc_reverse_client`) and strictly whitelists only `127.0.0.1:2222` (default `blackhole` blocks everything else).

## Option B — Upstream Native Xray `reverse` (`portal` / `bridge`)
- `xray-native-reverse-portal.json` & `xray-native-reverse-bridge.json` use 100% standard upstream Xray `reverse.portals` / `reverse.bridges`.
- Can be loaded directly via `xrayFile:` and run over standard TCP/WS/gRPC **or** over `streamSettings.network: "nexxara"`.
