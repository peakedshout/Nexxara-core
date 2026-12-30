# 01 — Single Node with Native Xray & Upstream Protocols

**English** | [中文](README_CN.md)

```text
Standard Xray Client (VLESS+WS / SOCKS5 / HTTP)
                     │
                     ▼
          [ Nexxara Single Node ]
           ├── manager.yaml (REST API /api/v1/* + /metrics)
           └── service-edge.yaml -> xray-edge.json (native Xray-core)
                 ├── VLESS+WebSocket (/ws-edge)
                 ├── SOCKS5 + HTTP local proxies
                 └── Routing: private CIDR -> blackhole, default -> freedom
```

## Highlights
- Uses standard upstream Xray JSON (`xrayFile: ./xray-edge.json`) with **zero Nexxara lock-in**.
- Any third-party Xray client (v2rayN, Clash/Mihomo, Sing-box, official Xray CLI) connects directly.
- Managed via Nexxara's hot-reload API, Prometheus `/metrics`, and `os.Root`-sandboxed config editor.

## Quick Run
```bash
mkdir -p ./work/service
cp manager.yaml ./work/manager.yaml
cp service-edge.yaml ./work/service/edge.yaml
cp xray-edge.json ./work/service/xray-edge.json
nexxara serve --config ./work/manager.yaml
```
