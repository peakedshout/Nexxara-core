# 01 — 单节点原生 Xray 与标准上游协议

[English](README.md) | **中文**

```text
标准 Xray 客户端（VLESS+WS / SOCKS5 / HTTP）
                     │
                     ▼
          [ Nexxara 单节点 ]
           ├── manager.yaml（REST API /api/v1/* + /metrics）
           └── service-edge.yaml -> xray-edge.json（原生 Xray-core）
                 ├── VLESS+WebSocket (/ws-edge)
                 ├── SOCKS5 + HTTP 本地代理
                 └── 路由：私网网段 -> blackhole，默认 -> freedom
```

## 亮点
- 直接加载标准上游 Xray JSON（`xrayFile: ./xray-edge.json`），**零厂商锁定**。
- 任意第三方 Xray 客户端（v2rayN、Clash/Mihomo、Sing-box、官方 Xray CLI）均可直接接入。
- 由 Nexxara 提供热重载 API、Prometheus `/metrics` 与 `os.Root` 内核沙箱配置编辑能力。

## 快速运行
```bash
mkdir -p ./work/service
cp manager.yaml ./work/manager.yaml
cp service-edge.yaml ./work/service/edge.yaml
cp xray-edge.json ./work/service/xray-edge.json
nexxara serve --config ./work/manager.yaml
```
