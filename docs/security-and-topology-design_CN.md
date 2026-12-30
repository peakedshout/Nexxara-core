# Nexxara-core 安全架构、集群 PKI、推送遥测与可视化图设计

[English](security-and-topology-design.md) | **中文**

> **核心原则**：**零信任（Zero-Trust） · 节点主权（Node Sovereignty） · 最小权限（Least Privilege） · 内核级沙箱（`os.Root`） · 非侵入 `Xray-core`（MPL-2.0 合规）**

---

## 1. 信任边界与四平面权限隔离

加入同一个集群（共享信令、打洞或联邦路由基础设施）**绝不等于**互相拥有管理控制权。系统严格划分为四个互不越界的平面，同时**完整兼容普通标准 Xray 客户端接入**：

- **普通 Xray 客户端无缝接入**：因为 Nexxara-core 在 `pkg/dataplane/xrayadapter` 内非侵入式嵌入了完整原生 `Xray-core`，任何标准 Xray 客户端（`v2rayN`、`Shadowrocket`、`mihomo`、原生 `xray`）均可直接连入标准 Xray 入站（`vless+reality+tcp`、`vless+ws+tls`、`trojan`、`vmess`、`socks`、`http`），由 Nexxara 既可直接 `freedom` 出站，也可经 `"nexxara"` 隧道转发至 NAT 后的出口或内网 NAS 节点。普通 Xray 客户端无需安装任何 Nexxara 插件。

| 平面 | 传输通道 | 授权机制 | 能力边界 |
| :--- | :--- | :--- | :--- |
| **业务数据面** | Tunnel v1 `0x01 Data` / `0x05 ChainForward` / `0x06 EndpointForward` | 目标 `allowedPeers` / `allowedRoles` + `PeerAdmissionHook` + `StreamInterceptor` + Xray 协议认证（VLESS UUID 等） | 仅转发业务流，不可读写配置或查询节点状态。 |
| **状态遥测面** | Tunnel v1 `0x04 Telemetry` + Signal 心跳摘要 | **纯推模式（Push-only）**：由上报节点本地 `telemetry.level` 严格控制共享粒度 | 单向声明状态，**绝不接受外部查询或控制指令**。 |
| **本地管理面** | 本机 HTTP/HTTPS `/api/v1/*` + `/metrics` | 可插拔 `Authenticator` / `Authorizer` / `AuditSink`（内置 HMAC Session Bearer、静态 API Token、BasicAuth） | 管理本机实例、配置、日志、本机五元组会话、遥测与编排图。 |
| **跨 NAT 管理面** | Tunnel v1 `0x02 Admin Stream` + 集群 Tier-2 `X-Target-Authorization` | **默认关闭**；需目标节点本地显式配置 `adminPeers` 或独立 `adminCaCert` + 提权透传鉴权 | 按角色授读写权；**永久禁止远程修改本机信任根**（`adminPeers`、`adminCaCert`、认证凭据、管理监听地址）。 |

### Coordinator 定位（低信任基础设施角色）
- Coordinator（`nexxara-seed`）**不是**超级管理员，**绝不持有集群 CA 私钥（`ca.key`）**，仅持有公钥 `ca.crt`。
- 即使公网 Coordinator 被完全攻破：
  1. 无法解密任何业务流量（中继全程端到端 TLS 1.3 mTLS 加密）；
  2. 无法伪造合法节点混入集群（缺少 `ca.key`，无法签发有效证书）；
  3. 无法向任何内网节点下发配置或控制指令（内网节点的 `adminPeers` 不信任 Coordinator）。
- Seed / Signal / Relay 节点通过受鉴权的集群观测接口（`/api/v1/cluster/*`、`/api/v1/graph/cluster`、`/api/v1/events`、`/api/v1/logs` 与 `/metrics`）提供集群成员、NAT 探测与按需 Tier-1/2/3 汇总能力。

---

## 2. 多算法集群 PKI 认证体系与签名 CRL

基于 TLS 1.3 mTLS 底座，支持从快速开发到企业级 PKI 的平滑演进：
- **开发快速模式（无 `caCert`）**：自签名 Ed25519 节点密钥 + `clusterToken`，开箱即用。
- **生产集群模式（推荐）**：由离线根 CA 签发的 X.509 mTLS 证书与单调递增签名 CRL，彻底消除静态全网共享口令。

### 2.1 多算法 CA 与外部 OpenSSL 兼容
- **支持的根 CA 与 CRL 签名算法**：
  - **`Ed25519`**（默认——紧凑、恒定时间抗侧信道、现代安全基线）；
  - **`ECDSA`（`P-256` / `P-384`）**（兼容 NIST 与企业 HSM/PKI）；
  - **外部 OpenSSL `RSA`（`>= 2048-bit`，PKCS#1 v1.5 / PSS）**——可直接复用企业现有 OpenSSL RSA 根 CA，并在加载时强制拒绝低于 2048 位的弱密钥。
- **节点身份与 X.509 URI SAN 绑定**：`PeerID` 由节点 Ed25519 公钥确定性派生（`Base58(SHA256(pub)[:20])`），并通过标准 **X.509 URI SAN** 固化不可篡改声明：
  - `urn:nexxara:cluster:<clusterId>`
  - `urn:nexxara:peer:<peerId>`
  - `urn:nexxara:name:<nodeName>`
  - `urn:nexxara:tier:<tier>`（严格互斥：`seed` | `member` | `leaf`）
  - `urn:nexxara:infra:<cap>`（可选，仅 `seed` / `member` 允许：`coordinator`、`hop`；`leaf` 严禁声明）
  - `urn:nexxara:admin:true`（可选的独立运维平面管理员声明）
- **可选分离 Admin CA**：节点本地可配置独立的 `adminTunnel.adminCaCert`，将“数据面入群发证权”与“运维管理发证权”物理分离。
- **单调递增签名吊销列表（Signed CRL，`crl.json`）**：
  - `nexxara ca revoke --ca-cert ca.crt --ca-key ca.key --crl crl.json --peers <peerId>` 生成递增版本签名吊销清单 `{ version, issuedAt, revokedPeers[], signature }`。
  - 支持上述全部 CA 算法验签；通过 Coordinator 与集群 Seed 自动广播，更高版本的合法 CRL 永远覆盖旧版本并立即切断已吊销节点连接。

---

## 3. 管理面安全加固、可插拔鉴权与 `os.Root` 沙箱

`/api/v1/*` 是 CLI、SDK、远程运维与外部 Web/桌面/移动端宿主统一使用的唯一管理协议。

### 3.1 内置与可插拔多租户鉴权（`Authenticator` / `Authorizer` / `AuditSink`）
- **内置鉴权**：
  - `POST /api/v1/auth/login`：校验 `ManagerConfig.API.Username` 与密码（恒定时间比对 + 按源 IP 令牌桶防爆破限流），签发 **HMAC-SHA256 签名 Session Bearer Token**（含 `sub`、`role`、`jti`、`exp`，默认 TTL 12h）。
  - `POST /api/v1/auth/logout`（服务端撤销 `jti`）、`GET /api/v1/auth/me`。
  - 静态 `api.bearerToken`（适配 CLI / 自动化脚本）通过 `Authorization: Bearer <token>` 统一校验（浏览器 `EventSource` SSE 兼容 `?token=`）。
- **可插拔多租户 / 企业 IAM**：
  - 注册自定义 **`kernel.Authenticator`**（OIDC/JWT、多租户 API Key、外部 IdP，产出含 `Subject`、`TenantID`、`Roles`、`Groups`、`Scopes` 的 `kernel.Principal`）、**`kernel.Authorizer`**（细粒度 RBAC/ABAC）与 **`kernel.AuditSink`**（合规审计事件流）。
- **网络准入与数据面治理**：
  - 注册 **`kernel.PeerAdmissionHook`**（`Scope: "signal" | "cluster"`）承接动态设备认证、订阅/计费校验或租户入网准入，不污染底层 PKI。
  - 注册 **`nxtransport.StreamInterceptor`** 承接按流计量、带宽限速、VIP 通道 QoS 与配额管控，不膨胀线缆流类型。
- **默认安全与全端点防护**：
  - `nexxara init` 默认生成随机强密码与强 `bearerToken`。
  - 非回环绑定且未配置鉴权时默认拒绝启动（除非显式设置 `api.allowInsecureNoAuth: true`）。
  - `/metrics` 默认纳入鉴权中间件（可通过 `api.metricsPublic: true` 显式放开内网 Prometheus 抓取）。
  - `GET /api/v1/node/config` 自动脱敏敏感字段（`key`、`api.password`、`api.bearerToken`、`adminTunnel.clusterToken`）。
  - 统一附加安全响应头（`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`）与严格 CORS 白名单。

### 3.2 内核级工作区沙箱（`os.Root`）与防 SSRF
- 所有工作区文件读写（`editor` CRUD、`ServiceConfig.xrayFile`、托管 `certs/` 证书资产、托管 `geodata/` Geo 规则资产及 `keyPath`/`certPath`/`caCertPath`/`crlPath`）均通过 Go 1.27 标准库 **`os.OpenRoot(localDir)`** 执行，由操作系统内核彻底拦截 `../` 路径穿越与符号链接逃逸。
- `model.LoadUrlData` 远程 `http://` / `https://` 加载及原生 Xray 的 `"geodata"` 外网自动下载块均被禁用，防止针对云元数据或内网服务的 SSRF 攻击；Geo `.dat` 资产严格经由 `/api/v1/assets/geo` 离线上传或经控制端分片推送（强制流式防 gzip 炸弹 32 MiB 上限、SHA-256 校验与零外部依赖 protobuf 结构验真后原子落盘）。

---

## 4. 零入侵推送式遥测与仅限本机的五元组观测

Nexxara-core 绝不反向入侵出口/边缘节点抓取私密流表。所有跨网络遥测均为**节点自愿、单向纯推**：

### 4.1 两条推送通道
1. **点对点隧道遥测流（`0x04 Telemetry Stream`）**：
   - 与活跃的 P2P QUIC 或 E2EE Relay 会话绑定，周期交换紧凑状态帧（聚合 `rxBps`、`txBps`、节点别名、当前路径与健康状态）——**纯单向声明，绝不接收任何查询或指令**。
2. **节点 → Coordinator 心跳摘要**：
   - 复用现有 WSS `/api/v1/signal` 心跳通道，按本地 `telemetry.reportToCoordinator` 策略上报。

### 4.2 跨网络遥测三级粒度（绝不外泄五元组）
跨网络遥测（`0x04 Telemetry` 与 Signal 心跳）**绝不传输五元组、源 IP 或访问目标域名/IP**：

| 级别 | 对端 / Coordinator 可见内容 | 是否含五元组 / 访问目标？ | 推荐默认场景 |
| :--- | :--- | :---: | :--- |
| `none` | 仅在线状态与 NAT 类型 | 否 | 最高隐私节点 |
| `basic` | 节点别名、实例数、聚合 `rxBps`/`txBps`、链路路径（Direct/Relay）与 RTT | 否 | **`0x04` 与 Coordinator 默认级别** |
| `detailed` | 额外包含各实例名、状态、单实例速率与活跃连接**计数** | 否 | 内部监控集群 |

### 4.3 仅限本机的活跃会话与五元组观测
- 活跃连接五元组（`proto`、`srcAddr`、`dstAddr`、`inboundTag`、`outboundTag`、`peerId`、`activePath`、`rxBytes`/`txBytes`、`startedAt`）在 `pkg/dataplane/xrayadapter` 内非侵入采集（经由 `xray-core` 访问日志钩子与 `nexxara` 流封装），存储于固定上限的环形缓冲（默认 256 活跃 + 256 最近）。
- **仅**通过节点自身受鉴权的本地管理接口暴露（`GET /api/v1/sessions`），**绝不外推给 Seed 或任何其他节点**。

---

## 5. 双向可视化图引擎（`pkg/ext/graph`）

采用与 React Flow、Vue Flow、AntV G6、Cytoscape 天然兼容的标准 JSON 图结构：

```json
{
  "version": "1",
  "scope": "node | instance | cluster",
  "nodes": [
    {
      "id": "inst:service/forward.yaml:in:socks-in",
      "kind": "node | coordinator | instance | inbound | router | outbound | transport | peer",
      "parentId": "inst:service/forward.yaml",
      "label": "socks-in (:1080)",
      "status": "ready | degraded | stopped | error",
      "position": { "x": 120, "y": 80 },
      "spec": {},
      "metrics": { "rxBps": 120400, "txBps": 45200, "activeSessions": 12 }
    }
  ],
  "edges": [
    {
      "id": "edge:service/forward.yaml:socks-in->to-exit",
      "source": "inst:service/forward.yaml:in:socks-in",
      "target": "inst:service/forward.yaml:out:to-exit",
      "kind": "route | bind | tunnel | signal",
      "label": "direct · 14ms",
      "state": "active | fallback | down",
      "spec": {},
      "metrics": { "activePath": "direct", "directRttMs": 14, "relayRttMs": 62 }
    }
  ]
}
```

### 5.1 运行时只读观测图
- 节点侧：`GET /api/v1/graph/topology`、`GET /api/v1/graph/instances/{path}`、SSE `/api/v1/events?topics=metrics,instance,tunnel,graph,sessions`，并由 `kernel.GraphContributor` 钩子自动丰富扩展节点与边。
- 集群侧：`GET /api/v1/graph/cluster` + SSE `/api/v1/events?topics=cluster,graph`。

### 5.2 画布配置编排与编译（Graph → 经校验原生 Xray YAML）
- **单节点实例编排**：
  - `POST /api/v1/graph/compile`：将 `{ nodes, edges }` 编译为标准原生 Xray + Nexxara `ServiceConfig` YAML 并执行 Xray 官方 `infra/conf` 预校验。
  - `PUT /api/v1/graph/instances/{path}?reload=true`：编译 → 预校验 → 经 `os.Root` 原子落盘并更新 `.nexxara-layout.json` → 可选热重载（失败自动回滚）。
  - `GET / PUT /api/v1/graph/layout`：独立持久化画布坐标、分组与备注，绝不污染业务 YAML。
- **多节点组网编译（严格零越权）**：
  - `POST /api/v1/graph/mesh/compile`：将跨节点 `MeshGraphSpec` 拆分为逐节点互相匹配的原生 Xray YAML 配置包（自动配对 VLESS UUID、目标 PeerID、`allowedPeers` 白名单与反向穿透默认 `blackhole` 路由），并对每份配置完成离线官方校验。
  - **两种下发模式**：
    1. **离线导出模式**：返回每个目标节点对应的完整配置包，由各节点管理员自行导入（零跨节点权限需求）。
    2. **显式持权下发模式**：仅当调用方持有目标节点明确信任的凭据（`X-Target-Authorization` 或 `0x02 Admin Stream` 授权的 `adminPeers`/`adminCaCert`）时才允许推送，未授权节点一律返回 `403`。
