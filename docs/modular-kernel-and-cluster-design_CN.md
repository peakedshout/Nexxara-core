# Nexxara 模块化微内核与松散联邦集群设计

[English](modular-kernel-and-cluster-design.md) | **中文**

## 1. 架构总览：四层微内核 + 编译期与运行时双轨插件

Nexxara 将运行时清晰划分为**两层极简微内核**与**可选编译期扩展**（通过 opt-out 模式的 Go 构建标签 `no_*` 控制）。**默认编译包含全部层级与扩展**（`go build ./cmd/nexxara`），而特定部署形态（极简管理内核、无 Xray 的 Coordinator 节点、无 P2P 的纯代理节点等）可在编译期零开销裁剪掉不需要的模块。

```text
+-----------------------------------------------------------------------+
|  可选扩展层（编译期插件，通过 -tags no_* 按需裁剪）                      |
|  - ext/cluster     (-tags no_cluster)     统一单口 ALPN 联邦集群/PKI   |
|  - ext/admission   (-tags no_admission)   动态黑白名单准入治理插件      |
|  - ext/graph       (-tags no_graph)       双向拓扑观测与可视化编译器    |
+-----------------------------------------------------------------------+
|  Layer 3：数据面引擎与传输扩展层                                        |
|  - ext/forward     (-tags no_forward)     原生零 VLESS L4 端口转发     |
|  - ext/proxy       (-tags no_proxy)       Mixed/SOCKS5/HTTP/嗅探/分流  |
|  - ext/ssh         (-tags no_ssh)         SSH 正向/反向传输后端        |
|  - ext/xray        (-tags no_xray)        嵌入式 Xray-core（MPL-2.0）  |
|  - ext/nxrpc       (-tags no_nxrpc)       nxrpc 正向/反向传输后端      |
+=======================================================================+
|  Layer 2：管理面与鉴权宿主（始终编译，零 Xray/集群依赖）                 |
|  - REST /api/v1/* + SSE /api/v1/events + Prometheus /metrics          |
|  - 可插拔鉴权链（HMAC Session / Bearer / Basic / 自定义多租户 / 集群    |
|    Tier-1..3）、os.Root 工作区沙箱、扩展能力自发现                      |
+-----------------------------------------------------------------------+
|  Layer 1：极简微内核（始终编译，零 Xray/集群依赖）                       |
|  - Manager / Servant 生命周期（linkMode 0/1）、配置加载器、             |
|    pkg/kernel 注册中心（Engine / Transport / API / Metrics / Graph /   |
|    Lifecycle / Auth / PeerAdmission）、EventBus                       |
+-----------------------------------------------------------------------+
```

### 编译期构建标签矩阵

| 构建标签（`-tags ...`） | 裁剪掉的能力 | 典型使用形态 |
| :--- | :--- | :--- |
| *（无，默认）* | 无（全量编译） | 标准全能 `nexxara` 二进制（~40 MB） |
| `no_xray` | 嵌入式 Xray 引擎与 Xray 模板/密钥工具 | 无 Xray 的 `nexxara-seed`（~15 MB，含原生 `forward`/`proxy`） |
| `no_nxrpc` | `nxrpc` 数据面传输后端 | 纯集群或原生引擎节点 |
| `no_forward` | 原生零 VLESS L4 TCP/UDP 端口转发引擎（`engine: forward`） | 极简微内核或纯 Xray 节点 |
| `no_proxy` | 原生轻量代理/嗅探/分流引擎（`engine: proxy`） | 极简微内核或纯 Xray 节点 |
| `no_ssh` | 双向 `ssh_forward` / `ssh_reverse_*` 传输后端与 `ssh_ed25519` 密钥生成 | 不需要 SSH 隧道能力的精简节点 |
| `no_cluster` | 统一 ALPN 联邦集群驱动与 `/api/v1/cluster/*` | 独立单节点部署 |
| `no_admission` | 节点动态黑白名单准入插件 `/api/v1/admission/*` 与 `nexxara admission` | 使用外部自定义 `PeerAdmissionHook` 或极简形态 |
| `no_graph` | 可视化拓扑与图编译器 `/api/v1/graph/*`（`pkg/ext/graph`） | 无界面极简部署 |

### 严格 AST 依赖与职责边界守卫
由自动化单元测试（`pkg/kernel/boundary_guard_test.go`）持续强制校验：
1. `github.com/xtls/xray-core` **仅允许**被 `pkg/dataplane/xrayadapter` 导入（MPL-2.0 非侵入合规）。
2. Layer 1 + Layer 2（`pkg/kernel`、`pkg/model`、`pkg/controlplane/*`）**绝不允许**直接导入 `pkg/dataplane/*`、`pkg/transport/nxtransport/nxrpcbackend` 或 `pkg/ext/*`，也禁止硬编码扩展路由、协议专属密钥/模板或扩展生命周期。
3. 可选扩展严格收口于 `pkg/ext/*`，且**禁止同级扩展交叉导入**（`pkg/ext/<A>` 绝不直接导入 `pkg/ext/<B>`）；跨扩展协作统一通过 `pkg/kernel` 极简钩子（`AdmitPeer`、`KickPeer`、`CheckDialPolicy`、`GraphContributor`、`PeerIDProvider`、`PeerStatusProvider`）解耦。
4. **职责不混淆基准**：离线 Cluster CA `SignedCRL` 为不可绕过的密码学底线；`ext/cluster` 仅负责路由/信令/中继/数据总线与纯断连执行（`PeerKickHook`），零内置封禁状态；动态黑/白名单、TTL 与持久化严格归属 `ext/admission`（或外部 `PeerAdmissionHook` 插件）；管理面 API 鉴权（`kernel/auth.go`）独立治理人机/令牌 RBAC。
5. `nexxara-seed` 构建形态（`-tags "no_xray no_nxrpc"`）及所有无 Xray 扩展包（`pkg/ext/cluster`、`pkg/ext/admission`、`pkg/ext/graph`、`pkg/ext/forward`、`pkg/ext/proxy`）**绝不允许**导入 `pkg/dataplane/xrayadapter` 或 `github.com/xtls/xray-core`。

---

## 2. Coordinator（`coord`）作为无 Xray 的基础设施特殊集群节点

概念上，**Coordinator（`coord`）**依然是职责鲜明的**特殊基础设施节点角色**（Signal + E2EE Relay + UDP Reflector + 永久 Seed）；而在架构实现上，它运行在同一套 Layer 1 + Layer 2 微内核、鉴权体系、监控体系与集群控制面（`ext/cluster`）之上，只是裁剪了 Xray 数据面引擎（由统一入口 `cmd/nexxara` 通过 `make build-seed` / `-tags "no_xray no_nxrpc"` 编译为 `bin/nexxara-seed`）。

- 持有自身的集群 CA 证书（`urn:nexxara:tier:seed` 或 `urn:nexxara:tier:member`，叠加 `urn:nexxara:infra:signal` / `urn:nexxara:infra:relay`）。
- 通过同一套 `nxrpc` mTLS 控制面加入集群，广播 `tier: seed|member`、`infra: ["signal", "relay"]`、`exports: []` 与不含 `"xray"` 的引擎 `features`。
- 原生呈现在 `/api/v1/cluster/nodes` 与 `/api/v1/graph/topology` 中，同样遵循 `visibility` 与 Step-Up Auth 治理模型。
- 在多地域部署中既可担任 `seed` 核心根基，也可作为 `member` 区域“拓展根茎”。完整三层席位（`seed`/`member`/`leaf`）与客户端强控规范见 [集群身份席位、对外供给模型与客户端强控架构规范](cluster-identity-and-governance-design_CN.md)。

---

## 3. 集群间通信协议：控制面与数据面彻底分离

### 3.1 控制面：`nxrpc` over TLS 1.3 mTLS（零 Xray 依赖）
集群控制流量**绝不依赖 Xray**，确保任何业务代理配置错误或实例崩溃都不会引发集群失联或脑裂。

- **协议底座**：自研 `pkg/network/nxrpc`（二进制 `msgpack` 帧封装、单连接多路复用、内置 `KeepLive` 保活与 `GetDelay()` 延迟测量）。
- **传输安全**：外层采用 **TLS 1.3 mTLS**，基于集群 CA 证书与签名 CRL 双向验签（杜绝双重加密：内层 `nxrpc` 在 TLS 1.3 内部使用明文帧）。支持 `tls`（默认）、`wss`（兼容 443/CDN）与 `quic`（弱网）。
- **RPC 原语**：
  - `Rpc`：`cluster.join`、`cluster.leave`、`cluster.heartbeat`、`cluster.sync`（CRDT 摘要与增量同步）、`cluster.query`（按需拉取节点摘要/实例状态）、`cluster.proxy`（Tier-2 提权透传 HTTP 代理）。
  - `ReverseRpc`：彻底攻克**严格单向出网（`outbound_only`）内网环境**。内网节点主动向永久 Seed 发起外连并注册 `ReverseRpc` 处理通道；Seed 或入口节点直接沿该条外连通道反向发起 `cluster.query` / `cluster.proxy`，内网防火墙无需开放任何入站端口。

### 3.2 数据面：Xray `streamSettings.network = "nexxara"` + `TargetResolver`
节点间的业务代理流量**绝不占用**集群控制 RPC 连接：

- Xray 出站的 `nexxaraSettings.target` 引用**逻辑目标**而非写死 IP/PeerID：
  - `egress:<name|*>`、`service:<name>`、`hop:<spec>`、`signal:<spec> / relay:<spec>`、`tag:<tag>`、`peer:<peerId>` 或多跳链 `chain:hop:sg->egress:us`（均支持 `#<endpoint>` 触发 `0x06` 单节点多出口路由）。
  - 支持可插拔、参数可调的 `RouteSelector`（`lowest_rtt`、`weighted`、`tag_affinity`、`round_robin`、`random`、`failover` 等）。
- `ext/cluster` 向 `pkg/transport/nxtransport.DefaultRegistry()` 注册 `TargetResolver` 钩子。每条新 Xray 流都会从本地 CRDT 路由表实时解析最优健康节点（自动过滤 `absent`、`offline` 或已被 CRL 吊销的节点）——**节点动态上下线期间零 Xray 重启、零配置修改**。
- **数据面自适应传输选择**：
  - 公网/内网直达对端：直连 `ModeNxRPC`（TLS 1.3 mTLS）或 P2P。
  - NAT 后对端（启用 Layer 4 `trimode`）：`ModeHybrid`（信令协调 -> QUIC P2P 直连 -> 自动 E2EE Relay 兜底）。
  - 严格单向出网（`outbound_only`）服务提供方：`ModeRelayOnly`（含 `trimode`）或 `ModeNxRPCReverse`（纯 Layer 3）。
  - 标准上游 Xray 客户端在入口节点始终作为一等公民原生接入。

---

## 4. 松散联邦集群设计（`ext/cluster`）

`ext/cluster` 定义了可插拔的 `ClusterDriver` 接口：
- **`federation`（内置默认驱动）**：去中心化、自治、AP 优先的松散联邦，零外部数据库依赖。
- **`central`（预留扩展接口）**：可供外部接入强一致性后端（如 etcd / Raft）。

### 4.1 三层席位（`seed` / `member` / `leaf`）与对外供给模型
骨干节点（`seed` 与 `member`）定期发布由自身 Ed25519 私钥自签名的 **`RouteRecord`**，包含：
`PeerID`、`NodeName`、`Tier`、`Infra`（`coordinator`/`hop`）、`Exports`（`egress`/`service`）、`Tags`、`Features`、`Reachability`（`public|nat|outbound_only`）、`ControlAddr`、`DataEndpoints`、`Visibility`、`Epoch`、`Seq`、`LeaseTTL`、`State` 与 `Signature`。不可信 `leaf` 节点严禁写入全局 CRDT，仅获取裁剪路由视图与 `seed` 签名短期能力票据（详见 [集群身份席位与客户端强控架构规范](cluster-identity-and-governance-design_CN.md)）。

| 行为场景 | 正式成员（`tier: member`） | 核心根基（`tier: seed`） |
| :--- | :--- | :--- |
| **优雅下线** | 广播自签名 `left` 墓碑 -> 立即移出活跃路由表 | 仅在显式退出时标记 `left` |
| **断网 / 心跳超时** | Lease TTL 过期 -> 标记 `offline`，宽限期后自动回收 | 标记为 **`absent`**（绝不自动驱逐），保留在 Seed 名册中等待自动重连 |
| **永久驱逐** | 租约过期或集群 CA **签名 CRL** | **仅**通过集群 CA **签名 CRL** 或管理员显式修改配置 |

### 4.2 多 Seed 网络分区（脑裂）与自动收敛
假设 3 台永久 Seed（`S1`、`S2`、`S3`）发生网络分区，分裂为 `{S1, S2}` 与 `{S3}`：
1. **AP 高可用**：`{S1, S2}` 与 `{S3}` 各自作为健康子集群持续运行；双方将不可达的 Seed 标记为 `absent`（而非踢出）并绕行路由。
2. **网络恢复后确定性反熵合并**：连通恢复后，Seed 之间通过 `nxrpc` `cluster.sync` 交换紧凑的 `(PeerID -> Epoch, Seq, State)` 摘要：
   - 所有记录在验证其 **Ed25519 节点自签名**合法后，按 **`(Epoch, Seq)` Last-Write-Wins（LWW）** 确定性合并（彻底杜绝旧 Seed 或失陷 Seed 伪造其他节点状态）。
   - **签名 CRL 单调绝对优先**：版本号最高的合法 CA 签名 CRL 始终胜出；任一分区内被吊销的节点在合并瞬间全网立即生效驱逐。
   - 当恢复连通的 Seed 发来更新 `(Epoch, Seq)` 的签名心跳后，原有的 `absent` 标记自动清除。

### 4.3 单向网络穿透韧性（`outbound_only`）
- 处于严格企业/NAT 防火墙后的节点只需设置 `reachability: outbound_only` 并主动外连一台或多台永久 Seed。
- 集群查询与提权代理调用经由该外连会话上的 `nxrpc.ReverseRpc` 反向送达（配合备用 Seed 指数退避重连）。
- 其 `RouteRecord` 明确声明 `reachability: outbound_only`，避免其他节点浪费时间尝试无效的入站直连。

### 4.4 三级零信任安全与按需监控模型
节点**绝不**向全网高频广播监控指标（集群只同步轻量 `RouteRecord` 路由目录）：

1. **Tier 1 — 集群成员只读观测（按需拉取、显式授权可见粒度）**
   - 连接任意入口节点即可查看集群概览（`GET /api/v1/cluster/nodes`）。
   - 查看其他节点的运行指标（`GET /api/v1/cluster/nodes/{peerId}/summary`）会由入口节点向目标节点发起**按需 RPC**（直连 `nxrpc` 或经 Seed `ReverseRpc`）。
   - 目标节点严格执行本地 `cluster.visibility` 策略：
     - `none`：拒绝所有远程监控查询（返回 `403`）。
     - `summary`（默认）：返回脱敏聚合指标（运行时长、实例数、总流量、能力集）——绝不含配置或密钥。
     - `instances`：额外包含各实例运行状态列表（依然绝不含配置明文、密钥或本机五元组会话）。
2. **Tier 2 — 跨节点控制与深度检查的提权透传（Step-Up Auth）**
   - 经由入口节点修改其他节点配置、启停其实例或读取配置详情（`ANY /api/v1/cluster/nodes/{peerId}/proxy/{subpath}`），必须在请求头 **`X-Target-Authorization`** 中携带**目标节点自身的认证凭据**（Bearer Token、Session Token 或 Basic Auth）。
   - 对于浏览器/Web 管理台会话，推荐通过 `POST /api/v1/cluster/nodes/{peerId}/proxy/auth/login`（支持 `{username, password}` 或 `{bearerToken}`，按来源 PeerID 限频且禁止 `leaf` 节点调用）向目标节点换取受 `cluster.stepUpTtlMinutes`（默认 `60m`）与 `cluster.stepUpIdleMinutes`（默认 `15m`）服务端强控的短期空闲吊销 `nxs1.*` 提权会话票据，退出时调用 `POST .../proxy/auth/logout` 立即吊销。
   - 入口节点严格作为无状态零知识转发器（绝不持久化或打印目标凭据），由目标节点自身 Layer 2 鉴权器校验后执行。
3. **Tier 3 — 可选集群 Admin CA 共识**
   - 仅当目标节点显式配置 `cluster.trustAdminCert: true` 时，持有合法集群 CA 签发 `role=admin` 证书（且未在 CRL 中吊销）的对端才可免单节点口令执行管理动作。默认关闭（`false`），守住零越权底线。

---

## 5. 九面编译期与运行时插件扩展模型

为了在不使微内核臃肿、也无需 fork 仓库的前提下，优雅支撑多租户 SaaS 控制面、入网计费/配额平台、自定义智能调度与企业级 IAM，`Nexxara-core` 提供九个正交扩展点：

1. **编译期插件（`pkg/ext/*` + `-tags no_*`）**：`EngineFactory`、`TransportFactory`、`APIRegistrar`、`MetricsProvider`、`LifecycleHook`。
2. **`kernel.Authenticator`**：可插拔管理 API 身份认证（OIDC/JWT、多租户 API Key、数据库会话），统一产出 `kernel.Principal`。
3. **`kernel.Authorizer`**：可插拔 RBAC / ABAC / 多租户细粒度鉴权策略。
4. **`kernel.AuditSink`**：结构化安全与运维审计日志输出流。
5. **`kernel.PeerAdmissionHook`**：`signal`（Coordinator）与 `cluster`（`nxrpc` mTLS）握手阶段的动态入网准入钩子（内置 `ext/admission` 黑白名单与 TTL 治理，或对接外部设备台账、配额、计费状态、VIP 分级打标）。
6. **`nxtransport.StreamInterceptor`**：数据面拨号/监听流中间件链（流量计量、限速、VIP QoS、熔断），从而使 Tunnel v1 线缆流类型保持极简收敛（`0x01`–`0x06`，受 RFC 评审治理）。
7. **`nxtransport.RouteSelector`**：可插拔、参数可调的候选节点选路算法（`lowest_rtt`、`weighted`、`tag_affinity`、`round_robin`、`random`、`failover` 或自定义）。
8. **`nxtransport.TargetResolver`**：逻辑目标动态解析（`egress:`、`service:`、`hop:`、`signal:`、`relay:`、`tag:`、`peer:`，及 `#<endpoint>` 触发的 `0x06` 单节点多出口路由）。
9. **`ClusterDriver` 与 `kernel.GraphContributor`**：可替换集群控制面驱动（AP 型 `federation` 或外部强一致后端）以及自定义拓扑图贡献器。
