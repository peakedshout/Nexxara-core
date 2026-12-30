# Nexxara-core 术语手册、核心概念与配置心智模型

[English](glossary-and-concepts.md) | **中文**

本手册系统定义 **Nexxara-core**（`github.com/peakedshout/Nexxara-core`）的核心术语、能力边界、节点身份模型、**`tier`、`infra`/`exports` 与 `tags` 的正交边界**、**Tunnel v1** 协议基线与拓展准则、**九面正交插件架构**、多算法 PKI 以及单节点与集群配置工作流。

---

## 1. 能力边界：路由、DNS 与操作系统接管

Nexxara-core 将流量处理清晰拆分为三个正交层次：

| 层次 | 归属组件 | Nexxara-core 支持状态 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **应用层路由与 DNS / FakeDNS** | 嵌入式原生 Xray-core（`xray:` / `xrayFile:`） | **原生支持** | 完整编译上游 `app/router`、`app/dns`、`app/dns/fakedns` 与 `proxy/dns` 到 `pkg/dataplane/xrayadapter`。决定每条流走哪个出站（`direct` / `blackhole` / 上游 Xray 出站 / `nexxara` 组网出站）。 |
| **覆盖网组网路由与多跳编排** | Nexxara-core（`nxtransport` / `cluster`） | **核心自研** | 通过可插拔 `RouteSelector` 算法解析逻辑目标（`egress:`、`service:`、`hop:`、`signal:`、`relay:`、`tag:`、`peer:`、`chain:`），智能选择 Direct / P2P / Relay 路径，并负责动态多跳捷径折叠与故障切换。 |
| **操作系统级透明拦截** | 外部客户端外壳 / 宿主网关 | **明确置外** | TUN 虚拟网卡（`Wintun`、`VpnService`、`NetworkExtension`）、系统路由表与系统 DNS 劫持高度依赖操作系统权限。外部客户端外壳或 Linux `iptables`/`nftables` `TPROXY` 负责拦截系统流量并交付给 Nexxara-core（`socks`、`http`、`dokodemo-door` 或 `fakedns`）。 |

---

## 2. 节点身份模型：节点如何实现全局唯一标识

Nexxara 节点**绝不**仅靠易变的节点名称、标签、IP 地址或随机 UUID 来做身份识别：

| 标识符 | 作用域与本质 | 是否全局唯一？ | 核心用途 |
| :--- | :--- | :---: | :--- |
| **`PeerID`** | **密码学主键**：由 `node.key` 的 Ed25519 公钥确定性派生 `Base58(SHA256(Ed25519PublicKey)[:20])`（`pkg/transport/identity`） | **全局唯一且不可伪造** | 跨越 IP/NAT 变化的永久节点指纹。用于 TLS 1.3 mTLS 握手校验、集群 CA 证书绑定、CRDT `RouteRecord` 签名、`AllowedPeers`/`AdminPeers` 访问控制列表与 CRL 吊销。 |
| **`nodeName`** | 人类可读名称（如 `hk-exit-01`） | 可选（建议唯一，非密码学约束） | 用于 CLI、拓扑图与日志展示；也可作为 `peer:<nodeName>` 的便捷别名。 |
| **`tier`** | 集群席位（`seed` \| `member` \| `leaf`） | 单选互斥 | **信任与治理边界**：由 Cluster CA 硬签发至证书（`urn:nexxara:tier:<tier>`）；决定 CRDT 写入权、视图裁剪与主权边界。 |
| **`infra[]`** | 基础设施供给（`coordinator`、`hop`） | 多选（仅 `seed`/`member`） | **底层通网能力**：声明本对端是否提供信令/中继协调能力（`coordinator`）或显式 `0x05` 多跳跳板能力（`hop`）。 |
| **`exports[]`** | 业务出口供给（`egress` / `service`） | 一对多 | **路由资源清单（`map[PeerID][]Export`）**：声明对外暴露的公网落地出口（`egress:<name>`）或私网定向服务（`service:<name>`）。 |
| **`tags[]`** | 运营与属性标签（如 `["hk", "bgp", "vip", "entry"]`） | 多对多 | **灵活调度元数据**：自声明的属性标签，用于亲和度、过滤与加权选路（`tag:hk`、`selector=tag_affinity?prefer_tag=hk`）。 |
| **`instanceId`** | 单节点 `service/*.yaml` 内的业务实例 ID | 单节点内唯一 | 区分同一个 `Manager` 进程托管的多个 Xray 业务实例。 |

> **核心心智**：把 **`PeerID`** 理解为不可伪造的密码学指纹，**`tier`** 决定信任席位，**`infra` + `exports`** 声明对外供给，**`tags`** 用于选路与运维分组（详见 [集群身份席位与客户端强控架构规范](cluster-identity-and-governance-design_CN.md)）。

### 2.1 `tier`、`infra`/`exports` 与 `tags` 的正交边界

| 对比维度 | `tier`（集群席位） | `infra` / `exports`（对外供给） | `tags`（运维标签） |
| :--- | :--- | :--- | :--- |
| **回答的核心问题** | *“你的信任等级与权力边界是什么？”* | *“你对外提供哪些基建或业务出口？”* | *“你在哪、归哪组管？”* |
| **典型取值** | `seed`、`member`、`leaf` | `infra`: `coordinator`, `hop`<br>`exports`: `egress:hk`, `service:nas` | `hk`、`us-west`、`cn2`、`entry`、`dev` |
| **信任边界与证书绑定** | **CA 权威硬签发**（`urn:nexxara:tier:<tier>`），无法本地冒充升级。 | `leaf` 禁止 `infra`；`leaf` 临时 `export` 须经上游代理审核代发。 | **节点自声明元数据**，配置于 `manager.yaml`，随时调整无需重签证书。 |

### 2.2 多节点出口池 vs. 单节点多出口端点路由

在实际业务建模（例如 `C1 -> C2`）中，“多个 `C2`”存在两种截然不同的物理场景，Nexxara-core 对两者均有原生一等支持：

1. **多节点出口池（多个 `member` 提供同类出口）**：
   - 多个 `member` 在 `exports` 中声明同类 `egress`（如 `egress:hk`）或 `service`（如 `service:c2-api`）。
   - `C1` 只需指向逻辑目标（如 `egress:*?selector=lowest_rtt` 或 `service:c2-api?selector=weighted&prefer_tag=hk`）。
   - `ext/cluster` 的 `TargetResolver` 会从本地 CRDT 路由表（或 `leaf` 的裁剪视图）实时挑选最优健康对端，并在对端下线或波动时自动切换——无需修改或重启 Xray。
2. **单节点多出口端点（同一台物理 `member` 暴露多个不同出口）**：
   - 一台多线/多出口主机可以通过 **Tunnel v1 `0x06 EndpointForward`** 在**同一条加密隧道会话**上复用多个具名端点。
   - 出口节点上各 Xray 入站监听不同的 `endpointKey`（如 `exit-isp-a`、`exit-isp-b`），并在 `exports` 中绑定对应 `endpointKey`，`C1` 指定 `egress:hk-isp-a` 或 `<peerID>#exit-isp-a` 即可精确命中。
   - 无需多开 UDP 端口或重复打洞，`0x06` 在单条复用隧道上直接将流精确路由至对应的本地端点监听器。

---

## 3. 传输选型与 Tunnel v1 协议基线

Nexxara-core 的 `trimode` NAT 穿透打洞引擎（`pkg/transport/p2p`）采用 **单 UDP 端口 + QUIC（TLS 1.3 mTLS，ALPN `nexxara-p2p-v1`）** 而非 TCP Simultaneous Open：

- **为何 P2P 打洞选择 UDP/QUIC？**
  - **NAT 穿透成功率显著更高**：UDP 打洞在 Full / Restricted / Port-Restricted Cone NAT 下可稳定共享单一 UDP Socket（`DemuxPacketConn` 在同一个 NAT 端口映射上复用了 Reflector 探测、打洞包与 QUIC 帧）。而 TCP 同时打开（Simultaneous Open）常被运营商/企业状态防火墙直接丢弃，且 `SO_REUSEPORT` 跨系统行为不一致。
  - **原生多路复用无队头阻塞（HoL）**：QUIC 在单次打洞端口上承载成千上万条独立加密流，丢包恢复快。
- **TCP 在 Nexxara-core 中同样是一等公民**：
  - **零信任 `trimode` E2EE Relay 兜底**（`relay_only` / `hybrid` 兜底）：基于 TCP/WebSocket + TLS 1.3 + `smux`，在 UDP 被封锁或双端对称型 NAT 时保证瞬时连通。
  - **`nxrpc_forward` 与 `nxrpc_reverse`**：直接运行在 TCP / TLS / WebSocket / QUIC 之上（本机回环 AES-256-GCM 约 450 MB/s、明文约 600 MB/s），适合公网直连与严格仅放行 TCP 出站的防火墙环境（`outbound_only`）。
  - **标准原生 Xray 协议**：TCP、WebSocket、gRPC、HTTPUpgrade、XHTTP、Reality 均为原生一等入口与出口。

### 3.1 Tunnel v1（`0x01`–`0x06`）流类型基线与 RFC 评审准则

Nexxara-core 作为全新起点，协议统一从 **v1** 开始，并保持极简正交的线缆级流类型基线：

| 流类型字节 | 名称 | 核心职责 |
| :---: | :--- | :--- |
| `0x01` | **Data** | 默认业务数据流（Xray `streamSettings.network = "nexxara"`）。 |
| `0x02` | **Admin** | 故障隔离的跨 NAT 管理通道，完全绕过 Xray（受 `adminPeers` / `adminCaCert` ACL 保护）。 |
| `0x03` | **Ping** | 轻量级 RTT 与探活流，用于路径健康评估与防抖动决策。 |
| `0x04` | **Telemetry** | 自愿推送式隐私安全遥测帧（纯单向声明，绝不接受外部查询或指令）。 |
| `0x05` | **ChainForward** | 显式启用的零 Xray L4 多跳纯流转发（`runtime/cluster.yaml` 中 `hop.enable: true`）。 |
| `0x06` | **EndpointForward** | 单节点多出口端点多路复用（`<target>#<endpoint>`），在单条共享隧道上精确路由至具名本地监听器。 |

> **Tunnel v1 治理准则（防止协议膨胀）**：
> - **Tunnel v1 的线缆流类型固定收敛于 `0x01`–`0x06`**。未来如出现确有必要的新线缆流类型，必须经过正式的 RFC 评审，证明该能力无法在更高层优雅解决且具备高架构回报后才允许拓展。
> - **所有横切业务能力**——如流量计量、入网计费/配额、VIP 通道限速/QoS、熔断或租户统计——**必须**通过 **`nxtransport.StreamInterceptor`** 中间件与 **`kernel.PeerAdmissionHook`** 实现，绝不滥用新的隧道流类型。

---

## 4. 配置心智模型：单节点 vs. 集群

所有 Nexxara 节点共享完全一致的两层工作区目录结构：

```text
workspace/
├── manager.yaml          # 控制面：HTTP API、鉴权、linkMode，以及可选的 coordinator / cluster / adminTunnel
└── service/
    └── *.yaml            # 数据面：0..N 个业务实例（transports[] + 原生 xray: 或 xrayFile:）
```

### 4.1 单节点模式（仅需 2 个文件，零 PKI 门槛）
1. **`manager.yaml`**：配置 `localDir`、`addr`（默认 `127.0.0.1:5202`）、`key`、`linkMode: 0` 与可选的 `api.bearerToken`。
2. **`service/edge.yaml`**：直接在 `xray:` 下编写原生 Xray 配置（或通过 `xrayFile: ./xray.json` 引用已有 Xray 配置）。
3. 启动：`nexxara serve -c ./workspace/manager.yaml`。
   - 无需 Coordinator、无需集群 CA、无需配置 `cluster:` 段。

### 4.2 集群联邦模式（仅在单节点基础上增加离线 PKI 与 `cluster:` 段）
1. **一次性离线 PKI 初始化（支持多算法）**：
   - 生成离线集群 CA（`nexxara ca init --alg ed25519|ecdsa-p256|ecdsa-p384|rsa-2048|rsa-4096`），或直接使用**外部 OpenSSL 自签的 `RSA (>= 2048-bit)` / `ECDSA` / `Ed25519` CA**。
   - 为各对端签发席位证书（`nexxara ca sign --tier seed|member|leaf --infra signal,relay,hop ...`），或通过 Join Token 动态入网（`nexxara cluster invite` / `nexxara join`）。
   - 每个对端仅分发自身的 `node.key`、`node.crt` 和公钥 `ca.crt`（`ca.key` 永远离线冷保存）。
2. **不可变启动配置（`manager.yaml`）与可变运行期配置（`<localDir>/runtime/cluster.yaml`）动静分离**：
   - **Seed 核心节点**（`nexxara-seed`，无需 `service/*.yaml`）：`manager.yaml` 仅放不可变启动项 `cluster: { enable: true, clusterName: "prod-mesh", nodeName: "seed-1", tier: "seed", listen: [{ addr: "tcp://0.0.0.0:5203", advertise: "seed1.example.com:5203" }, { addr: "udp://0.0.0.0:5203" }], capabilities: { signal: { enable: true }, relay: { enable: true } } }`；`<localDir>/runtime/cluster.yaml` 存放可热改的 `reachability: public`、`tags`、`seeds`、`acls`、`mux`、`visibility`。把自身地址写进公共 `seeds` 列表完全安全，节点会自动跳过自身。
   - **Member 正式成员**：`manager.yaml` 设置 `cluster: { enable: true, clusterName: "prod-mesh", nodeName: "hk-01", tier: "member" }`（公网或基础设施节点按需加 `listen`/`capabilities`）；`<localDir>/runtime/cluster.yaml` 设置 `hop: { enable: true }`、`exports: [{ kind: "egress", name: "hk" }, { kind: "service", name: "nas" }]`、`tags: ["hk"]`、`seeds: [...]`、`reachability: "public" | "outbound_only"`、`visibility: "none" | "summary" | "instances"`。
   - **Leaf 叶端客户端**：`manager.yaml` 设置 `cluster: { enable: true, clusterName: "prod-mesh", nodeName: "leaf-c1", tier: "leaf" }`；`<localDir>/runtime/cluster.yaml` 设置 `tags: ["dev"]`、`reachability: "outbound_only"`、`seeds: [...]`、`visibility: "none"`，只拉裁剪路由视图与短期签名能力票据，不写入全局 CRDT。
3. **业务配置彻底与物理拓扑解耦**：
   - `service/*.yaml` 不再硬编码节点 IP 或 PeerID，而是直接指向逻辑目标，如 `target: "egress:*"`、`target: "service:nas"` 或 `target: "chain:hop:s1->hop:s2->egress:*?selector=weighted&prefer_tag=hk"`。

两种模式的可运行 CI 校验模板均位于 **[examples/](../examples/README_CN.md)**。

---

## 5. 九面正交核心插件架构

为了让核心保持轻量纯洁，同时使外部宿主（SaaS 控制面板、多租户网关、入网计费/配额系统、自定义智能调度器、企业 IAM/PKI）能够在**不 fork 核心仓库**的前提下全面扩展能力，Nexxara-core 暴露了 **9 个正交插件面**：

| 编号 | 插件面 | 所在包 / 注册入口 | 职责与典型外部扩展场景 |
| :---: | :--- | :--- | :--- |
| 1 | **编译期插件（`no_*`）** | `pkg/ext/*` + `pkg/kernel` | 通过构建标签裁剪能力（`no_xray`、`no_nxrpc`、`no_ssh`、`no_forward`、`no_proxy`、`no_cluster`、`no_admission`、`no_graph`），并支持自定义 `EngineFactory`、`TransportFactory`、`APIRegistrar`、`MetricsProvider`、`LifecycleHook`。 |
| 2 | **管理面 `Authenticator`** | `kernel.RegisterAuthenticator` | 自定义 HTTP/SSE/管理 API 认证（JWT/OIDC、LDAP、多租户 API Key、数据库会话），返回包含 `Subject`、`TenantID`、`Roles`、`Groups`、`Scopes` 的 `kernel.Principal`。 |
| 3 | **管理面 `Authorizer`** | `kernel.RegisterAuthorizer` | 精细化 RBAC / ABAC / 多租户权限策略引擎（基于 `Principal` + `Action` + `Resource` 决策放行或拒绝）。 |
| 4 | **安全审计 `AuditSink`** | `kernel.RegisterAuditSink` | 结构化合规审计事件输出（接入 SIEM、Kafka、Postgres、Webhook），完整记录所有鉴权与管理操作。 |
| 5 | **入网准入 `PeerAdmissionHook`** | `kernel.RegisterPeerAdmission` + `kernel.KickPeer` | 拦截 `signal`（Coordinator）与 `cluster`（`nxrpc` mTLS）握手及复用连接 RPC 的动态准入钩子——内置 `ext/admission`（`/api/v1/admission/*`、`nexxara admission`）提供黑白名单与 TTL 治理，外部插件可对接设备台账、计费或租户配额。 |
| 6 | **数据面 `StreamInterceptor`** | `nxtransport.RegisterInterceptor` | 在 `DialStream` / `ListenStream` 包装 `net.Conn` 的中间件链，实现按流计量、带宽限速、VIP 通道 QoS、熔断与计费打点——无需新增线缆流类型。 |
| 7 | **智能选路 `RouteSelector`** | `nxtransport.RegisterRouteSelector` | 可插拔、参数可调的候选节点选路算法（内置 `lowest_rtt`、`weighted`、`tag_affinity`、`round_robin`、`random`、`failover`，可注册自定义成本/GeoIP/预测算法）。 |
| 8 | **目标解析 `TargetResolver`** | `nxtransport.SetTargetResolver` | 将逻辑目标（`egress:`、`service:`、`hop:`、`signal:`、`relay:`、`tag:`、`peer:`）解析为具体可达节点（内置 `ext/cluster` 联邦，也可对接 Consul/K8s/DNS）。 |
| 9 | **`ClusterDriver` 与 `GraphContributor`** | `pkg/ext/cluster`、`kernel.RegisterGraphContributor` | 替换集群控制面驱动（AP 型 `federation` 或外部强一致 `central`/etcd/Raft），并向 `/api/v1/graph/topology` 注入自定义拓扑节点与边。 |

---

## 6. 完整术语词典

### 架构与节点角色
| 术语 | 定义 |
| :--- | :--- |
| **Layer 1+2 微内核（`nexxara-core`）** | 零 Xray、零 P2P、零 Coordinator、零集群、零 Admission、零 Graph 依赖的极简管理内核（由 AST 测试强制校验），提供 `Manager`/`Servant`、`/api/v1/*`、SSE、`/metrics`、插件注册中心与 `os.Root` 沙箱。 |
| **编译期扩展（`pkg/ext/*`）** | 默认全量启用、可通过 `-tags no_xray\|no_nxrpc\|no_ssh\|no_forward\|no_proxy\|no_cluster\|no_admission\|no_graph` 按需裁剪的功能模块。 |
| **Manager / Servant** | 控制面宿主（`Manager`）与数据面执行器（`Servant`），支持进程内模式（`linkMode: 0`，适配嵌入式 SDK）与子进程隔离模式（`linkMode: 1`，`nexxara __servant`）。 |
| **Coordinator（`nexxara-seed`）** | 无 Xray 的基础设施特殊节点，提供 Signal 信令、双端口 UDP Reflector 与零信任 E2EE Relay，作为一等集群节点和永久 Seed 运行。 |
| **永久 Seed vs. 临时成员** | 永久 Seed 在网络分区时被标记为 `ABSENT`（永不自动驱逐），便于网络恢复后脑裂自愈；普通临时成员超时后进入 `OFFLINE` 并在 `2 * leaseTTL` 后自动回收。 |

### 传输层与多路复用
| 术语 | 定义 |
| :--- | :--- |
| **`nexxara` 传输插件** | 以 `streamSettings.network: "nexxara"` 注册的非侵入式 Xray 传输层，将拨号与监听委托给 `nxtransport.Registry`，不改动任何 Xray-core 源码（MPL-2.0 合规）。 |
| **`trimode` 隧道（Tunnel v1）** | 统一 NAT 穿透传输引擎，支持 `p2p_only`（QUIC `nexxara-p2p-v1` 直连）、`hybrid`（E2EE Relay 瞬时连通 + 后台 QUIC P2P 升级与无感回退）和 `relay_only`（强制 E2EE 中继）。 |
| **DemuxPacketConn** | 单 UDP Socket O(1) 报文分路器，在同一个 NAT 端口映射上共享 Reflector（`0x01`）、打洞包（`0x02`）与 QUIC（固定位 `0x40 = 1`）。 |
| **Reflector / Signal** | 双端口防放大 UDP NAT 类型与公网映射探测服务（Reflector）与 WebSocket 候选地址/同步打洞协调器（Signal）。 |
| **E2EE Relay** | 部署在 Coordinator 上的零信任 TCP/WebSocket + TLS 1.3 + `smux` 兜底中继；对端完成端到端 mTLS 认证，Coordinator 仅转发不可解密的密文流。 |
| **`nxrpc`（`nxrpc_forward` / `nxrpc_reverse`）** | 自研多路复用 RPC 与字节流传输（`nexxara_v1_*` 协议头，支持 `aes-256-gcm` / TLS），驱动集群 mTLS 控制面、高速正向数据链路与单向防火墙反向穿透隧道。 |
| **Tunnel v1 流类型（`0x01`–`0x06`）** | `0x01 Data`、`0x02 Admin`（绕过 Xray 的跨 NAT 管理流）、`0x03 Ping`、`0x04 Telemetry`（纯推隐私安全遥测）、`0x05 ChainForward`（零 Xray L4 多跳）、`0x06 EndpointForward`（单节点多出口端点路由）。 |

### 路由、多跳与智能加速
| 术语 | 定义 |
| :--- | :--- |
| **逻辑目标（Logical Target）** | 集群动态解析的目标语法：`egress:<name\|*>`、`service:<name>`、`hop:<name\|*>`、`signal:<name\|*>`、`relay:<name\|*>`、`tag:<t>`、`peer:<id\|name>`，并支持附加 `#<endpoint>` 后缀触发 `0x06` 单节点多出口路由。 |
| **RouteSelector** | 可插拔、参数可调的节点选路算法（`lowest_rtt`、`weighted`、`tag_affinity`、`round_robin`、`random`、`failover` 或通过 `RegisterRouteSelector` 自定义），支持内联参数如 `weighted?rtt_weight=0.7&prefer_tag=hk&max_rtt_ms=150`。 |
| **声明式多跳链（`chain:`）** | 源路由多跳语法（`chain:hop1->hop2->hop3`），支持逻辑目标与每跳独立选路器；中间节点开启 `allowChainForward: true` 后以 `0x05` 零 Xray 转发原始 L4 流。 |
| **覆盖网捷径（Overlay Shortcut）** | `chain:` 模式下的机会式跳数折叠：后台以零中继 `p2p_only` 探测下游跳点，自动将 `C1-S1-S2-S3-C2` 折叠为 `C1 -p2p- S2 -relay- C2` 或 `C1 -p2p- C2`，UDP 劣化时无缝回退至完整链路。 |
| **防抖动退避（Anti-Flapping Backoff）** | 防止弱网下 P2P 与 Relay 频繁震荡的指数退避机制；当操作系统网络切换时通过 `NotifyNetworkChange()` 立即清零并重探测。 |

### 集群治理、安全与嵌入
| 术语 | 定义 |
| :--- | :--- |
| **松散 AP 联邦（Loose AP Federation）** | 基于 `nxrpc` TLS 1.3 mTLS + `ReverseRpc`（支持 `outbound_only` 单向内网）的去中心化最终一致集群控制面；脑裂期间各分区独立保持可路由。 |
| **CRDT LWW `(Epoch, Seq)`** | 基于节点自签名 `ClusterRouteRecord` 的无冲突最后写入胜出收敛机制，墓碑优先级严格满足 `REVOKED > LEFT > ONLINE > ABSENT > OFFLINE`。 |
| **多算法集群 CA 与签名 CRL** | 支持 `Ed25519`（默认）、`ECDSA`（`P-256`/`P-384`）及外部 OpenSSL `RSA`（`>= 2048-bit`，拒绝弱密钥）的离线根 CA 与单调递增签名吊销列表（`crl.json`）。 |
| **三级零信任治理** | **Tier 1**（`visibility`: `none\|summary\|instances`，按需拉取只读摘要）；**Tier 2**（经 `POST /proxy/auth/login` 换取受 `stepUpTtlMinutes`/`stepUpIdleMinutes` 强控的短期空闲吊销 `nxs1.*` 票据，或无状态 `X-Target-Authorization` 透传）；**Tier 3**（目标显式开启 `trustAdminCert` 时的可选 Admin CA 共识）。单节点会话同样支持 `api.sessionIdleMinutes` 服务端滑动空闲吊销。 |
| **`os.Root` 沙箱** | Go 1.27 标准库内核级文件系统句柄，将所有配置读写删严格限制在 `localDir` 内，根绝路径穿越与符号链接逃逸。 |
| **`GraphDocument` / `MeshGraphSpec`** | 双向可视化拓扑与配置编排模型，可将单节点画布与多节点组网蓝图编译为经校验的原生 Xray YAML 配置包。 |
| **`sdk/` 与 `examples.FS`** | 面向外部宿主的框架无关 Go / JSON 句柄嵌入 SDK（`node.Handler()`、`StartNodeJSON`）以及可选的 `embed.FS` 场景配置库。 |
