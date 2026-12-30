# Nexxara-core 集群身份席位、对外供给模型与客户端强控架构规范

[English](cluster-identity-and-governance-design.md) | **中文**

> **状态**：集群基线设计（Canonical Cluster Baseline v1.0）  
> **核心原则**：**五维正交建模 · 三层席位主权 · 最小可见性 · 零信任叶端管控 · Seed 脉冲锚定防分裂 · 数据面直连不绕 Seed · 节点主权隔离**

---

## 1. 架构定位与总称规范

Nexxara-core 集群控制面将“**受信任基础设施骨干**”与“**不可信终端叶端接入**”纳入同一套严密的零信任模型：
- 骨干成员间保持高可用、去中心化 CRDT 路由同步与多 Seed 脑裂自愈；
- 终端客户端以 `leaf` 席位接入，严格受控于最小路由视图、短期签名能力票据与信令闸门；
- 业务数据面在验票放行后于源/目标 `Peer` 间直接建立（P2P / `nxrpc` / 授权多跳链），不经 `seed` 转发业务流量。

### 术语总称约定
- **泛指任意一台运行 Nexxara 并接入网络的实例**：中文统一称 **节点 / 对端**，英文统一用 **`Peer`**（与 `PeerID` 一一对应）。
- **中间治理席位**统一称 **`member`**，不与泛称混淆。
- **终端叶节点**统一称 **`leaf`**，`endpoint` 专指传输层数据端点（`DataEndpoints` / `EndpointKey`）。
- **集群外标准代理客户端**（如 v2rayN、Shadowrocket、mihomo 等直接连入本机原生 Xray 入站的客户端）称为 **`external`（集群外终端）**，不属于任何集群席位。

---

## 2. 五维正交属性模型

任意一个集群 `Peer` 均由 **5 个严格正交的维度** 完整描述，互不重叠、不可混用：

| 维度 | 规范字段 | 语义 / 回答的问题 | 可信来源与约束 | 规范取值 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 集群席位** | `tier` *(单选)* | **“你在组织里的信任等级与权力边界？”** | **Cluster CA 证书硬签发**（`urn:nexxara:tier:<tier>`），严禁节点自报升级 | `seed` \| `member` \| `leaf` |
| **2. 基础设施供给** | `infra` *(多选)* | **“你为集群通网提供哪些底层能力？”** | 仅 `seed` / `member` 可声明；CA 证书绑定 `urn:nexxara:infra:<cap>` | `signal`, `relay`, `hop` |
| **3. 业务出口供给** | `exports` *(清单)* | **“你对外暴露哪些可被路由的出口或服务？”** | 节点按本机实际出站/服务声明；`leaf` 自动续期临时暴露须 ACL 开启 `allowTempExport: true` | `[]Export`（`kind: egress \| service`） |
| **4. 网络可达性** | `reachability` *(单选)* | **“物理网络上别人能否直连你？”** | 物理网络配置或探测 | `public` \| `nat` \| `outbound_only` |
| **5. 运维标签与引擎特性** | `tags` / `features` | **“你在哪/归哪组？”** & **“编译启用了哪些模块？”** | `tags` 为自由运维/选路标签；`features` 由 `kernel.Registry` 只读自动上报 | `tags`: `hk`, `home`, `entry`...<br>`features`: `xray`, `forward`, `proxy`, `ssh`, `cluster`... |

> [!IMPORTANT]
> **核心解耦原则**
> 1. **`reachability`（网络可达性） ≠ `tier`（信任席位）**：部署在纯内网的长期受信任 NAS 主机无公网 IP（`reachability: outbound_only`），但其席位仍为 **`member`**，仅在传输层采用主备 `ReverseRpc` 与 P2P/Relay 穿透，不因无公网 IP 而降级为 `leaf`。
> 2. **本地入站与消费方无须协议角色**：一台 `Peer` 是否开放本机入站接入 `external` 终端属于本地配置形态（可用自由标签 `tag:entry` 标注）；不对外提供业务出口的 `Peer` 直接配置 `exports: []`。
> 3. **运维管理权与集群席位完全正交**：加入集群（乃至担任 `seed`）绝不自动授予其他 `Peer` 的本地管理权；远程管理始终由目标 `Peer` 本地 `adminPeers` / 独立 `adminCaCert` / Tier-2 Step-Up Auth 单独裁决。

---

## 3. 三层集群席位规范（`tier`）

集群内严格划分为 **3 个互斥席位**：

| 席位 (`tier`) | 中文定名 | 组织定位 | 路由表视图与传播权 | 供给能力约束 | 主权与治理边界 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`seed`** | **种子节点 / 核心成员** | **主席台 / 常任理事** | 持有全量路由表；骨干 CRDT 同步；负责**裁剪下发 `leaf` 视图** | `infra` 可选；`exports` 可选（**不强制承担业务传输**） | 集群永久锚点（失联标 `absent` 不驱逐）、防脑裂、签发集群脉冲 / ACL 策略 / 短期能力票据 / `PeerKickNotice` 踢出广播、传播 CRL |
| **`member`** | **成员节点 / 正式成员** | **圆桌正式成员** | 持有全量路由表；参与骨干 CRDT 同步与路由扩散 | `infra` 可选（`signal`、`relay`、`hop`）；可直接发布 `exports` | 受信任骨干成员；**依附于 `seed` 脉冲锚定**，无权脱离 `seed` 分裂集群或篡改全局 ACL |
| **`leaf`** | **叶端节点 / 接入听众** | **旁听席 / 持证访客** | **只读订阅裁剪后的路由子集**；**严禁写入/传播全局 CRDT 路由表** | **严禁任何 `infra`**；默认 `exports: []`（动态临时暴露须 ACL 授权 `allowTempExport: true`） | 默认不可信；只能在健康 `seed` / `member(signal)` 落点旁听；连接业务出口必须携带短期签名票据 |

### 3.1 `seed` 与 `signal` / `relay` 的正交组合
- **生产推荐核心形态**：`tier: seed` + `infra: ["signal", "relay"]` + `exports: []`（`nexxara-seed` 无 Xray 形态）。控制面与业务代理物理隔离，同时提供信令与 E2EE 中继兜底。
- **区域拓展根茎形态**：`tier: member` + `infra: ["signal", "relay"]` + `exports: []`。在多地域分担 NAT 反射、P2P 信令、E2EE 中继与 `leaf` 裁剪路由代理，但不具备 `seed` 的集群主权。
- **单机全能形态**：`tier: seed` + `infra: ["signal", "relay", "hop"]` + `exports: [egress:...]`，小规模部署时一机兼容全部职责。

### 3.2 Seed 脉冲强锚定、严格 Fail-Closed 失锚清场与防逃逸机制
为确保 mTLS 集群内绝不发生“失联后数据面逃逸”或“拉黑后既有 P2P 偷跑”，系统对 `member` 与 `leaf` 统一实施**不可关闭的严格控制面强锚定**：
1. **短重启高可用窗口（`< SeedLostTTL`，默认 `60s`）**：Seed 短暂重启或网络瞬断期间，既有 P2P/直连数据流不中断。
2. **失锚超时严格 Fail-Closed 清场（`> SeedLostTTL`）**：一旦 `member`（含 `member(signal)`）或 `leaf` 超过 `SeedLostTTL` 未收到来自已准入 Seed 的新鲜脉冲（或 `leaf` 本地相对 Grant 寿命到期），立即进入 **`degraded` 降级态** 并执行 `enforceDegradedTeardown()`：
   - **强制切断全部活跃数据流、P2P/直连/中继复用会话、活跃中继配对以及已接入的 `leaf` ReverseRpc 与临时暴露**；
   - **拒绝一切出站拨号、入站数据流、P2P 撮合/接单、中继加入与 `leaf` 订阅续签（返回 `CLUSTER_DEGRADED`）**；
   - 仅当再次收到经准入确认的新鲜 Seed 脉冲时自动恢复（未通过远端准入的传输层重连绝不刷新存活心跳）。
3. **Seed 签名全集群瞬时踢出广播（`cluster.kick_peer` / `PeerKickNotice`）**：Seed 踢出或拉黑节点时，使用 Ed25519 私钥签发防重放 `PeerKickNotice`，通过直连 RPC 与 `ReverseRpc` 广播至全集群在线节点（并尽力向目标节点自身投递自清场通知）。收件节点立即切断与被踢节点的全部活跃连接，并拦截直连无票据绕过、踢出前旧票据及跨 Seed 票据，直至原踢出 Seed 签发踢出后的新票据/Grant 或本机相对 TTL 到期。
4. **按签发者隔离的跨节点时钟偏移加固**：通过低 RTT `rpcSync`/`rpcPing` 响应中的 `ServerTime` 估算并记录每个可信 Seed/Signal 签发者的时钟偏移（安全封顶 `±15m`，超 `10s` 输出限频 `WARN` 校时告警），使短票据、Grant、踢出广播与 `leaf` 存活期全面免疫跨节点墙钟偏差。

---

## 4. 两类对外供给模型（`infra` 与 `exports`）

### 4.1 基础设施供给（`infra`）
面向集群连通与协同的底层能力，**仅 `seed` 与 `member` 可声明**：
1. **`signal`（信令能力）**：提供 P2P 打洞信令交换、NAT 反射探测（`auxProbe`）、Pairwise ACL 信令闸门以及面向 `leaf` 的裁剪路由视图分发。
2. **`relay`（中继能力）**：提供独立连接端到端加密保底中继（`nexxara-relay/1` / `nexxara-e2ee-mux/1`，中继节点零解密权限）。
3. **`hop`（多跳跳板能力）**：显式声明允许接受 `0x05 ChainForward` 请求作为 `chain:` 多跳链中间转发跳（在 `runtime/cluster.yaml` 配置 `hop.enable: true` 且证书需含 `--infra hop`）。**默认关闭**，防止越权跳板滥用。

### 4.2 业务出口供给（`exports` —— `map[PeerID][]Export`）
路由表的业务核心即 **`PeerID -> []Export`** 的映射。一台 `Peer` 可暴露 0 个、1 个或多个差异化出口：

```yaml
exports:
  - kind: egress          # 公网泛域名/IP 落地出口
    name: hk-residential
    endpointKey: out-hk1  # 绑定本机 Xray outbound / 0x06 EndpointForward 标识
    tags: ["hk", "isp-hkt"]

  - kind: egress
    name: hk-datacenter
    endpointKey: out-hk2
    tags: ["hk", "dc"]

  - kind: service         # 私有/内网定向应用服务
    name: nas
    protocol: tcp
    endpointKey: svc-nas
    address: 192.168.1.10
    port: 5000
    tags: ["home", "lan"]
```

- **逻辑路由寻址语法**：
  - `egress:<name>`（精确匹配出口名）或 `egress:*` / `egress:any`（匹配任意 `kind: egress` 出口，可叠加选择器参数如 `egress:*?selector=weighted&prefer_tag=hk`）
  - `service:<name>`（匹配 `kind: service` 出口并自动携带 `targetEndpoint`）
  - `hop:<tag|name|peer|*>`（仅匹配在线且声明 `infra: ["hop"]` 的节点）
  - `signal:<tag|name|peer|*>` / `relay:<tag|name|peer|*>`（匹配在线且声明 `infra: ["signal"]` 或 `["relay"]` 的节点）
  - `tag:<tag>`、`peer:<peerID|nodeName>`
  - 多跳链 `chain:hop:sg->egress:us`（所有中间跳强制校验目标声明了 `infra: ["hop"]`）

---

## 5. `leaf` 客户端强控架构与数据面闭环

```mermaid
flowchart TB
    subgraph Control["核心主权层 (tier: seed)"]
        S["tier: seed · infra: [signal, relay]<br/>全量CRDT · 签名脉冲 · ACL策略 · 短期能力票据签发 · CRL"]
    end

    subgraph Backbone["骨干层 (tier: member)"]
        C["拓展根茎<br/>tier: member · infra: [signal, relay]<br/>失锚即降级 · Pairwise ACL闸门 · 裁剪视图代理"]
        H["跳板节点<br/>tier: member · infra: [hop]<br/>显式 0x05 多跳许可"]
        E["业务出口节点<br/>tier: member · exports: [egress:hk, service:nas]<br/>离线公钥验票放行"]
    end

    subgraph Edge["叶端接入层 (tier: leaf · 不可信)"]
        L["客户端 c1<br/>tier: leaf · infra: [] · exports: []<br/>仅持裁剪视图 + Seed签名短期票据"]
    end

    S <-->|"CRDT骨干同步 + 签名策略包 + CRL"| C
    S <-->|"CRDT骨干同步 + CRL"| H
    S <-->|"CRDT骨干同步 + CRL"| E

    C -->|"① 仅下发裁剪路由子集 + Seed签名短期票据<br/>(拒收 leaf 写入全局 CRDT)"| L
    L -.->|"② P2P打洞 / Relay 必经 Pairwise ACL 闸门"| C
    L ==>|"③ 携带短期票据直连目标 Export<br/>(数据面不绕 Seed)"| E
    L ==>|"或按策略走授权多跳链"| H
    H ==> E
```

### 5.1 `leaf` 落点限定规则
- **仅 `seed` 与声明 `infra: ["signal", "relay"]` 且处于健康态的 `member` 接受 `leaf` 订阅路由**；
- 不含 `coordinator` 的普通业务 `member` 一律拒绝 `leaf` 的 `cluster.sync` / `cluster.reverse` 请求；
- 在所有合法且健康的落点中，`leaf` 可按延迟自由就近挂靠并自动故障切换；因所有落点执行同一份由 `seed` 签名的 ACL 策略包且票据由 `seed` 签发，切换落点不影响策略一致性。若 ACL 指定 `allowSignals`，则进一步限定高敏 `leaf` 允许挂靠的落点集合。

### 5.2 三道硬性管控防线
1. **防线 1：证书席位硬绑定与 CRDT 写入隔离**
   - Cluster CA 签发 `urn:nexxara:tier:seed|member|leaf` 与可选 `urn:nexxara:infra:signal|relay|hop` URI SAN。
   - mTLS 握手阶段从已验签证书提取权威 `tier`；当调用方为 `leaf` 时，`cluster.sync` 严禁合并其推送的任何路由记录进入全局 CRDT。
2. **防线 2：基于策略的裁剪路由视图（Scoped Route View）**
   - `seed` 维护并签名传播 `ClusterPolicyBundle`（包含版本号、ACL 规则列表与 `seed` Ed25519 签名）。
   - 响应 `leaf` 同步时，服务端按 ACL 仅构造该 `leaf` 被授权可见的最小节点与出口子集（同一 `member` 上未授权的 `Export` 也会被精确剔除），并隐藏所有未授权 `member` 及其他 `leaf`。
3. **防线 3：数据面强制授权与秒级断流**
   - **短期签名能力票据（`ClusterCapabilityGrant`）**：由 `seed` 私钥签发（默认 TTL 10 分钟，随心跳自动续签；若 `leaf` 挂在 `member(signal)` 上，由该协调器向在线 `seed` 代理请票——天然保证失锚降级后无法续票）。票据包含 `subPeerId`、`allowExports`、`allowHops`、`quota`、`policyVersion`、`expiresAt` 与 Ed25519 签名。目标 `member` 直接使用本地 CRDT 路由表中 `tier == seed` 节点的已验证公钥**零状态离线验票**，无需维护静态客户端名单。
   - **Coordinator 信令 Pairwise ACL + 断控即断流（Control-Tethered P2P）**：`coordinator` 在转发打洞信令与建立 E2EE Relay 前校验 `srcPeer -> dstPeer` 策略；策略变更或 `SignedCRL` 撤权后，断开控制面连接即可秒级触发既有隧道 fail-closed 断流。
   - **纯踢出、动态准入与密码学吊销三层解耦**：`DELETE /api/v1/cluster/leaves/{peerId}` 仅为**纯断连原语**（撤销临时出口并触发 `kernel.KickPeer` 同步切断集群与 Coordinator 隧道）；动态重连拦截（黑名单 `denylist`、白名单 `allowlist`、可选 TTL 与工作区持久化）严格收口于可插拔的 `ext/admission` 插件（`/api/v1/admission/*` 与 `nexxara admission`，经 `kernel.PeerAdmissionHook` + `kernel.KickPeer` 协同）；离线 CA `SignedCRL` 始终作为不可绕过的密码学吊销底线。

### 5.3 特例：`leaf` 临时服务的受控代理发布
当 `leaf` 需要临时共享本地服务且 ACL 显式允许 `allowTempExport: true` 时：
1. `leaf` 向所连健康 `seed` / `member(signal)` 提交临时出口注册请求；
2. 上游校验权限后，仅在其**本地受控代理表**中登记该临时 `Export`（不写入全局骨干 CRDT），生命周期绑定该 `leaf` 的在线反向会话（断线自动撤销）；
3. 仅向 ACL 明确授权的消费方裁剪视图中注入该临时 `Export`。

---

## 6. 典型部署画像对照表

| 实际机器 | `tier` | `infra` | `exports` | `reachability` | 建议 `tags` | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **核心控制/协调机**（`nexxara-seed`） | `seed` | `["coordinator"]` | `[]` | `public` | `["core", "region-a"]` | 纯控 + 信令 + E2EE 兜底，不承载 Xray 业务流量（生产推荐） |
| **区域拓展根茎**（`nexxara-seed`） | `member` | `["coordinator"]` | `[]` | `public` | `["ap-east"]` | 分担区域打洞、Relay 与 `leaf` 裁剪视图分发，失锚自动降级 |
| **外部客户端接入网关** | `member` | `[]` | `[]` | `public` | `["entry", "cn"]` | 本机开原生 Xray 入站接 `external` 客户端，消费集群 `exports` |
| **专线多跳中转机** | `member` | `["hop"]` | `[]` | `public` | `["iepl", "sg"]` | 专职 `chain:` 中间跳板或审计卡点 |
| **香港落地出口机** | `member` | `["hop"]` | `[egress:hk-home, egress:hk-dc]` | `public` | `["hk"]` | 兼任跳板并暴露多个差异化公网出口 |
| **家庭/公司内网 NAS** | `member` | `[]` | `[service:nas, service:git]` | `outbound_only` | `["home", "lan"]` | 受信任主机，无公网 IP 仍属 `member`，穿透暴露私网服务 |
| **员工/用户客户端 `c1`** | `leaf` | `[]` | `[]` | `nat` / `outbound_only` | `["dev-team"]` | 不可信叶端，仅持裁剪视图与 `seed` 签名短期票据直连授权出口 |
| **单机全能节点** | `seed` | `["coordinator", "hop"]` | `[egress:default]` | `public` | `["all-in-one"]` | 小规模/个人场景一机承载全部职责 |
