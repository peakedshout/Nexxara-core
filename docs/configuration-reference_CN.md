# Nexxara-core 配置参考手册

[English](configuration-reference.md) | **中文**

Nexxara 配置加载器原生支持 **YAML（`.yaml` / `.yml`）**、**JSON（`.json`）** 和 **TOML（`.toml`）**。每个配置文件均包含严格的 `_nexxara` 类型标签（`manager` 或 `service`），并在加载时强制校验。

> **工作区内核沙箱（`os.Root`）**：`manager.yaml` 与 `service.yaml` 中引用的所有相对路径（如 `xrayFile`、`keyPath`、`certPath`、`caCertPath`、`crlPath` 以及配置编辑器的读写删路径）均通过 Go 1.27 `os.OpenRoot` 严格限制在 `localDir` 目录内。任何 `../` 路径穿越、绝对路径越界或逃逸符号链接都会在操作系统内核层被直接拦截。

---

## 1. 节点管理配置（`manager.yaml`）

```yaml
_nexxara: manager

localDir: ./workspace                     # 受 os.Root 沙箱约束的工作区根目录
addr: 127.0.0.1:0                         # 内部 Manager <-> Servant nxrpc 绑定地址（仅 linkMode == 1 使用；linkMode == 0 采用零 Socket 进程内直调）
key: "<32-hex-chars-aes256-key>"          # 内部 Manager <-> Servant AES-256-GCM 密钥（留空自动生成）
timeout: 3000                             # 实例启动超时时间（毫秒）
linkMode: 0                               # 0 = 进程内 Builtin（零内部 TCP Socket，移动端/嵌入式必需），1 = 子进程隔离（nexxara __servant）
servantBin: ""                            # linkMode == 1 时可选指定 nexxara 可执行文件路径

# 管理面 HTTP/HTTPS REST + SSE + Prometheus API（/api/v1/*, /metrics）
api:
  listenAddr: 127.0.0.1:5202              # 管理面 HTTP/HTTPS 监听地址（默认 127.0.0.1:5202；CLI -e / NEXXARA_ENDPOINT 优先级更高）
  tls: false                              # 是否开启管理面 HTTPS（配置 certFile/keyFile 时自动启用；CLI --tls/--cert/--key 可覆盖）
  certFile: ""                            # 可选 TLS 证书文件路径（相对路径以 localDir 为基准解析）
  keyFile: ""                             # 可选 TLS 私钥文件路径（相对路径以 localDir 为基准解析）
  username: admin                         # 启用 POST /api/v1/auth/login 与 BasicAuth
  password: "argon2id:$argon2id$..."      # 支持 argon2id:<phc>（推荐）、bcrypt:<hash>、sha256:<hex>、plain:<值> 或明文（用 `nexxara config hash` 生成）
  bearerToken: "sha256:<64-hex>"          # 静态 Authorization: Bearer <token>（支持 sha256:<hex>、argon2id:、bcrypt:、plain: 或明文）
  sessionSecret: ""                       # 登录会话 HMAC-SHA256 签名密钥（留空随机生成）
  sessionTtlMinutes: 720                  # 会话绝对有效期上限（默认 12 小时）
  sessionIdleMinutes: 0                   # 可选服务端强制滑动空闲吊销时长（分钟，0 表示不强制；超期自动永久吊销 jti）
  corsOrigins:                            # 允许的浏览器跨域源（放行 Authorization 与 X-Target-Authorization）
    - https://ui.example.com
  metricsPublic: false                    # 默认 false，/metrics 需要鉴权
  allowInsecureNoAuth: false              # 非回环绑定且未配鉴权时默认拒绝启动，除非显式设为 true

# 结构化日志（基于 Go 标准库 log/slog）
logger:
  logLevel: INFO                          # ALL | DEBUG | INFO | WARN | LOG | ERROR | FATAL | OFF
  format: text                            # text（默认）| json
  needStack: false                        # 是否在日志中附加协程调用栈
  needColor: true
  logFile: ""                             # 可选日志文件输出路径（权限 0600，按大小自动轮转）
  maxSizeMb: 20                           # 单日志文件达到该大小（MB）时触发轮转（默认 20，最大 1024）
  maxBackups: 5                           # 最多保留的历史轮转备份文件数（如 .1 .. .5，默认 5）
  bufferLines: 2000                       # 内存结构化日志环形缓冲区容量，供 /api/v1/logs 查询（节点默认 2000 / 实例默认 1000）
  clear: false                            # true 则首次打开时清空，false 则安全追加

# 可选节点动态准入治理插件（ext/admission；通过 -tags no_admission 编译期裁剪）
# 统一拦截集群控制面、信令探测、中继与数据面握手并联动 kernel.KickPeer 实时踢出；
# 通过 /api/v1/admission/* 与 `nexxara admission` 管理，严禁绕过离线 CA SignedCRL 密码学底线。
admission:
  enable: false
  mode: denylist                          # denylist（黑名单模式，默认）| allowlist（白名单模式）
  scopeTiers: []                          # 可选生效层级过滤（如 [leaf]）；留空表示对全部层级生效
  filePath: runtime/admission.json        # 经 os.Root 严格沙箱限定于 <localDir>/runtime/ 的持久化文件
  blacklist: []                           # 初始黑名单条目（{ peerId, reason, expiresAt }）
  whitelist: []                           # 初始白名单条目（{ peerId, reason, expiresAt }）

# 节点唯一权威身份与集群 CA/CRL 信任库（集群控制面、信令、中继与数据总线全局共享）
identity:
  keyPath: ./node.key                     # 位于 localDir 内的 Ed25519 节点身份私钥
  certPath: ./node.crt                    # 集群 CA 签发的节点 X.509 证书
  caCertPath: ./ca.crt                    # 集群根 CA 公钥证书
  caKeyPath: ""                           # 可选：仅在启用 `nexxara cluster invite` 在线签发 Join Token 的 Seed 上填写（离线 CA 模式留空）
  crlPath: ./crl.json                     # 可选 CA 签名吊销列表（同步到内核实时 TrustStore，更新立即踢断全链路）
  clusterToken: ""                        # 未配置 CA 时的开发模式回退口令

# 可选松散联邦集群控制面 —— manager.yaml 仅放【不可变启动项】（修改需重启进程）
# 热可变运行期配置（seeds、tags、reachability、exports、hop、mux、relay 限流、visibility、acls、定时器等）
# 独立存储于 <localDir>/runtime/cluster.yaml，支持 API / CLI / SIGHUP 无重启热生效。
cluster:
  enable: false
  driver: federation                      # federation（内置 AP 驱动）
  clusterName: prod-mesh
  nodeName: hk-01
  tier: member                            # seed | member（默认）| leaf（CA 证书 urn:nexxara:tier: 覆盖此项）
  listen:                                 # URL 监听列表（支持 tcp:// 与 udp://，后项 advertise 省略时自动顺位继承前项主机名与自身端口）
    - addr: tcp://0.0.0.0:5203
      advertise: hk-01.example.com:5203
    - addr: udp://0.0.0.0:5203
  mptcp: false                            # 可选 Linux/Go Multipath TCP（不支持时自动无缝回退普通 TCP；P2P 打洞与 NAT 探测保持普通 TCP）
  capabilities:                           # 显式基础设施端口/能力开关（与集群控制面连接彻底隔离）
    signal:
      enable: false                       # 开启集群鉴权信令与 NAT 探测反射（ALPN: nexxara-probe/1）
      # auxProbe:                         # 可选辅助探测端口（按协议区分 Cone vs Symmetric NAT）
      #   - addr: tcp://0.0.0.0:5205
      #   - addr: udp://0.0.0.0:5205
    relay:
      enable: false                       # 开启独立连接端到端加密中继（ALPN: nexxara-relay/1，永不二次重定向）
```

### 1.1 集群可变运行期配置（`<localDir>/runtime/cluster.yaml`）

所有运行期高频运维项统一存放在 `<localDir>/runtime/cluster.yaml`（受 `os.Root` 沙箱保护，生产环境可将 `manager.yaml` 设为只读挂载）。支持通过 `GET/PUT/PATCH /api/v1/cluster/config`、`POST /api/v1/cluster/config/reload`、`nexxara cluster config get|patch|reload` 或 `SIGHUP` 热生效：

```yaml
tags: [hk, cn2]                           # 自由运维/选路标签
reachability: public                      # public | nat | outbound_only
hop:
  enable: true                            # 显式开启多跳链式转发（leaf 严禁启用）
mux:                                      # 可选数据面多路复用配置（直连/P2P 走 A/C 双方协商最小值）
  enable: true                            # 默认 true；设为 false 拒绝多路复用（退化单流直连）
  profile: balanced                       # low (4/16 流, 512K/2M) | balanced（默认: 8/32, 1M/4M）| high (32/128, 4M/16M)
  # smuxMaxStreams: 8
  # quicMaxStreams: 32
  # streamBufferKB: 1024
  # sessionBufferKB: 4096
  # idleTimeoutSec: 90
# transportPolicy:                        # 可选节点默认数据面传输协议策略（永远不影响 Seed 控制面连接）
#   direct: auto                          # auto | prefer_udp | prefer_tcp | only_udp | only_tcp | deny
#   p2p: auto                             # 如 only_tcp 规避 UDP 限速；prefer_tcp 让 TCP 领先 150ms 起跑
#   relay: auto                           # 如 deny 彻底禁止该节点走中继路径（出入口可按字段覆盖）
# reverseLink:                            # 可选 ReverseRpc 主备双连接控制面策略（热生效）
#   mode: auto                            # auto | dual | cross_anchor | single（默认 auto：优先跨锚点双活，单锚点自动 TCP+QUIC 双栈主备）
#   preferTransport: auto                 # auto | tcp | udp（双栈锚点下优先作为主连接的传输协议）
# controlLink:                            # 可选控制面传输协议、地址自动发现与优先级回切策略（热生效）
#   transport: auto                       # auto | prefer_tcp | prefer_udp | tcp_only | udp_only（tcp_only/udp_only 严格禁切异协议）
#   discoverAddrs: same_scheme            # same_scheme（默认：仅发现与已配 seeds 同协议的地址，避免纯 TCP 配置静默切 UDP）| all（全量发现双栈）| off（严格仅用已配 seeds 顺序）
#   failback: true                        # true（默认：主选种子/优选协议短暂故障恢复后后台探活并自动回切）| false
relay:                                    # 可选中继运行期治理上限（热生效）
  maxBytesPerSec: 0                       # 限速（字节/秒，0 表示不限速）
  maxSessions: 0                          # 最大并发中继会话数（0 表示默认 256）
  # transportPolicy: auto                 # 可选中继服务端转发协议策略（auto|prefer_udp|prefer_tcp|only_udp|only_tcp|deny）
  # mux:                                  # 可选中继侧 mux 上限（中继路径走 A/Relay/C 三方协商最小值）
  #   enable: true
  #   profile: low
visibility: summary                       # Tier-1 远程观测策略：none | summary（默认）| instances
trustAdminCert: false                     # Tier-3 可选 Admin CA 共识（false 时强制要求 X-Target-Authorization）
stepUpTtlMinutes: 60                      # Tier-2 跨节点 /proxy/auth/login 短期接管令牌有效期上限
stepUpIdleMinutes: 15                     # Tier-2 跨节点接管令牌滑动空闲吊销时长
leaseTtlSeconds: 30
syncIntervalSec: 5
seedLostTtlSec: 60                        # member 超过此时间未见新鲜 seed 脉冲则进入 degraded 降级态
grantTtlSeconds: 600                      # seed 签发给 leaf 的短期能力票据有效期
seeds:
  - name: seed-1
    addrs:
      - tcp://seed1.example.com:5203
      - udp://seed1.example.com:5203
exports:                                  # 静态声明的业务出口（业务入站监听 egress:* / service:* 也会自动 Live Export）
  - kind: egress                          # egress（公网出口）| service（私有定向服务）
    name: hk-isp
    tags: [hk]
acls:                                     # 仅在 tier=seed 上配置，自动签名分发给骨干节点
  - id: dev-access
    subjectTags: [dev]
    allowExports: ["egress:hk-isp", "service:internal-nas"]
    allowHops: ["tag:hk"]
    allowTempExport: false                # 设为 true 后，匹配的 leaf 节点启动 service/*.yaml 集群入站会自动登记临时暴露并定期续期（断线/关闭即撤）
    quota: "std-100m"
```

---

## 2. Xray 业务实例配置（`service/*.yaml`）

Nexxara **100% 兼容上游原生 Xray-core 配置**，既可通过顶层 `inbounds` / `outbounds` / `routing`（配合可选 `xray:` 附加段）编写，也可通过 `xrayFile: ./xray.json` 引用外部原生配置文件（受 `localDir` 沙箱约束）。

### 2.1 传输后端声明（`transports[]`）

| `type` | 依赖扩展 | 说明 |
| :--- | :--- | :--- |
| `cluster`（隐式共享） | `ext/cluster` | 节点共享的统一 ALPN 集群数据总线（`nexxara-data/1`，自动 P2P/E2EE 中继切换）；直接在 `nexxaraSettings.backend: "cluster"` 引用，无需在每个 `service/*.yaml` 重复声明 `transports:` |
| `nxrpc_forward` | `ext/nxrpc` | 基于 `tcp`/`tls`/`ws`/`wss`/`quic` 的正向 `nxrpc` 数据流传输 |
| `nxrpc_reverse_server` | `ext/nxrpc` | 公网入口侧，接受内网反向 `nxrpc` 代理注册 |
| `nxrpc_reverse_client` | `ext/nxrpc` | 内网/单向防火墙侧，主动向 `nxrpc_reverse_server` 发起反向注册 |
| `ssh_forward` | `ext/ssh` | 双向 SSH `direct-tcpip` 传输（客户端可直连标准 `sshd` 或 Nexxara 服务端；支持密钥/密码鉴权与 Host Key 钉扎；内嵌服务端严禁 shell/exec） |
| `ssh_reverse_server` | `ext/ssh` | 公网纯转发 SSH 服务端，接收内网 `ssh_reverse_client` 或标准 `ssh -R` 的 `tcpip-forward` 注册并反向拨入 |
| `ssh_reverse_client` | `ext/ssh` | 内网 NAT 侧主动外连公网 `ssh_reverse_server` 或标准 `sshd`，断线自动重连 `tcpip-forward` |

`transports[]` 中 `ssh` 后端配置示例（支持密钥与密码认证及严格 Host Key 校验，内嵌服务端严禁 shell/exec）：

```yaml
transports:
  - name: corp-ssh
    type: ssh_forward              # ssh_forward | ssh_reverse_server | ssh_reverse_client
    ssh:
      address: 203.0.113.10:2222   # 客户端拨号目标地址，或服务端监听地址
      user: nexxara
      keyPath: ./ssh_id_ed25519    # 可选客户端私钥（服务端为 hostKeyPath）
      password: ""                 # 可选密码鉴权（客户端与服务端均支持）
      hostKey: "ssh-ed25519 AAAAC3..." # 钉扎服务端公钥（或使用 knownHostsPath）
      authorizedKeysPath: ./authorized_keys # 服务端允许的客户端公钥列表（纯转发，禁用 shell/exec）
      keepaliveSec: 15
```

### 2.2 非侵入式 `streamSettings.network: "nexxara"` 桥接

可在任意原生 Xray `inbound` 或 `outbound` 中启用（默认直接复用节点共享的 `cluster` 总线，无需每实例写 `transports:`）：

```yaml
_nexxara: service
enable: true
instanceId: entry-gateway
engine: xray

inbounds:
  # 标准上游 Xray 客户端（VLESS/VMess/Trojan/SOCKS/HTTP）始终是一等接入公民
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 1080
    settings:
      udp: true
    sniffing:
      enabled: true
      destOverride: [http, tls]
outbounds:
  - tag: to-exit-pool
    protocol: vless
    settings:
      vnext:
        - address: role.exit.internal
          port: 443
          users:
            - id: "11111111-2222-3333-4444-555555555555"
              encryption: none            # 底层 nexxara 隧道已提供 TLS 1.3 mTLS 端到端加密
    streamSettings:
      network: nexxara
      nexxaraSettings:
        backend: cluster
        endpoint: mesh
        target: "egress:*"                # 动态目标：egress:<name|*> | service:<name> | hop:<spec> | signal:<spec> | relay:<spec> | tag:<t> | peer:<id> | PeerID | chain:<hop1>-><hop2>->...（均支持附加 #<endpoint> 触发单节点多出口路由）
        mode: ""                          # "" = 自动适配（hybrid / relay_only / nxrpc / nxrpc_reverse）
xray:                                     # 可选 Xray 专属扩展（log、dns、policy、fakedns、stats、api 等）
  log:
    loglevel: warning
```

> **声明式多跳链与动态 P2P 捷径（`chain:`）**：
> 将 `target` 设为 `"chain:hop:s1->hop:s2->egress:*"`（或原始 PeerID 列表 `chain:<s1>,<s2>,<c2>`），为中间跳对端（`S1`、`S2`）签发含 `hop` 的 CA 证书并在 `<localDir>/runtime/cluster.yaml` 中开启 `hop: { enable: true }`。中间跳通过集群数据总线转发原始 L4 流，完全无需运行 Xray。在 `hybrid` 模式下，`C1` 先经完整链路立即连通，同时在后台使用纯 P2P 探测下游跳点（`C2`、`S2`），一旦直连 UDP/IPv6 打通即自动折叠为 `C1 -p2p- S2 -relay- C2`、`C1 -p2p- S2 -p2p- C2` 或 `C1 -p2p- C2`，并在 QUIC 劣化时无缝回退至完整链路。

### 2.3 引用外部原生 Xray 配置（`xrayFile`）

```yaml
_nexxara: service
enable: true
instanceId: external-xray
engine: xray
xrayFile: ./xray-configs/edge.json        # 经由 localDir 内的 os.Root 安全加载
```

### 2.4 原生零 VLESS 端口转发（`engine: forward`）

同时支持 `nexxara` 与无 Xray 版 `nexxara-seed`（可通过 `-tags no_forward` 裁剪）。与 `proxy` / `xray` 共用完全统一的顶层 `inbounds` + `outbounds` + `routing` 管道结构。

```yaml
_nexxara: service
enable: true
instanceId: nas-forward
engine: forward
inbounds:
  - tag: nas-in                           # 入口侧：本地 TCP/UDP 监听
    protocol: listen                      # listen | cluster | transport
    listen: "127.0.0.1:15000"
    networks: ["tcp", "udp"]
  - tag: nas-ep                           # 出口侧：向集群总线发布服务端点
    protocol: cluster
    endpoint: "service:nas"
    networks: ["tcp", "udp"]
outbounds:
  - tag: nas-out                          # 拨号集群 service/egress/peer 目标
    protocol: cluster                     # direct | cluster | transport
    target: "service:nas"
    mode: auto                            # auto | direct | p2p | relay
  - tag: local-nas                        # 直连固定本地/内网目标
    protocol: direct
    target: "127.0.0.1:5000"
routing:
  defaultOutbound: nas-out
  rules:
    - inbounds: ["nas-ep"]
      networks: ["tcp", "udp"]
      outbound: local-nas
```

### 2.5 原生轻量代理、嗅探与分流（`engine: proxy`）

同时支持 `nexxara` 与无 Xray 版 `nexxara-seed`（可通过 `-tags no_proxy` 裁剪）。内置 `mixed` / `socks5`（TCP + UDP ASSOCIATE）/ `http` + HTTPS `CONNECT`、`cluster`/`transport` 动态出口入站、可选认证、非破坏性 TLS SNI & HTTP Host 嗅探、域名/CIDR/端口/协议分流、Linux `splice(2)` 直连零拷贝以及防 SSRF 保护。采用与 `forward` / `xray` 一致的顶层 `inbounds` + `outbounds` + `routing` 结构（所有引用的出站均须显式声明，无隐式省略）。

```yaml
_nexxara: service
enable: true
instanceId: edge-proxy
engine: proxy
inbounds:
  - tag: local
    protocol: mixed                       # mixed | socks5 | http | cluster | transport
    listen: "127.0.0.1:10808"
    sniffing:
      enable: true
      routeOnly: false                    # true = 仅用于分流与日志，拨号保留原 IP
  - tag: hk-egress-in                     # 出口侧：在集群总线上接收 egress:hk 代理流
    protocol: cluster
    endpoint: "egress:hk"
    networks: ["tcp", "udp"]
    defaultOutbound: direct
outbounds:
  - tag: hk
    protocol: cluster
    target: "egress:hk"
    mode: auto
  - tag: direct
    protocol: direct                      # 自由直连出口（支持 blockPrivate / allowedDomains / blockedDomains）
    blockPrivate: true                    # 防 SSRF（同时拦截私网/回环 IP 与 DNS 重绑定）
  - tag: block
    protocol: block
routing:
  defaultOutbound: hk
  domainStrategy: AsIs                    # AsIs（默认，不做隐式 DNS 解析）| IPOnDemand（命中 CIDR/geoip 规则时按需解析域名）
  rules:
    - inbounds: ["local"]
      cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "geoip:private", "geoip:cn"]
      outbound: direct
    - domains: ["geosite:cn", "ext:corp.dat:internal"]
      outbound: direct
    - domains: ["keyword:ads", "geosite:category-ads-all"]
      outbound: block
```

### 2.6 节点级 Geo 资产（`<workspace>/geodata/`）

`engine: xray` 与原生 `engine: proxy`（含零 Xray 依赖的 `nexxara-seed`）共享存放在 `<workspace>/geodata/`（`os.Root` 沙箱隔离）中的标准 V2Ray/Xray `.dat` 规则文件：
- **二进制档位与能力自发现**：`/api/v1/assets/geo*` 属于 Layer 3 扩展能力，仅在编译了 `proxy` 或 `xray` 扩展时启用（`nexxara` 与 `nexxara-seed`），客户端可通过 `GET /api/v1/info` 的 `"geo-routing"` 能力探测；极简核心 `nexxara-core`（`no_xray` + `no_proxy`）不包含该端点（返回 `404`）。
- **全新节点前置条件与 `domainStrategy` 说明**：所有 `geoip:`（含 `geoip:private`）、`geosite:` 与 `ext:` 引用均需在启用服务前先将对应 `.dat` 文件上传至 `<workspace>/geodata/`（草稿配置设为禁用时可先保存，无需预置 `.dat`）。默认 `domainStrategy: AsIs` 下，域名类请求（SOCKS5 域名 / HTTP `CONNECT` 域名）不会触发 DNS 解析，因此不会命中 `cidrs`/`geoip:` 规则；如需对域名按需解析并命中 `geoip:`/CIDR 规则，请设置为 `domainStrategy: IPOnDemand`（注意本机 DNS 解析延迟与隐私权衡）。
- **严格离线安全边界**：Nexxara-core 绝不主动访问外网拉取 Geo 文件（同时显式禁用原生 Xray 的 `"geodata"` 外网自动下载块）。请通过 `PUT /api/v1/assets/geo/{name}`（支持 `Content-Encoding: gzip`、`X-Expected-SHA256` 及可选 `X-Geo-Source` / `X-Geo-Tags`，解压上限 32 MiB）或分片上传（`POST /api/v1/assets/geo/{name}/uploads` 可带 `source` / `tags` → `PUT ...?part=N` → `POST .../commit?reload=true`，默认 `1.5 MiB`/片，无缝穿透 `/api/v1/cluster/nodes/{peerId}/proxy` 4 MiB 单次上限）推送与更新。可选来源 `source` 与自定义标签 `tags` 落盘于 `<workspace>/geodata/.meta.json`（与文件 SHA-256 绑定，并支持 `PATCH /api/v1/assets/geo/{name}` 原地修改），便于多控制端无状态读取。
- **支持语法**：
  - `engine: proxy`：`domains` 支持 `exact:`、`full:`、`suffix:`、`domain:`、`keyword:`、`regexp:`、`geosite:<code>[@attr]`、`ext:<file.dat>:<code>[@attr]`（及 `ext-domain:` / `ext-site:`）；`cidrs` 支持 IP/CIDR、`geoip:<code>`、`!geoip:<code>`、`geoip:!<code>`、`ext:<file.dat>:<code>`（及 `ext-ip:`），内部使用 Exact Map + 反转标签 Suffix Trie + 排序合并区间二分 `IPSet`，零分配高频匹配。
  - `engine: xray`：严格按 `<workspace>/geodata/` 解析 `geoip:`、`geosite:` 与 `ext:`（前缀需精确小写；缺失时明确返回 `GEO_ASSET_MISSING`，不静默回退宿主机路径）。

---

## 3. 环境变量与 CLI 参数

| 环境变量 | CLI 参数 | 说明 |
| :--- | :--- | :--- |
| `NEXXARA_LANG` / `LANG` | `--lang` / `-L` | CLI 显示语言（`en` \| `zh`） |
| `NEXXARA_ENDPOINT` | `--endpoint` / `-e` | 管理 API 地址 `host:port`（默认 `127.0.0.1:5202`） |
| `NEXXARA_TOKEN` | `--token` | `/api/v1/*` 使用的 Bearer / Session 令牌 |
| `NEXXARA_USER` / `NEXXARA_PASS` | `--user` / `--pass` | BasicAuth 凭据 |
