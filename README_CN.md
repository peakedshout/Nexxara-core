# Nexxara-core

[English](README.md) | **中文**

**Nexxara-core**（`github.com/peakedshout/Nexxara-core`）是一个基于 Go `1.27+` 的模块化网络代理、跨 NAT P2P/中继覆盖网与三层联邦集群运行时。既可单机运行多引擎代理/转发服务，也可将分布在不同网络与 NAT 后的节点组成 mTLS 互信集群，提供声明式逻辑路由（`egress:`、`service:`、`chain:`）与零信任入网治理。

## 三种构建产物对比

| 产物 | 编译标签 | 典型体积 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **`nexxara`** | *（默认全量）* | ~41 MB | 全功能入口/网关/出口节点（嵌入式原生 Xray + `nxrpc` + `ssh` + `forward` + `proxy` + 集群 + 准入 + 图引擎） |
| **`nexxara-seed`** | `-tags "no_xray no_nxrpc"` | ~19 MB | 公网集群 Seed / Signal / E2EE Relay 核心节点，或零 Xray 依赖的轻量 `forward` / `proxy` / `ssh` 节点（零 GPL/MPL 依赖） |
| **`nexxara-core`** | `-tags "no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy"` | ~14 MB | 极简 Layer 1+2 微内核底座，适合自定义 SDK 嵌入与按需裁剪 |

## 快速开始

### 方式一：预编译 Release / 一键交互安装

可直接从 [GitHub Releases](https://github.com/peakedshout/Nexxara-core/releases) 下载对应平台压缩包，或在 Linux / macOS 上运行交互式安装脚本：

```bash
curl -fsSL https://raw.githubusercontent.com/peakedshout/Nexxara-core/master/deploy/install.sh | sudo sh -s -- -i
```

Windows（PowerShell）可下载并执行 [`deploy/install.ps1`](deploy/install.ps1)。

### 方式二：源码编译（需要 Go 1.27+）

```bash
# 1. 编译全部 3 种标准产物
make build-all

# 2. 初始化工作区、校验配置并启动服务
./bin/nexxara init -i ./workspace
./bin/nexxara config check -c ./workspace/manager.yaml
./bin/nexxara serve -c ./workspace/manager.yaml

# 3. 验证节点运行状态（在另一个终端）
./bin/nexxara node status
# 或非交互一键初始化带自动集群 CA 的 Seed 节点：
./bin/nexxara-seed init ./seed-ws --role seed --listen 127.0.0.1:5202 --advertise seed.example.com:5203
./bin/nexxara-seed config check -c ./seed-ws/manager.yaml
```

生产环境托管为操作系统后台服务（`systemd` / `openrc` / `launchd` / Windows 服务）可执行 `sudo ./bin/nexxara service install -i`，或使用交互安装脚本 `deploy/install.sh` / `deploy/install.ps1`。

## 核心能力

- **微内核 + 编译期 `no_*` 插件架构**（详见 [架构设计文档](docs/modular-kernel-and-cluster-design_CN.md)）：
  - **Layer 1+2 微内核**（`pkg/kernel`、`pkg/controlplane/*`）：与所有扩展严格解耦。提供多实例 `Manager`/`Servant`（`linkMode: 0` 进程内直调 & `linkMode: 1` 子进程隔离）、全局唯一顶层 `identity:` 与热更新 `TrustStore`、`/api/v1/*` REST + SSE `/api/v1/events` + 节点/实例结构化日志 `/api/v1/logs` + Prometheus `/metrics`、滑动空闲会话吊销（`api.sessionIdleMinutes`）、`os.Root` 工作区沙箱与运行时扩展点（`Authenticator`/`Authorizer`/`AuditSink`/`PeerAdmissionHook`/`StreamInterceptor`/`RouteSelector`）。
  - **原生零 VLESS 引擎与 SSH 传输后端**（`pkg/ext/forward`、`pkg/ext/proxy`、`pkg/ext/ssh`）：默认随 `nexxara` 与 `nexxara-seed` 编译——`engine: forward` 专注 L4 TCP/UDP 端口转发，`engine: proxy` 提供 `mixed`/`socks5`/`http` + TLS SNI/HTTP Host 嗅探 + 轻量分流 + Linux `splice(2)` 零拷贝 + 防 SSRF 自由 `egress`，`ssh_forward`/`ssh_reverse_*` 支持密钥与密码认证及严格主机密钥校验。
  - **非侵入式原生 Xray + `nxrpc`**（`pkg/ext/xray`、`pkg/ext/nxrpc`）：MPL-2.0 隔离在 `pkg/dataplane/xrayadapter` 内的嵌入式 `Xray-core` 引擎，支持顶层 `inbounds`/`outbounds`/`routing`（或外部 `xrayFile:`）、本机有界 `/api/v1/sessions` 与 `streamSettings.network = "nexxara"`。
  - **统一单口 ALPN 三层联邦集群**（`pkg/ext/cluster`）：在单一端口复用 TLS 1.3 / QUIC ALPN（`nexxara-cluster/1`、`nexxara-probe/1`、`nexxara-relay/1`、`nexxara-data/1`、`nexxara-data-mux/1`、`nexxara-e2ee/1`、`nexxara-e2ee-mux/1`、`nexxara-enroll/1`）。支持启动配置（`manager.yaml`）与热更新运行时配置（`runtime/cluster.yaml`）分离、`reverseLink` 主备控制链路冗余、按阶段策略 `transportPolicy`（`direct`/`p2p`/`relay`）、CA 指纹钉扎 Join Token 一键入网（`nexxara cluster invite` / `nexxara join`）、`leaf` 自动续期多出口临时暴露、失锚超时 `seedLostTtlSec` 严格 fail-closed 清场、Seed 签名全集群踢出广播（`PeerKickNotice`）、按签发者隔离的跨节点时钟偏移补偿以及 Tier-1/2/3 跨节点观测与提权鉴权。
  - **可插拔入网准入治理**（`pkg/ext/admission`）：动态黑/白名单、席位分级、TTL 临时封禁、`os.Root` 持久化、`/api/v1/admission/*` 与 `nexxara admission` CLI。
  - **双向可视化图引擎**（`pkg/ext/graph`）：运行时拓扑观测、单实例管道反向编译与多节点 `MeshGraphSpec` 零越权编排编译。
- **对外嵌入 SDK（`sdk/`）**：支持 Go `http.Handler` 直接挂载与跨语言 JSON 句柄桥接（`cgo` / `gomobile`）。

## 仓库目录结构

```text
Nexxara-core/
├── api/openapi.yaml              # OpenAPI 3.0.3 接口契约，面向 Web/桌面/移动端宿主
├── cmd/nexxara/                  # 统一双语 CLI 入口（nexxara / nexxara-seed / nexxara-core）
├── sdk/                          # 对外 Go 与 JSON 句柄嵌入 SDK
├── examples/                     # 经 CI 校验的典型场景配置库（通过 examples.FS 暴露）
├── tests/e2e/                    # 全栈端到端场景矩阵与三产物黑盒测试
├── configs/                      # 开箱即用的服务与节点 YAML 模板
├── deploy/                       # 交互式安装脚本（install.sh / install.ps1）与 Dockerfile
├── docs/                         # 架构设计、安全规范、配置参考、术语手册与使用教程（中英双语）
├── Makefile                      # 多形态编译、质量门禁、测试矩阵、基准压测与发行打包
├── THIRD_PARTY_LICENSES.md       # MPL-2.0 与第三方依赖许可声明
└── pkg/
    ├── kernel/                   # 微内核插件注册表与 AST 依赖边界守卫
    ├── ext/                      # 编译期插件：xray, nxrpc, ssh, forward, proxy, cluster, admission, graph
    ├── controlplane/             # Layer 1+2 管理宿主：command, control, editor, operator, sdk
    ├── dataplane/                # xrayadapter（全仓库唯一允许导入 xray-core 的包）
    ├── transport/                # identity（PKI/CA/CRL）与 nxtransport（含 nxrpcbackend）
    ├── network/                  # nxcore, nxnet, nxquic, nxws, nxfakehttp, nxdummy, nxmsg, nxrpc, nxcmd
    ├── model/                    # 声明式配置、集群模型、事件总线、API 错误、os.Root 沙箱
    └── misc/                     # 编解码（JSON/YAML/TOML）、密码学、idgen、slog 日志、xerror
```

## 验证与打包命令

```bash
make lint          # go vet + 质量门禁（gofmt、文件行数上限、纯英文注释、安装脚本语法）
make test          # 核心与协议层单元测试（-race）
make test-matrix   # 全栈 E2E 场景矩阵测试（-race）
make bench         # 数据面与集群性能基准测试
make release-dist VERSION=v1.0.0   # 全平台 .tar.gz/.zip 发行包 + SHA256SUMS
```

## 文档导航

完整文档索引请参阅 **[docs/README_CN.md](docs/README_CN.md)**：
- [使用教程与集成指南](docs/tutorials_CN.md)
- [配置参考手册](docs/configuration-reference_CN.md)
- [术语手册、核心概念与配置心智模型](docs/glossary-and-concepts_CN.md)
- [可运行场景示例库（`examples.FS`）](examples/README_CN.md)
- [模块化微内核与松散联邦集群设计](docs/modular-kernel-and-cluster-design_CN.md)
- [集群身份席位、对外供给模型与客户端强控架构规范](docs/cluster-identity-and-governance-design_CN.md)
- [安全架构、集群 PKI 与可视化图设计](docs/security-and-topology-design_CN.md)
