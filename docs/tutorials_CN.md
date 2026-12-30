# Nexxara-core 使用教程与集成指南

[English](tutorials.md) | **中文**

本教程带你一步步跑通 Nexxara 最常见的 6 类工作流：从单节点原生 Xray 部署、多形态裁剪编译，到多 Seed PKI 松散联邦集群，以及如何将 `Nexxara-core/sdk` 嵌入外部 Web 或跨平台客户端宿主。

---

## 教程 1：多形态二进制编译

Nexxara-core 从单一入口（`cmd/nexxara`）出发，借助 opt-out 模式的 `no_*` Go 构建标签按需裁剪产出不同定位的二进制：

```bash
# 一键编译全部三种标准形态至 ./bin/
make build-all

# 单独编译某一形态：
make build        # bin/nexxara      (~41 MB) 全量节点：Layer 1+2 + Xray + nxrpc + SSH + Forward + Proxy + Cluster + Admission + Graph
make build-seed   # bin/nexxara-seed (~16 MB) 无 Xray 集群 Seed / 信令 / 中继 + 原生 Forward/Proxy/SSH + Admission + Graph
make build-core   # bin/nexxara-core (~12 MB) 极简 Layer 1+2 微内核
```

### 一键安装与系统服务托管（Linux systemd/OpenRC、macOS launchd、Windows Service）

```bash
# 交互式安装向导（自动检测本地离线二进制或从 GitHub Releases 下载并校验 SHA256SUMS）
sudo sh deploy/install.sh -i --local ./bin/nexxara

# 无人值守离线安装 + 注册并启动系统服务 + 自定义管理 API 监听地址
sudo sh deploy/install.sh --local ./bin/nexxara --service --api-listen 127.0.0.1:5202 -y

# 或直接通过已安装的二进制托管为系统服务（无需额外脚本）
sudo nexxara service install -i
```

---

## 教程 2：单节点原生 Xray 代理

```bash
# 1. 交互式引导初始化工作区（-i，支持选节点角色并实时预览生效配置）或直接指定 --role
./bin/nexxara init ./workspace -i
# 或非交互初始化（--role standalone|seed|member|leaf）：
./bin/nexxara init ./workspace --role standalone --listen 127.0.0.1:5202 --preset none

# 远程 SSH 下随时查看参考模板、局部增量编辑或生成哈希凭据：
./bin/nexxara config template full
./bin/nexxara config edit -c ./workspace/manager.yaml
./bin/nexxara config hash --algo argon2id

# 2. 严格体检 manager.yaml + 业务配置（查未知字段/哈希格式/安全/证书/端口冲突）并输出人话生效预览
./bin/nexxara config check -c ./workspace/manager.yaml
./bin/nexxara config validate --local ./workspace

# 3. 启动节点管理器（自动读取 manager.yaml 中的 api.listenAddr 与 TLS 配置；也可用 -e / --tls / --cert / --key 覆盖）
./bin/nexxara serve -c ./workspace/manager.yaml

# 4. 使用账号密码登录并将签名 Session Bearer 令牌保存到本地 CLI 上下文
./bin/nexxara login --endpoint 127.0.0.1:5202 --user admin --pass "<password>" --save-ctx local

# 5. 查看运行实例、本机五元组会话与实时 SSE 指标
./bin/nexxara --ctx local instance ls
./bin/nexxara --ctx local node status
./bin/nexxara --ctx local node watch --topics metrics,instance
```

---

## 教程 3：部署无 Xray 公网集群核心节点（`nexxara-seed`）

在公网服务器部署轻量级无 Xray 的 **Cluster Seed** 节点（`bin/nexxara-seed`），统一单端口通过 TLS 1.3 / QUIC ALPN 承载集群控制面、NAT 探测、E2EE 中继与 Join Token 入网（`nexxara-cluster/1`、`nexxara-probe/1`、`nexxara-relay/1`、`nexxara-enroll/1`）：

```bash
# 公网服务器交互式初始化 Seed 工作区（自动创建 CA + Seed 证书并开启 signal/relay 能力）
./bin/nexxara-seed init -i ./seed-ws --role seed
./bin/nexxara-seed config check -c ./seed-ws/manager.yaml
./bin/nexxara-seed serve -c ./seed-ws/manager.yaml
```

查看集群成员并解析动态逻辑出口：

```bash
./bin/nexxara cluster status
./bin/nexxara cluster nodes
./bin/nexxara cluster resolve "egress:*"
```

---

## 教程 4：生产级松散联邦集群（一键 Join Token 入网 / 离线 CA + 多 Seed + 单向内网）

### 方式 A：Join Token 一键安全入网（推荐，零手工传证书）

在 Seed 节点初始化时自动生成 CA 与证书（或在 `manager.yaml` 顶层 `identity.caKeyPath` 指定 CA 私钥），随后通过单条 `nexxara join` 完成新节点入网（经集群统一端口 `ALPN: nexxara-enroll/1` + CA SHA-256 指纹固定防中间人攻击，私钥永远留在节点本地）：

```bash
# 1. 在 Seed 节点一键初始化（或用 -i 交互向导选择 2=seed），默认自动初始化 CA 与 Seed 证书，然后启动：
./bin/nexxara-seed init ./seed-ws --role seed --listen 127.0.0.1:5202 --advertise seed.example.com:5203
./bin/nexxara-seed serve -c ./seed-ws/manager.yaml

# 2. 在 Seed 上签发一次性/限时入网令牌（member 或 leaf）：
./bin/nexxara --ctx seed cluster invite --tier member --name hk-exit-01 --ttl 3600 --uses 1
./bin/nexxara --ctx seed cluster invite --tier leaf --name laptop-01 --ttl 3600 --uses 1

# 3. 在目标新机器上一条命令完成本地密钥生成、CA 验签取证与 manager.yaml + runtime/cluster.yaml 生成：
./bin/nexxara join nxj1.<token> ./member-ws --preset exit
./bin/nexxara serve -c ./member-ws/manager.yaml
```

### 方式 B：离线集群 CA 手工签发（高安全冷存储场景，绝不在 Seed 存放 `ca.key`）

#### 第 1 步：初始化离线集群 CA（务必将 `ca.key` 离线冷保存！）

支持默认 `Ed25519`、企业级 `ECDSA (P-256/P-384)` 以及外部 OpenSSL 生成的 `RSA (>= 2048-bit)` CA：

```bash
./bin/nexxara ca init --cluster prod-mesh --out ./offline-ca --ttl-days 3650

# 分别签发 Seed 核心、骨干 Member 与不可信 Leaf 客户端的席位证书
./bin/nexxara ca sign --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --key ./seed1.key --name seed-1 --tier seed --infra signal,relay --ttl-days 365 --out ./seed1.crt

./bin/nexxara ca sign --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --key ./egress-hk.key --name egress-hk --tier member --infra hop --ttl-days 365 --out ./egress-hk.crt

./bin/nexxara ca sign --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --key ./leaf-c1.key --name leaf-c1 --tier leaf --ttl-days 90 --out ./leaf-c1.crt
```

#### 第 2 步：部署 3 台 Cluster Seed（`nexxara-seed serve -c manager.yaml`）
- 仅向各对端分发公钥 `ca.crt` 及各自专属的 `.key` / `.crt`（绝不下发 `ca.key`）。
- 在 3 台 Seed 的 `manager.yaml` 中配置不可变启动项（`cluster.tier: seed`、`cluster.listen`、`cluster.capabilities.{signal,relay}.enable: true`），并在 `<localDir>/runtime/cluster.yaml` 中配置热更新运行时项（`seeds`、`acls`、`reachability: public`），3 台 Seed 的 `seeds` 互相指向（包含自身地址会自动安全跳过）。
- 若发生网络分区（如 `{S1, S2}` 与 `{S3}` 断开），两侧子集群均可继续独立服务，失联 Seed 被标记为 `absent` 而不会被驱逐；网络恢复后，通过 CRDT LWW `(Epoch, Seq)` 与单调递增的 CA 签名 CRL 自动完成全网一致收敛。

### 通用运维操作：单向内网、跨节点运维与多跳链

#### 接入严格单向出网（`outbound_only`）的内网节点
在 `<localDir>/runtime/cluster.yaml` 中设置 `reachability: outbound_only`，并在 `manager.yaml` 中省略 `cluster.listen`。节点会主动向 Seed 发起外连并注册主备 `nxrpc.ReverseRpc` 通道——企业防火墙零入站端口开放！

#### 通过入口节点运维联邦集群

```bash
# 查看集群健康状态、分区情况与 CRL 版本
./bin/nexxara --ctx entry cluster status
./bin/nexxara --ctx entry cluster nodes

# Tier-1：按需拉取目标节点监控摘要（严格遵守目标的 cluster.visibility: none|summary|instances）
./bin/nexxara --ctx entry cluster summary <target-peer-id>

# 动态解析逻辑 Xray 路由目标（自动跳过 absent / left / revoked 对端）
./bin/nexxara --ctx entry cluster resolve egress:* --selector lowest_rtt

# Tier-2：换取受目标节点强控的短期空闲吊销提权会话票据（入口节点绝不保存目标节点凭据！）
STEPUP_TOKEN=$(curl -sS -X POST \
     -H "Authorization: Bearer <entry-token>" \
     -H "Content-Type: application/json" \
     -d '{"bearerToken":"<target-node-token>"}' \
     http://127.0.0.1:5202/api/v1/cluster/nodes/<target-peer-id>/proxy/auth/login | jq -r '.token')

# 使用短期提权票据执行跨节点管理，退出后立即吊销
curl -H "Authorization: Bearer <entry-token>" \
     -H "X-Target-Authorization: Bearer ${STEPUP_TOKEN}" \
     http://127.0.0.1:5202/api/v1/cluster/nodes/<target-peer-id>/proxy/node/status
curl -X POST -H "Authorization: Bearer <entry-token>" \
     -H "X-Target-Authorization: Bearer ${STEPUP_TOKEN}" \
     http://127.0.0.1:5202/api/v1/cluster/nodes/<target-peer-id>/proxy/auth/logout

# 动态入网准入治理（黑名单/白名单与 TTL 临时隔离，立即触发在线踢出）
./bin/nexxara --ctx entry admission blacklist add <peer-id> --ttl 1h --reason "rate abuse"
./bin/nexxara --ctx entry admission blacklist ls
./bin/nexxara --ctx entry admission blacklist rm <peer-id>

# 离线吊销失陷节点并将 crl.json 投放给任意一台 Seed（全网单调自动同步）
./bin/nexxara ca revoke --ca-cert ./offline-ca/ca.crt --ca-key ./offline-ca/ca.key \
  --crl ./crl.json --peers <compromised-peer-id>
```

#### 声明式多跳链与自动 P2P 捷径折叠

实现 `C1 -> S1 -> S2 -> S3 -> C2` 且**所有中间跳（`S1..S3`）零 Xray 实例运行**：
1. 为中间跳对端（`S1`、`S2`、`S3`）签发含 `hop` 授权的 CA 证书，并在各自的 `<localDir>/runtime/cluster.yaml` 中开启 `hop: { enable: true }`。
2. 将 `C1` 的 Xray 出站 `nexxaraSettings.target` 设为 `"chain:hop:s1->hop:s2->hop:s3->egress:*"`（或显式 PeerID 链）。
3. 在 `mode: hybrid` 下，`C1` 先经完整链瞬时打通，后台自动使用零中继 `p2p_only` 探测下游跳点（`C2`、`S3`、`S2`），自动将流量折叠为半直连（`C1 -p2p- S2 -> C2`）或全直连（`C1 -p2p- C2`），并在直连劣化时无感回退至完整链路。

---

## 教程 5：双向可视化图编排（Graph）

```bash
# 拉取完整运行时拓扑（包含标准 Xray 客户端、本地实例、Signal/Relay 与集群节点）
./bin/nexxara --ctx entry graph topology -o json

# 离线编译并校验单实例编排图
./bin/nexxara graph compile -f ./instance-graph.json -o json

# 将多节点 MeshGraphSpec 拆分为逐节点原生 Xray YAML 配置包（零越权）
./bin/nexxara graph mesh-compile -f ./mesh-graph.json -o json
```

---

## 教程 6：在外部宿主中嵌入 `Nexxara-core/sdk`

`github.com/peakedshout/Nexxara-core/sdk` 提供两种干净、与前端框架完全解耦的嵌入方式，无需在核心仓库引入任何前端或跨语言工具链：

### 6.1 模式 A — Go HTTP 服务直接挂载（`node.Handler()`）

任意外部 Go Web 服务只需导入 `sdk` 及所需的 `pkg/ext/*` 插件，把 `node.Handler()` 挂载到 `/api/v1/` 和 `/metrics`，再在同端口的 `/` 挂载静态前端即可：

```go
package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"net/http"

	"github.com/peakedshout/Nexxara-core/sdk"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/admission"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/forward"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/nxrpc"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/proxy"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/ssh"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
)

//go:embed web/dist/*
var webDist embed.FS

func main() {
	node, err := sdk.NewNode(sdk.NodeOptions{
		ConfigPath:   "./workspace/manager.yaml",
		ForceBuiltin: true, // 进程内模式
		// 省略 ListenAddr -> 纯 http.Handler() 挂载！
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := node.Start(context.Background()); err != nil {
		log.Fatal(err)
	}
	defer node.Stop()

	subFS, _ := fs.Sub(webDist, "web/dist")
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", node.Handler())
	mux.Handle("/metrics", node.Handler())
	mux.Handle("/", http.FileServer(http.FS(subFS)))

	log.Println("Nexxara web host listening on 127.0.0.1:8080")
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", mux))
}
```

前端启动时调用 `GET /api/v1/info`，依据返回的 `apiVersion`、`minApiVersion`、`features[]` 与 `extensions[]` 动态协商兼容性和展示功能面板。

### 6.2 模式 B — 跨语言句柄式 JSON 桥接（`sdk/bridge.go`）

移动端或受沙箱限制的跨语言宿主（如 `cgo` `-buildmode=c-shared` `.so`/`.dylib`/`.dll`、`gomobile` Android AAR / iOS XCFramework 或桌面外壳）通常禁止启动子进程（`linkMode: 1`），且更适合跨语言边界仅传递简单字符串。

`sdk/bridge.go` 暴露了 5 个纯 Go JSON/字符串生命周期函数（`StartNodeJSON`、`StopNode`、`NodeInfoJSON`、`NodeStatusJSON`、`ValidateConfigJSON`），外部 `cgo` / `gomobile` 封装层只需约 20 行胶水代码即可导出：

```go
// StartNodeJSON 强制 ForceBuiltin=true (linkMode=0)，并在省略 listenAddr 时自动监听 127.0.0.1:0。
respJSON, err := sdk.StartNodeJSON(`{
  "configPath": "/app/data/manager.yaml"
}`)
// respJSON => {"handleId":"<uuid>","info":{"apiVersion":"1.0","addr":"127.0.0.1:43127","extensions":[...]}}
```

启动后，宿主直接通过 `http://127.0.0.1:43127/api/v1/*` 与 SSE `/api/v1/events` 交互——**本地嵌入运行时、局域网节点与远程 Web 部署 100% 复用同一套 OpenAPI HTTP/SSE 客户端，彻底免去逐接口重复编写 FFI 绑定**。
