# Nexxara-core 典型场景示例库（`examples.FS`）

[English](README.md) | **中文**

本目录包含可直接运行且**经 CI 持续校验**的典型 Nexxara-core 部署配置模板与架构说明。

每个场景子目录均包含：
- `manifest.json` — 面向 UI 模板库、配置向导及多语言翻译流程的机器可读元数据（`id`、`category`、`title`、`summary`、`requiredExtensions`、`files`）。
- `README.md` — 拓扑示意图、设计取舍与分步启动命令。
- 可运行配置文件（`manager.yaml`、`service/*.yaml`、原生 `xray.json` 或 Go 代码），均由 `go test ./examples` 持续验证。

## 场景目录

| 场景 ID | 分类 | 核心亮点 |
| :--- | :--- | :--- |
| `01-single-node-native-xray` | `single-node` | 标准原生 Xray（`VLESS+WS`、`SOCKS5`、`HTTP`、`blackhole` 路由）+ 外部 `xrayFile` 引用 |
| `02-p2p-hybrid-mesh` | `mesh` | Cluster Seed（`nexxara-seed`）+ 双节点统一 ALPN 集群数据总线组网（`hybrid` 模式：QUIC P2P 自动升级 + E2EE Relay 兜底） |
| `03-nat-reverse-tunnel` | `nat-traversal` | 两种 NAT 穿透方案对比：加密 `nxrpc_reverse`（单向防火墙）与原生 Xray `reverse`（`portal`/`bridge`） |
| `04-cluster-federation-ha` | `cluster` | 多 Seed 三层席位（`seed`/`member`/`leaf`）集群（`nexxara-seed` Seed + `egress:*` 逻辑路由、ACL 票据与自动故障转移） |
| `05-multihop-chain-p2p-shortcut` | `multihop` | 声明式 `chain:hop:s1->hop:s2->egress:*` 多跳链：中间跳通过 `runtime/cluster.yaml` 开启 `hop.enable: true` 实现零 Xray 转发 + 动态 P2P 捷径折叠 |
| `06-embedded-sdk-host` | `sdk` | 在外部 Go HTTP 宿主（`node.Handler()`）或跨语言桥接（`sdk.StartNodeJSON`）中嵌入 `Nexxara-core/sdk` |

## 通过 `embed.FS` 以编程方式消费示例库

外部项目（Web 面板、桌面/移动端外壳、文档门户或部署脚手架）可直接导入本包，而**不会增加核心二进制体积**：

```go
package main

import (
	"fmt"
	"github.com/peakedshout/Nexxara-core/examples"
)

func main() {
	scenarios, _ := examples.List()
	for _, sc := range scenarios {
		fmt.Printf("[%s] %s — %s\n", sc.ID, sc.Title, sc.Summary)
		readme, _ := examples.ReadFile(sc.ReadmePath)
		_ = readme // 渲染、翻译或导出模板
	}
}
```
