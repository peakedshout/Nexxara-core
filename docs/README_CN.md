# Nexxara-core 文档索引

[English](README.md) | **中文**

欢迎阅读 **Nexxara-core**（`github.com/peakedshout/Nexxara-core`）官方文档。

## 指南与参考文档

| 文档 | 面向读者 | 核心内容 |
| :--- | :--- | :--- |
| [术语手册、核心概念与配置心智模型](glossary-and-concepts_CN.md) | 所有用户与架构评估者 | 完整术语表、路由/DNS/OS 能力边界、密码学 `PeerID` 唯一标识、`tier`/`infra`/`exports` 与 `tags` 正交边界、Tunnel v1 基线与 RFC 拓展准则、9 大正交插件面、单节点与集群配置对照 |
| [使用教程与集成指南](tutorials_CN.md) | 运维人员与集成开发者 | 6 大常见场景手把手指南：多形态编译、单节点原生 Xray、无 Xray 的 `nexxara-seed` 集群核心节点、生产级多 Seed PKI 联邦集群与 Join Token 入网、双向可视化图编排、嵌入 `sdk/`（Go `http.Handler` 与跨语言 JSON 桥接） |
| [配置参考手册](configuration-reference_CN.md) | 运维人员 | `manager.yaml` 与 `service/*.yaml` 全字段说明（内联原生 Xray、外部 `xrayFile`、`nexxaraSettings`、逻辑路由与多跳 `chain:`、`identity`、`cluster`、`admission`、`api`、`logger`、`os.Root` 沙箱与环境变量） |
| [模块化微内核与松散联邦集群设计](modular-kernel-and-cluster-design_CN.md) | 核心开发者 | 四层微内核架构、`no_*` 编译期构建标签、`seed`/`signal`/`relay`/`hop` 基础设施能力、`nxrpc` TLS 1.3 mTLS + `ReverseRpc` 主备控制面、CRDT LWW `(Epoch, Seq)` 脑裂自愈与三级集群信任模型 |
| [集群身份席位、对外供给模型与客户端强控架构规范](cluster-identity-and-governance-design_CN.md) | 架构师与核心开发者 | 五维正交集群模型、`tier`（`seed`/`member`/`leaf`）三层治理席位、`infra`（`signal`/`relay`/`hop`）与 `exports`（`egress`/`service`）供给规范、严格 fail-closed 失锚清场、Seed 签名踢出广播、时钟偏移加固与 `leaf` 三层强控方案 |
| [安全架构、集群 PKI 与可视化图设计](security-and-topology-design_CN.md) | 安全审计与前端开发者 | 四平面权限隔离、多算法 CA 与签名 CRL、滑动空闲会话吊销、`os.Root` 路径沙箱与防 SSRF、Tier-1/2/3 跨节点代理、结构化 `/api/v1/logs`、仅限本机的五元组会话观测与双向 Graph 编排 |
| [可运行场景示例库（`examples.FS`）](../examples/README_CN.md) | 运维人员与外部宿主开发者 | 6 套经 CI 自动校验的典型部署模板（单节点原生 Xray、三模 P2P 组网、NAT 反向穿透、高可用联邦集群、多跳链与 P2P 捷径、SDK 嵌入），通过可选 `examples.FS` (`embed.FS`) + `manifest.json` 对外暴露 |
| [OpenAPI 3.0.3 接口规范](../api/openapi.yaml) | Web / 移动端 / SDK 开发者 | 完整的 HTTP REST + SSE `/api/v1/*` 接口契约 |
| [第三方开源许可声明](../THIRD_PARTY_LICENSES.md) | 合规审计 | MPL-2.0 非侵入式 Xray-core 隔离合规声明与第三方依赖列表 |
