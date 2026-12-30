# 06 — 在外部宿主中嵌入 `Nexxara-core/sdk`

[English](README.md) | **中文**

`github.com/peakedshout/Nexxara-core/sdk` 允许外部项目零耦合嵌入 Nexxara 运行时，而无需向核心仓库引入任何 UI 框架或跨语言工具链：

1. **Go HTTP 服务嵌入（`sdk.NewNode` + `node.Handler()`）**：将 `/api/v1/*` 与 `/metrics` 直接挂载到宿主自己的 `http.ServeMux`，零额外端口占用，同端口 `/` 提供前端静态资源。
2. **跨语言 JSON 句柄桥接（`sdk.StartNodeJSON` / `sdk.StopNode` / `sdk.NodeInfoJSON`）**：纯 Go JSON 字符串生命周期接口，外部封装层可轻松通过 `cgo`（`-buildmode=c-shared`）、`gomobile` 或 IPC 导出。
3. **API 兼容性自发现**：宿主启动时请求 `GET /api/v1/info`（检查 `apiVersion` 与 `minApiVersion`），自动完成前后端协议版本协商。
