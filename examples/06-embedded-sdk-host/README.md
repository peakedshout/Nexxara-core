# 06 — Embedding `Nexxara-core/sdk` in External Hosts

**English** | [中文](README_CN.md)

`github.com/peakedshout/Nexxara-core/sdk` lets external projects embed the Nexxara runtime without coupling `Nexxara-core` to any UI framework or cross-language toolchain:

1. **Go HTTP Host (`sdk.NewNode` + `node.Handler()`)**: Mount `/api/v1/*` and `/metrics` directly onto your own `http.ServeMux` with zero extra ports, serving your UI assets from `/`.
2. **Cross-Language JSON Bridge (`sdk.StartNodeJSON` / `sdk.StopNode` / `sdk.NodeInfoJSON`)**: Pure-Go handle-based JSON API that external wrappers can expose via `cgo` (`-buildmode=c-shared`), `gomobile`, or IPC.
3. **API Compatibility Guard**: Check `GET /api/v1/info` (`apiVersion` & `minApiVersion`) on startup to negotiate frontend/backend compatibility cleanly.
