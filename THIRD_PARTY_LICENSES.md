# Third-Party Licenses & Compliance Notice

Nexxara-core separates its microkernel and native extensions from the optional embedded Xray engine via compile-time build tags:

- **`nexxara-seed`** (`-tags "no_xray no_nxrpc"`) and **`nexxara-core`** (`-tags "no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy"`) contain **zero `xray-core`, zero MPL-2.0, zero LGPL, and zero GPL dependencies** (strictly permissive MIT / BSD / Apache-2.0 packages).
- **`nexxara`** (full build with `!no_xray`) embeds unmodified upstream `github.com/xtls/xray-core` isolated strictly inside `pkg/dataplane/xrayadapter` (enforced by `TestXrayCoreImportBoundary` & `TestMPL20NonInvasiveCompliance`). Downstream distributors of the full `nexxara` binary should note the MPL-2.0 notice and upstream transitive copyleft dependencies listed below.

## Direct Core Dependencies

| Module | Purpose | License | Upstream Source |
| :--- | :--- | :--- | :--- |
| `github.com/xtls/xray-core` | Optional unmodified embedded L4/L7 proxy & routing engine (isolated in `pkg/dataplane/xrayadapter`, omitted when `-tags no_xray`) | **MPL-2.0** | https://github.com/XTLS/Xray-core |
| `github.com/quic-go/quic-go` | Direct UDP/QUIC cluster control, P2P transport & stream multiplexing | **MIT** | https://github.com/quic-go/quic-go |
| `github.com/xtaci/smux` | TCP Direct/P2P & E2EE Relay stream multiplexing | **MIT** | https://github.com/xtaci/smux |
| `github.com/spf13/cobra` | `nexxara` CLI command tree | **Apache-2.0** | https://github.com/spf13/cobra |
| `github.com/vmihailenco/msgpack/v5` | `nxmsg.FastBytes` binary codec | **BSD-2-Clause** | https://github.com/vmihailenco/msgpack |
| `github.com/pelletier/go-toml/v2` | TOML config loader/encoder | **MIT** | https://github.com/pelletier/go-toml |
| `go.yaml.in/yaml/v4` | YAML config loader/encoder | **MIT / Apache-2.0** | https://github.com/yaml/go-yaml |
| `github.com/jedib0t/go-pretty/v6` | Human-readable CLI tables | **MIT** | https://github.com/jedib0t/go-pretty |
| `golang.org/x/{net,crypto,time,sync,sys,text}` | Standard extended Go networking, SSH & crypto | **BSD-3-Clause** | https://go.googlesource.com |
| `google.golang.org/protobuf` | Protocol Buffers runtime for embedded Xray-core configuration (omitted when `-tags no_xray`) | **BSD-3-Clause** | https://github.com/protocolbuffers/protobuf-go |

## Transitive Copyleft Dependencies (Full `nexxara` Binary Only, via `github.com/xtls/xray-core`)

The following modules are NOT imported directly by Nexxara-core and are completely absent from `nexxara-seed` and `nexxara-core`, but are transitively linked into the full `nexxara` binary through `github.com/xtls/xray-core`:

| Module | License | Upstream Source |
| :--- | :--- | :--- |
| `github.com/sagernet/sing-shadowsocks` | **GPL-3.0-or-later** | https://github.com/SagerNet/sing-shadowsocks |
| `github.com/juju/ratelimit` | **LGPL-3.0** (with static-linking exception) | https://github.com/juju/ratelimit |

## MPL-2.0 Notice (`github.com/xtls/xray-core`)

`github.com/xtls/xray-core` is licensed under the Mozilla Public License Version 2.0 (https://mozilla.org/MPL/2.0/).
Nexxara-core imports `github.com/xtls/xray-core` as an unmodified Go module without modifying any MPL-2.0 covered source file. The unmodified source code for the exact version listed in `go.mod` is available at https://github.com/XTLS/Xray-core.
