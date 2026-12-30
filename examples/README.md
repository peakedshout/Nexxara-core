# Nexxara-core Scenario Examples (`examples.FS`)

**English** | [中文](README_CN.md)

This directory contains runnable, **CI-validated** configuration templates and architectural guides for common Nexxara-core deployments.

Every scenario directory includes:
- `manifest.json` — machine-readable metadata (`id`, `category`, `title`, `summary`, `requiredExtensions`, `files`) for UI catalogs, template wizards, and i18n/translation workflows.
- `README.md` — topology diagram, design rationale, and step-by-step commands.
- Runnable config files (`manager.yaml`, `service/*.yaml`, native `xray.json`, or Go code) continuously verified by `go test ./examples`.

## Scenario Catalog

| Scenario ID | Category | Highlights |
| :--- | :--- | :--- |
| `01-single-node-native-xray` | `single-node` | Standard upstream Xray (`VLESS+WS`, `SOCKS5`, `HTTP`, `blackhole` routing) + external `xrayFile` |
| `02-p2p-hybrid-mesh` | `mesh` | Cluster Seed (`nexxara-seed`) + two nodes over unified ALPN cluster data bus (`hybrid` P2P QUIC auto-upgrade + E2EE Relay fallback) |
| `03-nat-reverse-tunnel` | `nat-traversal` | Two NAT penetration patterns side-by-side: encrypted `nxrpc_reverse` (one-way firewall) & native Xray `reverse` (`portal`/`bridge`) |
| `04-cluster-federation-ha` | `cluster` | Multi-Seed 3-tier (`seed`/`member`/`leaf`) cluster (`nexxara-seed` Seed + `egress:*` logical routing, ACL grants & failover) |
| `05-multihop-chain-p2p-shortcut` | `multihop` | Declarative `chain:hop:s1->hop:s2->egress:*` with zero-Xray cluster `hop.enable: true` middle hops + dynamic P2P shortcuts |
| `06-embedded-sdk-host` | `sdk` | Embedding `Nexxara-core/sdk` in an external Go HTTP host (`node.Handler()`) or cross-language bridge (`sdk.StartNodeJSON`) |

## Consuming Examples Programmatically via `embed.FS`

External projects (Web dashboards, desktop/mobile shells, documentation translators, or deployment tools) can import this package directly without bloating core binaries:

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
		_ = readme // render, translate, or export
	}
}
```
