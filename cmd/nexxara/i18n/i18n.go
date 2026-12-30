package i18n

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Lang represents a supported CLI display language.
type Lang string

const (
	LangEN Lang = "en"
	LangZH Lang = "zh"
)

var currentLang atomic.Value

func init() {
	currentLang.Store(DetectFromEnvAndArgs(os.Args[1:]))
}

// DetectFromEnvAndArgs resolves the CLI language with precedence:
// --lang / -L flag > NEXXARA_LANG > LC_ALL > LANG > en.
func DetectFromEnvAndArgs(args []string) Lang {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--lang" || a == "-L" {
			if i+1 < len(args) {
				if l, ok := ParseLang(args[i+1]); ok {
					return l
				}
			}
		} else if strings.HasPrefix(a, "--lang=") {
			if l, ok := ParseLang(strings.TrimPrefix(a, "--lang=")); ok {
				return l
			}
		}
	}
	for _, env := range []string{"NEXXARA_LANG", "LC_ALL", "LANG"} {
		if v := os.Getenv(env); v != "" {
			if l, ok := ParseLang(v); ok {
				return l
			}
		}
	}
	return LangEN
}

// ParseLang normalizes a locale string (e.g. "zh_CN.UTF-8", "zh", "en") into Lang.
func ParseLang(s string) (Lang, bool) {
	v := strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.HasPrefix(v, "zh"):
		return LangZH, true
	case strings.HasPrefix(v, "en"):
		return LangEN, true
	default:
		return LangEN, false
	}
}

// Set overrides the active CLI display language.
func Set(l Lang) {
	if l != LangZH {
		l = LangEN
	}
	currentLang.Store(l)
}

// Current returns the active CLI display language.
func Current() Lang {
	if v := currentLang.Load(); v != nil {
		if l, ok := v.(Lang); ok {
			return l
		}
	}
	return LangEN
}

// T translates key using the active language, falling back to English.
func T(key string, args ...any) string {
	l := Current()
	var tmpl string
	if cat, ok := catalogs[l]; ok {
		tmpl = cat[key]
	}
	if tmpl == "" {
		tmpl = catalogs[LangEN][key]
	}
	if tmpl == "" {
		tmpl = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(tmpl, args...)
	}
	return tmpl
}

var catalogs = map[Lang]map[string]string{
	LangEN: {
		"root.short": "Nexxara — modular microkernel, proxy engine & cross-NAT mesh platform",
		"root.long":  "Nexxara orchestrates modular service engines and 3-tier cluster federation over a minimal microkernel with local REST/SSE and Prometheus /metrics management.",

		"group.runtime":   "Runtime & OS Service:",
		"group.workspace": "Workspace & Configuration:",
		"group.ops":       "Node & Instance Operations:",
		"group.ext":       "Extensions & Security:",

		"flag.lang":     "CLI display language [en|zh] (auto-detected from NEXXARA_LANG / LANG)",
		"flag.ctx":      "Saved remote connection context name (~/.nexxara/contexts.yaml)",
		"flag.endpoint": "Node management endpoint host:port (default 127.0.0.1:5202)",
		"flag.token":    "Bearer token for /api/v1/* authentication",
		"flag.user":     "BasicAuth username",
		"flag.pass":     "BasicAuth password",
		"flag.tls":      "Enable HTTPS/TLS for management endpoint",
		"flag.insecure": "Skip TLS certificate verification",
		"flag.output":   "Output format [table|json|yaml|toml]",

		"serve.short":   "Start a Nexxara node manager (REST/SSE, /metrics, and enabled extensions)",
		"serve.config":  "Path to manager.yaml configuration file",
		"serve.cert":    "TLS certificate file for management API (overrides api.certFile)",
		"serve.key":     "TLS private key file for management API (overrides api.keyFile)",
		"serve.started": "Nexxara node listening on %s (REST /api/v1, Prometheus /metrics)",
		"run.short":     "Run a single standalone service config directly without Manager",
		"run.config":    "Path to service.yaml configuration file",
		"version.short": "Show Nexxara version, build profile, and compiled extensions",
		"servant.short": "Internal subprocess servant entrypoint (do not invoke manually)",

		"init.short":            "Initialize a Nexxara workspace with starter configuration presets",
		"init.role":             "Node role template [standalone|seed|member|leaf]",
		"init.preset":           "Sample service preset [none|forward|exit|reverse|nxrpc]",
		"init.listen":           "Management HTTP API listen address written to api.listenAddr",
		"init.cluster_name":     "Cluster name for seed/member/leaf roles (default prod-mesh)",
		"init.node_name":        "Optional node name written to cluster.nodeName",
		"init.cluster_listen":   "Cluster ALPN listen URL(s), comma-separated (e.g. tcp://0.0.0.0:5203,udp://0.0.0.0:5203)",
		"init.advertise":        "Public advertise host:port for seed or public member nodes",
		"init.no_init_ca":       "Skip automatic local CA and Seed certificate bootstrap on --role seed",
		"init.interactive":      "Run interactive guided workspace configuration wizard",
		"init.force":            "Overwrite existing files if present",
		"init.wizard.cancelled": "Workspace initialization cancelled.",
		"init.done":             "Initialized workspace at %s (manager: %s, service: %s)",

		"login.short":    "Authenticate with username/password and obtain a signed session Bearer token",
		"login.save_ctx": "Optional CLI context name to store the issued session token",

		"graph.short":         "Inspect runtime topology graphs or compile visual graphs to service configs",
		"graph.short.noxray":  "Inspect runtime cluster and native engine topology graphs",
		"graph.topo.short":    "Fetch full node runtime & declarative topology graph",
		"graph.inst.short":    "Fetch editable graph for one managed Xray instance",
		"graph.compile.short": "Compile and validate a single-instance GraphDocument JSON offline",
		"graph.mesh.short":    "Compile and validate a multi-node MeshGraphSpec JSON into per-node native Xray configs",
		"graph.file":          "Input graph JSON file path",

		"cluster.short":             "Inspect and operate loose federation cluster membership, routing, and on-demand monitoring",
		"cluster.status.short":      "Show local cluster membership, partition status, and CRL version",
		"cluster.nodes.short":       "List cluster nodes (Seeds, Members, and Xray-less Seed hubs) from the CRDT route directory",
		"cluster.summary.short":     "Pull on-demand monitoring summary from a target cluster node (subject to target visibility)",
		"cluster.resolve.short":     "Resolve a logical target (egress:<name|*>, service:<name>, hop:<spec>, tag:<tag>, peer:<id>) to a healthy peer",
		"cluster.resolve.selector":  "Selection strategy [lowest_rtt|round_robin|failover|weighted|tag_affinity|random]",
		"cluster.leave.short":       "Broadcast a signed graceful-leave tombstone and exit the cluster cleanly",
		"cluster.invite.short":      "Mint a short-lived CA-pinned Join Token on a Seed peer (or revoke an existing one)",
		"cluster.invite.tier":       "Invited peer tier [member|leaf]",
		"cluster.invite.name":       "Optional default nodeName for joining peer",
		"cluster.invite.infra":      "Optional comma-separated infra capabilities [signal,relay,hop] (member only)",
		"cluster.invite.tags":       "Optional comma-separated peer tags",
		"cluster.invite.ttl":        "Join token validity in seconds",
		"cluster.invite.uses":       "Maximum number of enrollments allowed",
		"cluster.invite.cert_ttl":   "Issued peer certificate validity in days",
		"cluster.config.short":      "Inspect or hot-update mutable cluster runtime config (runtime/cluster.yaml)",
		"cluster.config.get":        "Show immutable boot config and live mutable runtime config",
		"cluster.config.reload":     "Reload runtime/cluster.yaml from disk and hot-apply changes",
		"cluster.config.patch":      "Hot-patch mutable cluster runtime fields (--json or --file YAML/JSON)",
		"cluster.config.patch.json": "Inline JSON patch object for runtime cluster fields",
		"cluster.config.patch.file": "YAML/JSON file containing runtime cluster fields to patch",
		"cluster.nat_probe.short":   "Probe external UDP/TCP NAT mapping and P2P readiness via a Signal peer",
		"cluster.invite.revoke":     "Revoke an active Join Token by ID",
		"cluster.invites.short":     "List active Join Token invitations on this Seed peer",
		"join.short":                "Join an existing Nexxara cluster using a Seed-issued Join Token (nxj1...)",
		"join.flag.name":            "Override local nodeName (defaults to invite setting or generated name)",
		"join.flag.api_listen":      "Management API listen address for the generated manager.yaml",
		"join.flag.reachability":    "Network reachability [outbound_only|nat|public]",
		"join.flag.listen":          "Optional cluster listen URL(s) when reachability=public (comma-separated, e.g. tcp://0.0.0.0:5203,udp://0.0.0.0:5203)",
		"join.flag.advertise":       "Optional public advertise host or URL for cluster listen endpoints",
		"join.flag.preset":          "Optional starter Xray service preset [none|forward|exit]",

		"admission.short":           "Manage peer admission governance (denylist/blacklist and allowlist/whitelist)",
		"admission.policy.short":    "Show active peer admission policy and entry counts",
		"admission.setpolicy.short": "Update peer admission mode (denylist|allowlist) and optional tier scope",
		"admission.blacklist.short": "Inspect or mutate the peer blacklist (denylist)",
		"admission.whitelist.short": "Inspect or mutate the peer whitelist (allowlist)",
		"admission.list.short":      "List entries",
		"admission.add.short":       "Add a peer entry (with optional reason and TTL)",
		"admission.remove.short":    "Remove a peer entry",
		"admission.flag.mode":       "Admission mode [denylist|allowlist]",
		"admission.flag.scope":      "Comma-separated tier scope (e.g. leaf,member; empty applies to all tiers)",
		"admission.flag.reason":     "Optional operator reason",
		"admission.flag.ttl":        "Optional expiry TTL in seconds (0 = permanent)",

		"key.short":     "Manage Ed25519 node & admin identity keys",
		"key.gen.short": "Generate a new Ed25519 identity keypair and print its PeerID",
		"key.gen.out":   "Output key file path (default ./node.key)",
		"key.gen.force": "Overwrite existing key file",
		"key.id.short":  "Print the PeerID for an existing Ed25519 key file",
		"key.id.in":     "Input key file path (default ./node.key)",

		"ca.short":         "Manage offline Cluster CA, node role certificates, and signed CRLs",
		"ca.init.short":    "Initialize a new offline Ed25519 Cluster Root CA",
		"ca.init.cluster":  "Cluster identifier embedded into CA & node certs",
		"ca.init.out":      "Output directory for ca.crt and ca.key",
		"ca.init.alg":      "CA key algorithm [ed25519|ecdsa-p256|ecdsa-p384|rsa-2048|rsa-4096]",
		"ca.init.ttl":      "CA validity period in days",
		"ca.ca_cert":       "Path to Cluster CA certificate PEM",
		"ca.ca_key":        "Path to offline Cluster CA private key PEM",
		"ca.sign.short":    "Sign a peer Ed25519 certificate with cluster tier, infra, and TTL",
		"ca.sign.key":      "Peer Ed25519 key path (auto-generated if absent)",
		"ca.sign.name":     "Human-readable peer name embedded in certificate",
		"ca.sign.tier":     "Cluster tier embedded in certificate [seed|member|leaf]",
		"ca.sign.infra":    "Comma-separated infrastructure supplies [signal,relay,hop] (forbidden on leaf)",
		"ca.sign.admin":    "Issue an orthogonal management-plane admin certificate",
		"ca.sign.ttl":      "Peer certificate validity in days",
		"ca.sign.out":      "Output peer certificate PEM path",
		"ca.revoke.short":  "Revoke one or more PeerIDs and sign an updated CRL",
		"ca.revoke.crl":    "Signed CRL JSON file path",
		"ca.revoke.peers":  "Comma-separated PeerIDs to revoke",
		"ca.inspect.short": "Inspect claims embedded in an X.509 node certificate",

		"inst.short":         "Manage service instances lifecycle, traffic, and live logs",
		"inst.ls.short":      "List managed instances, runtime state, and live traffic",
		"inst.start.short":   "Start a managed instance by config path",
		"inst.stop.short":    "Stop a managed instance by config path",
		"inst.restart.short": "Restart a managed instance by config path",
		"inst.reload.short":  "Reload a single instance configuration",
		"inst.logs.short":    "Query buffered instance logs or follow live log stream (-f)",

		"cfg.short":           "Manage, inspect, and validate workspace & service configs",
		"cfg.ls.short":        "List all configuration files in the workspace",
		"cfg.get.short":       "Inspect or checkout a configuration file",
		"cfg.get.full":        "Expand nested URL / xrayFile references",
		"cfg.apply.short":     "Upload/save a local file to a workspace config path",
		"cfg.apply.file":      "Local source file to upload (reads stdin if '-')",
		"cfg.rm.short":        "Delete a workspace configuration file",
		"cfg.mv.short":        "Rename a workspace configuration file (and reload node by default)",
		"cfg.mv.no_reload":    "Skip automatic node reload after renaming",
		"cfg.validate.short":  "Validate configs remotely or offline (including native Xray compilation)",
		"cfg.validate.local":  "Validate a local workspace directory offline without a running node",
		"cfg.validate.file":   "Dry-run validate a single local config file (offline or via remote API)",
		"cfg.validate.tag":    "Filter validation to a specific config tag",
		"cfg.group.local":     "Local Node Config (manager.yaml):",
		"cfg.group.workspace": "Workspace & Service Configs:",
		"cfg.unused.short":    "List unreferenced configuration files",
		"cfg.validate.ok":     "Validation OK (scope: %s)",
		"cfg.validate.failed": "Validation FAILED (scope: %s, %d issue(s))",
		"cfg.check.short":     "Strictly validate manager.yaml and print an effective startup preview",
		"cfg.check.config":    "Path to manager.yaml or workspace directory",
		"cfg.check.failed":    "manager configuration check failed with %d error(s)",
		"cfg.edit.short":      "Interactively edit manager.yaml in place (preserves untouched secrets & comments)",
		"cfg.hash.short":      "Generate a hashed credential (argon2id/bcrypt/sha256) for api.password or api.bearerToken",
		"cfg.hash.algo":       "Hash algorithm [argon2id|bcrypt|sha256|plain]",
		"cfg.hash.stdin":      "Read secret from stdin instead of interactive prompt",
		"cfg.hash.prompt":     "Enter secret to hash: ",
		"cfg.hash.empty":      "secret cannot be empty",
		"cfg.template.short":  "Print a commented manager.yaml template (or query remote /api/v1/templates with --remote)",
		"cfg.template.remote": "Query remote node's /api/v1/templates instead of printing a local manager.yaml template",
		"cfg.saved":           "Saved config: %s",
		"cfg.renamed":         "Renamed config: %s -> %s",
		"cfg.deleted":         "Deleted config: %s",

		"node.short":        "Manage the Nexxara node itself (status, config, reload, watch, stop)",
		"node.status.short": "Show node overview, uptime, and aggregated traffic",
		"node.config.short": "Show active manager configuration",
		"node.reload.short": "Reload all workspace configurations with pre-validation & rollback",
		"node.watch.short":  "Subscribe to real-time SSE /api/v1/events (metrics, instance, cluster)",
		"node.watch.topics": "Comma-separated topics [metrics,instance,cluster]",
		"node.logs.short":   "Query buffered node service logs or follow live log stream (-f)",
		"logs.tail":         "Number of recent matching log entries to return",
		"logs.level":        "Minimum log level filter [debug|info|warn|log|error|fatal]",
		"logs.component":    "Filter log entries by component name",
		"logs.search":       "Case-insensitive substring search in message and attributes",
		"logs.follow":       "Follow live log stream after replaying buffered history",
		"node.stop.short":   "Gracefully stop the running node",

		"ctx.short":     "Manage saved remote connection contexts (~/.nexxara/contexts.yaml)",
		"ctx.ls.short":  "List saved connection contexts",
		"ctx.set.short": "Create or update a named connection context",
		"ctx.use.short": "Set the default active connection context",
		"ctx.rm.short":  "Remove a saved connection context",
		"ctx.saved":     "Saved context %q",
		"ctx.used":      "Active context set to %q",
		"ctx.removed":   "Removed context %q",

		"svc.short":             "Install and manage Nexxara as an OS background service",
		"svc.install.short":     "Install OS service unit/registration for a Nexxara node",
		"svc.uninstall.short":   "Remove OS service registration (preserves config files)",
		"svc.start.short":       "Start the installed Nexxara OS service",
		"svc.stop.short":        "Stop the running Nexxara OS service",
		"svc.restart.short":     "Restart the Nexxara OS service",
		"svc.reload.short":      "Hot-reload the Nexxara OS service configuration (SIGHUP)",
		"svc.status.short":      "Show OS service runtime status",
		"svc.flag.name":         "Service instance name (default: nexxara)",
		"svc.flag.config":       "Path to manager.yaml (default: /etc/nexxara/manager.yaml)",
		"svc.flag.binary":       "Explicit Nexxara binary path (defaults to current executable)",
		"svc.flag.user":         "System user to run the service under (Linux default: nexxara)",
		"svc.flag.init_sys":     "Linux init system [auto|systemd|openrc]",
		"svc.flag.cap_bind":     "Grant CAP_NET_BIND_SERVICE on Linux systemd (allows binding ports <1024 without root)",
		"svc.flag.start":        "Start or restart the service immediately after installation",
		"svc.flag.init":         "Initialize workspace with manager.yaml if config path does not exist yet",
		"svc.flag.preset":       "Workspace preset when --init is set [none|forward|exit|reverse|nxrpc]",
		"svc.flag.api_listen":   "Management API listen address written to api.listenAddr when --init creates manager.yaml",
		"svc.flag.dry_run":      "Print rendered service definition without modifying the system",
		"svc.flag.interactive":  "Run step-by-step interactive service installation wizard",
		"svc.wizard.title":      "Nexxara OS Service Installation Wizard",
		"svc.wizard.hint":       "Press Enter to accept [default] values.",
		"svc.wizard.name":       "Service instance name",
		"svc.wizard.config":     "Config file path (manager.yaml)",
		"svc.wizard.user":       "System user to run service under",
		"svc.wizard.cap_bind":   "Grant CAP_NET_BIND_SERVICE for ports <1024?",
		"svc.wizard.init":       "Auto-initialize workspace if manager.yaml is missing?",
		"svc.wizard.api_listen": "Management API listen address (api.listenAddr)",
		"svc.wizard.preset":     "Initial workspace preset [none|forward|exit|reverse|nxrpc]",
		"svc.wizard.start":      "Start service immediately after installation?",
		"svc.wizard.confirm":    "Proceed with service installation?",
		"svc.wizard.cancelled":  "Service installation cancelled.",
		"svc.installed":         "Installed service %q (%s) -> %s",
		"svc.uninstalled":       "Uninstalled service %q (config files preserved)",

		"col.index":       "#",
		"col.id":          "ID",
		"col.path":        "PATH",
		"col.state":       "STATE",
		"col.event":       "LAST EVENT",
		"col.error":       "LAST ERROR",
		"col.in_traffic":  "INBOUND (R/W)",
		"col.out_traffic": "OUTBOUND (R/W)",
		"col.name":        "NAME",
		"col.current":     "CURRENT",
		"col.endpoint":    "ENDPOINT",
		"col.tag":         "TAG",
		"col.action":      "ACTION",
		"col.ok":          "OK",
		"col.message":     "MESSAGE",
		"msg.ok":          "OK",
		"msg.no_ctx":      "No saved contexts. Use `nexxara context set <name> ...` to create one.",
	},

	LangZH: {
		"root.short": "Nexxara — 模块化微内核、多引擎代理与跨 NAT 组网平台",
		"root.long":  "Nexxara 基于极简微内核与可插拔扩展架构，统一编排多引擎服务实例与三层联邦集群，提供本地 REST/SSE 与 Prometheus /metrics 管理能力。",

		"group.runtime":   "节点运行与系统服务：",
		"group.workspace": "工作区初始化与配置：",
		"group.ops":       "节点与实例运维：",
		"group.ext":       "安全与扩展能力：",

		"flag.lang":     "CLI 显示语言 [en|zh]（默认根据 NEXXARA_LANG / LANG 自动检测）",
		"flag.ctx":      "使用已保存的远程连接上下文名称（~/.nexxara/contexts.yaml）",
		"flag.endpoint": "节点管理接口地址 host:port（默认 127.0.0.1:5202）",
		"flag.token":    "/api/v1/* 管理接口 Bearer 鉴权令牌",
		"flag.user":     "BasicAuth 用户名",
		"flag.pass":     "BasicAuth 密码",
		"flag.tls":      "启用管理接口 HTTPS/TLS",
		"flag.insecure": "跳过 TLS 证书校验",
		"flag.output":   "输出格式 [table|json|yaml|toml]",

		"serve.short":   "启动 Nexxara 节点 Manager（REST/SSE、/metrics 与已启用扩展）",
		"serve.config":  "manager.yaml 配置文件路径",
		"serve.cert":    "管理 API TLS 证书文件路径（覆盖 api.certFile）",
		"serve.key":     "管理 API TLS 私钥文件路径（覆盖 api.keyFile）",
		"serve.started": "Nexxara 节点已监听 %s（REST /api/v1，Prometheus /metrics）",
		"run.short":     "独立运行单个服务实例配置（不启动 Manager）",
		"run.config":    "service.yaml 配置文件路径",
		"version.short": "查看 Nexxara 版本号、构建档位与已编译扩展列表",
		"servant.short": "内部子进程 Servant 入口（请勿手动调用）",

		"init.short":            "初始化 Nexxara 工作区并生成示例配置",
		"init.role":             "节点定位模板 [standalone|seed|member|leaf]",
		"init.preset":           "示例预设场景 [none|forward|exit|reverse|nxrpc]",
		"init.listen":           "写入 api.listenAddr 的管理 HTTP API 监听地址",
		"init.cluster_name":     "集群名称（seed/member/leaf 角色，默认 prod-mesh）",
		"init.node_name":        "可选节点名称（写入 cluster.nodeName）",
		"init.cluster_listen":   "集群统一 ALPN 监听 URL（逗号分隔，如 tcp://0.0.0.0:5203,udp://0.0.0.0:5203）",
		"init.advertise":        "供其他节点连接的公网 advertise 地址（host:port）",
		"init.no_init_ca":       "使用 --role seed 时跳过自动初始化本地集群 CA 与 Seed 证书",
		"init.interactive":      "启动交互式分步工作区配置向导（附生效预览）",
		"init.force":            "覆盖已存在的同名文件",
		"init.wizard.cancelled": "已取消工作区初始化。",
		"init.done":             "工作区初始化完成：%s（manager：%s，service：%s）",

		"login.short":    "使用用户名密码登录节点管理接口并签发 Session Bearer 令牌",
		"login.save_ctx": "可选：将签发出的会话令牌保存到指定 CLI 上下文",

		"graph.short":         "查看运行时拓扑图或将可视化编排图编译为服务配置",
		"graph.short.noxray":  "查看集群与原生数据引擎的运行时拓扑图",
		"graph.topo.short":    "拉取本机完整运行时与配置拓扑图",
		"graph.inst.short":    "拉取单个 Xray 实例的可编辑数据流图",
		"graph.compile.short": "离线编译并校验单实例 GraphDocument JSON",
		"graph.mesh.short":    "离线编译并校验多节点 MeshGraphSpec JSON 为各节点原生 Xray 配置包",
		"graph.file":          "输入图描述 JSON 文件路径",

		"cluster.short":             "查看与管理松散联邦集群成员、逻辑路由与按需监控",
		"cluster.status.short":      "查看本机集群状态、常任节点缺席/分裂状态与 CRL 版本",
		"cluster.nodes.short":       "列出集群 CRDT 路由目录中的全部节点（含常任 Seed、骨干 Member 与无 Xray 核心节点）",
		"cluster.summary.short":     "按需向目标节点拉取监控摘要（受目标节点 visibility 策略约束）",
		"cluster.resolve.short":     "将逻辑目标（egress:<name|*> / service:<name> / hop:<spec> / tag:<tag> / peer:<id>）解析为健康对端",
		"cluster.resolve.selector":  "选路策略 [lowest_rtt|round_robin|failover|weighted|tag_affinity|random]",
		"cluster.leave.short":       "向集群广播已签名的优雅退出墓碑并离开集群",
		"cluster.invite.short":      "在 Seed 节点签发短期防中间人攻击的入网邀请令牌 Join Token（支持子命令 revoke 撤销）",
		"cluster.invite.tier":       "被邀请节点的集群席位 [member|leaf]",
		"cluster.invite.name":       "可选的默认入网节点名称（nodeName）",
		"cluster.invite.infra":      "可选的逗号分隔基础设施供给 [signal,relay,hop]（仅 member 有效）",
		"cluster.invite.tags":       "可选的逗号分隔节点标签",
		"cluster.invite.ttl":        "邀请令牌有效期（秒）",
		"cluster.invite.uses":       "允许最大入网次数",
		"cluster.invite.cert_ttl":   "签发节点证书有效期（天）",
		"cluster.config.short":      "查看或热更新可变集群运行时配置（runtime/cluster.yaml）",
		"cluster.config.get":        "查看不可变启动配置与当前生效的运行时配置",
		"cluster.config.reload":     "从磁盘重新加载 runtime/cluster.yaml 并热生效",
		"cluster.config.patch":      "增量热更新集群运行时字段（--json 或 --file YAML/JSON）",
		"cluster.config.patch.json": "内联 JSON 补丁对象（用于更新集群运行时字段）",
		"cluster.config.patch.file": "包含集群运行时补丁字段的 YAML/JSON 文件路径",
		"cluster.nat_probe.short":   "经由信令节点探测公网 UDP/TCP NAT 映射类型与 P2P 打洞就绪度",
		"cluster.invite.revoke":     "按 TokenID 立即撤销未使用的邀请令牌",
		"cluster.invites.short":     "列出当前 Seed 节点上所有未过期的入网邀请令牌",
		"join.short":                "使用 Seed 签发的 Join Token（nxj1...）一键完成证书签发与入网配置生成",
		"join.flag.name":            "自定义本节点 nodeName（留空则沿用邀请设定或自动生成）",
		"join.flag.api_listen":      "写入 manager.yaml 的管理面 API 监听地址",
		"join.flag.reachability":    "本节点网络可达性 [outbound_only|nat|public]",
		"join.flag.listen":          "可选：reachability=public 时的集群监听 URL（逗号分隔，如 tcp://0.0.0.0:5203,udp://0.0.0.0:5203）",
		"join.flag.advertise":       "可选：集群监听对外宣告的公网域名或 URL",
		"join.flag.preset":          "可选：自动生成初始 Xray 服务模板 [none|forward|exit]",

		"admission.short":           "管理节点动态准入策略（黑名单 denylist 与白名单 allowlist）",
		"admission.policy.short":    "查看当前节点准入策略与黑白名单统计",
		"admission.setpolicy.short": "更新节点准入模式（denylist|allowlist）及生效层级范围",
		"admission.blacklist.short": "查看或管理节点黑名单（denylist）",
		"admission.whitelist.short": "查看或管理节点白名单（allowlist）",
		"admission.list.short":      "列出当前条目",
		"admission.add.short":       "添加节点条目（支持可选原因与过期 TTL）",
		"admission.remove.short":    "移除节点条目",
		"admission.flag.mode":       "准入模式 [denylist|allowlist]",
		"admission.flag.scope":      "逗号分隔的生效层级（如 leaf,member；留空表示全部层级）",
		"admission.flag.reason":     "可选操作原因",
		"admission.flag.ttl":        "可选过期时间（秒，0 表示永久生效）",

		"key.short":     "管理节点与管理员 Ed25519 身份密钥",
		"key.gen.short": "生成新的 Ed25519 身份密钥对并输出 PeerID",
		"key.gen.out":   "密钥输出文件路径（默认 ./node.key）",
		"key.gen.force": "覆盖已存在的密钥文件",
		"key.id.short":  "查看已有 Ed25519 密钥对应的 PeerID",
		"key.id.in":     "密钥文件路径（默认 ./node.key）",

		"ca.short":         "管理离线集群 CA、节点角色证书与签名吊销列表（CRL）",
		"ca.init.short":    "初始化新的离线 Ed25519 集群根 CA",
		"ca.init.cluster":  "写入证书的集群标识名",
		"ca.init.out":      "ca.crt 与 ca.key 输出目录",
		"ca.init.alg":      "CA 密钥算法 [ed25519|ecdsa-p256|ecdsa-p384|rsa-2048|rsa-4096]",
		"ca.init.ttl":      "CA 证书有效期（天）",
		"ca.ca_cert":       "集群 CA 公钥证书 PEM 路径",
		"ca.ca_key":        "离线集群 CA 私钥 PEM 路径",
		"ca.sign.short":    "为对端签发携带集群席位（tier）、基础设施供给（infra）与有效期的 X.509 证书",
		"ca.sign.key":      "对端 Ed25519 私钥路径（不存在则自动生成）",
		"ca.sign.name":     "写入证书的对端名称",
		"ca.sign.tier":     "写入证书的集群席位 [seed|member|leaf]",
		"ca.sign.infra":    "逗号分隔的基础设施供给 [signal,relay,hop]（leaf 禁止声明）",
		"ca.sign.admin":    "签发独立运维平面的管理员证书",
		"ca.sign.ttl":      "证书有效期（天）",
		"ca.sign.out":      "签发出的证书 PEM 路径",
		"ca.revoke.short":  "吊销指定 PeerID 并生成带 CA 签名的新版 CRL",
		"ca.revoke.crl":    "签名 CRL JSON 文件路径",
		"ca.revoke.peers":  "要吊销的 PeerID 列表（逗号分隔）",
		"ca.inspect.short": "查看 X.509 节点证书内嵌的 PeerID/集群/角色声明",

		"inst.short":         "管理服务实例生命周期、流量与实时日志",
		"inst.ls.short":      "列出所有托管实例、运行状态与实时流量",
		"inst.start.short":   "按配置路径启动指定实例",
		"inst.stop.short":    "按配置路径停止指定实例",
		"inst.restart.short": "重启指定实例",
		"inst.reload.short":  "重载单个实例配置",
		"inst.logs.short":    "查询实例历史缓冲日志或实时追踪日志流（-f）",

		"cfg.short":           "管理、查看并校验工作区及服务实例配置",
		"cfg.ls.short":        "列出工作区全部配置文件",
		"cfg.get.short":       "查看或展开指定配置文件",
		"cfg.get.full":        "展开嵌套的 URL / xrayFile 引用",
		"cfg.apply.short":     "上传/保存本地文件到工作区指定配置路径",
		"cfg.apply.file":      "本地源文件路径（传入 '-' 从标准输入读取）",
		"cfg.rm.short":        "删除工作区中的指定配置文件",
		"cfg.mv.short":        "重命名工作区中的指定配置文件（默认自动触发热重载）",
		"cfg.mv.no_reload":    "仅重命名文件，不自动触发节点重载",
		"cfg.validate.short":  "在线或离线校验配置（含原生 Xray 官方编译校验）",
		"cfg.validate.local":  "离线校验本地工作区目录（无需运行节点）",
		"cfg.validate.file":   "干跑校验单个本地配置文件（离线或经远端 API）",
		"cfg.validate.tag":    "仅校验指定配置标签（service/inbound/...）",
		"cfg.group.local":     "本地节点根配置（manager.yaml）：",
		"cfg.group.workspace": "工作区与业务实例配置：",
		"cfg.unused.short":    "排查未被任何服务引用的闲置配置",
		"cfg.validate.ok":     "校验通过（范围：%s）",
		"cfg.validate.failed": "校验失败（范围：%s，共 %d 个问题）",
		"cfg.check.short":     "严格校验 manager.yaml（含未知字段/安全/证书/端口冲突）并打印生效预览",
		"cfg.check.config":    "manager.yaml 文件路径或工作区目录",
		"cfg.check.failed":    "manager.yaml 配置检查失败：发现 %d 个错误",
		"cfg.edit.short":      "交互式局部编辑已有 manager.yaml（保留未改动凭据与注释）",
		"cfg.hash.short":      "生成凭据哈希串（argon2id/bcrypt/sha256）供 api.password / api.bearerToken 使用",
		"cfg.hash.algo":       "哈希算法 [argon2id|bcrypt|sha256|plain]",
		"cfg.hash.stdin":      "从标准输入读取明文凭据",
		"cfg.hash.prompt":     "请输入要哈希的密码或令牌：",
		"cfg.hash.empty":      "凭据不能为空",
		"cfg.template.short":  "打印按节点定位分场景的 manager.yaml 参考模板（加 --remote 查询远端 /api/v1/templates）",
		"cfg.template.remote": "查询远端节点的 /api/v1/templates 服务模板",
		"cfg.saved":           "配置已保存：%s",
		"cfg.renamed":         "配置已重命名：%s -> %s",
		"cfg.deleted":         "配置已删除：%s",

		"node.short":        "管理 Nexxara 节点本身（总览、配置、重载、事件流、停止）",
		"node.status.short": "查看节点总览、运行时间与汇总流量",
		"node.config.short": "查看当前生效的 Manager 配置",
		"node.reload.short": "全量预校验热重载工作区配置（失败自动回滚）",
		"node.watch.short":  "订阅实时 SSE /api/v1/events 事件流（metrics/instance/cluster）",
		"node.watch.topics": "订阅主题列表（逗号分隔：metrics,instance,cluster）",
		"node.logs.short":   "查询节点服务历史缓冲日志或实时追踪日志流（-f）",
		"logs.tail":         "返回最近匹配的日志条数",
		"logs.level":        "最低日志级别过滤 [debug|info|warn|log|error|fatal]",
		"logs.component":    "按组件名过滤日志（如 cluster、api）",
		"logs.search":       "按关键词忽略大小写搜索日志消息与属性",
		"logs.follow":       "回放历史后持续追踪实时日志流",
		"node.stop.short":   "优雅关闭当前节点",

		"ctx.short":     "管理常用远程节点连接上下文（~/.nexxara/contexts.yaml）",
		"ctx.ls.short":  "列出所有已保存的连接上下文",
		"ctx.set.short": "创建或更新命名连接上下文",
		"ctx.use.short": "切换默认生效的连接上下文",
		"ctx.rm.short":  "删除指定连接上下文",
		"ctx.saved":     "已保存上下文 %q",
		"ctx.used":      "当前默认上下文已切换为 %q",
		"ctx.removed":   "已删除上下文 %q",

		"svc.short":             "将 Nexxara 安装并托管为操作系统后台服务",
		"svc.install.short":     "安装并注册 Nexxara 系统服务",
		"svc.uninstall.short":   "卸载系统服务注册（保留所有配置文件）",
		"svc.start.short":       "启动已安装的 Nexxara 系统服务",
		"svc.stop.short":        "停止正在运行的 Nexxara 系统服务",
		"svc.restart.short":     "重启 Nexxara 系统服务",
		"svc.reload.short":      "热重载 Nexxara 系统服务配置（SIGHUP）",
		"svc.status.short":      "查看 Nexxara 系统服务运行状态",
		"svc.flag.name":         "服务实例名称（默认：nexxara）",
		"svc.flag.config":       "manager.yaml 配置文件路径（默认：/etc/nexxara/manager.yaml）",
		"svc.flag.binary":       "显式指定 Nexxara 可执行文件路径（默认使用当前二进制）",
		"svc.flag.user":         "运行服务的系统用户名（Linux 默认：nexxara）",
		"svc.flag.init_sys":     "Linux 初始化系统 [auto|systemd|openrc]",
		"svc.flag.cap_bind":     "在 Linux systemd 上授予 CAP_NET_BIND_SERVICE（无需 root 即可监听 80/443 等低端口）",
		"svc.flag.start":        "安装完成后立即启动或重启服务",
		"svc.flag.init":         "若配置文件不存在则自动初始化工作区与 manager.yaml",
		"svc.flag.preset":       "配合 --init 使用的预设场景 [none|forward|exit|reverse|nxrpc]",
		"svc.flag.api_listen":   "配合 --init 写入 manager.yaml 的管理 API 监听地址（api.listenAddr）",
		"svc.flag.dry_run":      "仅预览生成的服务定义内容，不修改系统",
		"svc.flag.interactive":  "启动交互式分步服务安装向导",
		"svc.wizard.title":      "Nexxara 系统服务安装向导",
		"svc.wizard.hint":       "直接按回车采用 [默认值]。",
		"svc.wizard.name":       "服务实例名称",
		"svc.wizard.config":     "配置文件路径 (manager.yaml)",
		"svc.wizard.user":       "运行服务的系统用户名",
		"svc.wizard.cap_bind":   "是否授予 CAP_NET_BIND_SERVICE（免 root 监听 80/443 等低端口）？",
		"svc.wizard.init":       "若 manager.yaml 不存在是否自动初始化工作区？",
		"svc.wizard.api_listen": "管理 API 监听地址（api.listenAddr）",
		"svc.wizard.preset":     "初始工作区模板 [none|forward|exit|reverse|nxrpc]",
		"svc.wizard.start":      "安装完成后立即启动服务？",
		"svc.wizard.confirm":    "确认执行系统服务安装？",
		"svc.wizard.cancelled":  "已取消服务安装。",
		"svc.installed":         "已安装服务 %q（%s）-> %s",
		"svc.uninstalled":       "已卸载服务 %q（已保留所有配置文件）",

		"col.index":       "#",
		"col.id":          "实例 ID",
		"col.path":        "配置路径",
		"col.state":       "状态",
		"col.event":       "最近事件",
		"col.error":       "最近错误",
		"col.in_traffic":  "入站流量 (读/写)",
		"col.out_traffic": "出站流量 (读/写)",
		"col.name":        "名称",
		"col.current":     "默认",
		"col.endpoint":    "管理地址",
		"col.tag":         "标签",
		"col.action":      "动作",
		"col.ok":          "结果",
		"col.message":     "详情",
		"msg.ok":          "成功",
		"msg.no_ctx":      "尚未保存任何上下文，可使用 `nexxara context set <名称> ...` 创建。",
	},
}
