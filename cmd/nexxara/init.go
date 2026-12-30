package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/cmd/nexxara/internal/fsutil"
	"github.com/peakedshout/Nexxara-core/cmd/nexxara/internal/tty"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// systemConfigPathFn resolves the OS default service manager.yaml path (overridable in unit tests).
var systemConfigPathFn = defaultSystemManagerConfigPath

// bootstrapSeedPKIFn is registered by ext_pki.go when cluster/PKI support is compiled in.
var bootstrapSeedPKIFn func(absDir, clusterName, nodeName string, infra []string) (string, error)

func newInitCmd() *cobra.Command {
	var (
		role          string
		preset        string
		listen        string
		clusterName   string
		nodeName      string
		clusterListen string
		advertise     string
		noInitCA      bool
		interactive   bool
		force         bool
	)
	cmd := &cobra.Command{
		Use:   "init [dir]",
		Short: i18n.T("init.short"),
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			explicitDir := len(args) == 1
			if explicitDir {
				dir = strings.TrimSpace(args[0])
				if dir == "" {
					dir = "."
				} else if st, err := os.Stat(dir); err == nil && !st.IsDir() {
					dir = filepath.Dir(dir)
				} else if strings.EqualFold(filepath.Base(dir), "manager.yaml") || strings.EqualFold(filepath.Base(dir), "manager.yml") {
					dir = filepath.Dir(dir)
				}
			}
			absDir, err := filepath.Abs(dir)
			if err != nil {
				return err
			}

			normRole := strings.ToLower(strings.TrimSpace(role))
			if normRole == "" {
				normRole = "standalone"
			}
			if normRole != "standalone" && !hasCompiledExt("cluster") {
				return fmt.Errorf("role %q requires the 'cluster' extension, which is not compiled in this binary (use --role standalone or install nexxara / nexxara-seed)", normRole)
			}

			opts := managerTemplateOptions{
				Role:           normRole,
				APIListen:      listen,
				ClusterName:    strings.TrimSpace(clusterName),
				NodeName:       strings.TrimSpace(nodeName),
				ClusterListen:  strings.TrimSpace(clusterListen),
				AdvertiseAddr:  strings.TrimSpace(advertise),
				EnableSignal:   normRole == "seed",
				EnableRelay:    normRole == "seed",
				EnableOnlineCA: normRole == "seed" && !noInitCA && bootstrapSeedPKIFn != nil,
				NeedColor:      true,
				IncludeSecrets: true,
			}
			selectedPreset := preset
			rebuildWithBackup := false
			var (
				mgrYAML    string
				wizardIn   io.Reader
				wizardRead *bufio.Reader
			)

			if interactive {
				wizardIn = cmd.InOrStdin()
				wizardRead = bufio.NewReader(wizardIn)
				if !explicitDir {
					absDir = promptInitTargetDir(wizardRead, cmd.OutOrStdout(), absDir)
				}
				mgrPath := filepath.Join(absDir, "manager.yaml")
				if !force {
					if _, statErr := os.Stat(mgrPath); statErr == nil {
						action := promptExistingManagerAction(wizardRead, cmd.OutOrStdout(), mgrPath)
						switch action {
						case "edit":
							return runConfigEditWizardReader(cmd.Context(), wizardIn, wizardRead, cmd.OutOrStdout(), mgrPath)
						case "rebuild":
							rebuildWithBackup = true
						default:
							fmt.Fprintln(cmd.OutOrStdout(), i18n.T("init.wizard.cancelled"))
							return nil
						}
					}
				}
				ok, wizPreset, previewYAML, err := runInitWizard(cmd.Context(), wizardIn, wizardRead, cmd.OutOrStdout(), absDir, &opts, selectedPreset)
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(cmd.OutOrStdout(), i18n.T("init.wizard.cancelled"))
					return nil
				}
				selectedPreset = wizPreset
				mgrYAML = previewYAML
			}

			p := strings.ToLower(strings.TrimSpace(selectedPreset))
			if p != "" && p != "none" && !hasCompiledExt("xray") {
				return fmt.Errorf("preset %q generates an Xray service config, but this binary was compiled without the 'xray' extension (use --preset none or install the full 'nexxara' binary)", p)
			}

			mgrPath := filepath.Join(absDir, "manager.yaml")
			if mgrYAML == "" {
				mgrYAML, err = renderManagerTemplate(opts)
				if err != nil {
					return err
				}
			}

			serviceDir := filepath.Join(absDir, "service")
			runtimeDir := filepath.Join(absDir, model.RuntimeDirName)
			dirOwner := fsutil.CaptureOwner(absDir)
			_, serviceDirExisted := os.Stat(serviceDir)
			if err := os.MkdirAll(serviceDir, 0o750); err != nil {
				return err
			}
			if serviceDirExisted != nil {
				fsutil.RestoreOwner(serviceDir, dirOwner)
			}
			_, runtimeDirExisted := os.Stat(runtimeDir)
			if err := os.MkdirAll(runtimeDir, 0o750); err != nil {
				return err
			}
			if runtimeDirExisted != nil {
				fsutil.RestoreOwner(runtimeDir, dirOwner)
			}

			if rebuildWithBackup {
				bakPath, wErr := writeFileWithBackup(mgrPath, []byte(mgrYAML))
				if wErr != nil {
					return wErr
				}
				if bakPath != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "Backed up previous manager.yaml to %s\n", bakPath)
				}
			} else if err := writeFileChecked(mgrPath, []byte(mgrYAML), force); err != nil {
				return err
			}

			if rtYAML, ok := renderClusterRuntimeTemplate(opts); ok {
				rtPath := filepath.Join(runtimeDir, "cluster.yaml")
				if rebuildWithBackup {
					_, _ = writeFileWithBackup(rtPath, []byte(rtYAML))
				} else if err := writeFileChecked(rtPath, []byte(rtYAML), force); err != nil {
					return err
				}
			}

			svcPath := "(none)"
			if p != "" && p != "none" {
				content, fileName, err := presetServiceYAML(p)
				if err != nil {
					return err
				}
				svcPath = filepath.Join(serviceDir, fileName)
				if err := writeFileChecked(svcPath, []byte(content), force); err != nil {
					return err
				}
			}

			seedPKIBootstrapped := false
			if opts.Role == "seed" && opts.EnableOnlineCA && bootstrapSeedPKIFn != nil {
				var infra []string
				if opts.EnableSignal {
					infra = append(infra, model.ClusterInfraSignal)
				}
				if opts.EnableRelay {
					infra = append(infra, model.ClusterInfraRelay)
				}
				if peerID, perr := bootstrapSeedPKIFn(absDir, nonEmptyOr(opts.ClusterName, "prod-mesh"), nonEmptyOr(opts.NodeName, "seed-1"), infra); perr != nil {
					return perr
				} else {
					seedPKIBootstrapped = true
					fmt.Fprintf(cmd.OutOrStdout(), "Initialized Cluster CA & Seed certificate (PeerID=%s)\n", peerID)
				}
			}

			fmt.Fprintln(cmd.OutOrStdout(), i18n.T("init.done", absDir, mgrPath, svcPath))
			if reqInfra := templateRequiredInfra(opts); len(reqInfra) > 0 && !seedPKIBootstrapped {
				infraCSV := strings.Join(reqInfra, ",")
				if i18n.Current() == i18n.LangZH {
					fmt.Fprintf(cmd.OutOrStdout(), "提示：签发本节点 CA 证书时请包含所需能力参数：--infra %s\n", infraCSV)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Hint: When signing this node's CA certificate, include required capability flag: --infra %s\n", infraCSV)
				}
			}
			if interactive && wizardRead != nil {
				askYN := func(prompt string, def bool) bool {
					hint := "y/N"
					if def {
						hint = "Y/n"
					}
					fmt.Fprintf(cmd.OutOrStdout(), "  %s [%s]: ", prompt, hint)
					line, _ := wizardRead.ReadString('\n')
					ans := strings.ToLower(strings.TrimSpace(line))
					if ans == "" {
						return def
					}
					return ans == "y" || ans == "yes"
				}
				maybePromptRestartActiveService(cmd.OutOrStdout(), askYN, i18n.Current() == i18n.LangZH, mgrPath)
			}
			return nil
		},
	}
	roleUsage := i18n.T("init.role")
	if !hasCompiledExt("cluster") {
		roleUsage = "Node role template [standalone]"
		if i18n.Current() == i18n.LangZH {
			roleUsage = "节点定位模板 [standalone]"
		}
	}
	presetUsage := i18n.T("init.preset")
	if !hasCompiledExt("xray") {
		presetUsage = "Sample service preset [none]"
		if i18n.Current() == i18n.LangZH {
			presetUsage = "示例预设场景 [none]"
		}
	}
	cmd.Flags().StringVar(&role, "role", "standalone", roleUsage)
	cmd.Flags().StringVar(&preset, "preset", "none", presetUsage)
	cmd.Flags().StringVar(&listen, "listen", model.DefaultAPIListenAddr, i18n.T("init.listen"))
	if hasCompiledExt("cluster") {
		cmd.Flags().StringVar(&clusterName, "cluster-name", "", i18n.T("init.cluster_name"))
		cmd.Flags().StringVar(&nodeName, "node-name", "", i18n.T("init.node_name"))
		cmd.Flags().StringVar(&clusterListen, "cluster-listen", "", i18n.T("init.cluster_listen"))
		cmd.Flags().StringVar(&advertise, "advertise", "", i18n.T("init.advertise"))
		cmd.Flags().BoolVar(&noInitCA, "no-init-ca", false, i18n.T("init.no_init_ca"))
	}
	cmd.Flags().BoolVarP(&interactive, "interactive", "i", false, i18n.T("init.interactive"))
	cmd.Flags().BoolVar(&force, "force", false, i18n.T("init.force"))
	return cmd
}

func runInitWizard(ctx context.Context, in io.Reader, reader *bufio.Reader, out io.Writer, absDir string, opts *managerTemplateOptions, defaultPreset string) (bool, string, string, error) {
	zh := i18n.Current() == i18n.LangZH
	tr := func(en, cn string) string {
		if zh {
			return cn
		}
		return en
	}
	askText := func(prompt, def string) string {
		if def != "" {
			fmt.Fprintf(out, "  %s [%s]: ", prompt, def)
		} else {
			fmt.Fprintf(out, "  %s: ", prompt)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}
	askYesNo := func(prompt string, def bool) bool {
		hint := "y/N"
		if def {
			hint = "Y/n"
		}
		fmt.Fprintf(out, "  %s [%s]: ", prompt, hint)
		line, _ := reader.ReadString('\n')
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			return def
		}
		return line == "y" || line == "yes"
	}

	fmt.Fprintf(out, "\n=== %s (%s) ===\n%s\n\n",
		tr("Nexxara Workspace Setup Wizard", "Nexxara 工作区配置向导"),
		absDir,
		tr("Press Enter to accept [default] values.", "每一步直接按回车采用 [默认值]。"))

	fmt.Fprintf(out, "[1/4] %s\n", tr("Choose Node Role", "选择节点定位"))
	fmt.Fprintf(out, "  1) standalone - %s\n", tr("Standalone node (local management + service instances, no cluster)", "单机节点（本机管理 + 本地服务实例，不加入集群）"))
	if hasCompiledExt("cluster") {
		fmt.Fprintf(out, "  2) seed       - %s\n", tr("Cluster Seed (public infrastructure hub: control plane + signal/relay)", "集群 Seed 核心节点（公网基础设施：控制面 + 信令/中继）"))
		fmt.Fprintf(out, "  3) member     - %s\n", tr("Cluster Member (backbone egress / relay / hop node)", "集群 Member 骨干节点（出口 / 中转 / 内网穿透成员）"))
		fmt.Fprintf(out, "  4) leaf       - %s\n", tr("Cluster Leaf (client edge receiving ACL-scoped routes)", "集群 Leaf 客户端（只读受控视图 + 短期能力票据）"))
		roleDef := "1"
		switch strings.ToLower(strings.TrimSpace(opts.Role)) {
		case "seed":
			roleDef = "2"
		case "member":
			roleDef = "3"
		case "leaf":
			roleDef = "4"
		}
		switch askText(tr("Select role [1-4]", "请选择节点定位 [1-4]"), roleDef) {
		case "2", "seed":
			opts.Role = "seed"
		case "3", "member":
			opts.Role = "member"
		case "4", "leaf":
			opts.Role = "leaf"
		default:
			opts.Role = "standalone"
		}
	} else {
		opts.Role = "standalone"
	}

	fmt.Fprintf(out, "\n[2/4] %s\n", tr("Management API Settings", "管理面 API 配置"))
	opts.APIListen = askText(tr("Management API listen address (api.listenAddr)", "管理 API 监听地址（api.listenAddr）"), nonEmptyOr(opts.APIListen, model.DefaultAPIListenAddr))
	opts.Username = askText(tr("Admin login username", "管理员登录用户名"), nonEmptyOr(opts.Username, "admin"))
	rawPass, passSet, passErr := tty.PromptSecretWithConfirm(
		in, reader, out,
		fmt.Sprintf("  %s: ", tr("Admin login password (hidden input, Enter to auto-generate)", "管理员登录密码（输入不回显，直接回车自动生成强随机密码）")),
		fmt.Sprintf("  %s: ", tr("Confirm admin login password", "再次输入以确认管理员密码")),
		tr("Passwords do not match; please try again (or press Enter to auto-generate).", "两次输入的密码不一致，请重新输入（直接回车则自动生成）。"),
		nil,
	)
	if passErr != nil {
		return false, "", "", passErr
	}
	if passSet {
		storedPass, pErr := promptSecretStorageFormat(askText, tr, rawPass, true)
		if pErr != nil {
			return false, "", "", pErr
		}
		opts.Password = storedPass
	}
	rawTok, tokSet, tokErr := tty.PromptSecretWithConfirm(
		in, reader, out,
		fmt.Sprintf("  %s: ", tr("Static Bearer Token (hidden input, Enter to auto-generate)", "静态 Bearer Token（输入不回显，直接回车自动生成）")),
		fmt.Sprintf("  %s: ", tr("Confirm Static Bearer Token", "再次输入以确认 Bearer Token")),
		tr("Bearer tokens do not match; please try again (or press Enter to auto-generate).", "两次输入的 Bearer Token 不一致，请重新输入（直接回车则自动生成）。"),
		nil,
	)
	if tokErr != nil {
		return false, "", "", tokErr
	}
	if tokSet {
		storedTok, tErr := promptSecretStorageFormat(askText, tr, rawTok, false)
		if tErr != nil {
			return false, "", "", tErr
		}
		opts.BearerToken = storedTok
	}

	preset := nonEmptyOr(defaultPreset, "none")
	fmt.Fprintf(out, "\n[3/4] %s\n", tr("Role-Specific Options", "角色专属配置"))
	switch opts.Role {
	case "seed":
		opts.ClusterName = askText(tr("Cluster name", "集群名称"), nonEmptyOr(opts.ClusterName, "prod-mesh"))
		opts.NodeName = askText(tr("Node name", "节点名称"), nonEmptyOr(opts.NodeName, "seed-1"))
		opts.ClusterListen = askText(tr("Cluster ALPN listen URL(s) (comma-separated)", "集群统一端口监听 URL（逗号分隔）"), nonEmptyOr(opts.ClusterListen, "tcp://"+model.DefaultClusterListenAddr+",udp://"+model.DefaultClusterListenAddr))
		opts.AdvertiseAddr = askText(tr("Public advertise host:port for peers", "供其他节点连接的公网 advertise 地址"), nonEmptyOr(opts.AdvertiseAddr, "seed1.example.com:5203"))
		opts.EnableSignal = askYesNo(tr("Enable Signal & NAT probe capability on this Seed?", "在此 Seed 节点启用信令（Signal）与 NAT 探测能力？"), true)
		opts.EnableRelay = askYesNo(tr("Enable E2EE Relay capability on this Seed?", "在此 Seed 节点启用端到端加密中继（Relay）能力？"), true)
		if bootstrapSeedPKIFn != nil {
			opts.EnableOnlineCA = askYesNo(tr("Auto-initialize local Cluster CA & Seed cert (enables 'nexxara cluster invite')?", "立即自动初始化集群 CA 与 Seed 证书（并启用 'nexxara cluster invite' 一键入网）？"), true)
		}
		preset = "none"
	case "member":
		opts.ClusterName = askText(tr("Cluster name", "集群名称"), nonEmptyOr(opts.ClusterName, "prod-mesh"))
		opts.NodeName = askText(tr("Node name", "节点名称"), nonEmptyOr(opts.NodeName, "edge-member-1"))
		opts.SeedAddr = askText(tr("Upstream Seed URL (e.g. tcp://seed1.example.com:5203)", "上游 Seed 地址 URL（如 tcp://seed1.example.com:5203）"), nonEmptyOr(opts.SeedAddr, "tcp://seed1.example.com:5203"))
		opts.Reachability = askText(tr("Local node reachability [outbound_only|public|nat]", "本节点网络可达性 [outbound_only|public|nat]"), nonEmptyOr(opts.Reachability, "outbound_only"))
		if opts.Reachability == "public" {
			opts.ClusterListen = askText(tr("Cluster ALPN listen URL(s)", "集群控制面监听 URL"), nonEmptyOr(opts.ClusterListen, "tcp://"+model.DefaultClusterListenAddr))
			opts.AdvertiseAddr = askText(tr("Public advertise host:port (optional)", "公网对外宣告地址 advertise（可选）"), opts.AdvertiseAddr)
			opts.EnableSignal = askYesNo(tr("Provide Signal capability on this Member?", "在此 Member 节点提供信令（Signal）能力？"), false)
			opts.EnableRelay = askYesNo(tr("Provide E2EE Relay capability on this Member?", "在此 Member 节点提供中继（Relay）能力？"), false)
		}
		opts.EnableHop = askYesNo(tr("Enable multi-hop forwarding (hop, requires CA cert with --infra hop)?", "是否启用多跳中转能力（hop，需证书签发 --infra hop）？"), false)
		opts.ExportEgress = askText(tr("Exported egress name", "对外暴露的 egress 名称"), nonEmptyOr(opts.ExportEgress, "default"))
		preset = askText(tr("Starter service preset [none|forward|exit|reverse|nxrpc]", "初始业务服务模板 [none|forward|exit|reverse|nxrpc]"), preset)
	case "leaf":
		opts.ClusterName = askText(tr("Cluster name", "集群名称"), nonEmptyOr(opts.ClusterName, "prod-mesh"))
		opts.NodeName = askText(tr("Node name", "节点名称"), nonEmptyOr(opts.NodeName, "leaf-client-1"))
		opts.SeedAddr = askText(tr("Upstream Seed URL (e.g. tcp://seed1.example.com:5203)", "上游 Seed 地址 URL（如 tcp://seed1.example.com:5203）"), nonEmptyOr(opts.SeedAddr, "tcp://seed1.example.com:5203"))
		preset = askText(tr("Starter service preset [none|forward]", "初始业务服务模板 [none|forward]"), preset)
	default:
		preset = askText(tr("Starter service preset [none|forward|exit|reverse|nxrpc]", "初始业务服务模板 [none|forward|exit|reverse|nxrpc]"), preset)
	}

	previewYAML, err := renderManagerTemplate(*opts)
	if err != nil {
		return false, "", "", err
	}
	fmt.Fprintf(out, "\n[4/4] %s\n", tr("Effective Preview & Confirmation", "生效预览与确认"))
	rep := checkManagerConfigBytes(ctx, filepath.Join(absDir, "manager.yaml"), absDir, []byte(previewYAML), false)
	renderManagerCheckReport(out, rep)

	confirmed := askYesNo(tr("Write manager.yaml to disk now?", "确认将以上配置写入磁盘？"), true)
	return confirmed, preset, previewYAML, nil
}

// promptInitTargetDir asks whether to target the detected OS service workspace or the current
// working directory when `nexxara init -i` is invoked without an explicit directory argument.
func promptInitTargetDir(reader *bufio.Reader, out io.Writer, cwd string) string {
	sysCfg := strings.TrimSpace(systemConfigPathFn())
	if sysCfg == "" {
		return cwd
	}
	sysDir, err := filepath.Abs(filepath.Dir(sysCfg))
	if err != nil || filepath.Clean(sysDir) == filepath.Clean(cwd) {
		return cwd
	}
	if _, cfgErr := os.Stat(sysCfg); cfgErr != nil {
		if st, dirErr := os.Stat(sysDir); dirErr != nil || !st.IsDir() {
			return cwd
		}
	}

	zh := i18n.Current() == i18n.LangZH
	tr := func(en, cn string) string {
		if zh {
			return cn
		}
		return en
	}
	fmt.Fprintf(out, "\n%s: %s\n",
		tr("No target directory specified; detected OS service workspace", "未指定目标目录，检测到系统服务工作区"),
		sysDir)
	fmt.Fprintf(out, "  1) %s: %s [%s]\n",
		tr("System service directory", "系统服务目录"), sysDir, tr("default", "默认"))
	fmt.Fprintf(out, "  2) %s: %s\n",
		tr("Current directory", "当前目录"), cwd)
	fmt.Fprintf(out, "  %s [1]: ", tr("Choose target directory [1-2]", "请选择目标目录 [1-2]"))
	line, _ := reader.ReadString('\n')
	if strings.TrimSpace(line) == "2" {
		return cwd
	}
	return sysDir
}

func promptExistingManagerAction(reader *bufio.Reader, out io.Writer, mgrPath string) string {
	zh := i18n.Current() == i18n.LangZH
	tr := func(en, cn string) string {
		if zh {
			return cn
		}
		return en
	}
	fmt.Fprintf(out, "\n%s: %s\n", tr("Existing manager.yaml detected", "检测到已存在 manager.yaml"), mgrPath)
	fmt.Fprintf(out, "  1) %s\n", tr("Edit existing config incrementally (preserves untouched secrets, comments & service/*.yaml) [default]", "进入增量编辑模式（仅修改想改的字段，保留原密码、注释与所有 service/*.yaml）[默认]"))
	fmt.Fprintf(out, "  2) %s\n", tr("Re-initialize manager.yaml from scratch (backs up to manager.yaml.bak; preserves service/*.yaml)", "全新重新初始化 manager.yaml（自动备份为 manager.yaml.bak，绝不删除 service/*.yaml）"))
	fmt.Fprintf(out, "  3) %s\n", tr("Cancel", "取消"))
	fmt.Fprintf(out, "  %s [1]: ", tr("Choose [1-3]", "请选择 [1-3]"))
	line, _ := reader.ReadString('\n')
	switch strings.TrimSpace(line) {
	case "", "1":
		return "edit"
	case "2":
		return "rebuild"
	default:
		return "cancel"
	}
}

func writeFileChecked(path string, data []byte, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("file already exists: %s (use --force to overwrite)", path)
		}
	}
	owner := fsutil.CaptureOwner(path)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	fsutil.RestoreOwner(path, owner)
	return nil
}
