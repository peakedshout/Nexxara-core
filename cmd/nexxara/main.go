package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
)

type globalFlags struct {
	lang     string
	ctxName  string
	endpoint string
	token    string
	user     string
	pass     string
	tls      bool
	insecure bool
	output   string
}

const (
	cmdGroupRuntime   = "runtime"
	cmdGroupWorkspace = "workspace"
	cmdGroupOps       = "ops"
	cmdGroupExt       = "ext"
)

type extCmdFactory func(gf *globalFlags) *cobra.Command

var extCmdFactories []extCmdFactory

func registerExtCmd(fn extCmdFactory) {
	extCmdFactories = append(extCmdFactories, fn)
}

func main() {
	pcrypto.RegisterAll()
	root := newRootCmd()
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	gf := &globalFlags{
		lang:   string(i18n.Current()),
		output: "table",
	}

	root := &cobra.Command{
		Use:           invokedBinaryName(),
		Short:         i18n.T("root.short"),
		Long:          i18n.T("root.long"),
		Version:       buildVersionString(),
		SilenceUsage:  true,
		SilenceErrors: false,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if gf.lang != "" {
				if l, ok := i18n.ParseLang(gf.lang); ok {
					i18n.Set(l)
				}
			}
		},
	}

	pf := root.PersistentFlags()
	pf.StringVarP(&gf.lang, "lang", "L", gf.lang, i18n.T("flag.lang"))
	pf.StringVar(&gf.ctxName, "ctx", "", i18n.T("flag.ctx"))
	pf.StringVarP(&gf.endpoint, "endpoint", "e", "", i18n.T("flag.endpoint"))
	pf.StringVar(&gf.token, "token", "", i18n.T("flag.token"))
	pf.StringVar(&gf.user, "user", "", i18n.T("flag.user"))
	pf.StringVar(&gf.pass, "pass", "", i18n.T("flag.pass"))
	pf.BoolVar(&gf.tls, "tls", false, i18n.T("flag.tls"))
	pf.BoolVar(&gf.insecure, "insecure", false, i18n.T("flag.insecure"))
	pf.StringVarP(&gf.output, "output", "o", "table", i18n.T("flag.output"))

	root.AddGroup(
		&cobra.Group{ID: cmdGroupRuntime, Title: i18n.T("group.runtime")},
		&cobra.Group{ID: cmdGroupWorkspace, Title: i18n.T("group.workspace")},
		&cobra.Group{ID: cmdGroupOps, Title: i18n.T("group.ops")},
	)

	hasExtGroupCmd := false
	addGrouped := func(groupID string, sub *cobra.Command) {
		if sub == nil {
			return
		}
		if sub.GroupID == "" && !sub.Hidden {
			sub.GroupID = groupID
		}
		if sub.GroupID == cmdGroupExt && !sub.Hidden {
			hasExtGroupCmd = true
		}
		root.AddCommand(sub)
	}

	addGrouped(cmdGroupRuntime, newServeCmd(gf))
	addGrouped(cmdGroupRuntime, newRunCmd())
	addGrouped(cmdGroupRuntime, newVersionCmd(gf))
	root.AddCommand(newServantCmd())
	addGrouped(cmdGroupWorkspace, newInitCmd())
	addGrouped(cmdGroupWorkspace, newConfigCmd(gf))
	addGrouped(cmdGroupOps, newLoginCmd(gf))
	addGrouped(cmdGroupOps, newContextCmd(gf))
	addGrouped(cmdGroupOps, newNodeCmd(gf))
	addGrouped(cmdGroupOps, newInstanceCmd(gf))

	for _, fn := range extCmdFactories {
		addGrouped(cmdGroupExt, fn(gf))
	}
	if hasExtGroupCmd {
		root.AddGroup(&cobra.Group{ID: cmdGroupExt, Title: i18n.T("group.ext")})
	}
	configureRootLocalization(root)
	return root
}

func invokedBinaryName() string {
	if len(os.Args) > 0 {
		base := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
		switch base {
		case "nexxara", "nexxara-seed", "nexxara-core":
			return base
		}
	}
	return "nexxara"
}

func hasCompiledExt(name string) bool {
	for _, e := range kernel.DefaultRegistry().Extensions() {
		if strings.EqualFold(e.Name, name) {
			return true
		}
	}
	return false
}

func newVersionCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: i18n.T("version.short"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			exts := compiledExtensionNames()
			info := map[string]any{
				"version":    model.Version,
				"profile":    detectBuildProfile(exts),
				"extensions": exts,
			}
			if model.BuildCommit != "" {
				info["commit"] = model.BuildCommit
			}
			if model.BuildDate != "" {
				info["buildDate"] = model.BuildDate
			}
			if isStructuredOutput(gf.output) {
				return writeStructured(cmd.OutOrStdout(), gf.output, info)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s version %s\n", cmd.Root().Name(), buildVersionString())
			return nil
		},
	}
}

func configureRootLocalization(root *cobra.Command) {
	if i18n.Current() != i18n.LangZH {
		return
	}
	root.InitDefaultHelpFlag()
	root.InitDefaultVersionFlag()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	if f := root.Flags().Lookup("help"); f != nil {
		f.Usage = "显示帮助信息"
	}
	if f := root.Flags().Lookup("version"); f != nil {
		f.Usage = "显示版本信息"
	}
	for _, c := range root.Commands() {
		switch c.Name() {
		case "help":
			c.Short = "查看任意子命令的帮助说明"
		case "completion":
			c.Short = "生成指定 Shell 的自动补全脚本（bash/zsh/fish/powershell）"
		}
	}
	root.SetUsageTemplate(`用法：{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if gt (len .Aliases) 0}}

别名：
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

示例：
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

可用命令：{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{else}}{{range $group := .Groups}}

{{.Title}}{{range $cmds}}{{if (and (eq .GroupID $group.ID) (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}

附加命令：{{range $cmds}}{{if (and (eq .GroupID "") (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

参数：
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

全局参数：
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasHelpSubCommands}}

更多帮助主题：{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

使用 "{{.CommandPath}} [command] --help" 查看某个子命令的详细用法。{{end}}
`)
}

func (gf *globalFlags) buildClientContext(cmd *cobra.Command) context.Context {
	// Start from saved context (explicit --ctx or default active context).
	var saved cliContextEntry
	if store, err := loadContextStore(); err == nil {
		name := gf.ctxName
		if name == "" {
			name = store.Current
		}
		if name != "" {
			if entry, ok := store.Contexts[name]; ok {
				saved = entry
			}
		}
	}

	pick := func(flagVal, envKey, ctxVal string) string {
		if strings.TrimSpace(flagVal) != "" {
			return strings.TrimSpace(flagVal)
		}
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
		return strings.TrimSpace(ctxVal)
	}

	endpoint := pick(gf.endpoint, "NEXXARA_ENDPOINT", saved.Endpoint)
	token := pick(gf.token, "NEXXARA_TOKEN", saved.Token)
	user := pick(gf.user, "NEXXARA_USER", saved.User)
	pass := pick(gf.pass, "NEXXARA_PASS", saved.Pass)

	useTLS := gf.tls || saved.TLS
	insecure := gf.insecure || saved.Insecure
	tt := nxcmd.TlsTypeDefault
	if useTLS {
		tt = nxcmd.TlsTypeEnable
		if insecure {
			tt = nxcmd.TlsTypeInsecure
		}
	}

	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	baseCtx = nxcmd.SetArgsHeader(baseCtx, map[string][]string{
		command.CmdHClientName:    {"nexxara-cli"},
		command.CmdHClientVersion: {command.CmdVersion},
	})
	return context.WithValue(baseCtx, command.Args, map[string]string{
		command.ArgNetwork:     "tcp",
		command.ArgAddress:     endpoint,
		command.ArgUsername:    user,
		command.ArgPassword:    pass,
		command.ArgBearerToken: token,
		command.ArgTlsType:     string(tt),
	})
}

// buildServeContext builds the context for `nexxara serve`.
// Unlike client commands, server startup reads only explicit CLI flags and NEXXARA_ENDPOINT,
// never a remote client's saved CLI context, so manager.yaml api.listenAddr and api.tls take effect cleanly.
func (gf *globalFlags) buildServeContext(cmd *cobra.Command, certFile, keyFile string) context.Context {
	endpoint := strings.TrimSpace(gf.endpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("NEXXARA_ENDPOINT"))
	}
	tt := ""
	if gf.tls || strings.TrimSpace(certFile) != "" || strings.TrimSpace(keyFile) != "" {
		tt = string(nxcmd.TlsTypeEnable)
	}
	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	return context.WithValue(baseCtx, command.Args, map[string]string{
		command.ArgNetwork:  "tcp",
		command.ArgAddress:  endpoint,
		command.ArgTlsType:  tt,
		command.ArgCertFile: strings.TrimSpace(certFile),
		command.ArgKeyFile:  strings.TrimSpace(keyFile),
	})
}

func compiledExtensionNames() []string {
	exts := kernel.DefaultRegistry().Extensions()
	names := make([]string, 0, len(exts))
	for _, e := range exts {
		if e.Name != "" {
			names = append(names, e.Name)
		}
	}
	sort.Strings(names)
	return names
}

func detectBuildProfile(extNames []string) string {
	if len(extNames) == 0 {
		return "core"
	}
	has := make(map[string]bool, len(extNames))
	for _, n := range extNames {
		has[n] = true
	}
	if has["xray"] {
		if has["nxrpc"] && has["cluster"] && has["admission"] && has["graph"] {
			return "full"
		}
		return "custom"
	}
	if has["cluster"] {
		return "seed"
	}
	return "custom"
}

func buildVersionString() string {
	names := compiledExtensionNames()
	profile := detectBuildProfile(names)
	extSummary := "none"
	if len(names) > 0 {
		extSummary = strings.Join(names, ",")
	}
	if model.BuildCommit != "" {
		return fmt.Sprintf("%s (commit=%s profile=%s extensions=%s)", model.Version, model.BuildCommit, profile, extSummary)
	}
	return fmt.Sprintf("%s (profile=%s extensions=%s)", model.Version, profile, extSummary)
}
