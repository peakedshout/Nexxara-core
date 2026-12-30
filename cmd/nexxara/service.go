//go:build linux || darwin || windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func init() {
	registerExtCmd(func(_ *globalFlags) *cobra.Command {
		return newServiceCmd()
	})
}

type serviceSpec struct {
	Name          string
	BinaryPath    string
	ConfigPath    string
	ConfigDir     string
	User          string
	InitSystem    string // auto | systemd | openrc (Linux)
	CapNetBind    bool
	Start         bool
	InitWorkspace bool
	InitPreset    string
	APIListen     string
	DryRun        bool
}

func newServiceCmd() *cobra.Command {
	svcCmd := &cobra.Command{
		Use:     "service",
		GroupID: cmdGroupRuntime,
		Short:   i18n.T("svc.short"),
	}

	var (
		installSpec serviceSpec
		interactive bool
	)
	installCmd := &cobra.Command{
		Use:   "install",
		Short: i18n.T("svc.install.short"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if interactive {
				if !runServiceInstallWizard(cmd.InOrStdin(), cmd.OutOrStdout(), &installSpec) {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), i18n.T("svc.wizard.cancelled"))
					return nil
				}
			}
			spec, err := normalizeServiceSpec(installSpec)
			if err != nil {
				return err
			}
			if spec.InitWorkspace && !spec.DryRun {
				if err := ensureServiceWorkspace(spec.ConfigPath, spec.InitPreset, spec.APIListen); err != nil {
					return err
				}
			}
			return platformInstallService(cmd.OutOrStdout(), spec)
		},
	}
	f := installCmd.Flags()
	f.BoolVarP(&interactive, "interactive", "i", false, i18n.T("svc.flag.interactive"))
	f.StringVar(&installSpec.Name, "name", "nexxara", i18n.T("svc.flag.name"))
	f.StringVarP(&installSpec.ConfigPath, "config", "c", "", i18n.T("svc.flag.config"))
	f.StringVar(&installSpec.BinaryPath, "binary", "", i18n.T("svc.flag.binary"))
	f.StringVar(&installSpec.User, "user", defaultServiceUser(), i18n.T("svc.flag.user"))
	f.StringVar(&installSpec.InitSystem, "init-system", "auto", i18n.T("svc.flag.init_sys"))
	f.BoolVar(&installSpec.CapNetBind, "cap-net-bind", false, i18n.T("svc.flag.cap_bind"))
	f.BoolVar(&installSpec.Start, "start", false, i18n.T("svc.flag.start"))
	f.BoolVar(&installSpec.InitWorkspace, "init", false, i18n.T("svc.flag.init"))
	f.StringVar(&installSpec.InitPreset, "preset", "none", i18n.T("svc.flag.preset"))
	f.StringVar(&installSpec.APIListen, "api-listen", model.DefaultAPIListenAddr, i18n.T("svc.flag.api_listen"))
	f.BoolVar(&installSpec.DryRun, "dry-run", false, i18n.T("svc.flag.dry_run"))

	newControlCmd := func(use, shortKey string, action func(io.Writer, string, string) error) *cobra.Command {
		var name, initSys string
		c := &cobra.Command{
			Use:   use,
			Short: i18n.T(shortKey),
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := validateServiceName(name); err != nil {
					return err
				}
				return action(cmd.OutOrStdout(), name, initSys)
			},
		}
		c.Flags().StringVar(&name, "name", "nexxara", i18n.T("svc.flag.name"))
		c.Flags().StringVar(&initSys, "init-system", "auto", i18n.T("svc.flag.init_sys"))
		return c
	}

	svcCmd.AddCommand(
		installCmd,
		newControlCmd("uninstall", "svc.uninstall.short", platformUninstallService),
		newControlCmd("start", "svc.start.short", func(w io.Writer, name, initSys string) error {
			return platformControlService(w, name, initSys, "start")
		}),
		newControlCmd("stop", "svc.stop.short", func(w io.Writer, name, initSys string) error {
			return platformControlService(w, name, initSys, "stop")
		}),
		newControlCmd("restart", "svc.restart.short", func(w io.Writer, name, initSys string) error {
			return platformControlService(w, name, initSys, "restart")
		}),
		newControlCmd("reload", "svc.reload.short", func(w io.Writer, name, initSys string) error {
			return platformControlService(w, name, initSys, "reload")
		}),
		newControlCmd("status", "svc.status.short", func(w io.Writer, name, initSys string) error {
			return platformControlService(w, name, initSys, "status")
		}),
	)

	return svcCmd
}

func normalizeServiceSpec(in serviceSpec) (serviceSpec, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = "nexxara"
	}
	if err := validateServiceName(in.Name); err != nil {
		return serviceSpec{}, err
	}

	if strings.TrimSpace(in.BinaryPath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return serviceSpec{}, fmt.Errorf("resolve executable path: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		in.BinaryPath = exe
	}
	absBin, err := filepath.Abs(strings.TrimSpace(in.BinaryPath))
	if err != nil {
		return serviceSpec{}, fmt.Errorf("resolve binary path: %w", err)
	}
	if err := validateServicePath(absBin, "binary"); err != nil {
		return serviceSpec{}, err
	}
	in.BinaryPath = absBin

	if strings.TrimSpace(in.ConfigPath) == "" {
		in.ConfigPath = defaultServiceConfigPath(in.Name)
	}
	absCfg, err := filepath.Abs(strings.TrimSpace(in.ConfigPath))
	if err != nil {
		return serviceSpec{}, fmt.Errorf("resolve config path: %w", err)
	}
	if err := validateServicePath(absCfg, "config"); err != nil {
		return serviceSpec{}, err
	}
	in.ConfigPath = absCfg
	in.ConfigDir = filepath.Dir(absCfg)

	in.User = strings.TrimSpace(in.User)
	if in.User != "" {
		if err := validateServiceUser(in.User); err != nil {
			return serviceSpec{}, err
		}
	}

	in.InitSystem = strings.ToLower(strings.TrimSpace(in.InitSystem))
	if in.InitSystem == "" {
		in.InitSystem = "auto"
	}
	return in, nil
}

func validateServiceName(name string) error {
	if len(name) == 0 || len(name) > 64 {
		return fmt.Errorf("invalid service name %q: must be 1-64 characters", name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("invalid service name %q: must not contain '..'", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("invalid service name %q: must start with an alphanumeric character", name)
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("invalid service name %q: allowed characters are [A-Za-z0-9._-]", name)
		}
	}
	return nil
}

func validateServiceUser(user string) error {
	if len(user) == 0 || len(user) > 32 {
		return fmt.Errorf("invalid service user %q", user)
	}
	for i := 0; i < len(user); i++ {
		c := user[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if i == 0 && (c < 'a' || c > 'z') && c != '_' {
			return fmt.Errorf("invalid service user %q: must start with lowercase letter or '_'", user)
		}
		if !ok {
			return fmt.Errorf("invalid service user %q", user)
		}
	}
	return nil
}

func validateServicePath(p, label string) error {
	if p == "" {
		return fmt.Errorf("%s path is required", label)
	}
	if strings.ContainsAny(p, "\r\n\x00\"'`$;|&<>") {
		return fmt.Errorf("unsafe characters in %s path %q", label, p)
	}
	return nil
}

// runServiceInstallWizard guides the user step-by-step through configuring service installation.
func runServiceInstallWizard(in io.Reader, out io.Writer, spec *serviceSpec) bool {
	sc := bufio.NewScanner(in)
	askText := func(prompt, def string) string {
		if def != "" {
			fmt.Fprintf(out, "  %s [%s]: ", prompt, def)
		} else {
			fmt.Fprintf(out, "  %s: ", prompt)
		}
		if !sc.Scan() {
			return def
		}
		v := strings.TrimSpace(sc.Text())
		if v == "" {
			return def
		}
		return v
	}
	askYesNo := func(prompt string, def bool) bool {
		hint := "y/N"
		if def {
			hint = "Y/n"
		}
		fmt.Fprintf(out, "  %s [%s]: ", prompt, hint)
		if !sc.Scan() {
			return def
		}
		v := strings.ToLower(strings.TrimSpace(sc.Text()))
		if v == "" {
			return def
		}
		return v == "y" || v == "yes"
	}

	fmt.Fprintf(out, "\n=== %s (%s/%s) ===\n%s\n\n", i18n.T("svc.wizard.title"), runtime.GOOS, runtime.GOARCH, i18n.T("svc.wizard.hint"))

	spec.Name = askText(i18n.T("svc.wizard.name"), spec.Name)
	defCfg := spec.ConfigPath
	if strings.TrimSpace(defCfg) == "" {
		defCfg = defaultServiceConfigPath(spec.Name)
	}
	spec.ConfigPath = askText(i18n.T("svc.wizard.config"), defCfg)

	if runtime.GOOS == "linux" {
		defUser := spec.User
		if defUser == "" {
			defUser = defaultServiceUser()
		}
		spec.User = askText(i18n.T("svc.wizard.user"), defUser)
		spec.CapNetBind = askYesNo(i18n.T("svc.wizard.cap_bind"), spec.CapNetBind)
	}

	spec.InitWorkspace = askYesNo(i18n.T("svc.wizard.init"), true)
	if spec.InitWorkspace {
		defListen := strings.TrimSpace(spec.APIListen)
		if defListen == "" {
			defListen = model.DefaultAPIListenAddr
		}
		spec.APIListen = askText(i18n.T("svc.wizard.api_listen"), defListen)
		defPreset := spec.InitPreset
		if defPreset == "" {
			defPreset = "none"
		}
		spec.InitPreset = askText(i18n.T("svc.wizard.preset"), defPreset)
	}
	spec.Start = askYesNo(i18n.T("svc.wizard.start"), true)

	fmt.Fprintf(out, "\n--- Summary ---\n  name:   %s\n  config: %s\n", spec.Name, spec.ConfigPath)
	if runtime.GOOS == "linux" {
		fmt.Fprintf(out, "  user:   %s (cap_net_bind=%v)\n", spec.User, spec.CapNetBind)
	}
	fmt.Fprintf(out, "  init:   %v (api=%s, preset=%s)\n  start:  %v\n\n", spec.InitWorkspace, spec.APIListen, spec.InitPreset, spec.Start)

	return askYesNo(i18n.T("svc.wizard.confirm"), true)
}

// ensureServiceWorkspace initializes a locked-down Nexxara workspace when cfgPath does not exist yet.
func ensureServiceWorkspace(cfgPath, preset, apiListen string) error {
	if _, err := os.Stat(cfgPath); err == nil {
		return nil
	}
	dir := filepath.Dir(cfgPath)
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		return fmt.Errorf("create workspace dir: %w", err)
	}
	apiListen = strings.TrimSpace(apiListen)
	if apiListen == "" {
		apiListen = model.DefaultAPIListenAddr
	}
	mgrYAML, err := renderManagerTemplate(managerTemplateOptions{
		Role:           "standalone",
		APIListen:      apiListen,
		NeedColor:      false,
		IncludeSecrets: true,
	})
	if err != nil {
		return fmt.Errorf("render manager config: %w", err)
	}
	if err := os.WriteFile(cfgPath, []byte(mgrYAML), 0o600); err != nil {
		return fmt.Errorf("write manager config: %w", err)
	}
	p := strings.ToLower(strings.TrimSpace(preset))
	if p != "" && p != "none" {
		content, fileName, err := presetServiceYAML(p)
		if err != nil {
			return err
		}
		svcPath := filepath.Join(dir, "service", fileName)
		if _, err := os.Stat(svcPath); os.IsNotExist(err) {
			if err := os.WriteFile(svcPath, []byte(content), 0o600); err != nil {
				return fmt.Errorf("write preset service config: %w", err)
			}
		}
	}
	return nil
}
