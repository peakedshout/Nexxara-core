//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
)

func defaultServiceUser() string {
	return "nexxara"
}

func defaultServiceConfigPath(name string) string {
	if name == "" || name == "nexxara" {
		return "/etc/nexxara/manager.yaml"
	}
	return filepath.Join("/etc/nexxara", name, "manager.yaml")
}

func detectLinuxInitSystem(override string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(override)) {
	case "systemd":
		return "systemd", nil
	case "openrc":
		return "openrc", nil
	case "", "auto":
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			return "systemd", nil
		}
		if _, err := exec.LookPath("systemctl"); err == nil {
			return "systemd", nil
		}
		if _, err := os.Stat("/sbin/openrc-run"); err == nil {
			return "openrc", nil
		}
		if _, err := exec.LookPath("rc-service"); err == nil {
			return "openrc", nil
		}
		return "", errors.New("could not detect supported Linux init system (systemd or openrc); pass --init-system explicitly")
	default:
		return "", fmt.Errorf("unsupported Linux init system %q (supported: auto, systemd, openrc)", override)
	}
}

func systemdQuote(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + s + `"`
	}
	return s
}

func renderSystemdUnit(spec serviceSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\n")
	fmt.Fprintf(&b, "Description=Nexxara Network Control Plane (%s)\n", spec.Name)
	fmt.Fprintf(&b, "Documentation=https://github.com/peakedshout/Nexxara-core\n")
	fmt.Fprintf(&b, "After=network-online.target\n")
	fmt.Fprintf(&b, "Wants=network-online.target\n\n")

	fmt.Fprintf(&b, "[Service]\n")
	fmt.Fprintf(&b, "Type=simple\n")
	if spec.User != "" {
		fmt.Fprintf(&b, "User=%s\n", spec.User)
		fmt.Fprintf(&b, "Group=%s\n", spec.User)
	}
	fmt.Fprintf(&b, "WorkingDirectory=%s\n", systemdQuote(spec.ConfigDir))
	fmt.Fprintf(&b, "ExecStart=%s serve -c %s\n", systemdQuote(spec.BinaryPath), systemdQuote(spec.ConfigPath))
	fmt.Fprintf(&b, "ExecReload=/bin/kill -HUP $MAINPID\n")
	fmt.Fprintf(&b, "Restart=on-failure\n")
	fmt.Fprintf(&b, "RestartSec=3s\n")
	fmt.Fprintf(&b, "LimitNOFILE=1048576\n")
	fmt.Fprintf(&b, "NoNewPrivileges=true\n")
	fmt.Fprintf(&b, "PrivateTmp=true\n")
	fmt.Fprintf(&b, "ProtectSystem=strict\n")
	fmt.Fprintf(&b, "ProtectHome=true\n")
	fmt.Fprintf(&b, "ProtectKernelTunables=true\n")
	fmt.Fprintf(&b, "ProtectKernelModules=true\n")
	fmt.Fprintf(&b, "ProtectControlGroups=true\n")
	fmt.Fprintf(&b, "ReadWritePaths=%s\n", systemdQuote(spec.ConfigDir))
	if spec.CapNetBind {
		fmt.Fprintf(&b, "AmbientCapabilities=CAP_NET_BIND_SERVICE\n")
		fmt.Fprintf(&b, "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n")
	}
	fmt.Fprintf(&b, "\n[Install]\n")
	fmt.Fprintf(&b, "WantedBy=multi-user.target\n")
	return b.String()
}

func renderOpenRCScript(spec serviceSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#!/sbin/openrc-run\n\n")
	fmt.Fprintf(&b, "name=\"%s\"\n", spec.Name)
	fmt.Fprintf(&b, "description=\"Nexxara Network Control Plane (%s)\"\n", spec.Name)
	fmt.Fprintf(&b, "command=\"%s\"\n", spec.BinaryPath)
	fmt.Fprintf(&b, "command_args=\"serve -c %s\"\n", spec.ConfigPath)
	if spec.User != "" {
		fmt.Fprintf(&b, "command_user=\"%s:%s\"\n", spec.User, spec.User)
	}
	fmt.Fprintf(&b, "directory=\"%s\"\n", spec.ConfigDir)
	fmt.Fprintf(&b, "command_background=\"yes\"\n")
	fmt.Fprintf(&b, "pidfile=\"/run/${RC_SVCNAME}.pid\"\n")
	fmt.Fprintf(&b, "rc_ulimit=\"-n 1048576\"\n")
	fmt.Fprintf(&b, "extra_started_commands=\"reload\"\n\n")
	fmt.Fprintf(&b, "depend() {\n")
	fmt.Fprintf(&b, "\tneed net\n")
	fmt.Fprintf(&b, "\tafter firewall\n")
	fmt.Fprintf(&b, "}\n\n")
	fmt.Fprintf(&b, "reload() {\n")
	fmt.Fprintf(&b, "\tebegin \"Reloading ${RC_SVCNAME}\"\n")
	fmt.Fprintf(&b, "\tstart-stop-daemon --signal HUP --pidfile \"${pidfile}\"\n")
	fmt.Fprintf(&b, "\teend $?\n")
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

func platformInstallService(out io.Writer, spec serviceSpec) error {
	initSys, err := detectLinuxInitSystem(spec.InitSystem)
	if err != nil {
		return err
	}

	var unitPath, content string
	var perm os.FileMode
	switch initSys {
	case "systemd":
		unitPath = filepath.Join("/etc/systemd/system", spec.Name+".service")
		content = renderSystemdUnit(spec)
		perm = 0o644
	case "openrc":
		unitPath = filepath.Join("/etc/init.d", spec.Name)
		content = renderOpenRCScript(spec)
		perm = 0o755
	}

	if spec.DryRun {
		fmt.Fprintf(out, "# [%s] %s\n%s", initSys, unitPath, content)
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("installing a Linux system service requires root privileges (re-run with sudo)")
	}
	if err := ensureLinuxAccountAndPermissions(spec); err != nil {
		return err
	}
	if err := os.WriteFile(unitPath, []byte(content), perm); err != nil {
		return fmt.Errorf("write service file %s: %w", unitPath, err)
	}

	switch initSys {
	case "systemd":
		if err := runCmdOutput(out, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := runCmdOutput(out, "systemctl", "enable", spec.Name+".service"); err != nil {
			return err
		}
		if spec.Start {
			if err := runCmdOutput(out, "systemctl", "restart", spec.Name+".service"); err != nil {
				return err
			}
		}
	case "openrc":
		if err := runCmdOutput(out, "rc-update", "add", spec.Name, "default"); err != nil {
			return err
		}
		if spec.Start {
			if err := runCmdOutput(out, "rc-service", spec.Name, "restart"); err != nil {
				return err
			}
		}
	}

	fmt.Fprintln(out, i18n.T("svc.installed", spec.Name, initSys, unitPath))
	return nil
}

func platformUninstallService(out io.Writer, name, initOverride string) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstalling a Linux system service requires root privileges (re-run with sudo)")
	}
	initSys, err := detectLinuxInitSystem(initOverride)
	if err != nil {
		return err
	}
	switch initSys {
	case "systemd":
		unit := name + ".service"
		_ = exec.CommandContext(context.Background(), "systemctl", "disable", "--now", unit).Run()
		unitPath := filepath.Join("/etc/systemd/system", unit)
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := runCmdOutput(out, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	case "openrc":
		_ = exec.CommandContext(context.Background(), "rc-service", name, "stop").Run()
		_ = exec.CommandContext(context.Background(), "rc-update", "del", name, "default").Run()
		unitPath := filepath.Join("/etc/init.d", name)
		if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	fmt.Fprintln(out, i18n.T("svc.uninstalled", name))
	return nil
}

func platformControlService(out io.Writer, name, initOverride, action string) error {
	initSys, err := detectLinuxInitSystem(initOverride)
	if err != nil {
		return err
	}
	switch initSys {
	case "systemd":
		unit := name + ".service"
		if action == "status" {
			return runCmdOutput(out, "systemctl", "status", "--no-pager", unit)
		}
		return runCmdOutput(out, "systemctl", action, unit)
	case "openrc":
		return runCmdOutput(out, "rc-service", name, action)
	default:
		return fmt.Errorf("unsupported init system %q", initSys)
	}
}

func ensureLinuxAccountAndPermissions(spec serviceSpec) error {
	if err := os.MkdirAll(spec.ConfigDir, 0o750); err != nil {
		return fmt.Errorf("create config directory %s: %w", spec.ConfigDir, err)
	}
	if spec.User == "" || spec.User == "root" {
		return nil
	}
	u, err := user.Lookup(spec.User)
	if err != nil {
		nologin := "/usr/sbin/nologin"
		if _, statErr := os.Stat(nologin); statErr != nil {
			nologin = "/sbin/nologin"
		}
		if _, lookErr := exec.LookPath("useradd"); lookErr == nil {
			if out, runErr := exec.CommandContext(context.Background(), "useradd", "--system", "--no-create-home", "--user-group", "--shell", nologin, spec.User).CombinedOutput(); runErr != nil {
				return fmt.Errorf("create system user %q: %w (%s)", spec.User, runErr, strings.TrimSpace(string(out)))
			}
		} else if _, lookErr := exec.LookPath("adduser"); lookErr == nil {
			if out, runErr := exec.CommandContext(context.Background(), "adduser", "-S", "-D", "-H", "-s", nologin, spec.User).CombinedOutput(); runErr != nil {
				return fmt.Errorf("create system user %q: %w (%s)", spec.User, runErr, strings.TrimSpace(string(out)))
			}
		} else {
			return fmt.Errorf("user %q does not exist and neither useradd nor adduser was found", spec.User)
		}
		u, err = user.Lookup(spec.User)
		if err != nil {
			return fmt.Errorf("lookup created user %q: %w", spec.User, err)
		}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	return filepath.WalkDir(spec.ConfigDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			// Refuse to follow symlinks inside the config directory when running as root.
			return nil
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o750)
		}
		base := strings.ToLower(filepath.Base(p))
		if strings.HasSuffix(base, ".key") || base == "manager.yaml" || base == "manager.json" || base == "manager.toml" {
			return os.Chmod(p, 0o600)
		}
		return nil
	})
}

func runCmdOutput(out io.Writer, name string, args ...string) error {
	c := exec.CommandContext(context.Background(), name, args...)
	c.Stdout = out
	c.Stderr = out
	return c.Run()
}

func defaultSystemManagerConfigPath() string {
	return defaultServiceConfigPath("nexxara")
}

// detectActiveManagedService maps a standard /etc/nexxara/.../manager.yaml config path
// to its Linux systemd/OpenRC service name and reports whether that service is currently active
// and restartable by the current user.
func detectActiveManagedService(absCfg string) (string, bool) {
	if os.Geteuid() != 0 {
		return "", false
	}
	clean := filepath.Clean(absCfg)
	svcName := ""
	switch {
	case clean == "/etc/nexxara/manager.yaml":
		svcName = "nexxara"
	case strings.HasPrefix(clean, "/etc/nexxara/") && filepath.Base(clean) == "manager.yaml":
		rel := strings.TrimPrefix(filepath.Dir(clean), "/etc/nexxara/")
		if rel != "" && !strings.Contains(rel, string(filepath.Separator)) && validateServiceName(rel) == nil {
			svcName = rel
		}
	default:
		return "", false
	}

	initSys, err := detectLinuxInitSystem("auto")
	if err != nil {
		return "", false
	}
	switch initSys {
	case "systemd":
		if exec.CommandContext(context.Background(), "systemctl", "is-active", "--quiet", svcName+".service").Run() == nil {
			return svcName, true
		}
	case "openrc":
		if exec.CommandContext(context.Background(), "rc-service", svcName, "status").Run() == nil {
			return svcName, true
		}
	}
	return "", false
}

func restartManagedService(out io.Writer, svcName string) error {
	return platformControlService(out, svcName, "auto", "restart")
}
