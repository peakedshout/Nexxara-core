//go:build darwin

package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
)

func defaultServiceUser() string {
	return ""
}

func defaultServiceConfigPath(name string) string {
	if os.Geteuid() == 0 {
		if name == "" || name == "nexxara" {
			return "/etc/nexxara/manager.yaml"
		}
		return filepath.Join("/etc/nexxara", name, "manager.yaml")
	}
	home, _ := os.UserHomeDir()
	base := filepath.Join(home, "Library", "Application Support", "Nexxara")
	if name == "" || name == "nexxara" {
		return filepath.Join(base, "manager.yaml")
	}
	return filepath.Join(base, name, "manager.yaml")
}

func launchdLabel(name string) string {
	return "io.nexxara." + name
}

func defaultSystemManagerConfigPath() string {
	return defaultServiceConfigPath("nexxara")
}

func detectActiveManagedService(_ string) (string, bool) {
	return "", false
}

func restartManagedService(_ io.Writer, _ string) error {
	return nil
}

func launchdPlistPath(name string) (string, string) {
	label := launchdLabel(name)
	if os.Geteuid() == 0 {
		return filepath.Join("/Library/LaunchDaemons", label+".plist"), "system"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library/LaunchAgents", label+".plist"), "gui/" + strconv.Itoa(os.Getuid())
}

func xmlEsc(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func renderLaunchdPlist(spec serviceSpec) string {
	label := launchdLabel(spec.Name)
	logOut := filepath.Join(spec.ConfigDir, spec.Name+".log")
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	fmt.Fprintf(&b, "\t<key>Label</key>\n\t<string>%s</string>\n", xmlEsc(label))
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	fmt.Fprintf(&b, "\t\t<string>%s</string>\n", xmlEsc(spec.BinaryPath))
	b.WriteString("\t\t<string>serve</string>\n")
	b.WriteString("\t\t<string>-c</string>\n")
	fmt.Fprintf(&b, "\t\t<string>%s</string>\n", xmlEsc(spec.ConfigPath))
	b.WriteString("\t</array>\n")
	fmt.Fprintf(&b, "\t<key>WorkingDirectory</key>\n\t<string>%s</string>\n", xmlEsc(spec.ConfigDir))
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	fmt.Fprintf(&b, "\t<key>StandardOutPath</key>\n\t<string>%s</string>\n", xmlEsc(logOut))
	fmt.Fprintf(&b, "\t<key>StandardErrorPath</key>\n\t<string>%s</string>\n", xmlEsc(logOut))
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

func platformInstallService(out io.Writer, spec serviceSpec) error {
	plistPath, domain := launchdPlistPath(spec.Name)
	content := renderLaunchdPlist(spec)
	if spec.DryRun {
		fmt.Fprintf(out, "# [launchd:%s] %s\n%s", domain, plistPath, content)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(spec.ConfigDir, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(plistPath, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write launchd plist: %w", err)
	}
	if spec.Start {
		_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
		if err := runCmdOutput(out, "launchctl", "bootstrap", domain, plistPath); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, i18n.T("svc.installed", spec.Name, "launchd", plistPath))
	return nil
}

func platformUninstallService(out io.Writer, name, _ string) error {
	plistPath, domain := launchdPlistPath(name)
	_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Fprintln(out, i18n.T("svc.uninstalled", name))
	return nil
}

func platformControlService(out io.Writer, name, _, action string) error {
	plistPath, domain := launchdPlistPath(name)
	target := domain + "/" + launchdLabel(name)
	switch action {
	case "start":
		return runCmdOutput(out, "launchctl", "bootstrap", domain, plistPath)
	case "stop":
		return runCmdOutput(out, "launchctl", "bootout", domain, plistPath)
	case "restart":
		return runCmdOutput(out, "launchctl", "kickstart", "-k", target)
	case "reload":
		return runCmdOutput(out, "launchctl", "kill", "HUP", target)
	case "status":
		return runCmdOutput(out, "launchctl", "print", target)
	default:
		return fmt.Errorf("unsupported service action %q", action)
	}
}

func runCmdOutput(out io.Writer, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout = out
	c.Stderr = out
	return c.Run()
}
