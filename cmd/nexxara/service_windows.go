//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
)

func defaultServiceUser() string {
	return ""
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

func defaultServiceConfigPath(name string) string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	if name == "" || name == "nexxara" {
		return filepath.Join(base, "Nexxara", "manager.yaml")
	}
	return filepath.Join(base, "Nexxara", name, "manager.yaml")
}

func platformInstallService(out io.Writer, spec serviceSpec) error {
	if spec.DryRun {
		fmt.Fprintf(out, "# [windows-scm] service=%s\nBinaryPath: %s\nArgs: serve -c %s\nStartType: Automatic\n",
			spec.Name, spec.BinaryPath, spec.ConfigPath)
		return nil
	}
	if err := os.MkdirAll(spec.ConfigDir, 0o750); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	if existing, openErr := m.OpenService(spec.Name); openErr == nil {
		existing.Close()
		return fmt.Errorf("windows service %q already exists (uninstall first before reinstalling)", spec.Name)
	}

	s, err := m.CreateService(spec.Name, spec.BinaryPath, mgr.Config{
		DisplayName: fmt.Sprintf("Nexxara Node (%s)", spec.Name),
		Description: "Nexxara Network Control Plane and Multi-Instance Tunnel Manager",
		StartType:   mgr.StartAutomatic,
	}, "serve", "-c", spec.ConfigPath)
	if err != nil {
		return fmt.Errorf("create windows service %q: %w", spec.Name, err)
	}
	defer s.Close()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}, 86400)

	if spec.Start {
		if err := s.Start(); err != nil {
			return fmt.Errorf("start windows service %q: %w", spec.Name, err)
		}
	}
	fmt.Fprintln(out, i18n.T("svc.installed", spec.Name, "windows-scm", spec.BinaryPath))
	return nil
}

func platformUninstallService(out io.Writer, name, _ string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open windows service %q: %w", name, err)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete windows service %q: %w", name, err)
	}
	fmt.Fprintln(out, i18n.T("svc.uninstalled", name))
	return nil
}

func platformControlService(out io.Writer, name, _, action string) error {
	if action == "reload" {
		return fmt.Errorf("windows SCM does not support POSIX SIGHUP; use `nexxara node reload` or `nexxara service restart --name %s`", name)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open windows service %q: %w", name, err)
	}
	defer s.Close()

	switch action {
	case "start":
		return s.Start()
	case "stop":
		return stopWindowsService(s)
	case "restart":
		_ = stopWindowsService(s)
		return s.Start()
	case "status":
		st, err := s.Query()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Service: %s\nState:   %s\nPID:     %d\n", name, windowsStateString(st.State), st.ProcessId)
		return nil
	default:
		return fmt.Errorf("unsupported service action %q", action)
	}
}

func stopWindowsService(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for st.State != svc.Stopped {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for service to stop")
		}
		time.Sleep(250 * time.Millisecond)
		st, err = s.Query()
		if err != nil {
			return err
		}
	}
	return nil
}

func windowsStateString(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start_pending"
	case svc.StopPending:
		return "stop_pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue_pending"
	case svc.PausePending:
		return "pause_pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("unknown(%d)", state)
	}
}
