//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
)

func TestServiceValidation(t *testing.T) {
	for _, good := range []string{"nexxara", "nexxara-seed", "seed_01", "edge.eu-1"} {
		if err := validateServiceName(good); err != nil {
			t.Errorf("expected valid service name %q, got %v", good, err)
		}
	}
	for _, bad := range []string{"", "../escape", "-leading", ".dot", "space name", "semi;colon", "a/b"} {
		if err := validateServiceName(bad); err == nil {
			t.Errorf("expected invalid service name %q to be rejected", bad)
		}
	}
	for _, badUser := range []string{"", "Root", "1num", "a;id", "bad user"} {
		if err := validateServiceUser(badUser); err == nil {
			t.Errorf("expected invalid user %q to be rejected", badUser)
		}
	}
	for _, badPath := range []string{"", "/etc/nexxara\nExecStart=/bin/sh", "/etc/nexxara;id", "/etc/nexxara/$(id)"} {
		if err := validateServicePath(badPath, "config"); err == nil {
			t.Errorf("expected unsafe path %q to be rejected", badPath)
		}
	}
}

func TestServiceLinuxRenderSystemdAndOpenRC(t *testing.T) {
	if got := defaultServiceConfigPath("nexxara"); got != "/etc/nexxara/manager.yaml" {
		t.Fatalf("unexpected default config path: %s", got)
	}
	if got := defaultServiceConfigPath("seed"); got != "/etc/nexxara/seed/manager.yaml" {
		t.Fatalf("unexpected multi-instance default config path: %s", got)
	}

	spec := serviceSpec{
		Name:       "nexxara-seed",
		BinaryPath: "/usr/local/bin/nexxara-seed",
		ConfigPath: "/etc/nexxara/seed/manager.yaml",
		ConfigDir:  "/etc/nexxara/seed",
		User:       "nexxara",
		CapNetBind: true,
	}

	unit := renderSystemdUnit(spec)
	for _, want := range []string{
		"User=nexxara",
		"Group=nexxara",
		"WorkingDirectory=/etc/nexxara/seed",
		"ExecStart=/usr/local/bin/nexxara-seed serve -c /etc/nexxara/seed/manager.yaml",
		"ExecReload=/bin/kill -HUP $MAINPID",
		"LimitNOFILE=1048576",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/etc/nexxara/seed",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}

	rc := renderOpenRCScript(spec)
	for _, want := range []string{
		"#!/sbin/openrc-run",
		`command="/usr/local/bin/nexxara-seed"`,
		`command_args="serve -c /etc/nexxara/seed/manager.yaml"`,
		`command_user="nexxara:nexxara"`,
		`rc_ulimit="-n 1048576"`,
		`extra_started_commands="reload"`,
	} {
		if !strings.Contains(rc, want) {
			t.Errorf("OpenRC script missing %q:\n%s", want, rc)
		}
	}
}

func TestServiceCLI_DryRunAndWorkspacePermissions(t *testing.T) {
	out, err := runCLI(t, i18n.LangEN, "service", "install",
		"--name", "nexxara",
		"--binary", "/usr/local/bin/nexxara",
		"--config", "/etc/nexxara/manager.yaml",
		"--init-system", "systemd",
		"--dry-run",
	)
	if err != nil {
		t.Fatalf("service install --dry-run (EN): %v\n%s", err, out)
	}
	if !strings.Contains(out, "[systemd] /etc/systemd/system/nexxara.service") || !strings.Contains(out, "ProtectSystem=strict") {
		t.Fatalf("unexpected dry-run output:\n%s", out)
	}

	helpZH, err := runCLI(t, i18n.LangZH, "service", "--help")
	if err != nil {
		t.Fatalf("service --help (ZH): %v", err)
	}
	if !strings.Contains(helpZH, "后台服务") {
		t.Fatalf("expected Chinese help for service command, got:\n%s", helpZH)
	}

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "manager.yaml")
	if err := ensureServiceWorkspace(cfgPath, "none", "127.0.0.1:15202"); err != nil {
		t.Fatalf("ensureServiceWorkspace: %v", err)
	}
	st, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat manager.yaml: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected manager.yaml mode 0600, got %o", perm)
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read manager.yaml: %v", err)
	}
	cfgText := string(rawCfg)
	if !strings.Contains(cfgText, "addr: 127.0.0.1:0") {
		t.Fatalf("expected internal addr: 127.0.0.1:0 in generated manager.yaml:\n%s", cfgText)
	}
	if !strings.Contains(cfgText, "listenAddr: 127.0.0.1:15202") {
		t.Fatalf("expected api.listenAddr: 127.0.0.1:15202 in generated manager.yaml:\n%s", cfgText)
	}
}

func TestServiceInstallInteractiveWizardDryRun(t *testing.T) {
	// Simulate step-by-step interactive answers:
	// name=seed-edge, config=(default), user=(default), cap_net_bind=y, init=y, api_listen=0.0.0.0:5202, preset=none, start=y, confirm=y
	input := strings.NewReader("seed-edge\n\n\ny\ny\n0.0.0.0:5202\nnone\ny\ny\n")
	var out strings.Builder

	root := newRootCmd()
	root.SetIn(input)
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{
		"--lang", "zh",
		"service", "install",
		"--interactive",
		"--binary", "/usr/local/bin/nexxara-seed",
		"--init-system", "systemd",
		"--dry-run",
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("interactive service install --dry-run failed: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"Nexxara 系统服务安装向导",
		"/etc/systemd/system/seed-edge.service",
		"WorkingDirectory=/etc/nexxara/seed-edge",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"api=0.0.0.0:5202",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected interactive dry-run output to contain %q, got:\n%s", want, got)
		}
	}
}
