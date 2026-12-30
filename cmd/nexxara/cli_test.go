package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func runCLI(t *testing.T, lang i18n.Lang, args ...string) (string, error) {
	t.Helper()
	i18n.Set(lang)
	root := newRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	err := root.Execute()
	return buf.String(), err
}

func TestRootCommandAndI18nSwitching(t *testing.T) {
	enOut, err := runCLI(t, i18n.LangEN, "--help")
	if err != nil {
		t.Fatalf("en --help failed: %v", err)
	}
	if !strings.Contains(enOut, "nexxara") || !strings.Contains(enOut, "modular service engines") {
		t.Fatalf("unexpected EN help output:\n%s", enOut)
	}
	for _, sub := range []string{"serve", "run", "join", "init", "key", "instance", "config", "node", "context", "admission", "cluster", "graph"} {
		if !strings.Contains(enOut, sub) {
			t.Fatalf("expected subcommand %q in EN help:\n%s", sub, enOut)
		}
	}

	zhOut, err := runCLI(t, i18n.LangZH, "--help")
	if err != nil {
		t.Fatalf("zh --help failed: %v", err)
	}
	if !strings.Contains(zhOut, "极简微内核") || !strings.Contains(zhOut, "三层联邦集群") {
		t.Fatalf("unexpected ZH help output:\n%s", zhOut)
	}

	if got := i18n.DetectFromEnvAndArgs([]string{"--lang", "zh", "instance", "ls"}); got != i18n.LangZH {
		t.Fatalf("DetectFromEnvAndArgs --lang zh = %q, want zh", got)
	}
	if got := i18n.DetectFromEnvAndArgs([]string{"--lang=en"}); got != i18n.LangEN {
		t.Fatalf("DetectFromEnvAndArgs --lang=en = %q, want en", got)
	}
}

func TestVersionIncludesProfileAndExtensions(t *testing.T) {
	verOut, err := runCLI(t, i18n.LangEN, "--version")
	if err != nil {
		t.Fatalf("--version failed: %v\n%s", err, verOut)
	}
	for _, want := range []string{"profile=full", "extensions=", "xray", "cluster", "admission", "graph", "nxrpc"} {
		if !strings.Contains(verOut, want) {
			t.Fatalf("expected --version output to contain %q, got:\n%s", want, verOut)
		}
	}

	if got := detectBuildProfile(nil); got != "core" {
		t.Fatalf("detectBuildProfile(nil) = %q, want core", got)
	}
	if got := detectBuildProfile([]string{"admission", "cluster", "graph"}); got != "seed" {
		t.Fatalf("detectBuildProfile(seed) = %q, want seed", got)
	}
	if got := detectBuildProfile([]string{"admission", "cluster", "graph", "nxrpc", "xray"}); got != "full" {
		t.Fatalf("detectBuildProfile(full) = %q, want full", got)
	}
	if got := detectBuildProfile([]string{"xray", "nxrpc"}); got != "custom" {
		t.Fatalf("detectBuildProfile(partial xray) = %q, want custom", got)
	}
}

func TestKeyGenAndID(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "admin.key")

	genOut, err := runCLI(t, i18n.LangEN, "key", "gen", "-f", keyPath)
	if err != nil {
		t.Fatalf("key gen failed: %v\n%s", err, genOut)
	}
	if !strings.Contains(genOut, "PeerID:") {
		t.Fatalf("unexpected key gen output: %s", genOut)
	}

	idOut, err := runCLI(t, i18n.LangEN, "key", "id", "-i", keyPath)
	if err != nil {
		t.Fatalf("key id failed: %v\n%s", err, idOut)
	}
	peerID := strings.TrimSpace(idOut)
	if peerID == "" || !strings.Contains(genOut, peerID) {
		t.Fatalf("key id %q not found in key gen output:\n%s", peerID, genOut)
	}
}

func TestInitPresetsAndOfflineNativeXrayValidation(t *testing.T) {
	for _, preset := range []string{"forward", "exit", "reverse", "nxrpc"} {
		t.Run(preset, func(t *testing.T) {
			dir := t.TempDir()
			out, err := runCLI(t, i18n.LangEN, "init", dir, "--preset", preset)
			if err != nil {
				t.Fatalf("init --preset %s failed: %v\n%s", preset, err, out)
			}
			valOut, err := runCLI(t, i18n.LangEN, "config", "validate", "--local", dir)
			if err != nil {
				t.Fatalf("offline validate for preset %s failed: %v\n%s", preset, err, valOut)
			}
			if !strings.Contains(valOut, "Validation OK") {
				t.Fatalf("unexpected validate output: %s", valOut)
			}
		})
	}

	// Verify ZH validation output as well.
	dir := t.TempDir()
	if _, err := runCLI(t, i18n.LangZH, "init", dir, "--preset", "exit"); err != nil {
		t.Fatalf("init zh failed: %v", err)
	}
	valZH, err := runCLI(t, i18n.LangZH, "config", "validate", "--local", dir)
	if err != nil {
		t.Fatalf("validate zh failed: %v\n%s", err, valZH)
	}
	if !strings.Contains(valZH, "校验通过") {
		t.Fatalf("expected Chinese validation output, got: %s", valZH)
	}
}

func TestContextStoreLifecycle(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("NEXXARA_CONFIG_DIR", cfgDir)

	if _, err := runCLI(t, i18n.LangEN, "context", "set", "nas",
		"-e", "10.0.0.10:5202",
		"--tls", "--insecure",
		"--token", "nas-tok"); err != nil {
		t.Fatalf("context set nas: %v", err)
	}
	if _, err := runCLI(t, i18n.LangEN, "context", "set", "local",
		"-e", "127.0.0.1:5202",
		"--token", "secret-tok"); err != nil {
		t.Fatalf("context set local: %v", err)
	}
	if _, err := runCLI(t, i18n.LangEN, "context", "use", "local"); err != nil {
		t.Fatalf("context use local: %v", err)
	}
	lsOut, err := runCLI(t, i18n.LangEN, "context", "ls")
	if err != nil {
		t.Fatalf("context ls: %v", err)
	}
	if !strings.Contains(lsOut, "nas") || !strings.Contains(lsOut, "local") || !strings.Contains(lsOut, "*") {
		t.Fatalf("unexpected context ls output:\n%s", lsOut)
	}
	if _, err := runCLI(t, i18n.LangEN, "context", "rm", "nas"); err != nil {
		t.Fatalf("context rm nas: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "contexts.yaml")); err != nil {
		t.Fatalf("expected contexts.yaml to exist: %v", err)
	}
}

func TestCAInitSignRevokeInspect(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	nodeKey := filepath.Join(dir, "nas.key")
	nodeCert := filepath.Join(dir, "nas.crt")
	crlPath := filepath.Join(caDir, "crl.json")

	if out, err := runCLI(t, i18n.LangEN, "ca", "init", "--cluster", "home-mesh", "--out", caDir); err != nil {
		t.Fatalf("ca init failed: %v\n%s", err, out)
	}
	signOut, err := runCLI(t, i18n.LangEN, "ca", "sign",
		"--ca-cert", filepath.Join(caDir, "ca.crt"),
		"--ca-key", filepath.Join(caDir, "ca.key"),
		"--key", nodeKey,
		"--name", "nas-01",
		"--tier", "member",
		"--infra", "hop",
		"--out", nodeCert)
	if err != nil {
		t.Fatalf("ca sign failed: %v\n%s", err, signOut)
	}
	inspectOut, err := runCLI(t, i18n.LangEN, "ca", "inspect", nodeCert)
	if err != nil {
		t.Fatalf("ca inspect failed: %v\n%s", err, inspectOut)
	}
	if !strings.Contains(inspectOut, "home-mesh") || !strings.Contains(inspectOut, "nas-01") || !strings.Contains(inspectOut, "member") || !strings.Contains(inspectOut, "hop") {
		t.Fatalf("unexpected inspect output:\n%s", inspectOut)
	}
	idOut, err := runCLI(t, i18n.LangEN, "key", "id", "-i", nodeKey)
	if err != nil {
		t.Fatalf("key id failed: %v", err)
	}
	peerID := strings.TrimSpace(idOut)
	if revOut, err := runCLI(t, i18n.LangEN, "ca", "revoke",
		"--ca-cert", filepath.Join(caDir, "ca.crt"),
		"--ca-key", filepath.Join(caDir, "ca.key"),
		"--crl", crlPath,
		"--peers", peerID); err != nil {
		t.Fatalf("ca revoke failed: %v\n%s", err, revOut)
	}
	if _, err := os.Stat(crlPath); err != nil {
		t.Fatalf("expected crl.json to exist: %v", err)
	}
}

func TestAdmissionCLIPluggableSubcommands(t *testing.T) {
	var seenCalls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCalls = append(seenCalls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch {
		case r.URL.Path == "/api/v1/admission/policy" && (r.Method == http.MethodGet || r.Method == http.MethodPut):
			_ = json.NewEncoder(w).Encode(model.AdmissionPolicyView{
				Enabled:    true,
				Mode:       model.AdmissionModeAllowlist,
				ScopeTiers: []string{"leaf"},
			})
		case r.URL.Path == "/api/v1/admission/blacklist" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]model.AdmissionEntry{{PeerID: "peer-bad", Reason: "abuse"}})
		case r.URL.Path == "/api/v1/admission/blacklist" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "kicked": true})
		case r.URL.Path == "/api/v1/admission/blacklist/peer-bad" && r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "removed": true})
		case r.URL.Path == "/api/v1/admission/whitelist" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.URL.Path == "/api/v1/admission/whitelist/peer-good" && r.Method == http.MethodDelete:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "removed": true, "kicked": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ep := strings.TrimPrefix(srv.URL, "http://")

	out, err := runCLI(t, i18n.LangEN, "-e", ep, "admission", "policy")
	if err != nil || !strings.Contains(out, "allowlist") {
		t.Fatalf("admission policy failed: err=%v out=%s", err, out)
	}
	if _, err := runCLI(t, i18n.LangEN, "-e", ep, "-o", "json", "admission", "set-policy", "--mode", "allowlist", "--scope", "leaf"); err != nil {
		t.Fatalf("admission set-policy failed: %v", err)
	}
	if _, err := runCLI(t, i18n.LangEN, "-e", ep, "-o", "json", "admission", "blacklist", "add", "peer-bad", "--reason", "abuse", "--ttl", "60"); err != nil {
		t.Fatalf("admission blacklist add failed: %v", err)
	}
	lsOut, err := runCLI(t, i18n.LangEN, "-e", ep, "admission", "blacklist", "ls")
	if err != nil || !strings.Contains(lsOut, "peer-bad") {
		t.Fatalf("admission blacklist ls failed: err=%v out=%s", err, lsOut)
	}
	if _, err := runCLI(t, i18n.LangEN, "-e", ep, "-o", "json", "admission", "blacklist", "rm", "peer-bad"); err != nil {
		t.Fatalf("admission blacklist rm failed: %v", err)
	}
	if _, err := runCLI(t, i18n.LangEN, "-e", ep, "-o", "json", "admission", "whitelist", "add", "peer-good"); err != nil {
		t.Fatalf("admission whitelist add failed: %v", err)
	}
	if _, err := runCLI(t, i18n.LangEN, "-e", ep, "-o", "json", "admission", "whitelist", "rm", "peer-good"); err != nil {
		t.Fatalf("admission whitelist rm failed: %v", err)
	}
	if len(seenCalls) != 7 {
		t.Fatalf("expected 7 API calls, got %d: %v", len(seenCalls), seenCalls)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestInitDefaultPresetNoneAndServeEndToEnd verifies the exact fresh-install workflow:
//  1. `nexxara init <dir> --listen 127.0.0.1:0` creates manager.yaml with addr=127.0.0.1:0,
//     api.listenAddr=127.0.0.1:0, and no broken placeholder service file by default.
//  2. A saved remote CLI context does NOT hijack `nexxara serve`.
//  3. `nexxara serve -c <dir>/manager.yaml` binds api.listenAddr with zero self-collision and serves /api/v1/health.
func TestInitDefaultPresetNoneAndServeEndToEnd(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("NEXXARA_CONFIG_DIR", cfgDir)
	t.Setenv("NEXXARA_ENDPOINT", "")

	// Save a bogus remote CLI context as default to verify `serve` never gets hijacked by client context.
	if _, err := runCLI(t, i18n.LangEN, "context", "set", "remote-prod", "-e", "192.0.2.99:9999"); err != nil {
		t.Fatalf("context set: %v", err)
	}
	if _, err := runCLI(t, i18n.LangEN, "context", "use", "remote-prod"); err != nil {
		t.Fatalf("context use: %v", err)
	}

	wsDir := t.TempDir()
	initOut, err := runCLI(t, i18n.LangEN, "init", wsDir, "--listen", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("init failed: %v\n%s", err, initOut)
	}
	if !strings.Contains(initOut, "(none)") {
		t.Fatalf("expected default preset none, got:\n%s", initOut)
	}
	entries, err := os.ReadDir(filepath.Join(wsDir, "service"))
	if err != nil {
		t.Fatalf("readdir service: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty service/ dir for default preset=none, got %d files", len(entries))
	}
	rawMgr, err := os.ReadFile(filepath.Join(wsDir, "manager.yaml"))
	if err != nil {
		t.Fatalf("read manager.yaml: %v", err)
	}
	if !strings.Contains(string(rawMgr), "addr: 127.0.0.1:0") || !strings.Contains(string(rawMgr), "listenAddr: 127.0.0.1:0") {
		t.Fatalf("unexpected generated manager.yaml:\n%s", string(rawMgr))
	}
	var bearerToken string
	for _, line := range strings.Split(string(rawMgr), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "bearerToken:") {
			bearerToken = strings.TrimSpace(strings.TrimPrefix(trim, "bearerToken:"))
			break
		}
	}
	if bearerToken == "" {
		t.Fatalf("expected bearerToken in generated manager.yaml:\n%s", string(rawMgr))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	i18n.Set(i18n.LangEN)
	root := newRootCmd()
	out := &syncBuffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"serve", "-c", filepath.Join(wsDir, "manager.yaml")})

	done := make(chan error, 1)
	go func() {
		done <- root.ExecuteContext(ctx)
	}()

	var listenAddr string
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("serve exited prematurely: %v\noutput:\n%s", err, out.String())
		default:
		}
		text := out.String()
		const marker = "Nexxara node listening on "
		if idx := strings.Index(text, marker); idx >= 0 {
			rest := text[idx+len(marker):]
			if sp := strings.IndexByte(rest, ' '); sp > 0 {
				listenAddr = strings.TrimSpace(rest[:sp])
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if listenAddr == "" || strings.HasSuffix(listenAddr, ":0") {
		cancel()
		<-done
		t.Fatalf("serve did not report resolved listenAddr, output:\n%s", out.String())
	}

	req, _ := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("GET /api/v1/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		<-done
		t.Fatalf("health status = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not exit cleanly after cancel")
	}
}
