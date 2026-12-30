package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
)

func TestConfigEdit_PreservesCommentsUntouchedSecretsAndServices(t *testing.T) {
	wsDir := t.TempDir()
	svcDir := filepath.Join(wsDir, "service")
	if err := os.MkdirAll(svcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	keepSvc := filepath.Join(svcDir, "keep.yaml")
	keepSvcYAML := `_nexxara: service
enable: false
instanceId: keep-me
engine: xray
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 10808
outbounds:
  - tag: direct
    protocol: freedom
`
	if err := os.WriteFile(keepSvc, []byte(keepSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	origYAML := `# Keep this top custom comment!
_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: keep-original-internal-key
linkMode: 0
api:
  listenAddr: 127.0.0.1:5202
  username: admin
  password: original-secret-password
  bearerToken: original-bearer-token
  sessionIdleMinutes: 60
logger:
  logLevel: INFO
`
	mgrPath := filepath.Join(wsDir, "manager.yaml")
	if err := os.WriteFile(mgrPath, []byte(origYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Edit ONLY api.listenAddr (section 1: API Listen & HTTPS), keep TLS=false, then Enter (default [s] Save & exit).
	answers := strings.Join([]string{
		"1",               // section 1: API Listen & HTTPS
		"127.0.0.1:16202", // new api.listenAddr
		"",                // keep tls=false
		"",                // post-edit prompt: Enter = immediate save & exit
	}, "\n") + "\n"

	i18n.Set(i18n.LangZH)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader(answers))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--lang", "zh", "config", "edit", "-c", mgrPath})
	if err := root.Execute(); err != nil {
		t.Fatalf("config edit failed: %v\n%s", err, out.String())
	}

	updatedBytes, err := os.ReadFile(mgrPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(updatedBytes)
	for _, mustKeep := range []string{
		"# Keep this top custom comment!",
		"listenAddr: 127.0.0.1:16202",
		"key: keep-original-internal-key",
		"password: original-secret-password",
		"bearerToken: original-bearer-token",
	} {
		if !strings.Contains(updated, mustKeep) {
			t.Fatalf("expected updated manager.yaml to contain %q, got:\n%s", mustKeep, updated)
		}
	}
	if _, err := os.Stat(mgrPath + ".bak"); err != nil {
		t.Fatalf("expected backup file manager.yaml.bak: %v", err)
	}
	if _, err := os.Stat(keepSvc); err != nil {
		t.Fatalf("expected service/keep.yaml to remain untouched: %v", err)
	}
}

func TestInitInteractive_ExistingManagerBranchesToIncrementalEdit(t *testing.T) {
	wsDir := t.TempDir()
	if out, err := runCLI(t, i18n.LangEN, "init", wsDir, "--listen", "127.0.0.1:5202"); err != nil {
		t.Fatalf("initial init failed: %v\n%s", err, out)
	}
	mgrPath := filepath.Join(wsDir, "manager.yaml")
	origCfg, err := decodeManagerConfigStrict(mustReadFile(t, mgrPath), ".yaml")
	if err != nil {
		t.Fatal(err)
	}

	// Re-run `init -i` on existing workspace -> choose 1 (incremental edit) -> section 2 (Admin Username & Password)
	// -> test password confirmation mismatch retry -> matching password as argon2id -> Enter (immediate save & exit).
	answers := strings.Join([]string{
		"1",               // existing manager.yaml -> incremental edit
		"2",               // section 2: Admin Username & Password
		"",                // keep username
		"WrongFirst",      // first password attempt (will mismatch)
		"WrongSecond",     // mismatching confirmation -> loops
		"RotatedPass#999", // second password attempt
		"RotatedPass#999", // matching confirmation
		"1",               // store as argon2id
		"",                // post-edit prompt: Enter = immediate save & exit
	}, "\n") + "\n"

	i18n.Set(i18n.LangEN)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader(answers))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--lang", "en", "init", wsDir, "-i"})
	if err := root.Execute(); err != nil {
		t.Fatalf("init -i incremental edit failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Passwords do not match") {
		t.Fatalf("expected mismatch retry prompt in output, got:\n%s", out.String())
	}

	newCfg, err := decodeManagerConfigStrict(mustReadFile(t, mgrPath), ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(newCfg.API.Password, "argon2id:$argon2id$") || !pcrypto.VerifySecret(newCfg.API.Password, "RotatedPass#999") {
		t.Fatalf("expected rotated argon2id password, got %q", newCfg.API.Password)
	}
	if newCfg.API.BearerToken != origCfg.API.BearerToken {
		t.Fatalf("expected untouched bearerToken to remain preserved")
	}
}

func TestConfigHashAndCommandGroupingHierarchy(t *testing.T) {
	// 1. config hash via --stdin
	i18n.Set(i18n.LangEN)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader("my-token-value\n"))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"config", "hash", "--algo", "sha256", "--stdin"})
	if err := root.Execute(); err != nil {
		t.Fatalf("config hash sha256 failed: %v\n%s", err, out.String())
	}
	hashed := strings.TrimSpace(out.String())
	if !strings.HasPrefix(hashed, "sha256:") || !pcrypto.VerifySecret(hashed, "my-token-value") {
		t.Fatalf("unexpected hash output: %q", hashed)
	}

	// 2. Root --help displays clean functional command groups.
	rootHelpZH, err := runCLI(t, i18n.LangZH, "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, groupTitle := range []string{"节点运行与系统服务：", "工作区初始化与配置：", "节点与实例运维：", "安全与扩展能力："} {
		if !strings.Contains(rootHelpZH, groupTitle) {
			t.Fatalf("expected root help to include group %q:\n%s", groupTitle, rootHelpZH)
		}
	}

	// 3. config --help displays both groups and removes duplicate `templates`.
	cfgHelp, err := runCLI(t, i18n.LangEN, "config", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Local Node Config (manager.yaml):", "Workspace & Service Configs:", "check", "edit", "hash", "template"} {
		if !strings.Contains(cfgHelp, want) {
			t.Fatalf("expected config --help to contain %q:\n%s", want, cfgHelp)
		}
	}
	if strings.Contains(cfgHelp, "\n  templates ") {
		t.Fatalf("duplicate 'templates' subcommand should have been removed:\n%s", cfgHelp)
	}

	// 4. SSE watch lives under `node watch`.
	nodeHelp, err := runCLI(t, i18n.LangEN, "node", "--help")
	if err != nil || !strings.Contains(nodeHelp, "watch") {
		t.Fatalf("expected 'watch' under node --help: err=%v\n%s", err, nodeHelp)
	}
}

func TestRenderManagerTemplate_SpecialCharYAMLQuoting(t *testing.T) {
	argon, err := pcrypto.HashSecret(pcrypto.SecretAlgoArgon2id, "My#Pass:123!")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		username string
		password string
		verify   string
	}{
		{name: "special-yaml-chars", username: "admin:1", password: `p@ss: #1!*'"{}[]`, verify: `p@ss: #1!*'"{}[]`},
		{name: "numeric-password", username: "12345", password: "00123456", verify: "00123456"},
		{name: "yaml-keyword", username: "true", password: "null", verify: "null"},
		{name: "argon2id-hash", username: "admin", password: argon, verify: "My#Pass:123!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yml, err := renderManagerTemplate(managerTemplateOptions{
				Role:           "standalone",
				APIListen:      "0.0.0.0:5202",
				Username:       tc.username,
				Password:       tc.password,
				BearerToken:    `tok: #val*!`,
				IncludeSecrets: true,
			})
			if err != nil {
				t.Fatalf("renderManagerTemplate failed: %v", err)
			}
			cfg, err := decodeManagerConfigStrict([]byte(yml), ".yaml")
			if err != nil {
				t.Fatalf("decodeManagerConfigStrict failed: %v\n%s", err, yml)
			}
			if cfg.API.ListenAddr != "0.0.0.0:5202" {
				t.Fatalf("expected listenAddr 0.0.0.0:5202, got %q", cfg.API.ListenAddr)
			}
			if cfg.API.Username != tc.username {
				t.Fatalf("expected username %q, got %q", tc.username, cfg.API.Username)
			}
			if !pcrypto.VerifySecret(cfg.API.Password, tc.verify) {
				t.Fatalf("password verification failed: stored=%q", cfg.API.Password)
			}
			if cfg.API.BearerToken != `tok: #val*!` {
				t.Fatalf("expected bearerToken preserved, got %q", cfg.API.BearerToken)
			}
		})
	}
}

func TestInitInteractive_NonLoopbackZeroZeroZeroZeroServeAndLogin(t *testing.T) {
	wsDir := t.TempDir()
	answers := strings.Join([]string{
		"1",           // role: standalone
		"0.0.0.0:0",   // api.listenAddr (wildcard non-loopback, OS-assigned port)
		"admin",       // username
		"MyP@ss:#123", // custom password with YAML special chars
		"MyP@ss:#123", // confirm password
		"1",           // argon2id format
		"",            // auto-generate bearerToken
		"none",        // preset: none
		"y",           // confirm write
	}, "\n") + "\n"

	i18n.Set(i18n.LangZH)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader(answers))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--lang", "zh", "init", wsDir, "-i"})
	if err := root.Execute(); err != nil {
		t.Fatalf("init -i failed: %v\n%s", err, out.String())
	}

	mgrPath := filepath.Join(wsDir, "manager.yaml")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Build serve context with empty explicit address (mirrors `nexxara serve -c manager.yaml`).
	serveCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
	})
	c, err := command.Init(serveCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init failed: %v", err)
	}
	defer func() { _ = c.Close() }()

	if err := c.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe on 0.0.0.0:0 failed: %v", err)
	}

	bound := c.ListenAddr()
	host, port, err := net.SplitHostPort(bound)
	if err != nil || port == "" || port == "0" {
		t.Fatalf("unexpected bound listen addr %q (err=%v)", bound, err)
	}
	if host != "0.0.0.0" && host != "::" {
		t.Fatalf("expected wildcard bind address (0.0.0.0 or ::), got %q", bound)
	}

	// Verify /api/v1/health requires auth, /api/v1/auth/login succeeds with the argon2id password,
	// and authenticated /api/v1/health returns 200.
	baseURL := "http://127.0.0.1:" + port
	unauthResp, err := http.Get(baseURL + "/api/v1/health")
	if err != nil {
		t.Fatalf("GET /api/v1/health failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from unauthenticated /api/v1/health, got %d", unauthResp.StatusCode)
	}

	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "MyP@ss:#123"})
	loginResp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/v1/auth/login failed: %v", err)
	}
	defer func() { _ = loginResp.Body.Close() }()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/auth/login, got %d", loginResp.StatusCode)
	}
	var loginPayload struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginPayload); err != nil || loginPayload.Token == "" {
		t.Fatalf("expected non-empty session token from login (err=%v)", err)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+loginPayload.Token)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authenticated GET /api/v1/health failed: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from authenticated /api/v1/health, got %d", authResp.StatusCode)
	}
}

func TestConfigEdit_DirtyExitGuardBlocksAccidentalQuit(t *testing.T) {
	wsDir := t.TempDir()
	mgrPath := filepath.Join(wsDir, "manager.yaml")
	origYAML := `_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: test-key-1234567890
linkMode: 0
api:
  listenAddr: 127.0.0.1:5202
  username: admin
  password: original-password
`
	if err := os.WriteFile(mgrPath, []byte(origYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Modify api.listenAddr, press 'q' at post-edit prompt -> blocked by unsaved guard ->
	// press Enter (default 'c' cancel, stays in editor) -> press 'q' at menu -> explicitly press 'd' (discard).
	discardAnswers := strings.Join([]string{
		"1",             // API Listen & HTTPS
		"0.0.0.0:16202", // modify listenAddr
		"",              // keep tls=false
		"q",             // try to quit -> intercepted by dirty-exit guard
		"",              // Enter = cancel (stay in editor!)
		"q",             // try to quit from menu -> intercepted again
		"d",             // explicitly discard & exit
	}, "\n") + "\n"

	i18n.Set(i18n.LangEN)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader(discardAnswers))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--lang", "en", "config", "edit", "-c", mgrPath})
	if err := root.Execute(); err != nil {
		t.Fatalf("config edit discard flow failed: %v\n%s", err, out.String())
	}
	if strings.Count(out.String(), "Unsaved changes detected") != 2 {
		t.Fatalf("expected dirty-exit guard to intercept twice, got:\n%s", out.String())
	}
	afterDiscard := string(mustReadFile(t, mgrPath))
	if !strings.Contains(afterDiscard, "listenAddr: 127.0.0.1:5202") {
		t.Fatalf("expected original listenAddr untouched after discard, got:\n%s", afterDiscard)
	}

	// 2. Modify api.listenAddr, press 'q' -> intercepted -> explicitly choose 's' (save from exit guard).
	saveFromGuardAnswers := strings.Join([]string{
		"1",             // API Listen & HTTPS
		"0.0.0.0:16202", // modify listenAddr
		"",              // keep tls=false
		"q",             // try to quit -> intercepted
		"s",             // choose save from guard
	}, "\n") + "\n"

	root2 := newRootCmd()
	var out2 strings.Builder
	root2.SetIn(strings.NewReader(saveFromGuardAnswers))
	root2.SetOut(&out2)
	root2.SetErr(&out2)
	root2.SetArgs([]string{"--lang", "en", "config", "edit", "-c", mgrPath})
	if err := root2.Execute(); err != nil {
		t.Fatalf("config edit save-from-guard failed: %v\n%s", err, out2.String())
	}
	afterSave := string(mustReadFile(t, mgrPath))
	if !strings.Contains(afterSave, "listenAddr: 0.0.0.0:16202") {
		t.Fatalf("expected listenAddr saved via exit guard, got:\n%s", afterSave)
	}
}

func TestInitInteractive_DefaultDirPromptsServiceVsCWD(t *testing.T) {
	sysDir := t.TempDir()
	cwdDir := t.TempDir()

	if out, err := runCLI(t, i18n.LangEN, "init", sysDir, "--listen", "127.0.0.1:5202"); err != nil {
		t.Fatalf("seed sysDir init failed: %v\n%s", err, out)
	}
	sysMgr := filepath.Join(sysDir, "manager.yaml")

	origFn := systemConfigPathFn
	systemConfigPathFn = func() string { return sysMgr }
	defer func() { systemConfigPathFn = origFn }()
	t.Chdir(cwdDir)

	// 1. Bare `init -i` -> Enter (pick 1 = system service dir) -> 1 (incremental edit) -> 1 (listenAddr) -> 0.0.0.0:15202 -> Enter (tls) -> Enter (save).
	answersSys := strings.Join([]string{
		"",              // default 1: system service dir
		"1",             // existing manager.yaml -> incremental edit
		"1",             // API Listen & HTTPS
		"0.0.0.0:15202", // new listenAddr
		"",              // keep tls=false
		"",              // post-edit: Enter = immediate save
	}, "\n") + "\n"

	i18n.Set(i18n.LangZH)
	root := newRootCmd()
	var out strings.Builder
	root.SetIn(strings.NewReader(answersSys))
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--lang", "zh", "init", "-i"})
	if err := root.Execute(); err != nil {
		t.Fatalf("bare init -i (service dir) failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "检测到系统服务工作区") {
		t.Fatalf("expected service dir prompt, got:\n%s", out.String())
	}
	if !strings.Contains(string(mustReadFile(t, sysMgr)), "listenAddr: 0.0.0.0:15202") {
		t.Fatalf("expected sysDir/manager.yaml updated")
	}
	if _, err := os.Stat(filepath.Join(cwdDir, "manager.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected cwdDir to stay untouched when option 1 selected")
	}

	// 2. Bare `init -i` -> pick 2 (current directory) -> initialize fresh standalone in cwdDir.
	answersCwd := strings.Join([]string{
		"2",               // current directory
		"1",               // standalone
		"127.0.0.1:15203", // listenAddr
		"admin",           // username
		"",                // auto password
		"",                // auto bearerToken
		"none",            // preset
		"y",               // confirm write
	}, "\n") + "\n"

	root2 := newRootCmd()
	var out2 strings.Builder
	root2.SetIn(strings.NewReader(answersCwd))
	root2.SetOut(&out2)
	root2.SetErr(&out2)
	root2.SetArgs([]string{"--lang", "zh", "init", "-i"})
	if err := root2.Execute(); err != nil {
		t.Fatalf("bare init -i (cwd) failed: %v\n%s", err, out2.String())
	}
	if !strings.Contains(string(mustReadFile(t, filepath.Join(cwdDir, "manager.yaml"))), "listenAddr: 127.0.0.1:15203") {
		t.Fatalf("expected cwdDir/manager.yaml created when option 2 selected")
	}

	// 3. Passing file path `init <sysDir>/manager.yaml -i` resolves cleanly to parent dir.
	root3 := newRootCmd()
	var out3 strings.Builder
	root3.SetIn(strings.NewReader("3\n")) // existing manager.yaml -> cancel
	root3.SetOut(&out3)
	root3.SetErr(&out3)
	root3.SetArgs([]string{"--lang", "en", "init", sysMgr, "-i"})
	if err := root3.Execute(); err != nil {
		t.Fatalf("init with manager.yaml file path failed: %v\n%s", err, out3.String())
	}
	if !strings.Contains(out3.String(), "Existing manager.yaml detected") {
		t.Fatalf("expected file-path init to resolve parent dir and detect existing manager.yaml, got:\n%s", out3.String())
	}
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	bs, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return bs
}
