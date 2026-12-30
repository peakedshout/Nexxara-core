package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestE2E_InstallScript_And_FreshInitServe reproduces the full end-user deployment flow:
// 1. Validate deploy/install.sh POSIX syntax.
// 2. Build the nexxara binary and install it offline via deploy/install.sh (--local + -y).
// 3. Verify interactive wizard mode with --local pre-fill and --api-listen in --dry-run.
// 4. Run `<installed>/nexxara init <ws> --listen 127.0.0.1:0` and `nexxara serve -c <ws>/manager.yaml`.
// 5. Verify zero port collision, /api/v1/health 200 OK, authenticated /api/v1/node/status, and clean SIGTERM shutdown.
func TestE2E_InstallScript_And_FreshInitServe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX install.sh E2E test runs on Unix")
	}
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	installScript := filepath.Join(repoRoot, "deploy", "install.sh")

	// 1. POSIX shell syntax check.
	if out, err := exec.Command("sh", "-n", installScript).CombinedOutput(); err != nil {
		t.Fatalf("sh -n deploy/install.sh failed: %v\n%s", err, out)
	}

	// 2. Build binary once into temp dir.
	workDir := t.TempDir()
	builtBin := filepath.Join(workDir, "nexxara-linux-amd64")
	buildCmd := exec.Command("go", "build", "-o", builtBin, "./cmd/nexxara")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/nexxara: %v\n%s", err, out)
	}

	// 3. Offline non-interactive install via deploy/install.sh using a bare relative filename (no "./" prefix).
	// Isolate HOME/XDG dirs inside workDir so shell completion drop-ins never touch the host user's $HOME.
	fakeHome := filepath.Join(workDir, "home")
	xdgData := filepath.Join(fakeHome, ".local", "share")
	xdgConfig := filepath.Join(fakeHome, ".config")
	baseEnv := append(os.Environ(),
		"HOME="+fakeHome,
		"XDG_DATA_HOME="+xdgData,
		"XDG_CONFIG_HOME="+xdgConfig,
	)

	binDir := filepath.Join(workDir, "usr-local-bin")
	instCmd := exec.Command("sh", installScript,
		"-L", "zh",
		"--local", filepath.Base(builtBin),
		"--bin-dir", binDir,
		"-y",
	)
	instCmd.Dir = workDir
	instCmd.Env = baseEnv
	if out, err := instCmd.CombinedOutput(); err != nil {
		t.Fatalf("install.sh offline install (bare filename) failed: %v\n%s", err, out)
	}
	installedBin := filepath.Join(binDir, "nexxara")
	if _, err := os.Stat(installedBin); err != nil {
		t.Fatalf("expected installed binary at %s: %v", installedBin, err)
	}
	// Verify clean bash drop-in completion was installed without touching ~/.bashrc or ~/.zshrc.
	if _, err := exec.LookPath("bash"); err == nil && os.Geteuid() != 0 {
		bashComp := filepath.Join(xdgData, "bash-completion", "completions", "nexxara")
		bs, err := os.ReadFile(bashComp)
		if err != nil || !strings.Contains(string(bs), "__start_nexxara") {
			t.Fatalf("expected valid bash completion at %s (err=%v)", bashComp, err)
		}
		for _, rc := range []string{".bashrc", ".zshrc", ".profile"} {
			if _, err := os.Stat(filepath.Join(fakeHome, rc)); err == nil {
				t.Fatalf("installer must not touch %s", rc)
			}
		}
	}

	// 4. Streamlined 3-step interactive wizard dry-run when --local is passed:
	// Must skip redundant Action (install/uninstall), Profile, and Source menus.
	// Steps:
	//   [1/3] bin-dir=<binDir>
	//   [2/3] service=y, name=nexxara, config-dir=<ws>, [linux: user=nexxara, cap_net_bind=n], api_listen=0.0.0.0:15202, preset=1 (none)
	//   [3/3] confirm=y
	wizCfgDir := filepath.Join(workDir, "wiz-cfg")
	var wizAnswers string
	if runtime.GOOS == "linux" {
		wizAnswers = strings.Join([]string{
			binDir,
			"y",
			"nexxara",
			wizCfgDir,
			"nexxara",
			"n",
			"0.0.0.0:15202",
			"1",
			"y",
		}, "\n") + "\n"
	} else {
		wizAnswers = strings.Join([]string{
			binDir,
			"y",
			"nexxara",
			wizCfgDir,
			"0.0.0.0:15202",
			"1",
			"y",
		}, "\n") + "\n"
	}
	wizCmd := exec.Command("sh", installScript, "-i", "-L", "zh", "--local", filepath.Base(builtBin), "--dry-run")
	wizCmd.Dir = workDir
	wizCmd.Env = append(os.Environ(), "NEXXARA_WIZARD_STDIN=1")
	wizCmd.Stdin = strings.NewReader(wizAnswers)
	wizOut, err := wizCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh interactive dry-run failed: %v\n%s", err, wizOut)
	}
	wizText := string(wizOut)
	for _, want := range []string{
		"[1/3]",
		"[2/3]",
		"[3/3]",
		filepath.Base(builtBin),
		"full -> nexxara",
		"--api-listen 0.0.0.0:15202",
		"service install --name nexxara",
	} {
		if !strings.Contains(wizText, want) {
			t.Fatalf("expected wizard dry-run output to contain %q, got:\n%s", want, wizText)
		}
	}
	for _, forbidden := range []string{"选择操作", "选择部署档位", "选择安装来源"} {
		if strings.Contains(wizText, forbidden) {
			t.Fatalf("streamlined --local wizard should skip %q, got:\n%s", forbidden, wizText)
		}
	}

	// 4b. Real (non-dry-run) install of seed & core binaries with completely unrelated filenames
	// and inside a .tar.gz archive, proving the actual install pipeline probes $STAGED_BIN via --version.
	seedBin := filepath.Join(workDir, "totally-unrelated-name")
	seedBuild := exec.Command("go", "build", "-tags", "no_xray no_nxrpc", "-o", seedBin, "./cmd/nexxara")
	seedBuild.Dir = repoRoot
	if out, err := seedBuild.CombinedOutput(); err != nil {
		t.Fatalf("go build seed binary: %v\n%s", err, out)
	}
	seedInst := exec.Command("sh", installScript, "--local", seedBin, "--bin-dir", binDir, "-y")
	seedInst.Env = baseEnv
	if out, err := seedInst.CombinedOutput(); err != nil {
		t.Fatalf("real seed install failed: %v\n%s", err, out)
	}
	installedSeed := filepath.Join(binDir, "nexxara-seed")
	seedVer, err := exec.Command(installedSeed, "--version").CombinedOutput()
	if err != nil || !strings.Contains(string(seedVer), "profile=seed") {
		t.Fatalf("expected installed %s to report profile=seed, err=%v out=%s", installedSeed, err, seedVer)
	}
	if _, err := exec.LookPath("bash"); err == nil && os.Geteuid() != 0 {
		seedComp := filepath.Join(xdgData, "bash-completion", "completions", "nexxara-seed")
		bs, err := os.ReadFile(seedComp)
		if err != nil || !strings.Contains(string(bs), "complete -o default -F __start_nexxara nexxara-seed") {
			t.Fatalf("expected nexxara-seed bash completion alias at %s (err=%v)", seedComp, err)
		}
		// Verify --uninstall removes both the binary and its completion file.
		unCmd := exec.Command("sh", installScript, "--profile", "seed", "--bin-dir", binDir, "--uninstall", "-y")
		unCmd.Env = baseEnv
		if out, err := unCmd.CombinedOutput(); err != nil {
			t.Fatalf("seed uninstall failed: %v\n%s", err, out)
		}
		if _, err := os.Stat(seedComp); !os.IsNotExist(err) {
			t.Fatalf("expected uninstall to remove completion file %s", seedComp)
		}
		if _, err := os.Stat(installedSeed); !os.IsNotExist(err) {
			t.Fatalf("expected uninstall to remove binary %s", installedSeed)
		}
	}

	coreBin := filepath.Join(workDir, "opaque-file")
	coreBuild := exec.Command("go", "build", "-tags", "no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy", "-o", coreBin, "./cmd/nexxara")
	coreBuild.Dir = repoRoot
	if out, err := coreBuild.CombinedOutput(); err != nil {
		t.Fatalf("go build core binary: %v\n%s", err, out)
	}
	coreTar := filepath.Join(workDir, "mystery-archive.tar.gz")
	if out, err := exec.Command("tar", "-C", workDir, "-czf", coreTar, "opaque-file").CombinedOutput(); err != nil {
		t.Fatalf("tar core archive: %v\n%s", err, out)
	}
	coreInst := exec.Command("sh", installScript, "--local", coreTar, "--bin-dir", binDir, "--no-completion", "-y")
	coreInst.Env = baseEnv
	if out, err := coreInst.CombinedOutput(); err != nil {
		t.Fatalf("real core archive install failed: %v\n%s", err, out)
	}
	installedCore := filepath.Join(binDir, "nexxara-core")
	coreVer, err := exec.Command(installedCore, "--version").CombinedOutput()
	if err != nil || !strings.Contains(string(coreVer), "profile=core") {
		t.Fatalf("expected installed %s to report profile=core, err=%v out=%s", installedCore, err, coreVer)
	}
	if _, err := os.Stat(filepath.Join(xdgData, "bash-completion", "completions", "nexxara-core")); !os.IsNotExist(err) {
		t.Fatalf("expected --no-completion to skip nexxara-core completion installation")
	}

	// 4c. 5-step wizard selecting option 3 (local) with a seed binary overrides an earlier default full choice.
	wiz5Answers := strings.Join([]string{
		"1",     // install
		"1",     // initially picked full
		"3",     // local source
		seedBin, // actually a seed binary
		binDir,
		"n", // no OS service
		"y", // confirm
	}, "\n") + "\n"
	wiz5Cmd := exec.Command("sh", installScript, "-i", "-L", "zh", "--dry-run")
	wiz5Cmd.Env = append(os.Environ(), "NEXXARA_WIZARD_STDIN=1")
	wiz5Cmd.Stdin = strings.NewReader(wiz5Answers)
	wiz5Out, err := wiz5Cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("5-step wizard local probe dry-run failed: %v\n%s", err, wiz5Out)
	}
	if !strings.Contains(string(wiz5Out), filepath.Join(binDir, "nexxara-seed")) {
		t.Fatalf("expected 5-step wizard option 3 local probe to reconcile to nexxara-seed, got:\n%s", string(wiz5Out))
	}

	// 4d. Corrupted / non-Nexxara local file must fail fast during probe.
	badFile := filepath.Join(workDir, "nexxara-seed-corrupted")
	if err := os.WriteFile(badFile, []byte("not-an-executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if badOut, err := exec.Command("sh", installScript, "--local", badFile, "--bin-dir", binDir, "-y").CombinedOutput(); err == nil {
		t.Fatalf("expected corrupted local artifact to fail fast, got success:\n%s", string(badOut))
	}

	// 5. Black-box `nexxara init` + `nexxara serve` (exact user workflow, zero port collision).
	wsDir := filepath.Join(workDir, "etc-nexxara")
	initCmd := exec.Command(installedBin, "init", wsDir, "--listen", "127.0.0.1:0")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("installed nexxara init failed: %v\n%s", err, out)
	}

	// Extract generated bearerToken from manager.yaml.
	mgrBytes, err := os.ReadFile(filepath.Join(wsDir, "manager.yaml"))
	if err != nil {
		t.Fatalf("read manager.yaml: %v", err)
	}
	var bearerToken string
	for _, line := range strings.Split(string(mgrBytes), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "bearerToken:") {
			bearerToken = strings.TrimSpace(strings.TrimPrefix(trim, "bearerToken:"))
			break
		}
	}
	if bearerToken == "" {
		t.Fatalf("failed to find bearerToken in generated manager.yaml:\n%s", string(mgrBytes))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serveCmd := exec.CommandContext(ctx, installedBin, "serve", "-c", filepath.Join(wsDir, "manager.yaml"))
	serveCmd.Env = append(os.Environ(), "NEXXARA_ENDPOINT=")
	outBuf := &lockedBuf{}
	serveCmd.Stdout = outBuf
	serveCmd.Stderr = outBuf
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start nexxara serve: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- serveCmd.Wait() }()
	defer func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Kill()
		}
	}()

	var listenAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-waitDone:
			t.Fatalf("nexxara serve exited prematurely: %v\noutput:\n%s", wErr, outBuf.String())
		default:
		}
		text := outBuf.String()
		const marker = "Nexxara node listening on "
		if idx := strings.Index(text, marker); idx >= 0 {
			rest := text[idx+len(marker):]
			if sp := strings.IndexByte(rest, ' '); sp > 0 {
				listenAddr = strings.TrimSpace(rest[:sp])
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatalf("nexxara serve did not print listen address:\n%s", outBuf.String())
	}

	healthReq, _ := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/api/v1/health", nil)
	healthReq.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := http.DefaultClient.Do(healthReq)
	if err != nil {
		t.Fatalf("GET /api/v1/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", resp.StatusCode)
	}

	// Authenticated /api/v1/node/status must succeed and report in-process builtin mode.
	statusReq, _ := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/api/v1/node/status", nil)
	statusReq.Header.Set("Authorization", "Bearer "+bearerToken)
	var view model.ManagerView
	statusOK := false
	for i := 0; i < 40; i++ {
		sResp, sErr := http.DefaultClient.Do(statusReq)
		if sErr == nil && sResp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(sResp.Body).Decode(&view)
			_ = sResp.Body.Close()
			if view.WorkAddress == "in-process" {
				statusOK = true
				break
			}
		} else if sResp != nil {
			_ = sResp.Body.Close()
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !statusOK {
		t.Fatalf("expected WorkAddress=in-process from /api/v1/node/status, got %+v", view)
	}

	// Clean SIGTERM shutdown.
	if err := serveCmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case wErr := <-waitDone:
		if wErr != nil {
			t.Fatalf("expected clean exit on SIGTERM, got: %v\noutput:\n%s", wErr, outBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nexxara serve did not exit within 5s after SIGTERM")
	}
}
