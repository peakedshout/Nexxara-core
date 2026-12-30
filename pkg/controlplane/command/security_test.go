package command_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestSecurityHardeningAuthSandboxSSRFAndRedaction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatalf("mkdir service: %v", err)
	}

	// 1. os.Root workspace sandbox blocks ../ traversal, absolute escape, and symlink escape.
	outsideFile := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outsideFile, []byte(`{"secret":"top"}`), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if _, err := model.ReadFileInWorkspace(dir, "../secret.json"); err == nil {
		t.Fatalf("expected ../ traversal to be rejected")
	}
	if _, err := model.ReadFileInWorkspace(dir, outsideFile); err == nil {
		t.Fatalf("expected absolute path outside workspace to be rejected")
	}
	symlinkPath := filepath.Join(dir, "escape.json")
	if err := os.Symlink(outsideFile, symlinkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := model.ReadFileInWorkspace(dir, "escape.json"); err == nil {
		t.Fatalf("expected symlink escaping os.Root to be rejected")
	}

	// 2. SSRF protection blocks remote http(s):// config URLs by default.
	var sc model.ServiceConfig
	if err := model.LoadUrlData(ctx, "http://169.254.169.254/latest/meta-data/", &sc); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected remote http URL to be blocked by SSRF policy, got: %v", err)
	}

	// 3. Non-loopback unauthenticated server MUST refuse to start.
	noAuthMgrPath := filepath.Join(dir, "noauth-manager.yaml")
	noAuthYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
`, dir)
	if err := os.WriteFile(noAuthMgrPath, []byte(noAuthYAML), 0o600); err != nil {
		t.Fatalf("write noauth manager: %v", err)
	}
	nonLoopCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: "0.0.0.0:0",
	})
	noAuthSrv, err := command.Init(nonLoopCtx, noAuthMgrPath)
	if err != nil {
		t.Fatalf("Init noauth srv: %v", err)
	}
	if err := noAuthSrv.AsyncServe(); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		_ = noAuthSrv.Close()
		t.Fatalf("expected non-loopback unauthenticated server to refuse start, got: %v", err)
	}
	_ = noAuthSrv.Close()

	// 4. Full login/logout/me, unexposed /Nexxara/* route check (404), /metrics auth, secret redaction, and brute-force 429.
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	apiAddr := apiLn.Addr().String()
	_ = apiLn.Close()

	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  username: admin
  password: super-strong-password
  bearerToken: static-cli-token
  metricsPublic: false
identity:
  clusterToken: secret-cluster-tok
`, dir)
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatalf("write manager.yaml: %v", err)
	}

	srvCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: apiAddr,
	})
	srv, err := command.Init(srvCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init: %v", err)
	}
	defer srv.Close()
	if err := srv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe: %v", err)
	}
	go func() { _ = srv.SDKServe() }()

	baseURL := "http://" + apiAddr

	// Unexposed /Nexxara/* HTTP routes must return 404.
	legacyResp, err := http.Get(baseURL + "/Nexxara/manage_view")
	if err != nil {
		t.Fatalf("GET legacy route: %v", err)
	}
	legacyResp.Body.Close()
	if legacyResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected legacy /Nexxara/* route to return 404, got %d", legacyResp.StatusCode)
	}

	// /metrics must reject unauthenticated requests (401).
	mResp, err := http.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics unauth: %v", err)
	}
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected /metrics without auth to return 401, got %d", mResp.StatusCode)
	}

	// Login with valid username/password -> obtain HMAC session Bearer token.
	loginBody := `{"username":"admin","password":"super-strong-password"}`
	lResp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", strings.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /api/v1/auth/login: %v", err)
	}
	var loginData struct {
		Token    string `json:"token"`
		Username string `json:"username"`
	}
	_ = json.NewDecoder(lResp.Body).Decode(&loginData)
	lResp.Body.Close()
	if lResp.StatusCode != http.StatusOK || !strings.HasPrefix(loginData.Token, "nxs1.") {
		t.Fatalf("unexpected login response: status=%d data=%+v", lResp.StatusCode, loginData)
	}

	// Security headers present + /api/v1/auth/me works with session token.
	meReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	meResp, err := http.DefaultClient.Do(meReq)
	if err != nil {
		t.Fatalf("GET /api/v1/auth/me: %v", err)
	}
	meResp.Body.Close()
	if meResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me status = %d, want 200", meResp.StatusCode)
	}
	if meResp.Header.Get("X-Content-Type-Options") != "nosniff" || meResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %v", meResp.Header)
	}

	// /metrics succeeds with valid session token and includes Go runtime gauges.
	mAuthReq, _ := http.NewRequest(http.MethodGet, baseURL+"/metrics", nil)
	mAuthReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	mAuthResp, err := http.DefaultClient.Do(mAuthReq)
	if err != nil {
		t.Fatalf("GET /metrics authed: %v", err)
	}
	mBody, _ := io.ReadAll(mAuthResp.Body)
	mAuthResp.Body.Close()
	if mAuthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics authed status = %d, want 200", mAuthResp.StatusCode)
	}
	for _, metric := range []string{"go_goroutines ", "go_memstats_alloc_bytes ", "go_memstats_heap_inuse_bytes ", "go_memstats_sys_bytes "} {
		if !strings.Contains(string(mBody), metric) {
			t.Fatalf("expected runtime metric %q in /metrics output:\n%s", metric, string(mBody))
		}
	}

	// GET /api/v1/node/config redacts secrets.
	cfgReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/node/config", nil)
	cfgReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	cfgResp, err := http.DefaultClient.Do(cfgReq)
	if err != nil {
		t.Fatalf("GET /api/v1/node/config: %v", err)
	}
	var cfg model.ManagerConfig
	_ = json.NewDecoder(cfgResp.Body).Decode(&cfg)
	cfgResp.Body.Close()
	if cfg.Key != "***" || cfg.API.Password != "***" || cfg.API.BearerToken != "***" || cfg.Identity.ClusterToken != "***" {
		t.Fatalf("expected secrets to be redacted, got key=%q pass=%q tok=%q cluster=%q",
			cfg.Key, cfg.API.Password, cfg.API.BearerToken, cfg.Identity.ClusterToken)
	}

	// Logout immediately revokes the session token.
	outReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/auth/logout", nil)
	outReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	outResp, err := http.DefaultClient.Do(outReq)
	if err != nil {
		t.Fatalf("POST /api/v1/auth/logout: %v", err)
	}
	outResp.Body.Close()
	if outResp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", outResp.StatusCode)
	}

	revokedReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/auth/me", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	revokedResp, err := http.DefaultClient.Do(revokedReq)
	if err != nil {
		t.Fatalf("GET /api/v1/auth/me after logout: %v", err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked session token to fail with 401, got %d", revokedResp.StatusCode)
	}

	// Brute-force login rate limiter eventually returns 429 TOO_MANY_REQUESTS.
	got429 := false
	for i := 0; i < 15; i++ {
		r, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"admin","password":"wrong"}`))
		if err != nil {
			t.Fatalf("brute force req %d: %v", i, err)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected login brute-force rate limiter to return 429")
	}
}
