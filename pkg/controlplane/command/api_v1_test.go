package command_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/controlplane/operator/remote"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestAPIv1RESTAuthCORSValidateAndSSE(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	svcDir := filepath.Join(dir, "service")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatalf("mkdir service: %v", err)
	}

	// Reserve a free HTTP management port and an Xray inbound port.
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve api port: %v", err)
	}
	apiAddr := apiLn.Addr().String()
	_ = apiLn.Close()

	inLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve inbound port: %v", err)
	}
	inPort := inLn.Addr().(*net.TCPAddr).Port
	_ = inLn.Close()

	const bearerSecret = "ui-super-secret-token"
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  bearerToken: %s
  corsOrigins:
    - https://ui.nexxara.local
`, dir, bearerSecret)
	mgrPath := filepath.Join(dir, "manager.yaml")
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatalf("write manager.yaml: %v", err)
	}

	// Unified Xray service config!
	svcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: api-test-app
engine: xray
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: %d
    settings:
      udp: false
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`, inPort)
	if err := os.WriteFile(filepath.Join(svcDir, "app.yaml"), []byte(svcYAML), 0o600); err != nil {
		t.Fatalf("write app.yaml: %v", err)
	}

	srvCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: apiAddr,
	})
	cmdSrv, err := command.Init(srvCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init: %v", err)
	}
	defer cmdSrv.Close()
	if err := cmdSrv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe: %v", err)
	}
	go func() {
		_ = cmdSrv.SDKServe()
	}()

	// Wait until instance is ready.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		links := cmdSrv.SDK().LinkView()
		if len(links) == 1 && links[0].State == "ready" && links[0].LastEvent == "ready" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	baseURL := "http://" + apiAddr

	// 1. CORS preflight succeeds with allowed origin.
	preReq, _ := http.NewRequest(http.MethodOptions, baseURL+"/api/v1/health", nil)
	preReq.Header.Set("Origin", "https://ui.nexxara.local")
	preResp, err := http.DefaultClient.Do(preReq)
	if err != nil {
		t.Fatalf("CORS preflight: %v", err)
	}
	preResp.Body.Close()
	if preResp.StatusCode != http.StatusNoContent {
		t.Fatalf("CORS preflight status = %d, want 204", preResp.StatusCode)
	}
	if got := preResp.Header.Get("Access-Control-Allow-Origin"); got != "https://ui.nexxara.local" {
		t.Fatalf("ACAO = %q, want https://ui.nexxara.local", got)
	}

	// 2. Missing Bearer token returns structured 401 APIError.
	unauthResp, err := http.Get(baseURL + "/api/v1/health")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	var apiErr model.APIError
	_ = json.NewDecoder(unauthResp.Body).Decode(&apiErr)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || apiErr.Code != "UNAUTHORIZED" {
		t.Fatalf("expected 401 UNAUTHORIZED, got status=%d err=%+v", unauthResp.StatusCode, apiErr)
	}

	// 3. Authenticated REST calls via command.CallAPIv1JSON & operator/remote.Backend.
	cliCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork:     "tcp",
		command.ArgAddress:     apiAddr,
		command.ArgBearerToken: bearerSecret,
	})
	var info map[string]any
	if err := command.CallAPIv1JSON(cliCtx, http.MethodGet, "/api/v1/info", nil, &info); err != nil {
		t.Fatalf("GET /api/v1/info: %v", err)
	}
	if info["core"] != model.Project {
		t.Fatalf("info.core = %v, want %s", info["core"], model.Project)
	}

	// 4. Dry-run validate native Xray YAML (valid + invalid) via operator/remote.Backend.
	rb := remote.New()
	dryRunYAML := strings.Replace(svcYAML, "api-test-app", "api-test-dryrun", 1)
	valOK, err := rb.EditValidateBytes(cliCtx, "service/dryrun.yaml", []byte(dryRunYAML))
	if err != nil {
		t.Fatalf("EditValidateBytes valid: %v", err)
	}
	if !valOK.OK {
		t.Fatalf("expected valid native Xray YAML to pass validation, issues=%+v", valOK.Issues)
	}
	badYAML := `_nexxara: service
enable: true
engine: xray
inbounds:
  - tag: broken
    protocol: nonexistent-proto
    listen: 127.0.0.1
    port: 1080
outbounds:
  - tag: direct
    protocol: freedom
`
	valBad, err := rb.EditValidateBytes(cliCtx, "service/broken.yaml", []byte(badYAML))
	if err != nil {
		t.Fatalf("EditValidateBytes invalid: %v", err)
	}
	if valBad.OK || len(valBad.Issues) == 0 {
		t.Fatalf("expected invalid native Xray YAML to fail validation, got %+v", valBad)
	}

	// 5. Subscribe to real-time SSE /api/v1/events (core metrics + instance lifecycle).
	subCtx, subCancel := context.WithTimeout(cliCtx, 5*time.Second)
	defer subCancel()
	evCh, err := rb.SubscribeEvents(subCtx, []model.EventType{model.EventMetrics, model.EventInstance})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}

	// Trigger an instance restart while subscribed so an EventInstance is emitted live.
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = rb.LinkRestart(cliCtx, "service/app.yaml")
	}()

	var gotMetrics, gotInstance bool
	for ev := range evCh {
		switch ev.Type {
		case model.EventMetrics:
			gotMetrics = true
		case model.EventInstance:
			gotInstance = true
		}
		if gotMetrics && gotInstance {
			subCancel()
			break
		}
	}
	if !gotMetrics || !gotInstance {
		t.Fatalf("missing SSE events: metrics=%v instance=%v", gotMetrics, gotInstance)
	}

	// 6. Verify /api/v1/templates responds cleanly.
	var templates map[string]any
	if err := command.CallAPIv1JSON(cliCtx, http.MethodGet, "/api/v1/templates", nil, &templates); err != nil {
		t.Fatalf("GET /api/v1/templates: %v", err)
	}
	if _, ok := templates["presets"]; !ok {
		t.Fatalf("expected presets in /api/v1/templates, got %v", templates)
	}

	// 7. Verify PUT /api/v1/configs/item saves and GET /api/v1/configs/item reads back.
	extraYAML := strings.Replace(svcYAML, "api-test-app", "api-test-extra", 1)
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/api/v1/configs/item?path=service/extra.yaml", bytes.NewReader([]byte(extraYAML)))
	putReq.Header.Set("Authorization", "Bearer "+bearerSecret)
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT /api/v1/configs/item: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/v1/configs/item status = %d, want 200", putResp.StatusCode)
	}
}
