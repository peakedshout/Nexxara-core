package command_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/forward"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestAPIv1_InstanceIDPropagationAndConfigRename(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	svcDir := filepath.Join(dir, "service")
	if err := os.MkdirAll(svcDir, 0o700); err != nil {
		t.Fatalf("MkdirAll service: %v", err)
	}

	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
`, dir)
	mgrPath := filepath.Join(dir, "manager.yaml")
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatalf("write manager.yaml: %v", err)
	}

	svcYAML := `_nexxara: service
enable: true
engine: forward
instanceId: fwd-alpha
inbounds:
  - tag: r1
    protocol: listen
    listen: 127.0.0.1:0
outbounds:
  - tag: out1
    protocol: direct
    target: 127.0.0.1:9
`
	if err := os.WriteFile(filepath.Join(svcDir, "fwd.yaml"), []byte(svcYAML), 0o600); err != nil {
		t.Fatalf("write fwd.yaml: %v", err)
	}

	srvCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: "127.0.0.1:0",
	})
	cmdSrv, err := command.Init(srvCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init: %v", err)
	}
	defer cmdSrv.Close()
	if err := cmdSrv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe: %v", err)
	}
	go func() { _ = cmdSrv.SDKServe() }()

	waitRunning := func(wantPath, wantInstID string) *model.ViewManagerLinkUnit {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/instances", nil)
			rec := httptest.NewRecorder()
			cmdSrv.Handler().ServeHTTP(rec, req)
			if rec.Code == http.StatusOK {
				var list []*model.ViewManagerLinkUnit
				if err := json.Unmarshal(rec.Body.Bytes(), &list); err == nil {
					for _, u := range list {
						if u.Path == wantPath && u.InstanceId == wantInstID && u.State == "ready" {
							return u
						}
					}
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for running instance path=%q instanceId=%q", wantPath, wantInstID)
		return nil
	}

	u := waitRunning("service/fwd.yaml", "fwd-alpha")

	// Lookup single instance by configured instanceId.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/instances/fwd-alpha", nil)
	rec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/instances/fwd-alpha expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got model.ViewManagerLinkUnit
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode instance: %v", err)
	}
	if got.Path != "service/fwd.yaml" || got.InstanceId != "fwd-alpha" || got.Id != u.Id {
		t.Fatalf("unexpected instance lookup: %+v", got)
	}

	// Edit instanceId via PUT /api/v1/configs/item and reload -> instanceId updates in /api/v1/instances.
	updatedYAML := `_nexxara: service
enable: true
engine: forward
instanceId: fwd-beta
inbounds:
  - tag: r1
    protocol: listen
    listen: 127.0.0.1:0
outbounds:
  - tag: out1
    protocol: direct
    target: 127.0.0.1:9
`
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/configs/item?path=service/fwd.yaml", bytes.NewBufferString(updatedYAML))
	putRec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/configs/item expected 200, got %d: %s", putRec.Code, putRec.Body.String())
	}
	reloadReq := httptest.NewRequest(http.MethodPost, "/api/v1/node/reload", nil)
	reloadRec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(reloadRec, reloadReq)
	if reloadRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/node/reload expected 200, got %d: %s", reloadRec.Code, reloadRec.Body.String())
	}
	waitRunning("service/fwd.yaml", "fwd-beta")

	// Rename config via POST /api/v1/configs/rename (default reload=true).
	renameBody := `{"from":"service/fwd.yaml","to":"service/renamed-fwd.yaml"}`
	rnReq := httptest.NewRequest(http.MethodPost, "/api/v1/configs/rename", bytes.NewBufferString(renameBody))
	rnRec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(rnRec, rnReq)
	if rnRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/configs/rename expected 200, got %d: %s", rnRec.Code, rnRec.Body.String())
	}
	if rnRec.Header().Get("ETag") == "" {
		t.Fatalf("expected ETag header on rename response")
	}
	waitRunning("service/renamed-fwd.yaml", "fwd-beta")

	// Renaming a missing file returns 404.
	missingReq := httptest.NewRequest(http.MethodPost, "/api/v1/configs/rename", bytes.NewBufferString(`{"from":"service/fwd.yaml","to":"service/other.yaml"}`))
	missingRec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing source, got %d: %s", missingRec.Code, missingRec.Body.String())
	}

	// If Reload() fails after rename (e.g. manager closed/reloading error), handler rolls back
	// the rename atomically and reports renamed=false, rolledBack=true.
	_ = cmdSrv.SDK().Close()
	rbReq := httptest.NewRequest(http.MethodPost, "/api/v1/configs/rename", bytes.NewBufferString(`{"from":"service/renamed-fwd.yaml","to":"service/rolled-back.yaml","reload":true}`))
	rbRec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(rbRec, rbReq)
	if rbRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when reload fails, got %d: %s", rbRec.Code, rbRec.Body.String())
	}
	var errResp struct {
		Code    string         `json:"code"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(rbRec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if errResp.Code != "CONFIG_RELOAD_FAILED" || errResp.Details["renamed"] != false || errResp.Details["rolledBack"] != true {
		t.Fatalf("expected atomic rollback details, got %+v", errResp)
	}
	if _, err := os.Stat(filepath.Join(svcDir, "renamed-fwd.yaml")); err != nil {
		t.Fatalf("expected original file restored after rollback, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(svcDir, "rolled-back.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected target file removed after rollback, stat err=%v", err)
	}
}
