package command_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/forward"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestAPIv1_NodeAndInstanceLogs_SnapshotTextAndFollow(t *testing.T) {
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
logger:
  logLevel: DEBUG
  bufferLines: 256
`, dir)
	mgrPath := filepath.Join(dir, "manager.yaml")
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatalf("write manager.yaml: %v", err)
	}

	svcYAML := `_nexxara: service
enable: true
engine: forward
instanceId: log-fwd-inst
logger:
  logLevel: DEBUG
  bufferLines: 128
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

	// Wait for the managed forward instance to start and emit its startup log into its RingBuffer.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		links := cmdSrv.SDK().LinkView()
		if len(links) == 1 && links[0].State == "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Emit structured global slog records routed through Manager's logger + RingBuffer.
	slog.Info("node log check ok", "component", "cluster", "peerId", "peer-alpha")
	slog.Warn("node log warn check", "component", "cluster", "code", "W42")

	// 1. Default JSON snapshot on GET /api/v1/logs with component & level filters.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/logs?component=cluster&level=warn&tail=50", nil)
	rec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/logs expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var snap model.LogSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode LogSnapshot: %v", err)
	}
	if snap.Source != "node" || snap.Capacity != 256 || len(snap.Entries) == 0 {
		t.Fatalf("expected non-empty node log snapshot with capacity 256, got %+v", snap)
	}
	foundWarn := false
	for _, e := range snap.Entries {
		if e.Message == "node log warn check" && e.Level == "WARN" && e.Attrs["code"] == "W42" {
			foundWarn = true
		}
		if e.Message == "node log check ok" {
			t.Fatalf("INFO log should have been filtered out by level=warn: %+v", e)
		}
	}
	if !foundWarn {
		t.Fatalf("expected warn log entry in snapshot, got %+v", snap.Entries)
	}

	// 2. Plain text snapshot on GET /api/v1/logs?format=text.
	reqText := httptest.NewRequest(http.MethodGet, "/api/v1/logs?format=text&q=peer-alpha", nil)
	recText := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(recText, reqText)
	if recText.Code != http.StatusOK || !strings.Contains(recText.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("expected 200 text/plain, got %d ct=%q", recText.Code, recText.Header().Get("Content-Type"))
	}
	if !strings.Contains(recText.Body.String(), "node log check ok") {
		t.Fatalf("expected matched text log line, got %q", recText.Body.String())
	}

	// 3. Structured JSON snapshot on GET /api/v1/instances/service/fwd.yaml/logs (captures startup logs!).
	instReq := httptest.NewRequest(http.MethodGet, "/api/v1/instances/service/fwd.yaml/logs?tail=50", nil)
	instRec := httptest.NewRecorder()
	cmdSrv.Handler().ServeHTTP(instRec, instReq)
	if instRec.Code != http.StatusOK {
		t.Fatalf("GET instance logs expected 200, got %d: %s", instRec.Code, instRec.Body.String())
	}
	var instSnap model.LogSnapshot
	if err := json.Unmarshal(instRec.Body.Bytes(), &instSnap); err != nil {
		t.Fatalf("decode instance LogSnapshot: %v", err)
	}
	if instSnap.Source != "instance:service/fwd.yaml" || instSnap.Capacity != 128 || len(instSnap.Entries) == 0 {
		t.Fatalf("expected non-empty instance log snapshot with capacity 128, got %+v", instSnap)
	}

	// 4. Live NDJSON follow stream on GET /api/v1/logs?follow=true&q=live-marker.
	srv := httptest.NewServer(cmdSrv.Handler())
	defer srv.Close()

	streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer streamCancel()
	sReq, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, srv.URL+"/api/v1/logs?follow=true&q=live-marker", nil)
	resp, err := srv.Client().Do(sReq)
	if err != nil {
		t.Fatalf("follow request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("expected 200 application/x-ndjson, got %d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	go func() {
		time.Sleep(80 * time.Millisecond)
		slog.Error("live-marker event", "component", "api", "trace", "t1")
	}()

	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() {
		t.Fatalf("expected live NDJSON line, err=%v", sc.Err())
	}
	var streamed model.LogEntry
	if err := json.Unmarshal(sc.Bytes(), &streamed); err != nil {
		t.Fatalf("decode streamed NDJSON entry: %v (line=%q)", err, sc.Text())
	}
	if streamed.Level != "ERROR" || streamed.Message != "live-marker event" || streamed.Attrs["trace"] != "t1" {
		t.Fatalf("unexpected streamed entry: %+v", streamed)
	}
	streamCancel()
}
