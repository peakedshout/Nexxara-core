package editor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestEditorXrayValidateAndUnused(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "service"), 0o755); err != nil {
		t.Fatal(err)
	}

	validSvc := `_nexxara: service
enable: true
instanceId: node-a
engine: xray
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 10808
outbounds:
  - tag: direct
    protocol: freedom
routing:
  domainStrategy: AsIs
  rules:
    - type: field
      inboundTag: [socks-in]
      outboundTag: direct
`
	disabledSvc := `_nexxara: service
enable: false
instanceId: node-disabled
engine: xray
inbounds:
  - tag: http-in
    protocol: http
    listen: 127.0.0.1
    port: 10809
outbounds:
  - tag: direct
    protocol: freedom
`
	if err := os.WriteFile(filepath.Join(root, "service", "ok.yaml"), []byte(validSvc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "service", "disabled.yaml"), []byte(disabledSvc), 0o644); err != nil {
		t.Fatal(err)
	}

	ed := Init(root)
	if err := ed.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	ctx := context.Background()
	vres := ed.Validate(ctx, "", "")
	if !vres.OK {
		t.Fatalf("expected valid workspace, got issues: %+v", vres.Issues)
	}

	unused, err := ed.UnusedConfigs(ctx)
	if err != nil {
		t.Fatalf("UnusedConfigs: %v", err)
	}
	if len(unused.Service) != 1 || unused.Service[0] != "service/disabled.yaml" {
		t.Fatalf("unexpected unused services: %+v", unused.Service)
	}

	// Write an invalid service referencing a non-existent outbound in routing.
	badSvc := `_nexxara: service
enable: true
engine: proxy
inbounds:
  - tag: in1
    protocol: socks5
    listen: 127.0.0.1:10810
outbounds:
  - tag: direct
    protocol: direct
routing:
  rules:
    - outbound: missing-outbound
`
	if err := os.WriteFile(filepath.Join(root, "service", "bad.yaml"), []byte(badSvc), 0o644); err != nil {
		t.Fatal(err)
	}
	badRes := ed.Validate(ctx, "service/bad.yaml", model.ConfigTagService)
	if badRes.OK || len(badRes.Issues) == 0 {
		t.Fatalf("expected invalid service to fail validation, got %+v", badRes)
	}
}
