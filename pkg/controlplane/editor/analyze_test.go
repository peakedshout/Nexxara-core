package editor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestValidateDetectsRouteMismatch verifies that validation catches mismatched router and outbound tags.
func TestValidateDetectsRouteMismatch(t *testing.T) {
	root := t.TempDir()
	serviceDir := filepath.Join(root, "service")
	if err := os.MkdirAll(serviceDir, os.ModePerm); err != nil {
		t.Fatal(err)
	}
	bs := []byte("_nexxara: service\nxray:\n  inbounds:\n    - tag: socks-in\n      protocol: socks\n      listen: 127.0.0.1\n      port: 10808\n  outbounds:\n    - tag: direct\n      protocol: freedom\n  routing:\n    rules:\n      - inboundTags: [\"socks-in\"]\n        outboundTag: missing-proxy\n")
	if err := os.WriteFile(filepath.Join(serviceDir, "demo.yaml"), bs, 0666); err != nil {
		t.Fatal(err)
	}
	e := Init(root)
	resp := e.Validate(context.Background(), "service/demo.yaml", "")
	if resp.OK {
		t.Fatal("Validate unexpectedly succeeded")
	}
	if len(resp.Issues) == 0 {
		t.Fatal("Validate returned no issues")
	}
}

// TestUnusedConfigsFindsDisabledService verifies that unused-config scanning detects disabled services.
func TestUnusedConfigsFindsDisabledService(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "service"), os.ModePerm); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"service/active.yaml":   []byte("_nexxara: service\nenable: true\nxray:\n  inbounds:\n    - tag: socks-in\n      protocol: socks\n      listen: 127.0.0.1\n      port: 10808\n  outbounds:\n    - tag: direct\n      protocol: freedom\n"),
		"service/disabled.yaml": []byte("_nexxara: service\nenable: false\nxray:\n  inbounds:\n    - tag: http-in\n      protocol: http\n      listen: 127.0.0.1\n      port: 10809\n  outbounds:\n    - tag: direct\n      protocol: freedom\n"),
	}
	for name, bs := range files {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), bs, 0666); err != nil {
			t.Fatal(err)
		}
	}
	e := Init(root)
	if err := e.Reload(); err != nil {
		t.Fatal(err)
	}
	resp, err := e.UnusedConfigs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Service) != 1 || resp.Service[0] != "service/disabled.yaml" {
		t.Fatalf("UnusedConfigs service = %v, want [service/disabled.yaml]", resp.Service)
	}
}
