package examples_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/examples"
	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestExamplesCatalogAndConfigValidation ensures every embedded scenario in examples.FS
// has a valid manifest, readable README, and 100% schema-/Xray-valid configuration templates.
func TestExamplesCatalogAndConfigValidation(t *testing.T) {
	scenarios, err := examples.List()
	if err != nil {
		t.Fatalf("examples.List: %v", err)
	}
	if len(scenarios) < 6 {
		t.Fatalf("expected at least 6 embedded scenarios, got %d", len(scenarios))
	}

	// Ensure path traversal outside embedded FS is rejected.
	if _, err := examples.ReadFile("../go.mod"); err == nil {
		t.Fatal("expected path traversal ReadFile(../go.mod) to fail")
	}

	for _, sc := range scenarios {
		sc := sc
		t.Run(sc.ID, func(t *testing.T) {
			got, err := examples.Get(sc.ID)
			if err != nil || got.ID != sc.ID {
				t.Fatalf("examples.Get(%q) failed: %v", sc.ID, err)
			}
			readme, err := examples.ReadFile(sc.ReadmePath)
			if err != nil || len(readme) == 0 {
				t.Fatalf("missing or empty README %q: %v", sc.ReadmePath, err)
			}

			// Materialize scenario files into a temp dir so relative xrayFile references resolve naturally.
			tmpDir := t.TempDir()
			for _, f := range sc.Files {
				raw, err := examples.ReadFile(f.Path)
				if err != nil {
					t.Fatalf("ReadFile(%q): %v", f.Path, err)
				}
				dst := filepath.Join(tmpDir, filepath.Base(f.Path))
				if err := os.WriteFile(dst, raw, 0o600); err != nil {
					t.Fatalf("write temp %s: %v", dst, err)
				}
			}

			ctx := model.SetBaseDirContext(context.Background(), tmpDir)
			for _, f := range sc.Files {
				raw, err := examples.ReadFile(f.Path)
				if err != nil {
					t.Fatalf("ReadFile(%q): %v", f.Path, err)
				}
				switch f.Kind {
				case "manager_config":
					var cfg model.ManagerConfig
					if err := model.LoadConfig(ctx, raw, &cfg); err != nil {
						t.Fatalf("manager_config %s LoadConfig failed: %v", f.Path, err)
					}
					if cfg.Addr == "" {
						t.Fatalf("manager_config %s has empty addr", f.Path)
					}
				case "service_config":
					var cfg model.ServiceConfig
					if err := model.LoadConfig(ctx, raw, &cfg); err != nil {
						t.Fatalf("service_config %s LoadConfig failed: %v", f.Path, err)
					}
					if err := cfg.Checkout(ctx); err != nil {
						t.Fatalf("service_config %s Checkout failed: %v", f.Path, err)
					}
					if cfg.HasNativeXray() {
						keyMap := make(map[string]string, len(cfg.Transports))
						for _, tr := range cfg.Transports {
							keyMap[tr.Name] = cfg.InstanceID + ":" + tr.Name
						}
						if err := xrayadapter.ValidateNativeConfig(cfg.InstanceID, cfg.EffectiveNativeXray(), keyMap); err != nil {
							t.Fatalf("service_config %s native Xray validation failed: %v", f.Path, err)
						}
					}
				case "cluster_runtime_config":
					var rt model.ClusterRuntimeConfig
					dec := yaml.NewDecoder(bytes.NewReader(raw))
					dec.KnownFields(true)
					if err := dec.Decode(&rt); err != nil {
						t.Fatalf("cluster_runtime_config %s strict YAML decode failed: %v", f.Path, err)
					}
					if len(rt.Seeds) == 0 {
						t.Fatalf("cluster_runtime_config %s expected at least one seed example", f.Path)
					}
				case "xray_config":
					var native map[string]any
					if err := json.Unmarshal(raw, &native); err != nil {
						t.Fatalf("xray_config %s JSON unmarshal failed: %v", f.Path, err)
					}
					if err := xrayadapter.ValidateNativeConfig(sc.ID, native, nil); err != nil {
						t.Fatalf("xray_config %s native Xray validation failed: %v", f.Path, err)
					}
				}
			}
		})
	}
}
