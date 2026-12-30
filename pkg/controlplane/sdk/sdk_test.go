package sdk

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestLoadManagerConfigResolvesRelativeLocalDir verifies that a relative localDir is resolved against the config file directory.
func TestLoadManagerConfigResolvesRelativeLocalDir(t *testing.T) {
	root := t.TempDir()
	managerPath := filepath.Join(root, "manager.yaml")
	if err := os.WriteFile(managerPath, []byte("_nexxara: manager\nlocalDir: ./configs\naddr: 127.0.0.1:0\n"), 0666); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadManagerConfig(context.Background(), managerPath)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "configs")
	if cfg.LocalDir != want {
		t.Fatalf("LocalDir = %q, want %q", cfg.LocalDir, want)
	}
}
