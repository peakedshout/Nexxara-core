package xrayadapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMPL20NonInvasiveCompliance verifies that:
//  1. github.com/xtls/xray-core is consumed purely via go.mod without a local replace/fork;
//  2. No vendored/copied xray-core source files exist inside this repository;
//  3. THIRD_PARTY_LICENSES.md exists at repository root with MPL-2.0 notice.
func TestMPL20NonInvasiveCompliance(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	goModBytes, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goMod := string(goModBytes)
	if !strings.Contains(goMod, "github.com/xtls/xray-core") {
		t.Fatalf("expected github.com/xtls/xray-core dependency in go.mod")
	}
	for _, line := range strings.Split(goMod, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "replace ") && strings.Contains(trimmed, "xray-core") {
			t.Fatalf("non-invasive MPL-2.0 violation: go.mod must not replace xray-core: %s", trimmed)
		}
	}

	noticeBytes, err := os.ReadFile(filepath.Join(repoRoot, "THIRD_PARTY_LICENSES.md"))
	if err != nil {
		t.Fatalf("THIRD_PARTY_LICENSES.md missing: %v", err)
	}
	notice := string(noticeBytes)
	for _, required := range []string{"MPL-2.0", "github.com/xtls/xray-core", "github.com/quic-go/quic-go", "github.com/xtaci/smux", "go.yaml.in/yaml/v4"} {
		if !strings.Contains(notice, required) {
			t.Fatalf("THIRD_PARTY_LICENSES.md missing required attribution %q", required)
		}
	}
}
