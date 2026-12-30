package editor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestEditorSaveConfigAllowsNestedPath verifies nested config paths can be saved.
func TestEditorSaveConfigAllowsNestedPath(t *testing.T) {
	e := Init(t.TempDir())
	err := e.Reload()
	if err != nil {
		t.Fatal(err)
	}
	bs := []byte("_nexxara: service\nenable: false\n")
	err = e.SaveConfig("service/group/demo.yaml", bs)
	if err != nil {
		t.Fatalf("SaveConfig error = %v", err)
	}
	_, err = os.Stat(filepath.Join(e.root, "service", "group", "demo.yaml"))
	if err != nil {
		t.Fatalf("saved file stat error = %v", err)
	}
	if !e.validPath("service/group/demo.yaml", true) {
		t.Fatal("saved nested config was not loaded into editor view")
	}
}

// TestEditorSaveConfigRejectsTraversal verifies path traversal is rejected.
func TestEditorSaveConfigRejectsTraversal(t *testing.T) {
	e := Init(t.TempDir())
	err := e.Reload()
	if err != nil {
		t.Fatal(err)
	}
	bs := []byte("_nexxara: service\nenable: false\n")
	err = e.SaveConfig("service/../escape.yaml", bs)
	if !errors.Is(err, model.ErrEditorInvalidPath) {
		t.Fatalf("SaveConfig error = %v, want %v", err, model.ErrEditorInvalidPath)
	}
}

// TestEditorBlocksNonServiceReadAndWrite ensures ReadRaw and SaveConfig cannot read private keys
// under certs/ or write arbitrary files under manager/ outside service/.
func TestEditorBlocksNonServiceReadAndWrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "certs", "node.key"), []byte("SECRET-PRIVATE-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := Init(dir)
	if err := e.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ReadRaw("certs/node.key"); !errors.Is(err, model.ErrEditorInvalidPath) {
		t.Fatalf("expected ReadRaw(certs/node.key) to fail with ErrEditorInvalidPath, got %v", err)
	}
	if err := e.SaveConfig("manager/evil.yaml", []byte("_nexxara: manager\n")); !errors.Is(err, model.ErrEditorInvalidPath) {
		t.Fatalf("expected SaveConfig(manager/evil.yaml) to fail with ErrEditorInvalidPath, got %v", err)
	}
	if err := e.SaveConfig("service/noext", []byte("_nexxara: service\nenable: false\n")); !errors.Is(err, model.ErrEditorInvalidPath) {
		t.Fatalf("expected SaveConfig(service/noext) to fail with ErrEditorInvalidPath, got %v", err)
	}
}

func TestEditorDuplicateInstanceIDAndRename(t *testing.T) {
	dir := t.TempDir()
	e := Init(dir)
	if err := e.Reload(); err != nil {
		t.Fatal(err)
	}

	svcA := []byte("_nexxara: service\nenable: false\nengine: forward\ninstanceId: edge-alpha\ninbounds:\n  - tag: r1\n    protocol: listen\n    listen: 127.0.0.1:18080\noutbounds:\n  - tag: out1\n    protocol: direct\n    target: 127.0.0.1:9\n")
	if err := e.SaveConfig("service/a.yaml", svcA); err != nil {
		t.Fatalf("SaveConfig(a.yaml) failed: %v", err)
	}
	// Updating the same file with the same instanceId must succeed.
	if err := e.SaveConfig("service/a.yaml", svcA); err != nil {
		t.Fatalf("re-saving same path with same instanceId failed: %v", err)
	}

	// Saving a different file with the same instanceId must be rejected.
	if err := e.SaveConfig("service/b.yaml", svcA); err == nil || !strings.Contains(err.Error(), "duplicate instanceId") {
		t.Fatalf("expected duplicate instanceId error, got %v", err)
	}

	// ValidateBytes must also report duplicate instanceId for another path.
	valRes := e.ValidateBytes(context.Background(), "service/b.yaml", svcA)
	if valRes.OK || len(valRes.Issues) == 0 || !strings.Contains(valRes.Issues[0].Message, "duplicate instanceId") {
		t.Fatalf("expected ValidateBytes to flag duplicate instanceId, got %+v", valRes)
	}

	// Save a distinct second file, then test Rename safety & success.
	svcB := []byte("_nexxara: service\nenable: false\nengine: forward\ninstanceId: edge-beta\ninbounds:\n  - tag: r1\n    protocol: listen\n    listen: 127.0.0.1:18081\noutbounds:\n  - tag: out1\n    protocol: direct\n    target: 127.0.0.1:9\n")
	if err := e.SaveConfig("service/b.yaml", svcB); err != nil {
		t.Fatalf("SaveConfig(b.yaml) failed: %v", err)
	}

	// Overwriting an existing target must fail.
	if err := e.Rename("service/a.yaml", "service/b.yaml"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected Rename onto existing target to fail, got %v", err)
	}
	// Traversal must fail.
	if err := e.Rename("service/a.yaml", "service/../escape.yaml"); !errors.Is(err, model.ErrEditorInvalidPath) {
		t.Fatalf("expected traversal Rename to fail with ErrEditorInvalidPath, got %v", err)
	}
	// Missing source must fail.
	if err := e.Rename("service/missing.yaml", "service/c.yaml"); !errors.Is(err, model.ErrEditorNotFoundPath) {
		t.Fatalf("expected missing source Rename to fail with ErrEditorNotFoundPath, got %v", err)
	}
	// Valid rename into nested subdir must succeed and update serviceMap.
	if err := e.Rename("service/a.yaml", "service/sub/alpha.yaml"); err != nil {
		t.Fatalf("Rename(a.yaml -> sub/alpha.yaml) failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "service", "a.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected old file service/a.yaml to be gone, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "service", "sub", "alpha.yaml")); err != nil {
		t.Fatalf("expected renamed file service/sub/alpha.yaml to exist, err=%v", err)
	}
	if !e.validPath("service/sub/alpha.yaml", true) || e.validPath("service/a.yaml", true) {
		t.Fatalf("editor index not updated after Rename")
	}
}
