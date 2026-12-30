package model

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingLogWriter_WorkspaceSandboxedRotationAndBackups(t *testing.T) {
	dir := t.TempDir()
	// 128-byte rotation threshold with max 2 backups, nested under logs/svc.log.
	w, err := newRotatingLogWriter(dir, filepath.Join("logs", "svc.log"), "", true, 128, 2)
	if err != nil {
		t.Fatalf("newRotatingLogWriter: %v", err)
	}
	defer w.Close()

	line := strings.Repeat("A", 80) + "\n"
	for i := 0; i < 6; i++ {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("Write #%d: %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	for _, rel := range []string{"logs/svc.log", "logs/svc.log.1", "logs/svc.log.2"} {
		st, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("expected rotated file %s to exist: %v", rel, err)
		}
		if st.Size() == 0 {
			t.Fatalf("expected rotated file %s to be non-empty", rel)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "logs/svc.log.3")); !os.IsNotExist(err) {
		t.Fatalf("expected backup beyond maxBackups=2 (svc.log.3) to be pruned, got err=%v", err)
	}
}
