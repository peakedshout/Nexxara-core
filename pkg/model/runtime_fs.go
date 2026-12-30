package model

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// RuntimeDirName is the workspace subdirectory storing mutable runtime configuration and
// persisted extension state (separate from the immutable bootstrap manager.yaml).
const RuntimeDirName = "runtime"

// RuntimeRelPath builds a clean relative path inside the workspace runtime directory
// (for example, RuntimeRelPath("cluster.yaml") -> "runtime/cluster.yaml").
func RuntimeRelPath(name string) string {
	clean := path.Clean(strings.TrimLeft(filepath.ToSlash(strings.TrimSpace(name)), "/"))
	if clean == "" || clean == "." {
		return RuntimeDirName
	}
	if clean == RuntimeDirName || strings.HasPrefix(clean, RuntimeDirName+"/") {
		return clean
	}
	return path.Join(RuntimeDirName, clean)
}

func normalizeWorkspaceRelPath(rel string) (string, error) {
	raw := filepath.ToSlash(strings.TrimSpace(rel))
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\x00") {
		return "", fmt.Errorf("invalid workspace relative path %q", rel)
	}
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("workspace path escapes root: %q", rel)
	}
	return clean, nil
}

// ReadWorkspaceFile reads relPath strictly within localDir using os.Root confinement.
// Returns (nil, false, nil) when the file does not exist.
func ReadWorkspaceFile(localDir, relPath string) ([]byte, bool, error) {
	base := strings.TrimSpace(localDir)
	if base == "" {
		return nil, false, nil
	}
	cleanRel, err := normalizeWorkspaceRelPath(relPath)
	if err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer root.Close()
	data, err := root.ReadFile(cleanRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

// WriteWorkspaceFile atomically writes data to relPath strictly within localDir using os.Root
// confinement (MkdirAll -> temp file -> fsync -> Rename).
func WriteWorkspaceFile(localDir, relPath string, data []byte, perm os.FileMode) error {
	base := strings.TrimSpace(localDir)
	if base == "" {
		return nil
	}
	cleanRel, err := normalizeWorkspaceRelPath(relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()

	dir := path.Dir(cleanRel)
	if dir != "." && dir != "" {
		if err := root.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpName := ".nexxara-rt-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if dir != "." && dir != "" {
		tmpRel = path.Join(dir, tmpName)
	}

	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Rename(tmpRel, cleanRel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}
