package model

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

var (
	// ErrPathEscapesWorkspace is returned when a relative/absolute path or symlink escapes localDir.
	ErrPathEscapesWorkspace = errors.New("path escapes workspace root")
	// ErrRemoteURLDisabled is returned when an http/https config URL is attempted while SSRF protection is active.
	ErrRemoteURLDisabled = errors.New("remote http(s) config URLs are disabled by security policy")
)

var allowRemoteConfigURLs atomic.Bool

// SetAllowRemoteConfigURLs controls whether LoadUrlData permits http/https URLs (default false for SSRF safety).
func SetAllowRemoteConfigURLs(allow bool) {
	allowRemoteConfigURLs.Store(allow)
}

// AllowRemoteConfigURLs reports whether remote http/https config URLs are permitted.
func AllowRemoteConfigURLs() bool {
	return allowRemoteConfigURLs.Load()
}

// OpenWorkspaceRoot opens dir as a Go standard library *os.Root (kernel-enforced openat2 RESOLVE_BENEATH),
// preventing ../ traversal and symlink escapes.
func OpenWorkspaceRoot(dir string) (*os.Root, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("workspace root directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return os.OpenRoot(abs)
}

// NormalizeWorkspaceRelPath converts a user-supplied path into a clean relative path inside baseDir.
// Rejects absolute paths outside baseDir and any ".." path escape.
func NormalizeWorkspaceRelPath(baseDir, target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", ErrPathEscapesWorkspace
	}
	if baseDir == "" {
		if filepath.IsAbs(t) {
			return filepath.Clean(t), nil
		}
		return filepath.Clean(t), nil
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	var candidate string
	if filepath.IsAbs(t) {
		candidate = filepath.Clean(t)
	} else {
		candidate = filepath.Clean(filepath.Join(absBase, t))
	}
	rel, err := filepath.Rel(absBase, candidate)
	if err != nil {
		return "", ErrPathEscapesWorkspace
	}
	rel = filepath.ToSlash(rel)
	if rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("%w: %q", ErrPathEscapesWorkspace, target)
	}
	return filepath.FromSlash(rel), nil
}

// ReadFileInWorkspace reads target strictly inside baseDir using os.OpenRoot (when baseDir != "").
// When baseDir == "" (standalone CLI mode), it reads target directly.
func ReadFileInWorkspace(baseDir, target string) ([]byte, error) {
	if strings.TrimSpace(baseDir) == "" {
		return os.ReadFile(target)
	}
	rel, err := NormalizeWorkspaceRelPath(baseDir, target)
	if err != nil {
		return nil, err
	}
	root, err := OpenWorkspaceRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 16<<20))
}

// ResolvePathInWorkspace validates that target (and its existing parent directory symlinks)
// stays strictly inside baseDir and returns the safe absolute path.
func ResolvePathInWorkspace(baseDir, target string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return filepath.Abs(target)
	}
	rel, err := NormalizeWorkspaceRelPath(baseDir, target)
	if err != nil {
		return "", err
	}
	root, err := OpenWorkspaceRoot(baseDir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	// Verify parent directory (if it already exists) does not traverse via symlink outside root.
	parent := filepath.Dir(rel)
	if parent != "." && parent != "" {
		if info, err := root.Stat(parent); err == nil && !info.IsDir() {
			return "", fmt.Errorf("%w: parent %q is not a directory", ErrPathEscapesWorkspace, parent)
		} else if err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("%w: %v", ErrPathEscapesWorkspace, err)
		}
	}
	// If the target itself already exists, verify os.Root can Lstat/Stat it without escaping.
	if _, err := root.Stat(rel); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("%w: %v", ErrPathEscapesWorkspace, err)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(absBase, rel), nil
}
