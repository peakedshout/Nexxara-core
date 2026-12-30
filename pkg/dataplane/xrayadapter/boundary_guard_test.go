package xrayadapter

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestXrayCoreImportBoundary enforces that only pkg/dataplane/xrayadapter may directly
// import github.com/xtls/xray-core anywhere in the repository.
func TestXrayCoreImportBoundary(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	allowedDir := filepath.Clean(filepath.Join(repoRoot, "pkg", "dataplane", "xrayadapter"))
	fset := token.NewFileSet()

	var violations []string
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".idea" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		fileDir := filepath.Clean(filepath.Dir(path))
		if fileDir == allowedDir || strings.HasPrefix(fileDir, allowedDir+string(filepath.Separator)) {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imp := range f.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if importPath == "github.com/xtls/xray-core" || strings.HasPrefix(importPath, "github.com/xtls/xray-core/") {
				rel, _ := filepath.Rel(repoRoot, path)
				violations = append(violations, rel+": "+importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	if len(violations) > 0 {
		t.Fatalf("github.com/xtls/xray-core import leaked outside pkg/dataplane/xrayadapter:\n%s", strings.Join(violations, "\n"))
	}
}
