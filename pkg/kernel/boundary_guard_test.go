package kernel_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCoreLayerDependencyBoundary enforces the microkernel and plugin responsibility baseline:
//  1. Layer 1+2 packages (pkg/kernel, pkg/model, pkg/controlplane/*) MUST NOT import Layer 3/4/Ext
//     packages in non-test production code.
//  2. Optional extensions live strictly under pkg/ext/* (pkg/controlplane/graph MUST NOT exist).
//  3. Extensions MUST NOT directly import sibling extensions (pkg/ext/<A> -> pkg/ext/<B>); all
//     cross-plugin collaboration flows through pkg/kernel hooks and registries.
//  4. Responsibility non-conflation guards:
//     - pkg/ext/cluster MUST NOT register PeerAdmissionHooks (blacklist/whitelist belong to pkg/ext/admission).
//     - Layer 2 core (command/control/sdk) MUST NOT hardcode extension routes (/cluster/*, /graph/*, etc.)
//     or protocol-specific keygen (reality_x25519/wireguard).
//  5. Xray-less cluster/seed extension packages MUST NOT import xray-core, xrayadapter, or pkg/ext/xray.
func TestCoreLayerDependencyBoundary(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// 1. Layer 1+2 import boundary.
	coreDirs := []string{
		filepath.Join(repoRoot, "pkg", "kernel"),
		filepath.Join(repoRoot, "pkg", "model"),
		filepath.Join(repoRoot, "pkg", "controlplane"),
	}
	forbiddenInCore := []string{
		"github.com/xtls/xray-core",
		"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter",
		"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport/nxrpcbackend",
		"github.com/peakedshout/Nexxara-core/pkg/misc/geodata",
		"github.com/peakedshout/Nexxara-core/pkg/ext/",
	}

	fset := token.NewFileSet()
	var violations []string
	for _, dir := range coreDirs {
		walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if pErr != nil {
				return pErr
			}
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				for _, bad := range forbiddenInCore {
					if impPath == bad || strings.HasPrefix(impPath, bad) {
						rel, _ := filepath.Rel(repoRoot, path)
						violations = append(violations, rel+" imports "+impPath)
					}
				}
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", dir, walkErr)
		}
	}

	// 2. Ensure pkg/controlplane/graph does not exist (graph belongs strictly in pkg/ext/graph).
	if _, statErr := os.Stat(filepath.Join(repoRoot, "pkg", "controlplane", "graph")); statErr == nil {
		violations = append(violations, "pkg/controlplane/graph must not exist (graph extension belongs strictly in pkg/ext/graph)")
	}

	// 3. Zero direct cross-extension imports between sibling pkg/ext/<A> and pkg/ext/<B>.
	extRoot := filepath.Join(repoRoot, "pkg", "ext")
	extEntries, err := os.ReadDir(extRoot)
	if err != nil {
		t.Fatalf("read pkg/ext: %v", err)
	}
	const extImportPrefix = "github.com/peakedshout/Nexxara-core/pkg/ext/"
	for _, entry := range extEntries {
		if !entry.IsDir() {
			continue
		}
		extName := entry.Name()
		extDir := filepath.Join(extRoot, extName)
		_ = filepath.WalkDir(extDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if pErr != nil {
				return pErr
			}
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if strings.HasPrefix(impPath, extImportPrefix) {
					targetExt := strings.SplitN(strings.TrimPrefix(impPath, extImportPrefix), "/", 2)[0]
					if targetExt != extName {
						rel, _ := filepath.Rel(repoRoot, path)
						violations = append(violations, rel+" directly imports sibling extension "+impPath+" (must decouple via pkg/kernel)")
					}
				}
			}
			return nil
		})
	}

	// 4a. Responsibility non-conflation: pkg/ext/cluster must not register PeerAdmissionHooks.
	clusterDir := filepath.Join(repoRoot, "pkg", "ext", "cluster")
	_ = filepath.WalkDir(clusterDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			return rErr
		}
		if strings.Contains(string(raw), "RegisterPeerAdmission(") {
			rel, _ := filepath.Rel(repoRoot, path)
			violations = append(violations, rel+" registers PeerAdmissionHook inside ext/cluster (blacklist/whitelist belong to pkg/ext/admission)")
		}
		return nil
	})

	// 4b. Responsibility non-conflation: Layer 2 core must not hardcode extension routes, keygen, or AdminTunnel.
	coreContentGuards := []struct {
		relPath   string
		forbidden []string
	}{
		{
			relPath:   filepath.Join("pkg", "controlplane", "command", "api_v1.go"),
			forbidden: []string{`"/tunnel/`, `"/cluster/`, `"/coordinator/`, `"/graph/`, `"/admission/`, `"/sessions"`, `"/assets/geo"`},
		},
		{
			relPath:   filepath.Join("pkg", "controlplane", "command", "assets.go"),
			forbidden: []string{`"reality_x25519"`, `"wireguard"`},
		},
		{
			relPath:   filepath.Join("pkg", "controlplane", "control", "manager.go"),
			forbidden: []string{"AdminTunnel", "adminTunnel"},
		},
	}
	for _, g := range coreContentGuards {
		raw, rErr := os.ReadFile(filepath.Join(repoRoot, g.relPath))
		if rErr != nil {
			t.Fatalf("read %s: %v", g.relPath, rErr)
		}
		src := string(raw)
		for _, bad := range g.forbidden {
			if strings.Contains(src, bad) {
				violations = append(violations, g.relPath+" contains forbidden extension-specific token "+bad)
			}
		}
	}

	// 5. Xray-less cluster/seed boundary.
	seedDirs := []string{
		filepath.Join(repoRoot, "pkg", "ext", "cluster"),
		filepath.Join(repoRoot, "pkg", "ext", "admission"),
		filepath.Join(repoRoot, "pkg", "ext", "graph"),
		filepath.Join(repoRoot, "pkg", "ext", "forward"),
		filepath.Join(repoRoot, "pkg", "ext", "proxy"),
		filepath.Join(repoRoot, "pkg", "ext", "ssh"),
	}
	for _, seedDir := range seedDirs {
		_ = filepath.WalkDir(seedDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if pErr != nil {
				return pErr
			}
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if strings.Contains(impPath, "xray-core") || strings.Contains(impPath, "xrayadapter") || strings.Contains(impPath, "pkg/ext/xray") {
					rel, _ := filepath.Rel(repoRoot, path)
					violations = append(violations, rel+" imports "+impPath)
				}
			}
			return nil
		})
	}

	if len(violations) > 0 {
		t.Fatalf("microkernel & plugin responsibility boundary violations:\n%s", strings.Join(violations, "\n"))
	}
}
