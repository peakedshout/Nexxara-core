// Package examples provides an optional, self-contained embed.FS catalog of runnable
// Nexxara-core deployment scenarios, configuration templates, and machine-readable manifests.
//
// Because this package is opt-in (never imported by cmd/nexxara or pkg/kernel), it adds
// zero bytes to core binaries while allowing external hosts (Web UIs, desktop/mobile apps,
// documentation portals, i18n/translation pipelines, or CLI scaffolds) to consume canonical,
// CI-validated examples directly via Go module import.
package examples

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// FS embeds the root README and every scenario subdirectory under examples/.
//
//go:embed README.md README_CN.md 01-single-node-native-xray 02-p2p-hybrid-mesh 03-nat-reverse-tunnel 04-cluster-federation-ha 05-multihop-chain-p2p-shortcut 06-embedded-sdk-host
var FS embed.FS

// FileMeta describes one file inside a scenario directory.
type FileMeta struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"` // doc | manager_config | service_config | xray_config | code
	Description string `json:"description"`
}

// Scenario describes a runnable Nexxara-core example scenario loaded from manifest.json.
type Scenario struct {
	ID                 string     `json:"id"`
	Category           string     `json:"category"` // single-node | mesh | nat-traversal | cluster | multihop | sdk
	Title              string     `json:"title"`
	Summary            string     `json:"summary"`
	Tags               []string   `json:"tags,omitempty"`
	RequiredExtensions []string   `json:"requiredExtensions,omitempty"`
	ReadmePath         string     `json:"readmePath"`
	Files              []FileMeta `json:"files"`
}

// List returns all embedded scenarios sorted by ID.
func List() ([]Scenario, error) {
	entries, err := fs.ReadDir(FS, ".")
	if err != nil {
		return nil, err
	}
	var out []Scenario
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		mfPath := path.Join(ent.Name(), "manifest.json")
		raw, err := fs.ReadFile(FS, mfPath)
		if err != nil {
			continue
		}
		var sc Scenario
		if err := json.Unmarshal(raw, &sc); err != nil {
			return nil, fmt.Errorf("examples: parse %s: %w", mfPath, err)
		}
		if sc.ID == "" {
			sc.ID = ent.Name()
		}
		if sc.ReadmePath == "" {
			sc.ReadmePath = path.Join(ent.Name(), "README.md")
		}
		out = append(out, sc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Get returns the Scenario with matching ID, or an error if not found.
func Get(id string) (*Scenario, error) {
	id = strings.TrimSpace(id)
	all, err := List()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			cp := all[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("examples: scenario %q not found", id)
}

// ReadFile reads any file inside the embedded examples tree using a slash-separated relative path
// (for example: "01-single-node-native-xray/README.md" or "05-multihop-chain-p2p-shortcut/entry-service.yaml").
func ReadFile(relPath string) ([]byte, error) {
	clean := path.Clean(strings.TrimPrefix(relPath, "/"))
	if clean == "." || strings.HasPrefix(clean, "..") {
		return nil, fmt.Errorf("examples: invalid relative path %q", relPath)
	}
	return fs.ReadFile(FS, clean)
}
