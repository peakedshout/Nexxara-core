package graph

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const (
	layoutFileName  = ".nexxara-layout.json"
	maxLayoutBytes  = 4 << 20
	maxLayoutScopes = 256
)

var layoutIOmu sync.Mutex

// LoadLayout loads UI canvas node coordinates strictly inside workspaceDir via os.Root.
func LoadLayout(workspaceDir string) (*model.GraphLayout, error) {
	layoutIOmu.Lock()
	defer layoutIOmu.Unlock()
	return loadLayoutUnlocked(workspaceDir)
}

func loadLayoutUnlocked(workspaceDir string) (*model.GraphLayout, error) {
	if strings.TrimSpace(workspaceDir) == "" {
		return &model.GraphLayout{Positions: map[string]model.GraphPosition{}}, nil
	}
	root, err := model.OpenWorkspaceRoot(workspaceDir)
	if err != nil {
		return &model.GraphLayout{Positions: map[string]model.GraphPosition{}}, nil
	}
	defer root.Close()
	f, err := root.Open(layoutFileName)
	if err != nil {
		if os.IsNotExist(err) {
			return &model.GraphLayout{Positions: map[string]model.GraphPosition{}}, nil
		}
		return nil, err
	}
	defer f.Close()
	bs, err := io.ReadAll(io.LimitReader(f, maxLayoutBytes+1))
	if err != nil {
		return nil, err
	}
	if len(bs) > maxLayoutBytes {
		return nil, fmt.Errorf("layout file exceeds %d bytes", maxLayoutBytes)
	}
	var layout model.GraphLayout
	if err := json.Unmarshal(bs, &layout); err != nil {
		return nil, err
	}
	if layout.Positions == nil {
		layout.Positions = map[string]model.GraphPosition{}
	}
	return &layout, nil
}

// ValidateLayoutScope ensures a layout scope key is bounded and free of control characters.
func ValidateLayoutScope(scope string) error {
	if len(scope) > 128 {
		return fmt.Errorf("layout scope exceeds 128 characters")
	}
	if strings.ContainsAny(scope, "\r\n\x00") || strings.Contains(scope, "..") {
		return fmt.Errorf("invalid characters in layout scope")
	}
	return nil
}

// LoadLayoutScope loads UI canvas coordinates for a specific scope ("", "cluster", "instances",
// or "instance:<servicePath>") from the single os.Root-sandboxed .nexxara-layout.json file.
func LoadLayoutScope(workspaceDir, scope string) (*model.GraphLayout, error) {
	scope = strings.TrimSpace(scope)
	if err := ValidateLayoutScope(scope); err != nil {
		return nil, err
	}
	rootLayout, err := LoadLayout(workspaceDir)
	if err != nil {
		return nil, err
	}
	if scope == "" {
		return rootLayout, nil
	}
	if rootLayout.Scopes != nil {
		if sc, ok := rootLayout.Scopes[scope]; ok {
			if sc.Positions == nil {
				sc.Positions = map[string]model.GraphPosition{}
			}
			return &sc, nil
		}
	}
	return &model.GraphLayout{Positions: map[string]model.GraphPosition{}}, nil
}

// SaveLayoutScope persists UI canvas coordinates for one scope inside the single os.Root-sandboxed
// .nexxara-layout.json file without ever constructing dynamic filenames from user input.
func SaveLayoutScope(workspaceDir, scope string, layout *model.GraphLayout) error {
	if strings.TrimSpace(workspaceDir) == "" || layout == nil {
		return nil
	}
	scope = strings.TrimSpace(scope)
	if err := ValidateLayoutScope(scope); err != nil {
		return err
	}
	layoutIOmu.Lock()
	defer layoutIOmu.Unlock()

	existing, err := loadLayoutUnlocked(workspaceDir)
	if err != nil {
		return err
	}
	if scope == "" {
		existing.Positions = layout.Positions
		if existing.Positions == nil {
			existing.Positions = map[string]model.GraphPosition{}
		}
		existing.Notes = layout.Notes
		return saveLayoutUnlocked(workspaceDir, existing)
	}
	if existing.Scopes == nil {
		existing.Scopes = map[string]model.GraphLayout{}
	}
	if _, exists := existing.Scopes[scope]; !exists && len(existing.Scopes) >= maxLayoutScopes {
		return fmt.Errorf("layout scopes limit (%d) reached", maxLayoutScopes)
	}
	clean := model.GraphLayout{
		Positions: layout.Positions,
		Notes:     layout.Notes,
	}
	if clean.Positions == nil {
		clean.Positions = map[string]model.GraphPosition{}
	}
	existing.Scopes[scope] = clean
	return saveLayoutUnlocked(workspaceDir, existing)
}

// MergeLayoutPositions atomically merges updated node positions into both the root
// layout and the specified scope under a single layoutIOmu lock acquisition so concurrent
// updates to other scopes (e.g. "cluster") are never clobbered.
func MergeLayoutPositions(workspaceDir, scope string, positions map[string]model.GraphPosition) error {
	if strings.TrimSpace(workspaceDir) == "" || len(positions) == 0 {
		return nil
	}
	scope = strings.TrimSpace(scope)
	if err := ValidateLayoutScope(scope); err != nil {
		return err
	}
	layoutIOmu.Lock()
	defer layoutIOmu.Unlock()

	existing, err := loadLayoutUnlocked(workspaceDir)
	if err != nil {
		return err
	}
	if existing.Positions == nil {
		existing.Positions = map[string]model.GraphPosition{}
	}
	for id, pos := range positions {
		existing.Positions[id] = pos
	}
	if scope != "" {
		if existing.Scopes == nil {
			existing.Scopes = map[string]model.GraphLayout{}
		}
		sc, exists := existing.Scopes[scope]
		if !exists && len(existing.Scopes) >= maxLayoutScopes {
			return fmt.Errorf("layout scopes limit (%d) reached", maxLayoutScopes)
		}
		if sc.Positions == nil {
			sc.Positions = map[string]model.GraphPosition{}
		}
		for id, pos := range positions {
			sc.Positions[id] = pos
		}
		existing.Scopes[scope] = sc
	}
	return saveLayoutUnlocked(workspaceDir, existing)
}

// SaveLayout persists UI canvas coordinates strictly inside workspaceDir via os.Root.
func SaveLayout(workspaceDir string, layout *model.GraphLayout) error {
	layoutIOmu.Lock()
	defer layoutIOmu.Unlock()
	return saveLayoutUnlocked(workspaceDir, layout)
}

func saveLayoutUnlocked(workspaceDir string, layout *model.GraphLayout) error {
	if strings.TrimSpace(workspaceDir) == "" || layout == nil {
		return nil
	}
	bs, err := json.MarshalIndent(layout, "", "  ")
	if err != nil {
		return err
	}
	if len(bs) > maxLayoutBytes {
		return fmt.Errorf("serialized layout exceeds %d bytes", maxLayoutBytes)
	}
	root, err := model.OpenWorkspaceRoot(workspaceDir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmpName := layoutFileName + ".tmp"
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(bs)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		_ = root.Remove(tmpName)
		return werr
	}
	if serr != nil {
		_ = root.Remove(tmpName)
		return serr
	}
	if cerr != nil {
		_ = root.Remove(tmpName)
		return cerr
	}
	if err := root.Rename(tmpName, layoutFileName); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	return nil
}
