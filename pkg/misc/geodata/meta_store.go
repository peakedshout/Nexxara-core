package geodata

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

const (
	metaSidecarFileName = ".meta.json"
	maxMetaSidecarBytes = 512 << 10 // 512 KiB hard cap for geodata/.meta.json
	MaxSourceLen        = 256
	MaxTagCount         = 16
	MaxTagLen           = 64
)

type assetSidecarEntry struct {
	SHA256 string   `json:"sha256,omitempty"`
	Source string   `json:"source,omitempty"`
	Tags   []string `json:"tags,omitempty"`
}

type assetSidecarFile struct {
	Assets map[string]assetSidecarEntry `json:"assets,omitempty"`
}

var metaSidecarMu sync.Mutex

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// NormalizeSource validates and trims an optional Geo asset source description.
func NormalizeSource(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > MaxSourceLen {
		return "", fmt.Errorf("geo asset source exceeds %d bytes", MaxSourceLen)
	}
	if hasControlRune(s) {
		return "", errors.New("geo asset source must not contain control characters")
	}
	return s, nil
}

// NormalizeTags validates, trims, and deduplicates optional Geo asset tags.
func NormalizeTags(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		t := strings.TrimSpace(item)
		if t == "" {
			continue
		}
		if len(t) > MaxTagLen {
			return nil, fmt.Errorf("geo asset tag %q exceeds %d bytes", t, MaxTagLen)
		}
		if hasControlRune(t) || strings.ContainsRune(t, ',') {
			return nil, fmt.Errorf("geo asset tag %q contains disallowed characters", t)
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
		if len(out) > MaxTagCount {
			return nil, fmt.Errorf("geo asset tags exceed maximum count of %d", MaxTagCount)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// ParseTagsHeader parses a comma-separated X-Geo-Tags header value.
func ParseTagsHeader(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	return NormalizeTags(strings.Split(raw, ","))
}

func loadMetaSidecarLocked(wsDir string) map[string]assetSidecarEntry {
	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, false)
	if err != nil {
		return nil
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	f, err := geoRoot.Open(metaSidecarFileName)
	if err != nil {
		return nil
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxMetaSidecarBytes+1))
	_ = f.Close()
	if rerr != nil || len(data) == 0 || len(data) > maxMetaSidecarBytes {
		return nil
	}
	var doc assetSidecarFile
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Assets) == 0 {
		return nil
	}
	return doc.Assets
}

func writeMetaSidecarLocked(wsDir string, assets map[string]assetSidecarEntry) error {
	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, len(assets) > 0)
	if err != nil {
		if len(assets) == 0 && errors.Is(err, ErrGeoAssetMissing) {
			return nil
		}
		return err
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	if len(assets) == 0 {
		if err := geoRoot.Remove(metaSidecarFileName); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}

	raw, err := json.MarshalIndent(assetSidecarFile{Assets: assets}, "", "  ")
	if err != nil {
		return err
	}
	suffix, err := randomHexID(6)
	if err != nil {
		return err
	}
	tmpName := ".tmp-meta-" + suffix + ".json"
	f, err := geoRoot.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = geoRoot.Remove(tmpName)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = geoRoot.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		_ = geoRoot.Remove(tmpName)
		return err
	}
	if err := geoRoot.Rename(tmpName, metaSidecarFileName); err != nil {
		_ = geoRoot.Remove(tmpName)
		return err
	}
	return nil
}

// LoadMetaSidecar returns a snapshot of persisted geodata/.meta.json entries.
func LoadMetaSidecar(wsDir string) map[string]assetSidecarEntry {
	metaSidecarMu.Lock()
	defer metaSidecarMu.Unlock()
	return loadMetaSidecarLocked(wsDir)
}

// SetMetaSidecar atomically persists source/tags bound to the asset's current SHA-256.
// When both source and tags are empty, any existing sidecar entry for name is removed
// so replaced .dat files never inherit stale provenance.
func SetMetaSidecar(wsDir, name, sha256Hex, source string, tags []string) error {
	metaSidecarMu.Lock()
	defer metaSidecarMu.Unlock()

	assets := loadMetaSidecarLocked(wsDir)
	if source == "" && len(tags) == 0 {
		if len(assets) == 0 {
			return nil
		}
		if _, exists := assets[name]; !exists {
			return nil
		}
		delete(assets, name)
		return writeMetaSidecarLocked(wsDir, assets)
	}
	if assets == nil {
		assets = make(map[string]assetSidecarEntry, 1)
	}
	assets[name] = assetSidecarEntry{
		SHA256: sha256Hex,
		Source: source,
		Tags:   append([]string(nil), tags...),
	}
	return writeMetaSidecarLocked(wsDir, assets)
}

// PatchMetaSidecar atomically reads, merges non-nil source/tags fields under metaSidecarMu,
// and writes geodata/.meta.json so concurrent partial PATCHes never lose updates.
// Existing metadata is inherited only when its recorded SHA-256 matches sha256Hex.
func PatchMetaSidecar(wsDir, name, sha256Hex string, source *string, tags *[]string) (string, []string, error) {
	metaSidecarMu.Lock()
	defer metaSidecarMu.Unlock()

	assets := loadMetaSidecarLocked(wsDir)
	var curSource string
	var curTags []string
	if entry, ok := assets[name]; ok {
		if entry.SHA256 == "" || sha256Hex == "" || entry.SHA256 == sha256Hex {
			curSource = entry.Source
			if len(entry.Tags) > 0 {
				curTags = append([]string(nil), entry.Tags...)
			}
		}
	}

	if source != nil {
		curSource = *source
	}
	if tags != nil {
		if len(*tags) > 0 {
			curTags = append([]string(nil), (*tags)...)
		} else {
			curTags = nil
		}
	}

	if curSource == "" && len(curTags) == 0 {
		if len(assets) > 0 {
			if _, exists := assets[name]; exists {
				delete(assets, name)
				if err := writeMetaSidecarLocked(wsDir, assets); err != nil {
					return "", nil, err
				}
			}
		}
		return "", nil, nil
	}

	if assets == nil {
		assets = make(map[string]assetSidecarEntry, 1)
	}
	assets[name] = assetSidecarEntry{
		SHA256: sha256Hex,
		Source: curSource,
		Tags:   append([]string(nil), curTags...),
	}
	if err := writeMetaSidecarLocked(wsDir, assets); err != nil {
		return "", nil, err
	}
	return curSource, curTags, nil
}

// DeleteMetaSidecar removes any sidecar metadata entry for name.
func DeleteMetaSidecar(wsDir, name string) {
	metaSidecarMu.Lock()
	defer metaSidecarMu.Unlock()

	assets := loadMetaSidecarLocked(wsDir)
	if len(assets) == 0 {
		return
	}
	if _, exists := assets[name]; !exists {
		return
	}
	delete(assets, name)
	_ = writeMetaSidecarLocked(wsDir, assets)
}

// applySidecarEntry populates dto.Source and dto.Tags only when the sidecar's
// recorded SHA-256 matches dto.SHA256 (preventing stale labels after out-of-band file edits).
func applySidecarEntry(dto *AssetMetaDTO, assets map[string]assetSidecarEntry) {
	if dto == nil || len(assets) == 0 {
		return
	}
	entry, ok := assets[dto.Name]
	if !ok {
		return
	}
	if entry.SHA256 != "" && dto.SHA256 != "" && entry.SHA256 != dto.SHA256 {
		return
	}
	dto.Source = entry.Source
	if len(entry.Tags) > 0 {
		dto.Tags = append([]string(nil), entry.Tags...)
	}
}
