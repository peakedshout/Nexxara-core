package geodata

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxCompiledMatcherCacheEntries = 512
	maxFileMetaCacheEntries        = 256
)

// FileMeta describes a validated .dat file inside <workspace>/geodata/.
type FileMeta struct {
	Name      string
	Kind      string
	SizeBytes int64
	SHA256    string
	UpdatedAt time.Time
	Codes     []string
	CodeCount int
}

type cachedFileMeta struct {
	sizeBytes int64
	modUnix   int64
	meta      FileMeta
}

type ipCacheKey struct {
	wsDir    string
	fileName string
	sha256   string
	code     string
}

type cachedIPSet struct {
	set     *IPSet
	reverse bool
}

type siteCacheKey struct {
	wsDir    string
	fileName string
	sha256   string
	code     string
	attrs    string
}

type geoCacheStore struct {
	mu       sync.RWMutex
	fileMeta map[string]cachedFileMeta // key: cleanWs + "\x00" + fileName
	ipSets   map[ipCacheKey]cachedIPSet
	siteSets map[siteCacheKey]*DomainSet
}

var defaultCache = &geoCacheStore{
	fileMeta: make(map[string]cachedFileMeta),
	ipSets:   make(map[ipCacheKey]cachedIPSet),
	siteSets: make(map[siteCacheKey]*DomainSet),
}

func cleanWorkspaceKey(wsDir string) string {
	s := strings.TrimSpace(wsDir)
	if s == "" {
		return ""
	}
	if abs, err := filepath.Abs(s); err == nil {
		return abs
	}
	return filepath.Clean(s)
}

func cloneFileMeta(m FileMeta) FileMeta {
	m.Codes = slices.Clone(m.Codes)
	return m
}

// OpenGeodataRoot opens <workspaceDir>/geodata confined via os.Root.
// Caller must close both returned roots when err == nil.
func OpenGeodataRoot(workspaceDir string, create bool) (*os.Root, *os.Root, error) {
	ws := strings.TrimSpace(workspaceDir)
	if ws == "" {
		return nil, nil, fmt.Errorf("%w: workspace directory is not configured", ErrGeoAssetMissing)
	}
	wsRoot, err := os.OpenRoot(ws)
	if err != nil {
		return nil, nil, err
	}
	if create {
		if mkErr := wsRoot.Mkdir(SubdirName, 0o750); mkErr != nil && !os.IsExist(mkErr) {
			_ = wsRoot.Close()
			return nil, nil, mkErr
		}
	}
	geoRoot, err := wsRoot.OpenRoot(SubdirName)
	if err != nil {
		_ = wsRoot.Close()
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s directory not initialized", ErrGeoAssetMissing, SubdirName)
		}
		return nil, nil, err
	}
	return wsRoot, geoRoot, nil
}

// readAndHashSandboxed opens <ws>/geodata/<fileName> once, stats the open fd, reads bytes
// up to MaxAssetSizeBytes, and computes its SHA-256 without Stat-then-Open TOCTOU.
func readAndHashSandboxed(workspaceDir, fileName string) ([]byte, os.FileInfo, string, error) {
	if err := ValidateAssetName(fileName); err != nil {
		return nil, nil, "", err
	}
	wsRoot, geoRoot, err := OpenGeodataRoot(workspaceDir, false)
	if err != nil {
		return nil, nil, "", err
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	f, err := geoRoot.Open(fileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", fmt.Errorf("%w: %s/%s", ErrGeoAssetMissing, SubdirName, fileName)
		}
		return nil, nil, "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, "", fmt.Errorf("%w: %s/%s is not a regular file", ErrGeoInvalidFormat, SubdirName, fileName)
	}
	if info.Size() > MaxAssetSizeBytes {
		return nil, nil, "", fmt.Errorf("%w: %s/%s exceeds %d bytes", ErrGeoInvalidFormat, SubdirName, fileName, MaxAssetSizeBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxAssetSizeBytes+1))
	if err != nil {
		return nil, nil, "", err
	}
	if len(data) > MaxAssetSizeBytes {
		return nil, nil, "", fmt.Errorf("%w: %s/%s exceeds %d bytes", ErrGeoInvalidFormat, SubdirName, fileName, MaxAssetSizeBytes)
	}
	sum := sha256.Sum256(data)
	return data, info, hex.EncodeToString(sum[:]), nil
}

// InspectWorkspaceFile returns cached metadata (SHA-256, kind, cloned sorted codes) for <ws>/geodata/<fileName>.
func InspectWorkspaceFile(workspaceDir, fileName string) (*FileMeta, error) {
	if err := ValidateAssetName(fileName); err != nil {
		return nil, err
	}
	wsRoot, geoRoot, err := OpenGeodataRoot(workspaceDir, false)
	if err != nil {
		return nil, err
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	// Open first, then Stat on the open fd to eliminate Stat-then-Open TOCTOU.
	f, err := geoRoot.Open(fileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s/%s", ErrGeoAssetMissing, SubdirName, fileName)
		}
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s/%s is not a regular file", ErrGeoInvalidFormat, SubdirName, fileName)
	}

	wsKey := cleanWorkspaceKey(workspaceDir)
	metaKey := wsKey + "\x00" + fileName
	modUnix := info.ModTime().UnixNano()

	defaultCache.mu.RLock()
	if cached, ok := defaultCache.fileMeta[metaKey]; ok && cached.sizeBytes == info.Size() && cached.modUnix == modUnix {
		cp := cloneFileMeta(cached.meta)
		defaultCache.mu.RUnlock()
		return &cp, nil
	}
	defaultCache.mu.RUnlock()

	if info.Size() > MaxAssetSizeBytes {
		return nil, fmt.Errorf("%w: %s/%s exceeds %d bytes", ErrGeoInvalidFormat, SubdirName, fileName, MaxAssetSizeBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxAssetSizeBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxAssetSizeBytes {
		return nil, fmt.Errorf("%w: %s/%s exceeds %d bytes", ErrGeoInvalidFormat, SubdirName, fileName, MaxAssetSizeBytes)
	}
	insp, err := InspectBytes(data, fileName)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	meta := FileMeta{
		Name:      fileName,
		Kind:      insp.Kind,
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(sum[:]),
		UpdatedAt: info.ModTime().UTC(),
		Codes:     insp.Codes,
		CodeCount: insp.CodeCount,
	}

	defaultCache.mu.Lock()
	if len(defaultCache.fileMeta) >= maxFileMetaCacheEntries {
		clear(defaultCache.fileMeta)
	}
	defaultCache.fileMeta[metaKey] = cachedFileMeta{
		sizeBytes: info.Size(),
		modUnix:   modUnix,
		meta:      meta,
	}
	defaultCache.mu.Unlock()
	cp := cloneFileMeta(meta)
	return &cp, nil
}

// ListWorkspaceFiles returns metadata for all valid .dat files in <workspaceDir>/geodata/.
func ListWorkspaceFiles(workspaceDir string) ([]FileMeta, error) {
	wsRoot, geoRoot, err := OpenGeodataRoot(workspaceDir, false)
	if err != nil {
		if errors.Is(err, ErrGeoAssetMissing) {
			return []FileMeta{}, nil
		}
		return nil, err
	}
	dir, err := geoRoot.Open(".")
	if err != nil {
		_ = geoRoot.Close()
		_ = wsRoot.Close()
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	_ = geoRoot.Close()
	_ = wsRoot.Close()
	if err != nil {
		return nil, err
	}

	var names []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if ValidateAssetName(name) != nil {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]FileMeta, 0, len(names))
	for _, name := range names {
		meta, err := InspectWorkspaceFile(workspaceDir, name)
		if err != nil {
			continue
		}
		out = append(out, *meta)
	}
	return out, nil
}

// HasCode verifies that <workspaceDir>/geodata/<fileName> exists and contains code.
func HasCode(workspaceDir, fileName, code string) error {
	return HasTypedCode(workspaceDir, fileName, "", code)
}

// HasTypedCode verifies that <workspaceDir>/geodata/<fileName> exists, matches wantKind
// ("geoip" or "geosite" when non-empty), and contains code.
func HasTypedCode(workspaceDir, fileName, wantKind, code string) error {
	meta, err := InspectWorkspaceFile(workspaceDir, fileName)
	if err != nil {
		return err
	}
	if wantKind != "" && meta.Kind != "" && meta.Kind != "custom" && meta.Kind != wantKind {
		return fmt.Errorf("%w: %s has kind %q, expected %q", ErrGeoInvalidFormat, fileName, meta.Kind, wantKind)
	}
	want := strings.ToUpper(strings.TrimSpace(code))
	if want == "" {
		return fmt.Errorf("%w: empty code", ErrGeoCodeNotFound)
	}
	idx := sort.SearchStrings(meta.Codes, want)
	if idx < len(meta.Codes) && meta.Codes[idx] == want {
		return nil
	}
	return fmt.Errorf("%w: %s:%s", ErrGeoCodeNotFound, fileName, want)
}

// LoadIPSet loads and caches an immutable O(log N) IPSet for (workspaceDir, fileName, code).
func LoadIPSet(workspaceDir, fileName, code string) (*IPSet, bool, error) {
	meta, err := InspectWorkspaceFile(workspaceDir, fileName)
	if err != nil {
		return nil, false, err
	}
	if meta.Kind != "" && meta.Kind != "custom" && meta.Kind != "geoip" {
		return nil, false, fmt.Errorf("%w: %s is a %s asset, not geoip", ErrGeoInvalidFormat, fileName, meta.Kind)
	}
	want := strings.ToUpper(strings.TrimSpace(code))
	wsKey := cleanWorkspaceKey(workspaceDir)
	key := ipCacheKey{
		wsDir:    wsKey,
		fileName: fileName,
		sha256:   meta.SHA256,
		code:     want,
	}

	defaultCache.mu.RLock()
	if hit, ok := defaultCache.ipSets[key]; ok {
		defaultCache.mu.RUnlock()
		return hit.set, hit.reverse, nil
	}
	defaultCache.mu.RUnlock()

	// Read and hash the file atomically in one fd so cache key always matches decoded bytes.
	data, _, actualSHA, err := readAndHashSandboxed(workspaceDir, fileName)
	if err != nil {
		return nil, false, err
	}
	prefixes, reverse, err := DecodeGeoIPCode(data, want)
	if err != nil {
		return nil, false, err
	}
	set := NewIPSet(prefixes)
	key.sha256 = actualSHA

	defaultCache.mu.Lock()
	if len(defaultCache.ipSets) >= maxCompiledMatcherCacheEntries {
		clear(defaultCache.ipSets)
	}
	defaultCache.ipSets[key] = cachedIPSet{set: set, reverse: reverse}
	defaultCache.mu.Unlock()
	return set, reverse, nil
}

// LoadDomainSet loads and caches an immutable DomainSet for (workspaceDir, fileName, code, attrs).
func LoadDomainSet(workspaceDir, fileName, code, attrs string) (*DomainSet, error) {
	meta, err := InspectWorkspaceFile(workspaceDir, fileName)
	if err != nil {
		return nil, err
	}
	if meta.Kind != "" && meta.Kind != "custom" && meta.Kind != "geosite" {
		return nil, fmt.Errorf("%w: %s is a %s asset, not geosite", ErrGeoInvalidFormat, fileName, meta.Kind)
	}
	want := strings.ToUpper(strings.TrimSpace(code))
	normAttrs := strings.ToLower(strings.TrimSpace(attrs))
	wsKey := cleanWorkspaceKey(workspaceDir)
	key := siteCacheKey{
		wsDir:    wsKey,
		fileName: fileName,
		sha256:   meta.SHA256,
		code:     want,
		attrs:    normAttrs,
	}

	defaultCache.mu.RLock()
	if hit, ok := defaultCache.siteSets[key]; ok {
		defaultCache.mu.RUnlock()
		return hit, nil
	}
	defaultCache.mu.RUnlock()

	data, _, actualSHA, err := readAndHashSandboxed(workspaceDir, fileName)
	if err != nil {
		return nil, err
	}
	domains, err := DecodeGeoSiteCode(data, want, normAttrs)
	if err != nil {
		return nil, err
	}
	ds := NewDomainSet(domains)
	key.sha256 = actualSHA

	defaultCache.mu.Lock()
	if len(defaultCache.siteSets) >= maxCompiledMatcherCacheEntries {
		clear(defaultCache.siteSets)
	}
	defaultCache.siteSets[key] = ds
	defaultCache.mu.Unlock()
	return ds, nil
}

// WorkspaceFingerprint computes a compact fingerprint of all valid .dat files in <ws>/geodata/.
func WorkspaceFingerprint(workspaceDir string) string {
	files, err := ListWorkspaceFiles(workspaceDir)
	if err != nil || len(files) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range files {
		b.WriteString(f.Name)
		b.WriteByte('=')
		b.WriteString(f.SHA256)
		b.WriteByte(';')
	}
	return b.String()
}

// InvalidateFile evicts cached metadata and compiled matchers for a specific workspace file.
func InvalidateFile(workspaceDir, fileName string) {
	wsKey := cleanWorkspaceKey(workspaceDir)
	defaultCache.mu.Lock()
	defer defaultCache.mu.Unlock()
	delete(defaultCache.fileMeta, wsKey+"\x00"+fileName)
	for k := range defaultCache.ipSets {
		if k.wsDir == wsKey && k.fileName == fileName {
			delete(defaultCache.ipSets, k)
		}
	}
	for k := range defaultCache.siteSets {
		if k.wsDir == wsKey && k.fileName == fileName {
			delete(defaultCache.siteSets, k)
		}
	}
}

// InvalidateWorkspace evicts all cached metadata and matchers for workspaceDir.
func InvalidateWorkspace(workspaceDir string) {
	wsKey := cleanWorkspaceKey(workspaceDir)
	prefix := wsKey + "\x00"
	defaultCache.mu.Lock()
	defer defaultCache.mu.Unlock()
	for k := range defaultCache.fileMeta {
		if strings.HasPrefix(k, prefix) {
			delete(defaultCache.fileMeta, k)
		}
	}
	for k := range defaultCache.ipSets {
		if k.wsDir == wsKey {
			delete(defaultCache.ipSets, k)
		}
	}
	for k := range defaultCache.siteSets {
		if k.wsDir == wsKey {
			delete(defaultCache.siteSets, k)
		}
	}
}
