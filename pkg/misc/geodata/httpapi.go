package geodata

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	geoUploadsSubdir     = ".uploads"
	DefaultChunkBytes    = 1572864 // 1.5 MiB (fits safely inside 4 MiB cluster/proxy body cap)
	MaxChunkBytes        = 2 << 20 // 2 MiB hard cap per chunk
	MaxConcurrentUploads = 4
	UploadIdleTTL        = 5 * time.Minute
	UploadMaxLifetime    = 15 * time.Minute
	maxPartIndex         = 1024
	defaultCodesLimit    = 200
	maxCodesLimit        = 5000
)

// AssetMetaDTO is the JSON wire shape for GET/PUT/PATCH /api/v1/assets/geo*.
type AssetMetaDTO struct {
	Name      string    `json:"name"`
	File      string    `json:"file"`
	Kind      string    `json:"kind"`
	SizeBytes int64     `json:"sizeBytes"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updatedAt"`
	CodeCount int       `json:"codeCount,omitempty"`
	Source    string    `json:"source,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
}

// MetaPatchRequestDTO is the JSON request shape for PATCH /api/v1/assets/geo/{name}.
type MetaPatchRequestDTO struct {
	Source *string   `json:"source,omitempty"`
	Tags   *[]string `json:"tags,omitempty"`
}

// CodesResponseDTO is the JSON wire shape for GET /api/v1/assets/geo/{name}/codes.
type CodesResponseDTO struct {
	Name   string   `json:"name"`
	SHA256 string   `json:"sha256"`
	Total  int      `json:"total"`
	Codes  []string `json:"codes"`
}

// UploadInitRequestDTO is the JSON request shape for POST /api/v1/assets/geo/{name}/uploads.
type UploadInitRequestDTO struct {
	TotalBytes int64    `json:"totalBytes"`
	SHA256     string   `json:"sha256,omitempty"`
	Gzip       bool     `json:"gzip,omitempty"`
	Source     string   `json:"source,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// UploadInitResponseDTO is the JSON response shape for POST /api/v1/assets/geo/{name}/uploads.
type UploadInitResponseDTO struct {
	UploadID   string    `json:"uploadId"`
	ChunkBytes int       `json:"chunkBytes"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

type apiErrorDTO struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// HostAdapter bridges a Layer 3 extension's HostContext into the stdlib-only Geo HTTP handler.
type HostAdapter struct {
	WorkspaceDir            string
	EnabledReferencingPaths func(assetName string) []string // used for DELETE 409 GEO_ASSET_IN_USE
	RunningReferencingPaths func(assetName string) []string // used for ?reload=true (never resurrects stopped instances)
	ReloadInstance          func(path string) error
	NotifyAssetChanged      func(wsDir string) error
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string, details any) {
	writeJSON(w, status, apiErrorDTO{Code: code, Message: msg, Details: details})
}

func isValidHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !ok {
			return false
		}
	}
	return true
}

func randomHexID(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func parseBoolQuery(r *http.Request, key string) bool {
	v := strings.TrimSpace(r.URL.Query().Get(key))
	return strings.EqualFold(v, "true") || v == "1"
}

func metaDTOFromFile(fm FileMeta) AssetMetaDTO {
	return AssetMetaDTO{
		Name:      fm.Name,
		File:      SubdirName + "/" + fm.Name,
		Kind:      fm.Kind,
		SizeBytes: fm.SizeBytes,
		SHA256:    fm.SHA256,
		UpdatedAt: fm.UpdatedAt,
		CodeCount: fm.CodeCount,
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func readPayloadLimited(src io.Reader, isGzip bool) ([]byte, int, string, error) {
	if isGzip {
		rawCnt := &countingReader{r: io.LimitReader(src, MaxAssetSizeBytes+1)}
		gz, err := gzip.NewReader(rawCnt)
		if err != nil {
			if rawCnt.n > MaxAssetSizeBytes {
				return nil, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Errorf("compressed geo asset exceeds %d bytes", MaxAssetSizeBytes)
			}
			return nil, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Errorf("invalid gzip stream: %w", err)
		}
		defer func() { _ = gz.Close() }()
		data, err := io.ReadAll(io.LimitReader(gz, MaxAssetSizeBytes+1))
		if len(data) > MaxAssetSizeBytes {
			return nil, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Errorf("decompressed geo asset exceeds %d bytes", MaxAssetSizeBytes)
		}
		if err != nil {
			if rawCnt.n > MaxAssetSizeBytes {
				return nil, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Errorf("compressed geo asset exceeds %d bytes", MaxAssetSizeBytes)
			}
			return nil, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Errorf("decompress gzip payload: %w", err)
		}
		return data, 0, "", nil
	}
	data, err := io.ReadAll(io.LimitReader(src, MaxAssetSizeBytes+1))
	if err != nil {
		return nil, http.StatusBadRequest, "READ_BODY_FAILED", fmt.Errorf("read geo payload: %w", err)
	}
	if len(data) > MaxAssetSizeBytes {
		return nil, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Errorf("geo asset exceeds %d bytes", MaxAssetSizeBytes)
	}
	return data, 0, "", nil
}

func saveAtomically(wsDir, name string, data []byte, expectedSHA256 string) (*AssetMetaDTO, int, string, error) {
	if err := ValidateAssetName(name); err != nil {
		return nil, http.StatusBadRequest, "INVALID_GEO_NAME", err
	}
	if len(data) == 0 {
		return nil, http.StatusBadRequest, "GEO_INVALID_FORMAT", errors.New("geo asset payload is empty")
	}
	if len(data) > MaxAssetSizeBytes {
		return nil, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Errorf("geo asset exceeds %d bytes", MaxAssetSizeBytes)
	}

	sum := sha256.Sum256(data)
	actualSHA := hex.EncodeToString(sum[:])
	if want := strings.ToLower(strings.TrimSpace(expectedSHA256)); want != "" {
		if !isValidHexSHA256(want) {
			return nil, http.StatusBadRequest, "INVALID_SHA256", fmt.Errorf("expected sha256 must be a 64-character hex string, got %q", want)
		}
		if want != actualSHA {
			return nil, http.StatusBadRequest, "GEO_CHECKSUM_MISMATCH", fmt.Errorf("sha256 mismatch: expected %s, got %s", want, actualSHA)
		}
	}

	insp, err := InspectBytes(data, name)
	if err != nil {
		return nil, http.StatusBadRequest, "GEO_INVALID_FORMAT", err
	}

	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, true)
	if err != nil {
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	suffix, err := randomHexID(6)
	if err != nil {
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}
	tmpName := ".tmp-" + name + "-" + suffix
	f, err := geoRoot.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = geoRoot.Remove(tmpName)
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = geoRoot.Remove(tmpName)
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}
	if err := f.Close(); err != nil {
		_ = geoRoot.Remove(tmpName)
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}
	if err := geoRoot.Rename(tmpName, name); err != nil {
		_ = geoRoot.Remove(tmpName)
		return nil, http.StatusInternalServerError, "GEO_SAVE_FAILED", err
	}

	InvalidateFile(wsDir, name)
	if fm, ferr := InspectWorkspaceFile(wsDir, name); ferr == nil {
		m := metaDTOFromFile(*fm)
		return &m, 0, "", nil
	}
	return &AssetMetaDTO{
		Name:      name,
		File:      SubdirName + "/" + name,
		Kind:      insp.Kind,
		SizeBytes: int64(len(data)),
		SHA256:    actualSHA,
		UpdatedAt: time.Now().UTC(),
		CodeCount: insp.CodeCount,
	}, 0, "", nil
}

func notifyAndReload(host HostAdapter, assetName string, reloadInstances bool) {
	if host.NotifyAssetChanged != nil {
		if err := host.NotifyAssetChanged(host.WorkspaceDir); err != nil {
			slog.Warn("geo asset reload hook reported error", "component", "geodata", "asset", assetName, "err", err)
		}
	}
	if !reloadInstances || host.ReloadInstance == nil {
		return
	}
	var targets []string
	if host.RunningReferencingPaths != nil {
		targets = host.RunningReferencingPaths(assetName)
	} else if host.EnabledReferencingPaths != nil {
		targets = host.EnabledReferencingPaths(assetName)
	}
	for _, svcPath := range targets {
		if err := host.ReloadInstance(svcPath); err != nil {
			slog.Warn("reload geo-dependent instance failed", "component", "geodata", "asset", assetName, "path", svcPath, "err", err)
		}
	}
}

// ServeHTTP handles all /api/v1/assets/geo* requests mounted by Layer 3 proxy/xray extensions.
func ServeHTTP(w http.ResponseWriter, r *http.Request, tail string, host HostAdapter) {
	wsDir := strings.TrimSpace(host.WorkspaceDir)
	if wsDir == "" {
		writeErr(w, http.StatusServiceUnavailable, "WORKSPACE_UNAVAILABLE", "workspace directory is not configured", nil)
		return
	}

	if tail == "" || tail == "/" {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET on /api/v1/assets/geo", nil)
			return
		}
		files, err := ListWorkspaceFiles(wsDir)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "GEO_LIST_FAILED", err.Error(), nil)
			return
		}
		sidecar := LoadMetaSidecar(wsDir)
		out := make([]AssetMetaDTO, 0, len(files))
		for _, f := range files {
			dto := metaDTOFromFile(f)
			applySidecarEntry(&dto, sidecar)
			out = append(out, dto)
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	rest := strings.TrimPrefix(tail, "/")
	parts := strings.Split(rest, "/")
	name := parts[0]
	if err := ValidateAssetName(name); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_GEO_NAME", err.Error(), nil)
		return
	}

	switch len(parts) {
	case 1:
		switch r.Method {
		case http.MethodPut:
			handleSingleUpload(w, r, host, wsDir, name)
		case http.MethodPatch:
			handlePatchMeta(w, r, wsDir, name)
		case http.MethodDelete:
			handleDelete(w, r, host, wsDir, name)
		default:
			writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected PUT, PATCH, or DELETE on /api/v1/assets/geo/{name}", nil)
		}
		return

	case 2:
		switch parts[1] {
		case "codes":
			if r.Method != http.MethodGet {
				writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET on /codes", nil)
				return
			}
			handleCodes(w, r, wsDir, name)
			return
		case "uploads":
			if r.Method != http.MethodPost {
				writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST on /uploads", nil)
				return
			}
			handleUploadInit(w, r, wsDir, name)
			return
		}

	case 3:
		if parts[1] == "uploads" && parts[2] != "" {
			if r.Method != http.MethodPut {
				writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected PUT on /uploads/{uploadId}", nil)
				return
			}
			handleUploadPart(w, r, wsDir, name, parts[2])
			return
		}

	case 4:
		if parts[1] == "uploads" && parts[2] != "" && parts[3] == "commit" {
			if r.Method != http.MethodPost {
				writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST on /uploads/{uploadId}/commit", nil)
				return
			}
			handleUploadCommit(w, r, host, wsDir, name, parts[2])
			return
		}
	}

	writeErr(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("unknown geo assets endpoint %s %s", r.Method, r.URL.Path), nil)
}

func handleCodes(w http.ResponseWriter, r *http.Request, wsDir, name string) {
	fm, err := InspectWorkspaceFile(wsDir, name)
	if err != nil {
		if errors.Is(err, ErrGeoAssetMissing) {
			writeErr(w, http.StatusNotFound, "GEO_ASSET_NOT_FOUND", err.Error(), nil)
			return
		}
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", err.Error(), nil)
		return
	}

	q := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := defaultCodesLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxCodesLimit {
		limit = maxCodesLimit
	}

	matched := make([]string, 0, min(len(fm.Codes), limit))
	total := 0
	for _, code := range fm.Codes {
		if q != "" && !strings.Contains(code, q) {
			continue
		}
		total++
		if len(matched) < limit {
			matched = append(matched, code)
		}
	}
	writeJSON(w, http.StatusOK, CodesResponseDTO{
		Name:   fm.Name,
		SHA256: fm.SHA256,
		Total:  total,
		Codes:  matched,
	})
}

func handleSingleUpload(w http.ResponseWriter, r *http.Request, host HostAdapter, wsDir, name string) {
	select {
	case defaultUploads.singleSem <- struct{}{}:
		defer func() { <-defaultUploads.singleSem }()
	default:
		writeErr(w, http.StatusTooManyRequests, "GEO_UPLOAD_LIMIT_EXCEEDED", fmt.Sprintf("maximum %d concurrent geo uploads reached", MaxConcurrentUploads), nil)
		return
	}

	ce := strings.TrimSpace(r.Header.Get("Content-Encoding"))
	isGzip := false
	if ce != "" {
		if strings.EqualFold(ce, "gzip") {
			isGzip = true
		} else if !strings.EqualFold(ce, "identity") {
			writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Sprintf("unsupported Content-Encoding %q (expected gzip, identity, or empty)", ce), nil)
			return
		}
	}

	source, err := NormalizeSource(r.Header.Get("X-Geo-Source"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", err.Error(), nil)
		return
	}
	tags, err := ParseTagsHeader(r.Header.Get("X-Geo-Tags"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", err.Error(), nil)
		return
	}

	data, st, code, err := readPayloadLimited(r.Body, isGzip)
	if err != nil {
		writeErr(w, st, code, err.Error(), nil)
		return
	}
	meta, st, code, err := saveAtomically(wsDir, name, data, r.Header.Get("X-Expected-SHA256"))
	if err != nil {
		writeErr(w, st, code, err.Error(), nil)
		return
	}
	if err := SetMetaSidecar(wsDir, name, meta.SHA256, source, tags); err != nil {
		slog.Warn("geo asset sidecar metadata save failed", "component", "geodata", "name", name, "err", err)
	} else {
		meta.Source = source
		meta.Tags = tags
	}
	reload := parseBoolQuery(r, "reload")
	notifyAndReload(host, name, reload)
	slog.Info("geo asset uploaded", "component", "geodata", "name", name, "sizeBytes", meta.SizeBytes, "sha256", meta.SHA256, "reload", reload)
	writeJSON(w, http.StatusOK, meta)
}

func handlePatchMeta(w http.ResponseWriter, r *http.Request, wsDir, name string) {
	var req MetaPatchRequestDTO
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	if req.Source == nil && req.Tags == nil {
		writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", "at least one of source or tags must be provided", nil)
		return
	}

	var normSrc *string
	if req.Source != nil {
		s, serr := NormalizeSource(*req.Source)
		if serr != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", serr.Error(), nil)
			return
		}
		normSrc = &s
	}
	var normTags *[]string
	if req.Tags != nil {
		t, terr := NormalizeTags(*req.Tags)
		if terr != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", terr.Error(), nil)
			return
		}
		normTags = &t
	}

	fm, err := InspectWorkspaceFile(wsDir, name)
	if err != nil {
		if errors.Is(err, ErrGeoAssetMissing) {
			writeErr(w, http.StatusNotFound, "GEO_ASSET_NOT_FOUND", err.Error(), nil)
			return
		}
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", err.Error(), nil)
		return
	}

	dto := metaDTOFromFile(*fm)
	finalSrc, finalTags, err := PatchMetaSidecar(wsDir, name, dto.SHA256, normSrc, normTags)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "GEO_SAVE_FAILED", err.Error(), nil)
		return
	}
	dto.Source = finalSrc
	dto.Tags = finalTags
	slog.Info("geo asset metadata updated", "component", "geodata", "name", name, "source", dto.Source, "tags", len(dto.Tags))
	writeJSON(w, http.StatusOK, dto)
}

func handleDelete(w http.ResponseWriter, r *http.Request, host HostAdapter, wsDir, name string) {
	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, false)
	if err != nil {
		if errors.Is(err, ErrGeoAssetMissing) {
			writeErr(w, http.StatusNotFound, "GEO_ASSET_NOT_FOUND", err.Error(), nil)
			return
		}
		writeErr(w, http.StatusInternalServerError, "GEO_DELETE_FAILED", err.Error(), nil)
		return
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	info, err := geoRoot.Stat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "GEO_ASSET_NOT_FOUND", fmt.Sprintf("%s/%s not found", SubdirName, name), nil)
			return
		}
		writeErr(w, http.StatusInternalServerError, "GEO_DELETE_FAILED", err.Error(), nil)
		return
	}
	if !info.Mode().IsRegular() {
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Sprintf("%s/%s is not a regular file", SubdirName, name), nil)
		return
	}

	if !parseBoolQuery(r, "force") && host.EnabledReferencingPaths != nil {
		if usedBy := host.EnabledReferencingPaths(name); len(usedBy) > 0 {
			writeErr(w, http.StatusConflict, "GEO_ASSET_IN_USE",
				fmt.Sprintf("geo asset %q is referenced by enabled service config(s): %s (pass ?force=true to delete anyway or update those configs first)", name, strings.Join(usedBy, ", ")),
				map[string]any{"usedBy": usedBy})
			return
		}
	}

	if err := geoRoot.Remove(name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "GEO_ASSET_NOT_FOUND", err.Error(), nil)
			return
		}
		writeErr(w, http.StatusInternalServerError, "GEO_DELETE_FAILED", err.Error(), nil)
		return
	}
	InvalidateFile(wsDir, name)
	DeleteMetaSidecar(wsDir, name)
	slog.Info("geo asset deleted", "component", "geodata", "name", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": name})
}
