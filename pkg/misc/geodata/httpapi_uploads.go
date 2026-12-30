package geodata

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type uploadSession struct {
	mu         sync.Mutex // serializes disk operations for this session without holding global store lock
	id         string
	wsDir      string
	name       string
	totalBytes int64
	sha256     string
	gzip       bool
	source     string
	tags       []string
	createdAt  time.Time
	expiresAt  time.Time
	parts      map[int]int64
	storedSum  int64
	committing bool
	closed     bool
}

type uploadStore struct {
	mu          sync.Mutex
	sessions    map[string]*uploadSession
	initialized map[string]bool
	singleSem   chan struct{}
}

var defaultUploads = &uploadStore{
	sessions:    make(map[string]*uploadSession),
	initialized: make(map[string]bool),
	singleSem:   make(chan struct{}, MaxConcurrentUploads),
}

func (s *uploadStore) ensureWorkspaceCleanedLocked(wsDir string) {
	key := cleanWorkspaceKey(wsDir)
	if s.initialized[key] {
		return
	}
	if s.countForWorkspaceLocked(wsDir) > 0 {
		s.initialized[key] = true
		return
	}
	s.initialized[key] = true
	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, false)
	if err != nil {
		return
	}
	_ = geoRoot.RemoveAll(geoUploadsSubdir)
	_ = geoRoot.Close()
	_ = wsRoot.Close()
}

func (s *uploadStore) sweepExpiredLocked(now time.Time) {
	for id, sess := range s.sessions {
		if sess.committing {
			continue
		}
		if now.After(sess.expiresAt) || now.Sub(sess.createdAt) > UploadMaxLifetime {
			sess.closed = true
			removeUploadDir(sess.wsDir, id)
			delete(s.sessions, id)
		}
	}
}

func (s *uploadStore) countForWorkspaceLocked(wsDir string) int {
	key := cleanWorkspaceKey(wsDir)
	n := 0
	for _, sess := range s.sessions {
		if cleanWorkspaceKey(sess.wsDir) == key {
			n++
		}
	}
	return n
}

// CloseWorkspaceUploads removes any idle/active temporary upload sessions belonging to wsDir.
func CloseWorkspaceUploads(wsDir string) {
	key := cleanWorkspaceKey(wsDir)
	if key == "" {
		return
	}
	defaultUploads.mu.Lock()
	var toClose []*uploadSession
	for id, sess := range defaultUploads.sessions {
		if cleanWorkspaceKey(sess.wsDir) == key {
			toClose = append(toClose, sess)
			delete(defaultUploads.sessions, id)
		}
	}
	delete(defaultUploads.initialized, key)
	defaultUploads.mu.Unlock()

	for _, sess := range toClose {
		sess.mu.Lock()
		sess.closed = true
		removeUploadDir(sess.wsDir, sess.id)
		sess.mu.Unlock()
	}
}

func removeUploadDir(wsDir, uploadID string) {
	if strings.TrimSpace(wsDir) == "" || strings.TrimSpace(uploadID) == "" {
		return
	}
	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, false)
	if err != nil {
		return
	}
	_ = geoRoot.RemoveAll(geoUploadsSubdir + "/" + uploadID)
	_ = geoRoot.Close()
	_ = wsRoot.Close()
}

func handleUploadInit(w http.ResponseWriter, r *http.Request, wsDir, name string) {
	var req UploadInitRequestDTO
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	if req.TotalBytes <= 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_REQUEST", "totalBytes must be > 0", nil)
		return
	}
	if req.TotalBytes > MaxAssetSizeBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Sprintf("totalBytes exceeds %d bytes", MaxAssetSizeBytes), nil)
		return
	}
	req.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))
	if req.SHA256 != "" && !isValidHexSHA256(req.SHA256) {
		writeErr(w, http.StatusBadRequest, "INVALID_SHA256", "sha256 must be a 64-character hex string", nil)
		return
	}
	source, err := NormalizeSource(req.Source)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", err.Error(), nil)
		return
	}
	tags, err := NormalizeTags(req.Tags)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_GEO_META", err.Error(), nil)
		return
	}

	now := time.Now().UTC()
	defaultUploads.mu.Lock()
	defaultUploads.ensureWorkspaceCleanedLocked(wsDir)
	defaultUploads.sweepExpiredLocked(now)
	if defaultUploads.countForWorkspaceLocked(wsDir) >= MaxConcurrentUploads {
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "GEO_UPLOAD_LIMIT_EXCEEDED", fmt.Sprintf("maximum %d concurrent geo upload sessions reached", MaxConcurrentUploads), nil)
		return
	}

	uploadID, err := randomHexID(12)
	if err != nil {
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_INIT_FAILED", err.Error(), nil)
		return
	}

	expiresAt := now.Add(UploadIdleTTL)
	sess := &uploadSession{
		id:         uploadID,
		wsDir:      wsDir,
		name:       name,
		totalBytes: req.TotalBytes,
		sha256:     req.SHA256,
		gzip:       req.Gzip,
		source:     source,
		tags:       tags,
		createdAt:  now,
		expiresAt:  expiresAt,
		parts:      make(map[int]int64),
	}
	defaultUploads.sessions[uploadID] = sess
	defaultUploads.mu.Unlock()

	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, true)
	if err != nil {
		defaultUploads.mu.Lock()
		delete(defaultUploads.sessions, uploadID)
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_INIT_FAILED", err.Error(), nil)
		return
	}
	mkErr := geoRoot.MkdirAll(geoUploadsSubdir+"/"+uploadID, 0o750)
	_ = geoRoot.Close()
	_ = wsRoot.Close()
	if mkErr != nil {
		defaultUploads.mu.Lock()
		delete(defaultUploads.sessions, uploadID)
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_INIT_FAILED", mkErr.Error(), nil)
		return
	}

	writeJSON(w, http.StatusOK, UploadInitResponseDTO{
		UploadID:   uploadID,
		ChunkBytes: DefaultChunkBytes,
		ExpiresAt:  expiresAt,
	})
}

func handleUploadPart(w http.ResponseWriter, r *http.Request, wsDir, name, uploadID string) {
	rawPart := strings.TrimSpace(r.URL.Query().Get("part"))
	partIdx, err := strconv.Atoi(rawPart)
	if err != nil || partIdx < 0 || partIdx > maxPartIndex {
		writeErr(w, http.StatusBadRequest, "INVALID_PART", "part query parameter must be an integer in [0, 1024]", nil)
		return
	}

	// Validate session existence before reading up to 2 MiB body into RAM.
	now := time.Now().UTC()
	defaultUploads.mu.Lock()
	defaultUploads.sweepExpiredLocked(now)
	sess, ok := defaultUploads.sessions[uploadID]
	if !ok || sess.name != name || cleanWorkspaceKey(sess.wsDir) != cleanWorkspaceKey(wsDir) || sess.committing {
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusNotFound, "GEO_UPLOAD_NOT_FOUND", "upload session not found or expired", nil)
		return
	}
	defaultUploads.mu.Unlock()

	chunk, err := io.ReadAll(io.LimitReader(r.Body, MaxChunkBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "READ_BODY_FAILED", err.Error(), nil)
		return
	}
	if len(chunk) == 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_PART", "chunk body must not be empty", nil)
		return
	}
	if len(chunk) > MaxChunkBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", fmt.Sprintf("chunk exceeds %d bytes", MaxChunkBytes), nil)
		return
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed || sess.committing {
		writeErr(w, http.StatusNotFound, "GEO_UPLOAD_NOT_FOUND", "upload session not found or expired", nil)
		return
	}
	if now.After(sess.expiresAt) || now.Sub(sess.createdAt) > UploadMaxLifetime {
		writeErr(w, http.StatusNotFound, "GEO_UPLOAD_NOT_FOUND", "upload session expired", nil)
		return
	}

	prevSize := sess.parts[partIdx]
	nextSum := sess.storedSum - prevSize + int64(len(chunk))
	if nextSum > MaxAssetSizeBytes || nextSum > sess.totalBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "GEO_TOO_LARGE", "uploaded chunks exceed declared totalBytes or maximum asset size", nil)
		return
	}

	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_PART_FAILED", err.Error(), nil)
		return
	}
	// Atomic write+rename per part prevents truncated partial files on failed overwrite.
	partPath := fmt.Sprintf("%s/%s/part-%04d", geoUploadsSubdir, uploadID, partIdx)
	tmpPart := partPath + ".tmp"
	pf, err := geoRoot.OpenFile(tmpPart, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = geoRoot.Close()
		_ = wsRoot.Close()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_PART_FAILED", err.Error(), nil)
		return
	}
	if _, werr := pf.Write(chunk); werr != nil {
		_ = pf.Close()
		_ = geoRoot.Remove(tmpPart)
		_ = geoRoot.Close()
		_ = wsRoot.Close()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_PART_FAILED", werr.Error(), nil)
		return
	}
	if cerr := pf.Close(); cerr != nil {
		_ = geoRoot.Remove(tmpPart)
		_ = geoRoot.Close()
		_ = wsRoot.Close()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_PART_FAILED", cerr.Error(), nil)
		return
	}
	if rerr := geoRoot.Rename(tmpPart, partPath); rerr != nil {
		_ = geoRoot.Remove(tmpPart)
		_ = geoRoot.Close()
		_ = wsRoot.Close()
		writeErr(w, http.StatusInternalServerError, "GEO_UPLOAD_PART_FAILED", rerr.Error(), nil)
		return
	}
	_ = geoRoot.Close()
	_ = wsRoot.Close()

	sess.parts[partIdx] = int64(len(chunk))
	sess.storedSum = nextSum
	maxExp := sess.createdAt.Add(UploadMaxLifetime)
	nextExp := now.Add(UploadIdleTTL)
	if nextExp.After(maxExp) {
		nextExp = maxExp
	}
	sess.expiresAt = nextExp

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"uploadId": uploadID,
		"part":     partIdx,
		"bytes":    len(chunk),
	})
}

func handleUploadCommit(w http.ResponseWriter, r *http.Request, host HostAdapter, wsDir, name, uploadID string) {
	now := time.Now().UTC()
	defaultUploads.mu.Lock()
	defaultUploads.sweepExpiredLocked(now)
	sess, ok := defaultUploads.sessions[uploadID]
	if !ok || sess.name != name || cleanWorkspaceKey(sess.wsDir) != cleanWorkspaceKey(wsDir) {
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusNotFound, "GEO_UPLOAD_NOT_FOUND", "upload session not found or expired", nil)
		return
	}
	if sess.committing {
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusConflict, "GEO_UPLOAD_COMMITTING", "upload session commit already in progress", nil)
		return
	}
	sess.committing = true
	defaultUploads.mu.Unlock()

	sess.mu.Lock()
	defer sess.mu.Unlock()

	if len(sess.parts) == 0 {
		defaultUploads.mu.Lock()
		sess.committing = false
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", "no parts uploaded", nil)
		return
	}

	indices := make([]int, 0, len(sess.parts))
	for idx := range sess.parts {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	baseIdx := indices[0]
	if baseIdx != 0 && baseIdx != 1 {
		defaultUploads.mu.Lock()
		sess.committing = false
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", "upload parts must start at index 0 or 1", nil)
		return
	}
	for i, idx := range indices {
		if idx != baseIdx+i {
			defaultUploads.mu.Lock()
			sess.committing = false
			defaultUploads.mu.Unlock()
			writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Sprintf("missing upload part %d", baseIdx+i), nil)
			return
		}
	}
	if sess.storedSum != sess.totalBytes {
		defaultUploads.mu.Lock()
		sess.committing = false
		defaultUploads.mu.Unlock()
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Sprintf("uploaded bytes %d != declared totalBytes %d", sess.storedSum, sess.totalBytes), nil)
		return
	}

	defer func() {
		sess.closed = true
		defaultUploads.mu.Lock()
		delete(defaultUploads.sessions, uploadID)
		defaultUploads.mu.Unlock()
		removeUploadDir(wsDir, uploadID)
	}()

	wsRoot, geoRoot, err := OpenGeodataRoot(wsDir, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "GEO_COMMIT_FAILED", err.Error(), nil)
		return
	}
	defer geoRoot.Close()
	defer wsRoot.Close()

	files := make([]*os.File, 0, len(indices))
	readers := make([]io.Reader, 0, len(indices))
	closeParts := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	for _, idx := range indices {
		partPath := fmt.Sprintf("%s/%s/part-%04d", geoUploadsSubdir, uploadID, idx)
		pf, err := geoRoot.Open(partPath)
		if err != nil {
			closeParts()
			writeErr(w, http.StatusInternalServerError, "GEO_COMMIT_FAILED", err.Error(), nil)
			return
		}
		files = append(files, pf)
		readers = append(readers, io.LimitReader(pf, MaxChunkBytes+1))
	}
	rawStream := &countingReader{r: io.MultiReader(readers...)}
	data, st, code, err := readPayloadLimited(rawStream, sess.gzip)
	closeParts()
	if err != nil {
		writeErr(w, st, code, err.Error(), nil)
		return
	}
	if rawStream.n != sess.totalBytes {
		writeErr(w, http.StatusBadRequest, "GEO_INVALID_FORMAT", fmt.Sprintf("assembled stream bytes %d != declared totalBytes %d", rawStream.n, sess.totalBytes), nil)
		return
	}

	meta, st, code, err := saveAtomically(wsDir, name, data, sess.sha256)
	if err != nil {
		writeErr(w, st, code, err.Error(), nil)
		return
	}
	if err := SetMetaSidecar(wsDir, name, meta.SHA256, sess.source, sess.tags); err != nil {
		slog.Warn("geo asset sidecar metadata save failed", "component", "geodata", "name", name, "err", err)
	} else {
		meta.Source = sess.source
		meta.Tags = sess.tags
	}
	reload := parseBoolQuery(r, "reload")
	notifyAndReload(host, name, reload)
	slog.Info("geo asset committed", "component", "geodata", "name", name, "parts", len(indices), "sizeBytes", meta.SizeBytes, "sha256", meta.SHA256, "reload", reload)
	writeJSON(w, http.StatusOK, meta)
}
