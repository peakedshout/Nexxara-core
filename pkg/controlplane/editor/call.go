package editor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

const maxRawConfigBytes = 4 << 20 // 4 MiB cap matching PUT /api/v1/configs/item

// SaveConfig saves one config file strictly inside the workspace os.Root under the expected tag directory.
// Enabled or Xray-bearing service configs are validated before touching disk so a broken edit never
// clobbers a live running service configuration.
func (e *Editor) SaveConfig(p string, bs []byte) error {
	tag, cleanRel, filePath, err := e.resolveSavePath(p)
	if err != nil {
		return model.ErrEditorInvalidPath
	}
	if !model.CheckFileExt(cleanRel) {
		return model.ErrEditorInvalidPath
	}
	safePath, err := model.ResolvePathInWorkspace(e.root, filePath)
	if err != nil {
		return model.ErrEditorInvalidPath
	}
	var probeInstanceID string
	if tag == model.ConfigTagService {
		var probe model.ServiceConfig
		if err := model.LoadConfigOnly(bs, &probe); err != nil {
			return err
		}
		probeInstanceID = probe.EffectiveInstanceID()
		if probe.Enable || len(probe.Inbounds) > 0 || len(probe.Outbounds) > 0 || len(probe.Xray) > 0 || probe.XrayFile != "" {
			if err := probe.Checkout(model.SetBaseDirContext(context.Background(), e.root)); err != nil {
				return err
			}
		}
	}
	e.mux.Lock()
	defer e.mux.Unlock()
	if tag == model.ConfigTagService && probeInstanceID != "" {
		if err := e.checkUniqueInstanceIDLocked(cleanRel, probeInstanceID); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(safePath), 0o750); err != nil {
		return err
	}
	// Write atomically via temp file + rename in the same directory so concurrent readers/crashes
	// never observe truncated config files, and enforce 0600 permissions.
	tmp, err := os.CreateTemp(filepath.Dir(safePath), ".nexxara-cfg-*"+filepath.Ext(safePath))
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	_ = tmp.Close()
	if err := model.SaveConfigTagBytes(tmpPath, bs, tag); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, safePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return e.loadTag(tag, false)
}

// ReadRaw reads the unmodified raw bytes of a config file strictly inside the workspace os.Root,
// enforcing a bounded maximum size and restricting access strictly to managed service configs.
func (e *Editor) ReadRaw(p string) ([]byte, error) {
	_, cleanRel, _, err := e.resolveSavePath(p)
	if err != nil {
		return nil, model.ErrEditorInvalidPath
	}
	if !model.CheckFileExt(cleanRel) {
		return nil, model.ErrEditorInvalidPath
	}
	root, err := model.OpenWorkspaceRoot(e.root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.FromSlash(cleanRel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	bs, err := io.ReadAll(io.LimitReader(f, maxRawConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(bs) > maxRawConfigBytes {
		return nil, errors.New("config file exceeds 4 MiB maximum size")
	}
	return bs, nil
}

// resolveSavePath validates a config path, restricting access strictly to allowed config tags
// (currently only "service/") and resolving it under the editor root.
func (e *Editor) resolveSavePath(p string) (model.ConfigTag, string, string, error) {
	n := strings.SplitN(p, "/", 2)
	if len(n) != 2 || n[0] == "" || n[1] == "" {
		return "", "", "", model.ErrEditorInvalidPath
	}
	tag := model.ConfigTag(n[0])
	if !isConfigTag(tag) {
		return "", "", "", model.ErrEditorInvalidPath
	}
	cleanRel := path.Clean(path.Join(n[0], n[1]))
	if cleanRel != p && cleanRel != strings.TrimPrefix(path.Clean("/"+p), "/") {
		return "", "", "", model.ErrEditorInvalidPath
	}
	prefix := string(tag) + "/"
	if !strings.HasPrefix(cleanRel, prefix) {
		return "", "", "", model.ErrEditorInvalidPath
	}
	if strings.Contains(cleanRel, "../") || strings.HasPrefix(cleanRel, "../") || cleanRel == ".." {
		return "", "", "", model.ErrEditorInvalidPath
	}
	return tag, cleanRel, e.Path(cleanRel), nil
}

// checkUniqueInstanceIDLocked enforces local node-wide uniqueness for non-empty service instanceId.
func (e *Editor) checkUniqueInstanceIDLocked(excludePath, instanceID string) error {
	want := strings.TrimSpace(instanceID)
	if want == "" {
		return nil
	}
	for otherPath, cfg := range e.serviceMap {
		if otherPath == excludePath || cfg == nil {
			continue
		}
		if strings.TrimSpace(cfg.EffectiveInstanceID()) == want {
			return fmt.Errorf("duplicate instanceId %q (already used by %s)", want, otherPath)
		}
	}
	return nil
}

// Rename atomically renames a managed config file strictly inside the workspace os.Root
// (refusing traversal, cross-tag renames, or overwriting an existing target config).
func (e *Editor) Rename(from, to string) error {
	fromTag, cleanFrom, _, err := e.resolveSavePath(from)
	if err != nil {
		return model.ErrEditorInvalidPath
	}
	toTag, cleanTo, _, err := e.resolveSavePath(to)
	if err != nil {
		return model.ErrEditorInvalidPath
	}
	if fromTag != toTag || !model.CheckFileExt(cleanFrom) || !model.CheckFileExt(cleanTo) {
		return model.ErrEditorInvalidPath
	}
	if cleanFrom == cleanTo {
		return nil
	}
	if _, err := model.ResolvePathInWorkspace(e.root, e.Path(cleanFrom)); err != nil {
		return model.ErrEditorInvalidPath
	}
	if _, err := model.ResolvePathInWorkspace(e.root, e.Path(cleanTo)); err != nil {
		return model.ErrEditorInvalidPath
	}

	e.mux.Lock()
	defer e.mux.Unlock()
	if !e.validPath(cleanFrom, false) {
		return model.ErrEditorNotFoundPath
	}
	if e.validPath(cleanTo, false) {
		return fmt.Errorf("target config %q already exists", cleanTo)
	}

	root, err := model.OpenWorkspaceRoot(e.root)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := root.Stat(filepath.FromSlash(cleanTo)); err == nil {
		return fmt.Errorf("target config %q already exists", cleanTo)
	}
	if err := ensureEditorRootParentDirs(root, cleanTo); err != nil {
		return err
	}
	if err := root.Rename(filepath.FromSlash(cleanFrom), filepath.FromSlash(cleanTo)); err != nil {
		return err
	}
	return e.loadTag(fromTag, false)
}

func ensureEditorRootParentDirs(root *os.Root, relSlash string) error {
	dir := path.Dir(path.Clean(relSlash))
	if dir == "" || dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if err := root.Mkdir(cur, 0o750); err != nil && !os.IsExist(err) {
			if st, serr := root.Stat(cur); serr != nil || !st.IsDir() {
				return err
			}
		}
	}
	return nil
}

// Delete deletes a config file strictly inside the workspace os.Root and refreshes the tag view.
func (e *Editor) Delete(p string) error {
	e.mux.Lock()
	defer e.mux.Unlock()
	if !e.validPath(p, false) {
		return model.ErrEditorNotFoundPath
	}
	root, err := model.OpenWorkspaceRoot(e.root)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(filepath.FromSlash(p)); err != nil {
		return err
	}

	n := strings.SplitN(p, "/", 2)
	tag := model.ConfigTag(n[0])

	return e.loadTag(tag, false)
}
