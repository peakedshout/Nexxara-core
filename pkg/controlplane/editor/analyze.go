package editor

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/misc/dcopy"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// ValidateBytes dry-run validates raw config bytes (without persisting to disk),
// using path's tag directory prefix (e.g. "service/foo.yaml") or auto-detecting _nexxara tag.
func (e *Editor) ValidateBytes(ctx context.Context, p string, bs []byte) *model.ValidateResult {
	ctx = model.SetBaseDirContext(ctx, e.root)
	scope := p
	if scope == "" {
		scope = "<inline>"
	}
	result := &model.ValidateResult{OK: true, Scope: scope}
	if len(bs) == 0 {
		appendIssue(result, scope, "", "config content is empty")
		result.OK = false
		return result
	}
	var tag model.ConfigTag
	if p != "" {
		first := strings.SplitN(strings.TrimPrefix(filepath.ToSlash(p), "/"), "/", 2)[0]
		switch model.ConfigTag(first) {
		case model.ConfigTagService, model.ConfigTagManager:
			tag = model.ConfigTag(first)
		}
	}
	if tag == "" {
		var probe struct {
			Tag model.ConfigTag `json:"_nexxara" yaml:"_nexxara" toml:"_nexxara"`
		}
		if err := model.LoadConfigOnly(bs, &probe); err == nil && probe.Tag != "" {
			tag = probe.Tag
		}
	}
	if tag == "" {
		tag = model.ConfigTagService
	}
	var err error
	switch tag {
	case model.ConfigTagService:
		var cfg model.ServiceConfig
		err = model.LoadConfigOnly(bs, &cfg)
		if err == nil {
			err = cfg.Checkout(ctx)
		}
		if err == nil && strings.TrimSpace(p) != "" {
			if instID := cfg.EffectiveInstanceID(); instID != "" {
				e.mux.RLock()
				err = e.checkUniqueInstanceIDLocked(filepath.ToSlash(path.Clean(p)), instID)
				e.mux.RUnlock()
			}
		}
	case model.ConfigTagManager:
		var cfg model.ManagerConfig
		err = model.LoadConfigOnly(bs, &cfg)
	default:
		err = fmt.Errorf("unsupported config tag %q", tag)
	}
	if err != nil {
		appendIssue(result, scope, string(tag), err.Error())
		result.OK = false
	}
	return result
}

// Validate validates workspace configuration files under editor root, optionally scoped by path or tag.
func (e *Editor) Validate(ctx context.Context, p string, tag model.ConfigTag) *model.ValidateResult {
	ctx = model.SetBaseDirContext(ctx, e.root)
	result := &model.ValidateResult{OK: true, Scope: "all"}
	if p != "" {
		result.Scope = p
		e.validatePath(ctx, p, result)
	} else if tag != "" {
		result.Scope = string(tag)
		e.validateTag(ctx, tag, result)
	} else {
		for _, one := range cfgTags {
			e.validateTag(ctx, one, result)
		}
	}
	result.OK = len(result.Issues) == 0
	return result
}

// UnusedConfigs returns disabled service configuration entries in the workspace.
func (e *Editor) UnusedConfigs(_ context.Context) (*model.UnusedConfigsView, error) {
	e.mux.RLock()
	services := dcopy.CopyT(e.serviceMap)
	e.mux.RUnlock()

	var disabled []string
	for p, cfg := range services {
		if cfg == nil || !cfg.Enable {
			disabled = append(disabled, p)
		}
	}
	sort.Strings(disabled)
	return &model.UnusedConfigsView{Service: disabled}, nil
}

func (e *Editor) validateTag(ctx context.Context, tag model.ConfigTag, result *model.ValidateResult) {
	dir := e.Path(string(tag))
	if _, statErr := os.Stat(dir); os.IsNotExist(statErr) && tag != model.ConfigTagService {
		return
	}
	if tag != model.ConfigTagService {
		return
	}
	seenIDs := make(map[string]string)
	_ = filepath.Walk(dir, func(filePath string, info os.FileInfo, err error) error {
		if err != nil {
			appendIssue(result, string(tag), string(tag), err.Error())
			return nil
		}
		if info == nil || info.IsDir() || strings.HasPrefix(info.Name(), ".nexxara-cfg-") {
			return nil
		}
		rel, relErr := filepath.Rel(e.root, filePath)
		if relErr != nil {
			appendIssue(result, filePath, string(tag), relErr.Error())
			return nil
		}
		if !model.CheckFileExt(info.Name()) {
			appendIssue(result, filepath.ToSlash(rel), string(tag), "unsupported config extension")
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if instID := e.validatePathWithID(ctx, relSlash, result); instID != "" {
			if prev, exists := seenIDs[instID]; exists {
				appendIssue(result, relSlash, string(tag), fmt.Sprintf("duplicate instanceId %q (already used by %s)", instID, prev))
			} else {
				seenIDs[instID] = relSlash
			}
		}
		return nil
	})
}

func (e *Editor) validatePath(ctx context.Context, p string, result *model.ValidateResult) {
	instID := e.validatePathWithID(ctx, p, result)
	if instID != "" {
		e.mux.RLock()
		err := e.checkUniqueInstanceIDLocked(filepath.ToSlash(path.Clean(p)), instID)
		e.mux.RUnlock()
		if err != nil {
			appendIssue(result, filepath.ToSlash(path.Clean(p)), string(model.ConfigTagService), err.Error())
		}
	}
}

func (e *Editor) validatePathWithID(ctx context.Context, p string, result *model.ValidateResult) string {
	tag, bs, rel, err := e.readConfigPath(p)
	if err != nil {
		appendIssue(result, p, "", err.Error())
		return ""
	}
	if tag != model.ConfigTagService {
		appendIssue(result, rel, string(tag), model.ErrEditorInvalidTag.Errorf(tag).Error())
		return ""
	}
	var cfg model.ServiceConfig
	err = model.LoadConfigOnly(bs, &cfg)
	if err == nil {
		err = cfg.Checkout(ctx)
	}
	if err != nil {
		appendIssue(result, rel, string(tag), err.Error())
		return ""
	}
	return cfg.EffectiveInstanceID()
}

func (e *Editor) readConfigPath(p string) (model.ConfigTag, []byte, string, error) {
	parts := strings.SplitN(filepath.ToSlash(path.Clean(p)), "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", nil, p, model.ErrEditorInvalidPath
	}
	tag := model.ConfigTag(parts[0])
	if !isConfigTag(tag) {
		return "", nil, p, model.ErrEditorInvalidTag.Errorf(tag)
	}
	cleanRel := filepath.ToSlash(path.Clean(p))
	if !model.CheckFileExt(path.Base(cleanRel)) {
		return tag, nil, p, fmt.Errorf("unsupported config extension")
	}
	bs, err := model.ReadFileInWorkspace(e.root, cleanRel)
	if err != nil {
		return tag, nil, p, err
	}
	return tag, bs, cleanRel, nil
}

func appendIssue(result *model.ValidateResult, p string, tag string, msg string) {
	result.Issues = append(result.Issues, model.ValidateIssue{
		Level:   "error",
		Path:    p,
		Tag:     tag,
		Message: msg,
	})
}

func isConfigTag(tag model.ConfigTag) bool {
	return tag == model.ConfigTagService
}
