package editor

import (
	"context"
	"sort"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/misc/dcopy"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// Count reports how many configs are currently loaded for each tag.
func (e *Editor) Count() map[model.ConfigTag]int {
	e.mux.RLock()
	defer e.mux.RUnlock()
	return map[model.ConfigTag]int{
		model.ConfigTagService: len(e.serviceMap),
	}
}

// ViewUrl resolves a config by URL and returns the typed config view for the tag.
func (e *Editor) ViewUrl(ctx context.Context, u string, tag model.ConfigTag) (any, error) {
	ctx = model.SetBaseDirContext(ctx, e.root)
	if tag != model.ConfigTagService {
		return nil, model.ErrEditorInvalidTag.Errorf(tag)
	}
	cfg := &model.ServiceConfig{Url: &u}
	if err := cfg.Checkout(ctx); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ViewFull returns the full in-memory config view.
func (e *Editor) ViewFull() *EditView {
	e.mux.Lock()
	defer e.mux.Unlock()
	return &EditView{
		Service: e.viewService(false),
	}
}

// ViewService returns the service config view.
func (e *Editor) ViewService() []EditViewUnit[*model.ServiceConfig] {
	return e.viewService(true)
}

func viewUnits[T any](m map[string]T, tag model.ConfigTag) []EditViewUnit[T] {
	list := make([]EditViewUnit[T], 0, len(m))
	for k, config := range m {
		list = append(list, EditViewUnit[T]{
			Path:   k,
			Tag:    tag,
			Config: config,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Path < list[j].Path
	})
	return list
}

func (e *Editor) viewService(lock bool) []EditViewUnit[*model.ServiceConfig] {
	if lock {
		e.mux.Lock()
		defer e.mux.Unlock()
	}
	return viewUnits(e.serviceMap, model.ConfigTagService)
}

// ViewCheckout returns the config at path and optionally resolves nested URL refs.
func (e *Editor) ViewCheckout(ctx context.Context, p string, full bool) (any, error) {
	ctx = model.SetBaseDirContext(ctx, e.root)
	e.mux.Lock()
	defer e.mux.Unlock()
	if !e.validPath(p, false) {
		return nil, model.ErrEditorNotFoundPath
	}
	n := strings.SplitN(p, "/", 2)
	tag := model.ConfigTag(n[0])
	if tag != model.ConfigTagService {
		return nil, model.ErrEditorInvalidTag.Errorf(tag)
	}
	config, ok := e.serviceMap[p]
	if !ok {
		return nil, model.ErrEditorInvalidPath
	}
	if !full {
		return config, nil
	}
	copyT := dcopy.CopyT(config)
	if err := copyT.Checkout(ctx); err != nil {
		return nil, err
	}
	return copyT, nil
}
