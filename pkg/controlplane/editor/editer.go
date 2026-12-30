package editor

import (
	"path"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// Init creates an editor rooted at the provided config directory.
func Init(root string) *Editor {
	return &Editor{root: root}
}

type Editor struct {
	mux sync.RWMutex

	root string

	serviceMap map[string]*model.ServiceConfig
}

// Path returns the absolute path for a config path under the editor root.
func (e *Editor) Path(p string) string {
	return path.Join(e.root, p)
}

var cfgTags = []model.ConfigTag{
	model.ConfigTagService,
}

func (e *Editor) validPath(p string, lock bool) bool {
	if lock {
		e.mux.Lock()
		defer e.mux.Unlock()
	}
	_, ok := e.serviceMap[p]
	return ok
}
