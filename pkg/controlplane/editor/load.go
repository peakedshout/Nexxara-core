package editor

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// Reload reloads all config directories.
func (e *Editor) Reload() error {
	return e.load()
}

// LoadTag reloads the config directory for the given tag.
func (e *Editor) LoadTag(tag model.ConfigTag) error {
	return e.loadTag(tag, true)
}

func (e *Editor) loadTag(tag model.ConfigTag, lock bool) error {
	if tag == model.ConfigTagService {
		return e.LoadService(lock)
	}
	return nil
}

func (e *Editor) load() error {
	e.mux.Lock()
	defer e.mux.Unlock()
	if _, err := os.ReadDir(e.root); err != nil {
		return err
	}
	serviceMap, err := e.loadService(e.pathJoin(string(model.ConfigTagService)))
	if err != nil {
		return err
	}
	e.serviceMap = serviceMap
	return nil
}

// LoadService reloads service configs.
func (e *Editor) LoadService(lock bool) error {
	if lock {
		e.mux.Lock()
		defer e.mux.Unlock()
	}
	serviceMap, err := e.loadService(e.pathJoin(string(model.ConfigTagService)))
	if err != nil {
		return err
	}
	e.serviceMap = serviceMap
	return nil
}

func (e *Editor) loadService(p string) (map[string]*model.ServiceConfig, error) {
	serviceMap := make(map[string]*model.ServiceConfig)
	err := e.loadConfigDir(p, func(rel string, bs []byte) error {
		var cfg model.ServiceConfig
		if err := model.LoadConfigOnly(bs, &cfg); err != nil {
			return fmt.Errorf("load service config %s: %w", rel, err)
		}
		serviceMap[rel] = &cfg
		return nil
	})
	return serviceMap, err
}

func (e *Editor) loadConfigDir(p string, fn func(path string, bs []byte) error) error {
	if err := os.MkdirAll(p, os.ModePerm); err != nil {
		return err
	}
	return e.walkFunc(p, fn)
}

func (e *Editor) walkFunc(p string, fn func(path string, bs []byte) error) error {
	return filepath.Walk(p, func(filePath string, info fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || strings.HasPrefix(info.Name(), ".nexxara-cfg-") {
			return nil
		}
		if !model.CheckFileExt(info.Name()) {
			return nil
		}
		rel, err := filepath.Rel(e.root, filePath)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		bs, err := model.ReadFileInWorkspace(e.root, relSlash)
		if err != nil {
			return err
		}
		return fn(relSlash, bs)
	})
}

func (e *Editor) pathJoin(p ...string) string {
	return path.Join(append([]string{e.root}, p...)...)
}
