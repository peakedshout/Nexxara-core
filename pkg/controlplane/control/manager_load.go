package control

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/misc/mhash"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// load rebuilds link units from editor state and applies starts or reloads.
func (m *Manager) load() (err error) {
	ll := m.buildLinkList()
	result := &model.ReloadResult{}

	m.linkMux.Lock()
	defer m.linkMux.Unlock()
	if m.linkList == nil {
		m.linkList = ll
		for _, unit := range m.linkList {
			if unit.lastError != "" {
				result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "validate", OK: false, Message: unit.lastError})
				continue
			}
			result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "added", OK: true})
			if unit.cfg != nil && unit.cfg.Enable {
				err = unit.launchService(true)
				if err != nil {
					m.l.Warn("launch service failed:", unit.path, err)
					unit.mux.Lock()
					unit.setRuntimeEvent("launch_failed", err)
					unit.mux.Unlock()
					result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "launch", OK: false, Message: err.Error()})
				} else {
					m.l.Info("launch service success:", unit.path)
					result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "launch", OK: true})
				}
			} else {
				result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "disabled", OK: true})
			}
		}
	} else {
		seen := make(map[string]struct{}, len(ll))
		for _, unit := range m.linkList {
			b := false
			for i := range ll {
				if unit.path == ll[i].path {
					seen[unit.path] = struct{}{}
					nCfg := ll[i].cfg
					nH := ll[i].cfgHex
					nErr := ll[i].lastError
					ll[i] = unit
					ll[i].mux.Lock()
					if nErr != "" {
						ll[i].lastEvent = "config_invalid"
						ll[i].lastError = nErr
						result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "validate", OK: false, Message: nErr})
					} else if nCfg != nil && !nCfg.Enable && ll[i].status(false) > linkStateTypeNone {
						ll[i].cfg = nCfg
						ll[i].cfgHex = nH
						ll[i].clear(false)
						ll[i].setRuntimeEvent("disabled", nil)
						result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "disabled", OK: true})
					} else if nH != ll[i].cfgHex && ll[i].status(false) > linkStateTypeNone {
						err = ll[i].reload(false)
						if err != nil {
							m.l.Warn("reload service failed:", unit.path, err)
							ll[i].setRuntimeEvent("reload_failed", err)
							result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "reload", OK: false, Message: err.Error()})
						} else {
							ll[i].cfgHex = nH
							m.l.Info("reload service success:", unit.path)
							result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "reload", OK: true})
						}
					} else if nH != ll[i].cfgHex {
						ll[i].cfg = nCfg
						ll[i].cfgHex = nH
						ll[i].lastError = ""
						result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "changed", OK: true})
					} else {
						ll[i].lastError = ""
						result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "unchanged", OK: true})
					}
					ll[i].mux.Unlock()
					b = true
					break
				}
			}
			if !b {
				// Flush any pending traffic deltas before dropping the removed unit so cumulative counts stay exact.
				if m.inMonitor != nil {
					m.inMonitor.AddCount(unit.inMonitorR.Swap(0), unit.inMonitorW.Swap(0))
				}
				if m.outMonitor != nil {
					m.outMonitor.AddCount(unit.outMonitorR.Swap(0), unit.outMonitorW.Swap(0))
				}
				unit.mux.Lock()
				unit.clear(false)
				unit.setRuntimeEvent("removed", nil)
				unit.mux.Unlock()
				m.l.Warn("remove service:", unit.path)
				result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "removed", OK: true})
			}
		}
		m.linkList = ll
		for _, unit := range m.linkList {
			unit.mux.Lock()
			if _, ok := seen[unit.path]; !ok {
				result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "added", OK: true})
			}
			if unit.lastError != "" {
				result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "validate", OK: false, Message: unit.lastError})
			} else if unit.cfg != nil && unit.cfg.Enable && unit.status(false) == linkStateTypeNone {
				err = unit.launchService(false)
				if err != nil {
					m.l.Warn("launch service failed:", unit.path, err)
					unit.setRuntimeEvent("launch_failed", err)
					result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "launch", OK: false, Message: err.Error()})
				} else {
					m.l.Info("launch service success:", unit.path)
					result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "launch", OK: true})
				}
			} else if unit.cfg != nil && !unit.cfg.Enable {
				result.Actions = append(result.Actions, model.ReloadActionResult{Path: unit.path, Action: "disabled", OK: true})
			}
			unit.mux.Unlock()
		}
	}
	result.Actions = compactReloadActions(result.Actions)
	m.storeReloadResult(result)
	sort.Slice(m.linkList, func(i, j int) bool {
		return m.linkList[i].path < m.linkList[j].path
	})
	m.l.Info("loaded", "link_units", len(m.linkList))
	return nil
}

// ReloadView returns a summary of the most recent reload operation.
func (m *Manager) ReloadView() *model.ReloadResult {
	if v := m.lastReload.Load(); v != nil {
		cp := *v
		cp.Actions = append([]model.ReloadActionResult(nil), v.Actions...)
		return &cp
	}
	return &model.ReloadResult{}
}

// storeReloadResult records the latest reload outcome.
func (m *Manager) storeReloadResult(result *model.ReloadResult) {
	if result == nil {
		return
	}
	m.lastReload.Store(result)
}

// compactReloadActions deduplicates reload actions to avoid redundant status entries for the same path.
func compactReloadActions(actions []model.ReloadActionResult) []model.ReloadActionResult {
	if len(actions) == 0 {
		return nil
	}
	res := make([]model.ReloadActionResult, 0, len(actions))
	seen := make(map[string]int, len(actions))
	for _, action := range actions {
		key := action.Path + "|" + action.Action + "|" + strings.TrimSpace(action.Message)
		if idx, ok := seen[key]; ok {
			if !res[idx].OK && action.OK {
				res[idx] = action
			}
			continue
		}
		seen[key] = len(res)
		res = append(res, action)
	}
	return res
}

// buildLinkList builds the latest link-unit list from current editor content.
// Invalid service configs are captured as isolated failed link units rather than crashing Manager.
func (m *Manager) buildLinkList() []*linkUnit {
	vm := m.Editor.ViewService()
	ll := make([]*linkUnit, 0, len(vm))
	for _, k := range vm {
		sc, err := m.Editor.ViewCheckout(context.Background(), k.Path, false)
		if err != nil {
			m.l.Warn("service config invalid (isolated):", k.Path, err)
			ll = append(ll, &linkUnit{
				m:         m,
				local:     m.linkMode,
				path:      k.Path,
				cfg:       k.Config,
				lastEvent: "config_invalid",
				lastError: err.Error(),
			})
			continue
		}
		cfg := sc.(*model.ServiceConfig)
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			m.l.Warn("service config marshal failed (isolated):", k.Path, err)
			ll = append(ll, &linkUnit{
				m:         m,
				local:     m.linkMode,
				path:      k.Path,
				cfg:       k.Config,
				lastEvent: "config_invalid",
				lastError: err.Error(),
			})
			continue
		}
		ll = append(ll, &linkUnit{
			m:      m,
			local:  m.linkMode,
			path:   k.Path,
			cfg:    cfg,
			cfgHex: string(mhash.ToHash(cfgBytes)),
		})
		m.l.Debug("load local link unit:", k.Path)
	}
	return ll
}
