package geodata

import (
	"net/http"
	"sort"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// RegisterHostAPI mounts the Layer 3 /api/v1/assets/geo* endpoints and the
// workspace upload-cleanup lifecycle hook onto reg for a Geo-capable extension
// (such as "proxy" or "xray").
func RegisterHostAPI(reg *kernel.Registry, extension string) {
	if reg == nil {
		return
	}
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   extension,
		Prefix:      "/assets/geo",
		Exact:       false,
		RequireAuth: true,
		Handler:     ServeHostHTTP,
	})
	reg.RegisterLifecycleHook(kernel.HostLifecycleHook{
		Name: "geodata-uploads",
		OnStop: func(h kernel.HostContext) error {
			if h != nil {
				CloseWorkspaceUploads(h.LocalDir())
			}
			return nil
		},
	})
}

// ServeHostHTTP adapts a kernel.HostContext to ServeHTTP for /api/v1/assets/geo*.
func ServeHostHTTP(h kernel.HostContext, w http.ResponseWriter, r *http.Request, tail string) {
	wsDir := ""
	if h != nil {
		wsDir = h.LocalDir()
	}
	ServeHTTP(w, r, tail, HostAdapter{
		WorkspaceDir: wsDir,
		EnabledReferencingPaths: func(assetName string) []string {
			return collectHostReferencingPaths(h, wsDir, assetName, false)
		},
		RunningReferencingPaths: func(assetName string) []string {
			return collectHostReferencingPaths(h, wsDir, assetName, true)
		},
		ReloadInstance: func(path string) error {
			if h == nil {
				return nil
			}
			return h.ReloadInstance(path)
		},
		NotifyAssetChanged: func(dir string) error {
			return kernel.DefaultRegistry().NotifyGeoAssetChanged(dir)
		},
	})
}

func collectHostReferencingPaths(h kernel.HostContext, wsDir, assetName string, runningOnly bool) []string {
	if h == nil {
		return nil
	}
	var runningSet map[string]bool
	if runningOnly {
		runningSet = make(map[string]bool)
		for _, u := range h.LinkView() {
			if u != nil && strings.EqualFold(strings.TrimSpace(u.State), "running") {
				runningSet[u.Path] = true
			}
		}
	}
	var refs []string
	for _, view := range h.EditViewService() {
		if view.Config == nil || !view.Config.Enable {
			continue
		}
		if runningOnly && !runningSet[view.Path] {
			continue
		}
		var extras []map[string]any
		if xf := strings.TrimSpace(view.Config.XrayFile); xf != "" && wsDir != "" {
			if bs, err := model.ReadFileInWorkspace(wsDir, xf); err == nil {
				if m, err := model.DecodeRawConfigMap(bs); err == nil {
					extras = append(extras, m)
				}
			}
		}
		for _, used := range CollectConfigGeoAssetRefs(view.Config.Routing, view.Config.Inbounds, view.Config.Outbounds, view.Config.Xray, extras...) {
			if used == assetName {
				refs = append(refs, view.Path)
				break
			}
		}
	}
	sort.Strings(refs)
	return refs
}
