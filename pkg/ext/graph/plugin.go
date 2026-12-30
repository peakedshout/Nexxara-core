package graph

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "graph",
		Layer:        "ext",
		Version:      model.Version,
		Description:  "Bi-directional runtime topology visualization and visual config/mesh compiler",
		Capabilities: []string{"graph-v1"},
	})
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   "graph",
		Prefix:      "/graph",
		Exact:       false,
		RequireAuth: true,
		Handler:     handleGraphAPI,
	})
}

func handleGraphAPI(h kernel.HostContext, w http.ResponseWriter, r *http.Request, tail string) {
	switch {
	case tail == "/topology" && r.Method == http.MethodGet:
		doc := buildCurrentTopologyGraph(h)
		kernel.DefaultRegistry().ApplyGraphContributors(h, &doc)
		writeJSON(w, http.StatusOK, doc)

	case tail == "/instances" && r.Method == http.MethodGet:
		layout, _ := LoadLayoutScope(h.LocalDir(), "instances")
		doc := buildInstancesGraph(h, layout)
		writeJSON(w, http.StatusOK, doc)

	case tail == "/instances/link" && r.Method == http.MethodPost:
		handleGraphInstanceLink(h, w, r)

	case tail == "/cluster" && r.Method == http.MethodGet:
		layout, _ := LoadLayoutScope(h.LocalDir(), "cluster")
		view, _ := h.ManageView()
		reg := kernel.DefaultRegistry()
		doc := BuildClusterGraph(view, reg.PeerStatuses(h), reg.LocalPeerID(h), layout)
		doc.IncludeLeaves = strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("includeLeaves")), "true") ||
			strings.TrimSpace(r.URL.Query().Get("includeLeaves")) == "1"
		reg.ApplyGraphContributors(h, &doc)
		writeJSON(w, http.StatusOK, doc)

	case tail == "/compile" && r.Method == http.MethodPost:
		var doc model.GraphDocument
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&doc); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
			return
		}
		if instPath := strings.TrimSpace(doc.InstancePath); instPath != "" {
			preserveExistingInstanceMetaFromHost(h, instPath, &doc)
		}
		res := CompileInstanceGraph(r.Context(), h.LocalDir(), doc)
		writeJSON(w, http.StatusOK, res)

	case tail == "/mesh/compile" && r.Method == http.MethodPost:
		var spec model.MeshGraphSpec
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&spec); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
			return
		}
		res := CompileMeshGraph(spec)
		writeJSON(w, http.StatusOK, res)

	case tail == "/layout" && r.Method == http.MethodGet:
		scope := strings.TrimSpace(r.URL.Query().Get("scope"))
		layout, err := LoadLayoutScope(h.LocalDir(), scope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "LAYOUT_LOAD_FAILED", err.Error(), nil)
			return
		}
		writeJSON(w, http.StatusOK, layout)

	case tail == "/layout" && r.Method == http.MethodPut:
		scope := strings.TrimSpace(r.URL.Query().Get("scope"))
		var layout model.GraphLayout
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&layout); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
			return
		}
		if err := SaveLayoutScope(h.LocalDir(), scope, &layout); err != nil {
			writeErr(w, http.StatusBadRequest, "LAYOUT_SAVE_FAILED", err.Error(), nil)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scope": scope})

	case strings.HasPrefix(tail, "/instances/"):
		instPath := strings.TrimPrefix(tail, "/instances/")
		if instPath == "" {
			writeErr(w, http.StatusBadRequest, "INVALID_ARGUMENT", "instance path is required", nil)
			return
		}
		handleGraphInstance(h, w, r, instPath)

	default:
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "unknown graph endpoint", nil)
	}
}

func handleGraphInstance(h kernel.HostContext, w http.ResponseWriter, r *http.Request, instPath string) {
	baseDir := h.LocalDir()
	switch r.Method {
	case http.MethodGet:
		var targetCfg *model.ServiceConfig
		for _, u := range h.EditViewService() {
			if u.Path == instPath {
				targetCfg = u.Config
				break
			}
		}
		if targetCfg == nil {
			writeErr(w, http.StatusNotFound, "INSTANCE_NOT_FOUND", "service config not found: "+instPath, nil)
			return
		}
		var unit *model.ViewManagerLinkUnit
		for _, u := range h.LinkView() {
			if u.Path == instPath {
				unit = u
				break
			}
		}
		layout, _ := LoadLayoutScope(baseDir, "instance:"+instPath)
		if layout == nil || len(layout.Positions) == 0 {
			layout, _ = LoadLayout(baseDir)
		}
		doc := BuildInstanceGraph(instPath, expandServiceForGraph(baseDir, targetCfg), unit, kernel.DefaultRegistry().PeerStatuses(h), layout)
		writeJSON(w, http.StatusOK, doc)

	case http.MethodPut:
		var doc model.GraphDocument
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&doc); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
			return
		}
		doc.InstancePath = instPath
		preserveExistingInstanceMetaFromHost(h, instPath, &doc)
		compiled := CompileInstanceGraph(r.Context(), baseDir, doc)
		if !compiled.Valid {
			writeErr(w, http.StatusBadRequest, "GRAPH_COMPILE_FAILED", "graph failed validation", compiled.Issues)
			return
		}
		if err := h.EditSave(instPath, []byte(compiled.ServiceYAML)); err != nil {
			writeErr(w, http.StatusBadRequest, "CONFIG_SAVE_FAILED", err.Error(), nil)
			return
		}
		if baseDir != "" {
			positions := make(map[string]model.GraphPosition)
			for _, n := range doc.Nodes {
				if n.Position != nil {
					positions[n.ID] = *n.Position
				}
			}
			if len(positions) > 0 {
				_ = MergeLayoutPositions(baseDir, "instance:"+instPath, positions)
			}
		}
		if strings.EqualFold(r.URL.Query().Get("reload"), "true") {
			if err := h.Reload(); err != nil {
				writeErr(w, http.StatusInternalServerError, "RELOAD_FAILED", err.Error(), nil)
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"path":        instPath,
			"serviceYaml": compiled.ServiceYAML,
		})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET or PUT", nil)
	}
}

func buildCurrentTopologyGraph(h kernel.HostContext) model.GraphDocument {
	view, _ := h.ManageView()
	units := h.LinkView()
	svcList := h.EditViewService()
	baseDir := h.LocalDir()
	services := make(map[string]*model.ServiceConfig, len(svcList))
	for _, u := range svcList {
		services[u.Path] = expandServiceForGraph(baseDir, u.Config)
	}
	layout, _ := LoadLayout(baseDir)
	reg := kernel.DefaultRegistry()
	return BuildNodeTopology(view, units, services, reg.PeerStatuses(h), reg.LocalPeerID(h), layout)
}

func buildInstancesGraph(h kernel.HostContext, layout *model.GraphLayout) model.GraphDocument {
	units := h.LinkView()
	svcList := h.EditViewService()
	baseDir := h.LocalDir()
	services := make(map[string]*model.ServiceConfig, len(svcList))
	for _, u := range svcList {
		services[u.Path] = expandServiceForGraph(baseDir, u.Config)
	}
	return BuildInstancesGraph(units, services, kernel.DefaultRegistry().PeerStatuses(h), layout)
}

func expandServiceForGraph(baseDir string, sc *model.ServiceConfig) *model.ServiceConfig {
	if sc == nil || strings.TrimSpace(sc.XrayFile) == "" || len(sc.EffectiveNativeXray()) > 0 {
		return sc
	}
	cp := *sc
	ctx := context.Background()
	if baseDir != "" {
		ctx = model.SetBaseDirContext(ctx, baseDir)
	}
	if err := cp.Checkout(ctx); err != nil {
		return sc
	}
	return &cp
}

func preserveExistingInstanceMetaFromHost(h kernel.HostContext, instPath string, doc *model.GraphDocument) {
	if h == nil || doc == nil || instPath == "" {
		return
	}
	baseDir := h.LocalDir()
	for _, u := range h.EditViewService() {
		if u.Path == instPath && u.Config != nil {
			preserveExistingInstanceMeta(doc, expandServiceForGraph(baseDir, u.Config))
			return
		}
	}
}

func preserveExistingInstanceMeta(doc *model.GraphDocument, existing *model.ServiceConfig) {
	if doc == nil || existing == nil {
		return
	}
	if existing.EffectiveEngine() == model.EngineXray && len(existing.Xray) == 0 && existing.Logger == nil {
		return
	}
	instIdx := -1
	for i := range doc.Nodes {
		if doc.Nodes[i].Kind == "instance" {
			instIdx = i
			break
		}
	}
	if instIdx < 0 {
		doc.Nodes = append(doc.Nodes, model.GraphNode{
			ID:   "inst:" + doc.InstancePath,
			Kind: "instance",
			Spec: map[string]any{"engine": existing.EffectiveEngine()},
		})
		instIdx = len(doc.Nodes) - 1
	}
	if doc.Nodes[instIdx].Spec == nil {
		doc.Nodes[instIdx].Spec = map[string]any{}
	}
	spec := doc.Nodes[instIdx].Spec
	targetEngine := strings.ToLower(strings.TrimSpace(strVal(spec["engine"])))
	if targetEngine == "" {
		targetEngine = existing.EffectiveEngine()
		spec["engine"] = targetEngine
	}
	if targetEngine == model.EngineXray && len(existing.Xray) > 0 {
		if _, has := spec["xray"]; !has {
			spec["xray"] = cloneMap(existing.Xray)
		}
	}
	if existing.Logger != nil {
		if _, has := spec["logger"]; !has {
			if lm := structToMap(existing.Logger); len(lm) > 0 {
				spec["logger"] = lm
			}
		}
	}
}

func handleGraphInstanceLink(h kernel.HostContext, w http.ResponseWriter, r *http.Request) {
	var req model.InstanceLinkRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	svcMap := make(map[string]*model.ServiceConfig)
	for _, u := range h.EditViewService() {
		svcMap[u.Path] = u.Config
	}
	res := CompileInstanceLink(r.Context(), h.LocalDir(), req, svcMap[req.FromPath], svcMap[req.ToPath])
	if !res.Valid {
		writeJSON(w, http.StatusBadRequest, res)
		return
	}

	// Default to dryRun=true when omitted for safe-by-default preview.
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	if dryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}

	// Atomic dual-file write with full rollback if either write or reload fails.
	origFrom, err := h.EditReadRaw(req.FromPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP_FAILED", err.Error(), nil)
		return
	}
	origTo, err := h.EditReadRaw(req.ToPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP_FAILED", err.Error(), nil)
		return
	}
	if err := h.EditSave(req.FromPath, []byte(res.From.ServiceYAML)); err != nil {
		writeErr(w, http.StatusBadRequest, "CONFIG_SAVE_FAILED", err.Error(), nil)
		return
	}
	if err := h.EditSave(req.ToPath, []byte(res.To.ServiceYAML)); err != nil {
		_ = h.EditSave(req.FromPath, origFrom)
		writeErr(w, http.StatusBadRequest, "CONFIG_SAVE_FAILED", err.Error(), nil)
		return
	}
	if err := h.Reload(); err != nil {
		_ = h.EditSave(req.FromPath, origFrom)
		_ = h.EditSave(req.ToPath, origTo)
		_ = h.Reload()
		writeErr(w, http.StatusInternalServerError, "RELOAD_FAILED", err.Error(), nil)
		return
	}
	res.Applied = true
	res.Reloaded = true
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, code, msg string, details any) {
	writeJSON(w, status, &model.APIError{
		Code:    code,
		Message: msg,
		Details: details,
	})
}
