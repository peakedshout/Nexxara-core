package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

type instanceGraphIndex struct {
	engine                string
	xrayExtras            map[string]any
	logger                *model.LoggerConfig
	transports            []model.XrayTransportBackendConfig
	inbounds              []map[string]any
	outbounds             []map[string]any
	routingSpec           map[string]any
	transportNameByNodeID map[string]string
	inboundByNodeID       map[string]map[string]any
	outboundByNodeID      map[string]map[string]any
	routerNodeIDs         map[string]bool
	peerIDByNodeID        map[string]string
}

// CompileInstanceGraph compiles an editable GraphDocument into a unified top-level ServiceConfig
// (supporting engine: xray, proxy, and forward) + YAML bytes and validates it via ServiceConfig.Checkout.
func CompileInstanceGraph(ctx context.Context, baseDir string, doc model.GraphDocument) model.GraphCompileResult {
	res := model.GraphCompileResult{Valid: false}
	if baseDir != "" {
		ctx = model.SetBaseDirContext(ctx, baseDir)
	}

	enable := true
	if doc.Enable != nil {
		enable = *doc.Enable
	}
	idx := indexInstanceGraphNodes(doc.Nodes)
	engine := idx.engine
	if engine == "" {
		engine = model.EngineXray
	}

	sc := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     enable,
		InstanceID: doc.InstanceID,
		Engine:     engine,
		Transports: idx.transports,
		Logger:     idx.logger,
	}

	routeRules, hasRouterDispatch, warnings := wireInstanceGraphEdges(doc.Edges, idx, engine, doc.InstancePath)
	if len(warnings) > 0 {
		res.Issues = append(res.Issues, warnings...)
	}

	if engine == model.EngineForward || engine == model.EngineProxy {
		for _, im := range idx.inbounds {
			// Strip display-only parsed port derived from listen so strict native decoding succeeds.
			delete(im, "port")
		}
	}

	sc.Inbounds = idx.inbounds
	sc.Outbounds = idx.outbounds
	if engine == model.EngineXray {
		if len(idx.xrayExtras) > 0 {
			extras := cloneMap(idx.xrayExtras)
			delete(extras, "inbounds")
			delete(extras, "outbounds")
			delete(extras, "routing")
			sc.Xray = extras
		} else {
			sc.Xray = map[string]any{"log": map[string]any{"loglevel": "warning"}}
		}
		sc.Routing = buildXrayRouting(idx.routingSpec, routeRules, hasRouterDispatch)
	} else {
		sc.Routing = buildNativeRouting(idx.routingSpec, routeRules, hasRouterDispatch)
	}

	if err := sc.Checkout(ctx); err != nil {
		res.Issues = append(res.Issues, model.ValidateIssue{
			Level:   "error",
			Path:    doc.InstancePath,
			Tag:     string(model.ConfigTagService),
			Message: err.Error(),
		})
		return res
	}

	yamlBytes, err := yaml.Marshal(sc)
	if err != nil {
		res.Issues = append(res.Issues, model.ValidateIssue{
			Level:   "error",
			Path:    doc.InstancePath,
			Tag:     string(model.ConfigTagService),
			Message: err.Error(),
		})
		return res
	}
	res.Valid = true
	res.ServiceConfig = sc
	res.ServiceYAML = string(yamlBytes)
	return res
}

func indexInstanceGraphNodes(nodes []model.GraphNode) *instanceGraphIndex {
	idx := &instanceGraphIndex{
		transportNameByNodeID: make(map[string]string),
		inboundByNodeID:       make(map[string]map[string]any),
		outboundByNodeID:      make(map[string]map[string]any),
		routerNodeIDs:         make(map[string]bool),
		peerIDByNodeID:        make(map[string]string),
	}
	for _, n := range nodes {
		switch n.Kind {
		case "instance":
			if eng := strings.ToLower(strings.TrimSpace(strVal(n.Spec["engine"]))); eng != "" {
				idx.engine = eng
			}
			if xm, ok := n.Spec["xray"].(map[string]any); ok && len(xm) > 0 {
				idx.xrayExtras = cloneMap(xm)
			}
			if lm, ok := n.Spec["logger"].(map[string]any); ok && len(lm) > 0 {
				var lc model.LoggerConfig
				if bs, err := json.Marshal(lm); err == nil && json.Unmarshal(bs, &lc) == nil {
					idx.logger = &lc
				}
			}
		case "transport":
			var tr model.XrayTransportBackendConfig
			if bs, err := json.Marshal(n.Spec); err == nil {
				_ = json.Unmarshal(bs, &tr)
			}
			if tr.Name == "" {
				tr.Name = n.Label
			}
			idx.transports = append(idx.transports, tr)
			idx.transportNameByNodeID[n.ID] = tr.Name
		case "inbound":
			im := cloneOrEmptyMap(n.Spec)
			if strVal(im["tag"]) == "" {
				im["tag"] = n.Label
			}
			idx.inboundByNodeID[n.ID] = im
			idx.inbounds = append(idx.inbounds, im)
		case "outbound":
			om := cloneOrEmptyMap(n.Spec)
			if strVal(om["tag"]) == "" {
				om["tag"] = n.Label
			}
			idx.outboundByNodeID[n.ID] = om
			idx.outbounds = append(idx.outbounds, om)
		case "router":
			idx.routerNodeIDs[n.ID] = true
			idx.routingSpec = cloneMap(n.Spec)
		case "peer":
			if pid := strVal(n.Spec["target"]); pid != "" {
				idx.peerIDByNodeID[n.ID] = pid
			} else {
				idx.peerIDByNodeID[n.ID] = strVal(n.Spec["peerId"])
			}
		}
	}
	return idx
}

func wireInstanceGraphEdges(edges []model.GraphEdge, idx *instanceGraphIndex, engine, docPath string) ([]any, bool, []model.ValidateIssue) {
	var (
		routeRules        []any
		hasRouterDispatch bool
		warnings          []model.ValidateIssue
	)
	isNative := engine == model.EngineForward || engine == model.EngineProxy

	// Pass 1: wire bind edges first so downstream tunnel target enrichment is independent of edge order.
	for _, e := range edges {
		if e.Kind != "bind" {
			continue
		}
		bound := false
		hasExplicitEP := e.Spec != nil && (strVal(e.Spec["endpoint"]) != "" || strVal(e.Spec["backend"]) != "")
		if im, ok := idx.inboundByNodeID[e.Target]; ok {
			if trName, okT := idx.transportNameByNodeID[e.Source]; okT || hasExplicitEP {
				if isNative {
					applyNativeBindEdge(im, trName)
				} else {
					applyNexxaraBindEdge(im, trName, e.Spec)
				}
				bound = true
			}
		} else if im, ok := idx.inboundByNodeID[e.Source]; ok {
			if trName, okT := idx.transportNameByNodeID[e.Target]; okT || hasExplicitEP {
				if isNative {
					applyNativeBindEdge(im, trName)
				} else {
					applyNexxaraBindEdge(im, trName, e.Spec)
				}
				bound = true
			}
		}
		if !bound {
			if om, ok := idx.outboundByNodeID[e.Source]; ok {
				if trName, okT := idx.transportNameByNodeID[e.Target]; okT || hasExplicitEP {
					if isNative {
						applyNativeBindEdge(om, trName)
					} else {
						applyNexxaraBindEdge(om, trName, e.Spec)
					}
					bound = true
				}
			} else if om, ok := idx.outboundByNodeID[e.Target]; ok {
				if trName, okT := idx.transportNameByNodeID[e.Source]; okT || hasExplicitEP {
					if isNative {
						applyNativeBindEdge(om, trName)
					} else {
						applyNexxaraBindEdge(om, trName, e.Spec)
					}
					bound = true
				}
			}
		}
		if !bound {
			warnings = append(warnings, model.ValidateIssue{
				Level:   "warning",
				Path:    docPath,
				Field:   "edges",
				Message: fmt.Sprintf("bind edge %q (%s -> %s) does not connect a transport to an inbound or outbound", e.ID, e.Source, e.Target),
			})
		}
	}

	// Pass 2: wire tunnel target enrichment and routing edges.
	for _, e := range edges {
		switch e.Kind {
		case "tunnel":
			targetPeer := idx.peerIDByNodeID[e.Target]
			if targetPeer == "" && e.Spec != nil {
				targetPeer = strVal(e.Spec["target"])
			}
			if targetPeer != "" {
				if isNative {
					if om, ok := idx.outboundByNodeID[e.Source]; ok && strVal(om["target"]) == "" {
						om["target"] = targetPeer
					}
				} else {
					enrichOutboundTunnelTargets(edges, e.Source, targetPeer, idx.outboundByNodeID)
				}
			}
		case "route":
			if idx.routerNodeIDs[e.Target] {
				hasRouterDispatch = true
				continue
			}
			if om, ok := idx.outboundByNodeID[e.Target]; ok {
				outTag := strVal(om["tag"])
				if isNative {
					if idx.routerNodeIDs[e.Source] && e.Label == "default" && len(e.Spec) == 0 {
						if idx.routingSpec == nil {
							idx.routingSpec = map[string]any{}
						}
						idx.routingSpec["defaultOutbound"] = outTag
						continue
					}
					if len(e.Spec) > 0 {
						rule := cloneMap(e.Spec)
						rule["outbound"] = outTag
						routeRules = append(routeRules, rule)
					} else if im, okIn := idx.inboundByNodeID[e.Source]; okIn {
						inTag := strVal(im["tag"])
						if inTag != "" && outTag != "" {
							im["defaultOutbound"] = outTag
						}
					}
					continue
				}
				if len(e.Spec) > 0 {
					rule := cloneMap(e.Spec)
					if strVal(rule["type"]) == "" {
						rule["type"] = "field"
					}
					rule["outboundTag"] = outTag
					routeRules = append(routeRules, rule)
				} else if im, okIn := idx.inboundByNodeID[e.Source]; okIn {
					inTag := strVal(im["tag"])
					if inTag != "" && outTag != "" {
						routeRules = append(routeRules, map[string]any{
							"type":        "field",
							"inboundTag":  []any{inTag},
							"outboundTag": outTag,
						})
					} else {
						warnings = append(warnings, model.ValidateIssue{
							Level:   "warning",
							Path:    docPath,
							Field:   "edges",
							Message: fmt.Sprintf("route edge %q (%s -> %s) is missing inbound or outbound tag", e.ID, e.Source, e.Target),
						})
					}
				} else {
					warnings = append(warnings, model.ValidateIssue{
						Level:   "warning",
						Path:    docPath,
						Field:   "edges",
						Message: fmt.Sprintf("route edge %q (%s -> %s) has empty spec and unrecognized source", e.ID, e.Source, e.Target),
					})
				}
			} else {
				warnings = append(warnings, model.ValidateIssue{
					Level:   "warning",
					Path:    docPath,
					Field:   "edges",
					Message: fmt.Sprintf("route edge %q (%s -> %s) target is neither an outbound nor a router", e.ID, e.Source, e.Target),
				})
			}
		}
	}
	return routeRules, hasRouterDispatch, warnings
}

func applyNativeBindEdge(targetObj map[string]any, transportName string) {
	if transportName != "" && strVal(targetObj["backend"]) == "" {
		targetObj["backend"] = transportName
	}
}

func applyNexxaraBindEdge(targetObj map[string]any, transportName string, edgeSpec map[string]any) {
	ep := transportName
	if ep == "" && edgeSpec != nil {
		ep = strVal(edgeSpec["endpoint"])
	}
	nex := cloneOrEmptyMap(edgeSpec)
	if ep != "" {
		nex["endpoint"] = ep
	}
	setNexxaraStreamSettings(targetObj, nex)
}

func enrichOutboundTunnelTargets(edges []model.GraphEdge, transportNodeID, targetPeer string, outboundByNodeID map[string]map[string]any) {
	for _, be := range edges {
		if be.Kind != "bind" {
			continue
		}
		var om map[string]any
		switch {
		case be.Target == transportNodeID:
			om = outboundByNodeID[be.Source]
		case be.Source == transportNodeID:
			om = outboundByNodeID[be.Target]
		}
		if om != nil {
			if nex := extractNexxaraSpec(om); nex != nil && strVal(nex["target"]) == "" {
				nex["target"] = targetPeer
				setNexxaraStreamSettings(om, nex)
			}
		}
	}
}

func buildXrayRouting(routingSpec map[string]any, routeRules []any, hasRouterDispatch bool) map[string]any {
	if routingSpec == nil && len(routeRules) == 0 {
		return nil
	}
	if routingSpec == nil {
		routingSpec = map[string]any{"domainStrategy": "AsIs"}
	}
	if len(routeRules) > 0 {
		routingSpec["rules"] = routeRules
	} else if hasRouterDispatch {
		delete(routingSpec, "rules")
	}
	return routingSpec
}

func buildNativeRouting(routingSpec map[string]any, routeRules []any, hasRouterDispatch bool) map[string]any {
	if routingSpec == nil && len(routeRules) == 0 {
		return nil
	}
	if routingSpec == nil {
		routingSpec = map[string]any{}
	}
	if len(routeRules) > 0 {
		routingSpec["rules"] = routeRules
	} else if hasRouterDispatch {
		delete(routingSpec, "rules")
	}
	if len(routingSpec) == 0 {
		return nil
	}
	return routingSpec
}

func cloneOrEmptyMap(m map[string]any) map[string]any {
	out := cloneMap(m)
	if out == nil {
		return map[string]any{}
	}
	return out
}
