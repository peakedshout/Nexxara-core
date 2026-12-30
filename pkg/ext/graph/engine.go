package graph

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// BuildNodeTopology derives the full runtime + declarative topology graph for one Nexxara node,
// including standard Xray client entrypoints, managed Xray instances, internal pipelines,
// Nexxara transports and live peer metrics.
func BuildNodeTopology(
	view *model.ManagerView,
	instances []*model.ViewManagerLinkUnit,
	services map[string]*model.ServiceConfig,
	peers []model.DiagPeerStatus,
	localPeerID string,
	layout *model.GraphLayout,
) model.GraphDocument {
	now := time.Now().UTC()
	doc := model.GraphDocument{
		Version:   "1",
		Scope:     "node",
		UpdatedAt: now,
	}

	nodeMap := make(map[string]model.GraphNode)
	edgeMap := make(map[string]model.GraphEdge)
	addNode := func(n model.GraphNode) {
		if layout != nil {
			if pos, ok := layout.Positions[n.ID]; ok {
				p := pos
				n.Position = &p
			}
		}
		nodeMap[n.ID] = n
	}
	addEdge := func(e model.GraphEdge) {
		edgeMap[e.ID] = e
	}

	// 1. Local host node.
	selfID := "node:local"
	selfLabel := "Local Node"
	if localPeerID != "" {
		selfLabel = "Node (" + shortID(localPeerID) + ")"
	}
	selfMetrics := map[string]any{}
	if view != nil {
		selfMetrics["linkMode"] = view.LinkMode
		if view.InMonitor != nil {
			selfMetrics["inRxBps"] = uint64(view.InMonitor.RSpeed)
			selfMetrics["inTxBps"] = uint64(view.InMonitor.WSpeed)
		}
		if view.OutMonitor != nil {
			selfMetrics["outRxBps"] = uint64(view.OutMonitor.RSpeed)
			selfMetrics["outTxBps"] = uint64(view.OutMonitor.WSpeed)
		}
	}
	addNode(model.GraphNode{
		ID:      selfID,
		Kind:    "node",
		Label:   selfLabel,
		Status:  "ready",
		Spec:    map[string]any{"peerId": localPeerID},
		Metrics: selfMetrics,
	})

	// Index runtime units and peer statuses.
	unitByPath := make(map[string]*model.ViewManagerLinkUnit, len(instances))
	for _, u := range instances {
		unitByPath[u.Path] = u
	}
	peerByID := make(map[string]model.DiagPeerStatus, len(peers))
	for _, p := range peers {
		peerByID[p.PeerID] = p
		pNodeID := "peer:" + p.PeerID
		addNode(model.GraphNode{
			ID:     pNodeID,
			Kind:   "peer",
			Label:  "Peer " + shortID(p.PeerID),
			Status: p.State,
			Spec: map[string]any{
				"peerId":    p.PeerID,
				"mode":      p.Mode,
				"localNat":  p.LocalNAT,
				"remoteNat": p.RemoteNAT,
			},
			Metrics: map[string]any{
				"activePath":  p.ActivePath,
				"directRttMs": p.DirectRTTMs,
				"relayRttMs":  p.RelayRTTMs,
				"upgrades":    p.Upgrades,
				"fallbacks":   p.Fallbacks,
			},
		})
	}

	// 2. Merge every service config's instance graph.
	paths := make([]string, 0, len(services))
	for p := range services {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		sc := services[p]
		instGraph := BuildInstanceGraph(p, sc, unitByPath[p], peers, layout)
		for _, n := range instGraph.Nodes {
			addNode(n)
		}
		for _, e := range instGraph.Edges {
			addEdge(e)
		}
	}

	// 3. Emit sorted deterministic slices.
	doc.Nodes = sortedNodes(nodeMap)
	doc.Edges = sortedEdges(edgeMap)
	return doc
}

// BuildInstanceGraph derives an editable + runtime-enriched GraphDocument for one service config.
// Works seamlessly for both full native Xray configs (including standard Xray client inbounds)
// and simplified shorthand configs.
func BuildInstanceGraph(
	servicePath string,
	sc *model.ServiceConfig,
	unit *model.ViewManagerLinkUnit,
	peers []model.DiagPeerStatus,
	layout *model.GraphLayout,
) model.GraphDocument {
	now := time.Now().UTC()
	var enablePtr *bool
	instID := servicePath
	if sc != nil {
		e := sc.Enable
		enablePtr = &e
		if id := sc.EffectiveInstanceID(); id != "" {
			instID = id
		}
	}
	doc := model.GraphDocument{
		Version:      "1",
		Scope:        "instance",
		InstancePath: servicePath,
		InstanceID:   instID,
		Enable:       enablePtr,
		UpdatedAt:    now,
	}
	if sc == nil {
		return doc
	}

	peerByID := make(map[string]model.DiagPeerStatus, len(peers))
	for _, p := range peers {
		peerByID[p.PeerID] = p
	}

	nodeMap := make(map[string]model.GraphNode)
	edgeMap := make(map[string]model.GraphEdge)
	addNode := func(n model.GraphNode) {
		if layout != nil {
			if pos, ok := layout.Positions[n.ID]; ok {
				p := pos
				n.Position = &p
			}
		}
		nodeMap[n.ID] = n
	}
	addEdge := func(e model.GraphEdge) {
		edgeMap[e.ID] = e
	}

	instNodeID := "inst:" + servicePath
	instState := "stopped"
	instMetrics := map[string]any{}
	if unit != nil {
		instState = unit.State
		if unit.InMonitor != nil {
			instMetrics["inRxBps"] = uint64(unit.InMonitor.RSpeed)
			instMetrics["inTxBps"] = uint64(unit.InMonitor.WSpeed)
			instMetrics["inRxBytes"] = unit.InMonitor.RCount
			instMetrics["inTxBytes"] = unit.InMonitor.WCount
		}
		if unit.OutMonitor != nil {
			instMetrics["outRxBps"] = uint64(unit.OutMonitor.RSpeed)
			instMetrics["outTxBps"] = uint64(unit.OutMonitor.WSpeed)
			instMetrics["outRxBytes"] = unit.OutMonitor.RCount
			instMetrics["outTxBytes"] = unit.OutMonitor.WCount
		}
	}
	instSpec := map[string]any{
		"path":       servicePath,
		"instanceId": instID,
		"engine":     sc.EffectiveEngine(),
		"enable":     sc.Enable,
	}
	if len(sc.Xray) > 0 {
		instSpec["xray"] = cloneMap(sc.Xray)
	}
	if sc.Logger != nil {
		if lm := structToMap(sc.Logger); len(lm) > 0 {
			instSpec["logger"] = lm
		}
	}
	addNode(model.GraphNode{
		ID:      instNodeID,
		Kind:    "instance",
		Label:   instID,
		Status:  instState,
		Spec:    instSpec,
		Metrics: instMetrics,
	})

	// Transports
	transportIDs := make(map[string]string)
	for _, tr := range sc.EffectiveTransports() {
		trNodeID := instNodeID + ":tr:" + tr.Name
		transportIDs[tr.Name] = trNodeID
		specMap := structToMap(tr)
		addNode(model.GraphNode{
			ID:       trNodeID,
			Kind:     "transport",
			ParentID: instNodeID,
			Label:    fmt.Sprintf("%s (%s/%s)", tr.Name, tr.Type, tr.Mode),
			Status:   instState,
			Spec:     specMap,
		})
	}

	routerNodeID := instNodeID + ":router"
	var inboundTags, outboundTags []string

	// Dispatch by effective engine so forward, proxy, and xray all render full inbound/outbound/router graphs.
	switch sc.EffectiveEngine() {
	case model.EngineForward:
		if fc, err := sc.DecodeForwardConfig(); err == nil {
			buildForwardInstanceGraph(instNodeID, instState, fc, transportIDs, peerByID, addNode, addEdge)
		}
		doc.Nodes = sortedNodes(nodeMap)
		doc.Edges = sortedEdges(edgeMap)
		return doc
	case model.EngineProxy:
		if pc, err := sc.DecodeProxyConfig(); err == nil {
			buildProxyInstanceGraph(instNodeID, instState, pc, transportIDs, peerByID, addNode, addEdge)
		}
		doc.Nodes = sortedNodes(nodeMap)
		doc.Edges = sortedEdges(edgeMap)
		return doc
	}

	// Extract inbounds/outbounds/routing from unified Xray service config.
	if native := sc.EffectiveNativeXray(); len(native) > 0 {
		if rawIns, ok := native["inbounds"].([]any); ok {
			for i, raw := range rawIns {
				im, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				tag := strVal(im["tag"])
				if tag == "" {
					tag = fmt.Sprintf("inbound-%d", i)
				}
				proto := strVal(im["protocol"])
				inNodeID := instNodeID + ":in:" + tag
				inboundTags = append(inboundTags, tag)
				label := fmt.Sprintf("%s (%s)", tag, proto)
				if port := im["port"]; port != nil {
					label = fmt.Sprintf("%s (%s :%v)", tag, proto, port)
				}
				addNode(model.GraphNode{
					ID:       inNodeID,
					Kind:     "inbound",
					ParentID: instNodeID,
					Label:    label,
					Status:   instState,
					Spec:     im,
				})
				if nex := extractNexxaraSpec(im); nex != nil {
					if ep := strVal(nex["endpoint"]); ep != "" {
						if trID, ok := transportIDs[ep]; ok {
							addEdge(model.GraphEdge{
								ID:     "edge:" + trID + "->" + inNodeID,
								Source: trID,
								Target: inNodeID,
								Kind:   "bind",
								Label:  "nexxara:" + ep,
								State:  "active",
								Spec:   nex,
							})
						}
					}
				} else {
					// Non-nexxara standard Xray inbound -> accepts ordinary upstream Xray/proxy clients!
					extID := instNodeID + ":ext:" + tag
					addNode(model.GraphNode{
						ID:     extID,
						Kind:   "external_client",
						Label:  fmt.Sprintf("Standard Xray/Proxy Clients (%s)", proto),
						Status: "ready",
						Spec:   map[string]any{"protocol": proto, "listen": im["listen"], "port": im["port"]},
					})
					addEdge(model.GraphEdge{
						ID:     "edge:" + extID + "->" + inNodeID,
						Source: extID,
						Target: inNodeID,
						Kind:   "ingress",
						Label:  proto,
						State:  "active",
					})
				}
			}
		}

		if rawOuts, ok := native["outbounds"].([]any); ok {
			for i, raw := range rawOuts {
				om, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				tag := strVal(om["tag"])
				if tag == "" {
					tag = fmt.Sprintf("outbound-%d", i)
				}
				proto := strVal(om["protocol"])
				outNodeID := instNodeID + ":out:" + tag
				outboundTags = append(outboundTags, tag)
				addNode(model.GraphNode{
					ID:       outNodeID,
					Kind:     "outbound",
					ParentID: instNodeID,
					Label:    fmt.Sprintf("%s (%s)", tag, proto),
					Status:   instState,
					Spec:     om,
				})
				if nex := extractNexxaraSpec(om); nex != nil {
					ep := strVal(nex["endpoint"])
					targetPeer := strVal(nex["target"])
					mode := strVal(nex["mode"])
					srcID := outNodeID
					if trID, ok := transportIDs[ep]; ok {
						addEdge(model.GraphEdge{
							ID:     "edge:" + outNodeID + "->" + trID,
							Source: outNodeID,
							Target: trID,
							Kind:   "bind",
							Label:  "nexxara:" + ep,
							State:  "active",
							Spec:   nex,
						})
						srcID = trID
					}
					if targetPeer != "" {
						peerNodeID := "peer:" + targetPeer
						st, hasLive := peerByID[targetPeer]
						pStatus := "configured"
						edgeLabel := mode
						edgeMetrics := map[string]any{"mode": mode}
						if hasLive {
							pStatus = st.State
							edgeLabel = fmt.Sprintf("%s · %dms", st.ActivePath, st.DirectRTTMs)
							edgeMetrics["activePath"] = st.ActivePath
							edgeMetrics["directRttMs"] = st.DirectRTTMs
							edgeMetrics["relayRttMs"] = st.RelayRTTMs
						}
						addNode(model.GraphNode{
							ID:     peerNodeID,
							Kind:   "peer",
							Label:  "Peer " + shortID(targetPeer),
							Status: pStatus,
							Spec:   map[string]any{"peerId": targetPeer},
						})
						addEdge(model.GraphEdge{
							ID:      "edge:" + srcID + "->" + peerNodeID,
							Source:  srcID,
							Target:  peerNodeID,
							Kind:    "tunnel",
							Label:   edgeLabel,
							State:   pStatus,
							Spec:    nex,
							Metrics: edgeMetrics,
						})
					}
				}
			}
		}

		// Routing rules (or implicit default route from each inbound -> first outbound).
		hasExplicitRoutes := false
		if rt, ok := native["routing"].(map[string]any); ok {
			if rules, ok := rt["rules"].([]any); ok && len(rules) > 0 {
				hasExplicitRoutes = true
				addNode(model.GraphNode{
					ID:       routerNodeID,
					Kind:     "router",
					ParentID: instNodeID,
					Label:    "Router (" + strVal(rt["domainStrategy"]) + ")",
					Status:   instState,
					Spec:     rt,
				})
				for _, inTag := range inboundTags {
					addEdge(model.GraphEdge{
						ID:     "edge:" + instNodeID + ":in:" + inTag + "->" + routerNodeID,
						Source: instNodeID + ":in:" + inTag,
						Target: routerNodeID,
						Kind:   "route",
						Label:  "dispatch",
						State:  "active",
					})
				}
				for i, rawR := range rules {
					rm, ok := rawR.(map[string]any)
					if !ok {
						continue
					}
					outTag := strVal(rm["outboundTag"])
					if outTag == "" {
						continue
					}
					addEdge(model.GraphEdge{
						ID:     fmt.Sprintf("edge:%s:rule:%d->%s", instNodeID, i, outTag),
						Source: routerNodeID,
						Target: instNodeID + ":out:" + outTag,
						Kind:   "route",
						Label:  summarizeRule(rm),
						State:  "active",
						Spec:   rm,
					})
				}
			}
		}
		if !hasExplicitRoutes && len(outboundTags) > 0 {
			defaultOut := instNodeID + ":out:" + outboundTags[0]
			for _, inTag := range inboundTags {
				addEdge(model.GraphEdge{
					ID:     "edge:" + instNodeID + ":in:" + inTag + "->" + defaultOut,
					Source: instNodeID + ":in:" + inTag,
					Target: defaultOut,
					Kind:   "route",
					Label:  "default",
					State:  "active",
				})
			}
		}
	}

	doc.Nodes = sortedNodes(nodeMap)
	doc.Edges = sortedEdges(edgeMap)
	return doc
}

func isSafeMeshIdent(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[0] == '.' || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeRelativeOrCleanPath(p string) bool {
	if strings.ContainsRune(p, 0) || strings.ContainsAny(p, "\r\n") {
		return false
	}
	cleaned := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, exists := seen[s]; exists {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractNexxaraSpec(obj map[string]any) map[string]any {
	ss, ok := obj["streamSettings"].(map[string]any)
	if !ok {
		return nil
	}
	if !strings.EqualFold(strVal(ss["network"]), "nexxara") {
		return nil
	}
	if nex, ok := ss["nexxaraSettings"].(map[string]any); ok {
		return nex
	}
	if nex, ok := ss["nexxara"].(map[string]any); ok {
		return nex
	}
	return map[string]any{}
}

func setNexxaraStreamSettings(obj map[string]any, nex map[string]any) {
	ss, ok := obj["streamSettings"].(map[string]any)
	if !ok || ss == nil {
		ss = map[string]any{}
	}
	ss["network"] = "nexxara"
	ss["nexxaraSettings"] = nex
	obj["streamSettings"] = ss
}

func summarizeRule(rm map[string]any) string {
	var parts []string
	if d, ok := rm["domain"].([]any); ok && len(d) > 0 {
		parts = append(parts, fmt.Sprintf("domain(%d)", len(d)))
	}
	if ips, ok := rm["ip"].([]any); ok && len(ips) > 0 {
		parts = append(parts, fmt.Sprintf("ip(%d)", len(ips)))
	}
	if p := strVal(rm["port"]); p != "" {
		parts = append(parts, "port:"+p)
	}
	if n := strVal(rm["network"]); n != "" {
		parts = append(parts, n)
	}
	if len(parts) == 0 {
		return "match"
	}
	return strings.Join(parts, " ")
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func shortID(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

func structToMap(v any) map[string]any {
	bs, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(bs, &m)
	return m
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	bs, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	_ = json.Unmarshal(bs, &out)
	return out
}

func stringsToAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func anySliceToMapSlice(in []any) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, item := range in {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func sortedNodes(m map[string]model.GraphNode) []model.GraphNode {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]model.GraphNode, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func sortedEdges(m map[string]model.GraphEdge) []model.GraphEdge {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]model.GraphEdge, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}
