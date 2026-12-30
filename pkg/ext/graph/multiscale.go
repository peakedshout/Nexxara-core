package graph

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// BuildInstancesGraph constructs a multi-instance aggregated topology graph (scope: "instances")
// where each managed service is one instance node and cross-instance relationships (cascade,
// nxrpc instance_link, and off-node tunnel targets) are derived automatically.
func BuildInstancesGraph(
	instances []*model.ViewManagerLinkUnit,
	services map[string]*model.ServiceConfig,
	peers []model.DiagPeerStatus,
	layout *model.GraphLayout,
) model.GraphDocument {
	now := time.Now().UTC()
	doc := model.GraphDocument{
		Version:   "1",
		Scope:     "instances",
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

	unitByPath := make(map[string]*model.ViewManagerLinkUnit, len(instances))
	for _, u := range instances {
		unitByPath[u.Path] = u
	}
	peerByID := make(map[string]model.DiagPeerStatus, len(peers))
	for _, p := range peers {
		peerByID[p.PeerID] = p
	}

	svcPaths := make([]string, 0, len(services))
	for p := range services {
		svcPaths = append(svcPaths, p)
	}
	sort.Strings(svcPaths)

	// Indexes for cross-instance link derivation.
	// listenPortOwners maps normalized TCP/UDP local port -> instance node IDs.
	listenPortOwners := make(map[int][]string)
	// nxrpcListenOwners maps normalized listenAddr -> instance node IDs.
	nxrpcListenOwners := make(map[string][]string)
	// nxrpcReverseServers maps normalized listenAddr -> instance node IDs.
	nxrpcReverseServers := make(map[string][]string)
	// nxrpcReverseClients maps normalized dialAddr -> []{instID, registerKey}
	type revClientInfo struct {
		instID      string
		registerKey string
		name        string
	}
	nxrpcReverseClients := make(map[string][]revClientInfo)

	// Pass 1: create one aggregated node per service instance and index listeners/transports.
	for _, svcPath := range svcPaths {
		sc := services[svcPath]
		if sc == nil {
			continue
		}
		instID := "inst:" + svcPath
		label := sc.EffectiveInstanceID()
		if label == "" {
			label = svcPath
		}
		status := "disabled"
		if sc.Enable {
			status = "stopped"
		}
		metrics := map[string]any{}
		if u, ok := unitByPath[svcPath]; ok {
			status = u.State
			metrics["state"] = u.State
			if u.LastError != "" {
				metrics["lastError"] = u.LastError
			}
			if u.InMonitor != nil {
				metrics["inRxBytes"] = u.InMonitor.RCount
				metrics["inTxBytes"] = u.InMonitor.WCount
				metrics["inRxBps"] = uint64(u.InMonitor.RSpeed)
				metrics["inTxBps"] = uint64(u.InMonitor.WSpeed)
			}
			if u.OutMonitor != nil {
				metrics["outRxBytes"] = u.OutMonitor.RCount
				metrics["outTxBytes"] = u.OutMonitor.WCount
				metrics["outRxBps"] = uint64(u.OutMonitor.RSpeed)
				metrics["outTxBps"] = uint64(u.OutMonitor.WSpeed)
			}
		}

		inboundSummaries := make([]map[string]any, 0)
		outboundSummaries := make([]map[string]any, 0)
		effTransports := sc.EffectiveTransports()
		transportSummaries := make([]map[string]any, 0, len(effTransports))

		for _, tr := range effTransports {
			tType := strings.ToLower(strings.TrimSpace(tr.Type))
			firstNet, firstAddr := firstTransportNetwork(tr)
			transportSummaries = append(transportSummaries, map[string]any{
				"name":     tr.Name,
				"type":     tType,
				"mode":     tr.Mode,
				"network":  firstNet,
				"address":  firstAddr,
				"nodeName": tr.NodeName,
			})
			switch tType {
			case "nxrpc_forward":
				if addr := normalizeLocalAddr(firstAddr); addr != "" {
					nxrpcListenOwners[addr] = append(nxrpcListenOwners[addr], instID)
				}
			case "nxrpc_reverse_server":
				if addr := normalizeLocalAddr(firstAddr); addr != "" {
					nxrpcReverseServers[addr] = append(nxrpcReverseServers[addr], instID)
				}
			case "nxrpc_reverse_client":
				if addr := normalizeLocalAddr(firstAddr); addr != "" {
					nxrpcReverseClients[addr] = append(nxrpcReverseClients[addr], revClientInfo{
						instID:      instID,
						registerKey: tr.NodeName,
						name:        tr.Name,
					})
				}
			}
		}

		switch sc.EffectiveEngine() {
		case model.EngineForward:
			if fc, err := sc.DecodeForwardConfig(); err == nil {
				ins, outs := summarizeForwardInstanceOverview(instID, fc, listenPortOwners)
				inboundSummaries = append(inboundSummaries, ins...)
				outboundSummaries = append(outboundSummaries, outs...)
			}
		case model.EngineProxy:
			if pc, err := sc.DecodeProxyConfig(); err == nil {
				ins, outs := summarizeProxyInstanceOverview(instID, pc, listenPortOwners)
				inboundSummaries = append(inboundSummaries, ins...)
				outboundSummaries = append(outboundSummaries, outs...)
			}
		default:
			if native := sc.EffectiveNativeXray(); len(native) > 0 {
				if rawIns, ok := native["inbounds"].([]any); ok {
					for idx, rawIn := range rawIns {
						inObj, ok := rawIn.(map[string]any)
						if !ok {
							continue
						}
						tag := strVal(inObj["tag"])
						if tag == "" {
							tag = fmt.Sprintf("in-%d", idx)
						}
						proto := strVal(inObj["protocol"])
						listen := strVal(inObj["listen"])
						port := intVal(inObj["port"])
						inboundSummaries = append(inboundSummaries, map[string]any{
							"tag":      tag,
							"protocol": proto,
							"listen":   listen,
							"port":     port,
						})
						if port > 0 && isLocalOrWildcardHost(listen) {
							listenPortOwners[port] = append(listenPortOwners[port], instID)
						}
					}
				}
				if rawOuts, ok := native["outbounds"].([]any); ok {
					for idx, rawOut := range rawOuts {
						outObj, ok := rawOut.(map[string]any)
						if !ok {
							continue
						}
						tag := strVal(outObj["tag"])
						if tag == "" {
							tag = fmt.Sprintf("out-%d", idx)
						}
						proto := strVal(outObj["protocol"])
						summary := map[string]any{
							"tag":      tag,
							"protocol": proto,
						}
						if nex := extractNexxaraSpec(outObj); nex != nil {
							summary["target"] = strVal(nex["target"])
							summary["endpoint"] = strVal(nex["endpoint"])
						}
						outboundSummaries = append(outboundSummaries, summary)
					}
				}
			}
		}

		addNode(model.GraphNode{
			ID:     instID,
			Kind:   "instance",
			Label:  label,
			Status: status,
			Spec: map[string]any{
				"path":       svcPath,
				"instanceId": sc.EffectiveInstanceID(),
				"engine":     sc.EffectiveEngine(),
				"enable":     sc.Enable,
				"inbounds":   inboundSummaries,
				"outbounds":  outboundSummaries,
				"transports": transportSummaries,
			},
			Metrics: metrics,
		})
	}

	// Pass 2: derive cross-instance edges (nxrpc pairing, local port cascades, off-node tunnels).
	for addr, revSrvList := range nxrpcReverseServers {
		for _, cli := range nxrpcReverseClients[addr] {
			for _, srvInst := range revSrvList {
				if srvInst == cli.instID {
					continue
				}
				lbl := "nxrpc_reverse"
				if cli.registerKey != "" {
					lbl += " (" + cli.registerKey + ")"
				}
				addEdge(model.GraphEdge{
					ID:     fmt.Sprintf("edge:instlink:rev:%s->%s:%s", srvInst, cli.instID, addr),
					Source: srvInst,
					Target: cli.instID,
					Kind:   "instance_link",
					Label:  lbl,
					State:  "configured",
					Spec: map[string]any{
						"linkType":    "nxrpc_reverse",
						"addr":        addr,
						"registerKey": cli.registerKey,
					},
				})
			}
		}
	}

	for _, svcPath := range svcPaths {
		sc := services[svcPath]
		if sc == nil {
			continue
		}
		instID := "inst:" + svcPath

		// Forward nxrpc_forward pairing: detect outbound targeting local nxrpc_forward address.
		for _, tr := range sc.EffectiveTransports() {
			tType := strings.ToLower(strings.TrimSpace(tr.Type))
			if tType == "nxrpc_forward" {
				_, rawAddr := firstTransportNetwork(tr)
				if addr := normalizeLocalAddr(rawAddr); addr != "" {
					for _, targetInst := range nxrpcListenOwners[addr] {
						if targetInst == instID {
							continue
						}
						// Emit directed edge from outbound-bearing side to inbound-bearing side.
						if hasOutboundUsingEndpoint(sc, tr.Name) {
							addEdge(model.GraphEdge{
								ID:     fmt.Sprintf("edge:instlink:fwd:%s->%s:%s", instID, targetInst, addr),
								Source: instID,
								Target: targetInst,
								Kind:   "instance_link",
								Label:  "nxrpc_forward (" + addr + ")",
								State:  "configured",
								Spec:   map[string]any{"linkType": "nxrpc_forward", "addr": addr},
							})
						}
					}
				}
			}
		}

		// Outbound port cascades + nexxara tunnel targets
		if eng := sc.EffectiveEngine(); eng == model.EngineForward || eng == model.EngineProxy {
			emitNativeOverviewEdges(instID, sc, peerByID, listenPortOwners, addNode, addEdge)
			continue
		}
		native := sc.EffectiveNativeXray()
		if len(native) == 0 {
			continue
		}
		rawOuts, _ := native["outbounds"].([]any)
		for idx, rawOut := range rawOuts {
			outObj, ok := rawOut.(map[string]any)
			if !ok {
				continue
			}
			outTag := strVal(outObj["tag"])
			if outTag == "" {
				outTag = fmt.Sprintf("out-%d", idx)
			}
			// 1. Nexxara tunnel target -> peer or external_instance
			if nex := extractNexxaraSpec(outObj); nex != nil {
				target := strings.TrimSpace(strVal(nex["target"]))
				if target != "" {
					baseTarget := strings.SplitN(target, "#", 2)[0]
					if p, known := peerByID[baseTarget]; known {
						pID := "peer:" + p.PeerID
						addNode(model.GraphNode{
							ID:     pID,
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
							},
						})
						addEdge(model.GraphEdge{
							ID:     fmt.Sprintf("edge:tunnel:%s->%s:%s", instID, pID, outTag),
							Source: instID,
							Target: pID,
							Kind:   "tunnel",
							Label:  target,
							State:  p.ActivePath,
							Spec:   map[string]any{"outboundTag": outTag, "target": target},
						})
					} else {
						extID := "ext:target:" + target
						addNode(model.GraphNode{
							ID:     extID,
							Kind:   "external_instance",
							Label:  target,
							Status: "remote",
							Spec:   map[string]any{"target": target},
						})
						addEdge(model.GraphEdge{
							ID:     fmt.Sprintf("edge:tunnel:%s->%s:%s", instID, extID, outTag),
							Source: instID,
							Target: extID,
							Kind:   "tunnel",
							Label:  outTag + " -> " + target,
							State:  "configured",
						})
					}
				}
				continue
			}

			// 2. Local port cascade (e.g. VLESS/SOCKS/Trojan outbound -> 127.0.0.1:<port> of another local instance)
			for _, hp := range extractOutboundHostPorts(outObj) {
				if !isLoopbackHost(hp.host) || hp.port <= 0 {
					continue
				}
				for _, targetInst := range listenPortOwners[hp.port] {
					if targetInst == instID {
						continue
					}
					addEdge(model.GraphEdge{
						ID:     fmt.Sprintf("edge:cascade:%s->%s:%d:%s", instID, targetInst, hp.port, outTag),
						Source: instID,
						Target: targetInst,
						Kind:   "cascade",
						Label:  fmt.Sprintf("%s -> :%d", outTag, hp.port),
						State:  "configured",
						Spec:   map[string]any{"outboundTag": outTag, "port": hp.port},
					})
				}
			}
		}
	}

	doc.Nodes = sortedNodes(nodeMap)
	doc.Edges = sortedEdges(edgeMap)
	return doc
}

// BuildClusterGraph constructs the cluster-scale topology graph (scope: "cluster"),
// combining the local host node and live peer links before cluster contributors enrich it.
func BuildClusterGraph(
	view *model.ManagerView,
	peers []model.DiagPeerStatus,
	localPeerID string,
	layout *model.GraphLayout,
) model.GraphDocument {
	doc := model.GraphDocument{
		Version:   "1",
		Scope:     "cluster",
		UpdatedAt: time.Now().UTC(),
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
		ID:      "node:local",
		Kind:    "node",
		Label:   selfLabel,
		Status:  "ready",
		Spec:    map[string]any{"peerId": localPeerID},
		Metrics: selfMetrics,
	})

	for _, p := range peers {
		pID := "peer:" + p.PeerID
		addNode(model.GraphNode{
			ID:     pID,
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
		edgeLabel := p.ActivePath
		if edgeLabel == "" {
			edgeLabel = p.Mode
		}
		edgeMap["edge:cluster:tunnel:"+p.PeerID] = model.GraphEdge{
			ID:     "edge:cluster:tunnel:" + p.PeerID,
			Source: "node:local",
			Target: pID,
			Kind:   "tunnel",
			Label:  edgeLabel,
			State:  p.State,
			Metrics: map[string]any{
				"activePath":  p.ActivePath,
				"directRttMs": p.DirectRTTMs,
				"relayRttMs":  p.RelayRTTMs,
			},
		}
	}

	doc.Nodes = sortedNodes(nodeMap)
	doc.Edges = sortedEdges(edgeMap)
	return doc
}

type hostPort struct {
	host string
	port int
}

func extractOutboundHostPorts(outObj map[string]any) []hostPort {
	var out []hostPort
	settings, _ := outObj["settings"].(map[string]any)
	if settings == nil {
		return nil
	}
	for _, listKey := range []string{"vnext", "servers"} {
		items, _ := settings[listKey].([]any)
		for _, raw := range items {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			addr := strings.TrimSpace(strVal(m["address"]))
			port := intVal(m["port"])
			if addr != "" && port > 0 {
				out = append(out, hostPort{host: addr, port: port})
			}
		}
	}
	return out
}

func isLocalOrWildcardHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	return h == "" || h == "0.0.0.0" || h == "::" || h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func intVal(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func firstTransportNetwork(tr model.XrayTransportBackendConfig) (string, string) {
	for _, n := range tr.Networks {
		if n != nil {
			return n.Network, n.Address
		}
	}
	return "", ""
}

func hasOutboundUsingEndpoint(sc *model.ServiceConfig, epKey string) bool {
	if sc == nil {
		return false
	}
	for _, outObj := range sc.Outbounds {
		if strVal(outObj["endpoint"]) == epKey || strVal(outObj["backend"]) == epKey {
			return true
		}
		if nex := extractNexxaraSpec(outObj); nex != nil && strVal(nex["endpoint"]) == epKey {
			return true
		}
	}
	return false
}

func normalizeLocalAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if h == "" || h == "0.0.0.0" || h == "::" || strings.EqualFold(h, "localhost") {
		h = "127.0.0.1"
	}
	return net.JoinHostPort(h, p)
}
