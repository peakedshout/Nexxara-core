package graph

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func buildForwardInstanceGraph(
	instNodeID, instState string,
	fc *model.ForwardConfig,
	transportIDs map[string]string,
	peerByID map[string]model.DiagPeerStatus,
	addNode func(model.GraphNode),
	addEdge func(model.GraphEdge),
) {
	if fc == nil {
		return
	}

	firstOutbound := ""
	for i, ob := range fc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			tag = fmt.Sprintf("outbound-%d", i)
		}
		if firstOutbound == "" {
			firstOutbound = tag
		}
		proto, err := model.NormalizeForwardOutboundProtocol(ob.Protocol)
		if err != nil {
			proto = strings.TrimSpace(ob.Protocol)
		}
		outNodeID := instNodeID + ":out:" + tag
		spec := structToMap(ob)
		if spec == nil {
			spec = map[string]any{}
		}
		spec["tag"] = tag
		spec["protocol"] = proto

		label := fmt.Sprintf("%s (%s -> %s)", tag, proto, ob.Target)
		addNode(model.GraphNode{
			ID:       outNodeID,
			Kind:     "outbound",
			ParentID: instNodeID,
			Label:    label,
			Status:   instState,
			Spec:     spec,
		})

		srcID := bindTransportOutbound(outNodeID, ob.Backend, ob.Endpoint, transportIDs, spec, addEdge)
		if target := strings.TrimSpace(ob.Target); target != "" && (proto == "cluster" || isLogicalTarget(target, peerByID)) {
			addInstancePeerTargetEdge(srcID, target, ob.Mode, spec, peerByID, addNode, addEdge)
		}
	}

	type fwdInboundEntry struct {
		tag             string
		netLabel        string
		defaultOutbound string
	}
	inbounds := make([]fwdInboundEntry, 0, len(fc.Inbounds))
	for i, in := range fc.Inbounds {
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", i)
		}
		proto, err := model.NormalizeForwardInboundProtocol(in.Protocol)
		if err != nil {
			proto = strings.TrimSpace(in.Protocol)
		}
		nets, err := model.EffectiveForwardNetworks(in.Networks)
		if err != nil || len(nets) == 0 {
			nets = []string{"tcp"}
		}
		netLabel := strings.Join(nets, "/")

		inNodeID := instNodeID + ":in:" + tag
		spec := structToMap(in)
		if spec == nil {
			spec = map[string]any{}
		}
		spec["tag"] = tag
		spec["protocol"] = proto
		spec["networks"] = nets

		switch proto {
		case "listen":
			_, port, _ := splitHostPortInt(in.Listen)
			if port > 0 {
				spec["port"] = port
			}
			addNode(model.GraphNode{
				ID:       inNodeID,
				Kind:     "inbound",
				ParentID: instNodeID,
				Label:    fmt.Sprintf("%s (%s %s %s)", tag, proto, netLabel, in.Listen),
				Status:   instState,
				Spec:     spec,
			})
			extID := instNodeID + ":ext:" + tag
			addNode(model.GraphNode{
				ID:     extID,
				Kind:   "external_client",
				Label:  fmt.Sprintf("L4 Clients (%s %s)", netLabel, in.Listen),
				Status: "ready",
				Spec:   map[string]any{"protocol": "forward", "networks": nets, "listen": in.Listen, "port": port},
			})
			addEdge(model.GraphEdge{
				ID:     "edge:" + extID + "->" + inNodeID,
				Source: extID,
				Target: inNodeID,
				Kind:   "ingress",
				Label:  netLabel,
				State:  "active",
			})
		default: // "cluster" | "transport"
			addNode(model.GraphNode{
				ID:       inNodeID,
				Kind:     "inbound",
				ParentID: instNodeID,
				Label:    fmt.Sprintf("%s (%s %s)", tag, proto, in.Endpoint),
				Status:   instState,
				Spec:     spec,
			})
			bindTransportInbound(inNodeID, in.Backend, in.Endpoint, transportIDs, spec, addEdge)
		}
		inbounds = append(inbounds, fwdInboundEntry{
			tag:             tag,
			netLabel:        netLabel,
			defaultOutbound: strings.TrimSpace(in.DefaultOutbound),
		})
	}

	globalDefault := ""
	if fc.Routing != nil {
		globalDefault = strings.TrimSpace(fc.Routing.DefaultOutbound)
	}
	if globalDefault == "" {
		globalDefault = firstOutbound
	}

	if fc.Routing != nil && len(fc.Routing.Rules) > 0 {
		routerNodeID := instNodeID + ":router"
		addNode(model.GraphNode{
			ID:       routerNodeID,
			Kind:     "router",
			ParentID: instNodeID,
			Label:    "Forward Router",
			Status:   instState,
			Spec:     structToMap(fc.Routing),
		})
		for _, in := range inbounds {
			addEdge(model.GraphEdge{
				ID:     "edge:" + instNodeID + ":in:" + in.tag + "->" + routerNodeID,
				Source: instNodeID + ":in:" + in.tag,
				Target: routerNodeID,
				Kind:   "route",
				Label:  "dispatch",
				State:  "active",
			})
		}
		for i, rule := range fc.Routing.Rules {
			outTag := strings.TrimSpace(rule.Outbound)
			if outTag == "" {
				continue
			}
			addEdge(model.GraphEdge{
				ID:     fmt.Sprintf("edge:%s:rule:%d->%s", instNodeID, i, outTag),
				Source: routerNodeID,
				Target: instNodeID + ":out:" + outTag,
				Kind:   "route",
				Label:  summarizeForwardRule(rule),
				State:  "active",
				Spec:   structToMap(rule),
			})
		}
		if globalDefault != "" {
			addEdge(model.GraphEdge{
				ID:     "edge:" + routerNodeID + "->default:" + globalDefault,
				Source: routerNodeID,
				Target: instNodeID + ":out:" + globalDefault,
				Kind:   "route",
				Label:  "default",
				State:  "active",
			})
		}
	} else {
		for _, in := range inbounds {
			obTag := in.defaultOutbound
			if obTag == "" {
				obTag = globalDefault
			}
			if obTag == "" {
				continue
			}
			addEdge(model.GraphEdge{
				ID:     "edge:" + instNodeID + ":in:" + in.tag + "->" + instNodeID + ":out:" + obTag,
				Source: instNodeID + ":in:" + in.tag,
				Target: instNodeID + ":out:" + obTag,
				Kind:   "route",
				Label:  in.netLabel,
				State:  "active",
			})
		}
	}
}

func buildProxyInstanceGraph(
	instNodeID, instState string,
	pc *model.ProxyConfig,
	transportIDs map[string]string,
	peerByID map[string]model.DiagPeerStatus,
	addNode func(model.GraphNode),
	addEdge func(model.GraphEdge),
) {
	if pc == nil {
		return
	}

	type inboundEntry struct {
		tag             string
		defaultOutbound string
	}
	inbounds := make([]inboundEntry, 0, len(pc.Inbounds))
	for i, in := range pc.Inbounds {
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", i)
		}
		proto, err := model.NormalizeProxyInboundProtocol(in.Protocol)
		if err != nil {
			proto = strings.TrimSpace(in.Protocol)
			if proto == "" {
				proto = "mixed"
			}
		}
		inNodeID := instNodeID + ":in:" + tag

		spec := structToMap(in)
		if spec == nil {
			spec = map[string]any{}
		}
		spec["tag"] = tag
		spec["protocol"] = proto

		switch proto {
		case "cluster", "transport":
			nets, _ := model.EffectiveProxyNetworks(in.Networks)
			spec["networks"] = nets
			addNode(model.GraphNode{
				ID:       inNodeID,
				Kind:     "inbound",
				ParentID: instNodeID,
				Label:    fmt.Sprintf("%s (%s %s)", tag, proto, in.Endpoint),
				Status:   instState,
				Spec:     spec,
			})
			bindTransportInbound(inNodeID, in.Backend, in.Endpoint, transportIDs, spec, addEdge)
		default:
			_, port, _ := splitHostPortInt(in.Listen)
			if port > 0 {
				spec["port"] = port
			}
			addNode(model.GraphNode{
				ID:       inNodeID,
				Kind:     "inbound",
				ParentID: instNodeID,
				Label:    fmt.Sprintf("%s (%s %s)", tag, proto, in.Listen),
				Status:   instState,
				Spec:     spec,
			})
			extID := instNodeID + ":ext:" + tag
			addNode(model.GraphNode{
				ID:     extID,
				Kind:   "external_client",
				Label:  fmt.Sprintf("Proxy Clients (%s)", proto),
				Status: "ready",
				Spec:   map[string]any{"protocol": proto, "listen": in.Listen, "port": port},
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
		inbounds = append(inbounds, inboundEntry{tag: tag, defaultOutbound: strings.TrimSpace(in.DefaultOutbound)})
	}

	firstOutbound := ""
	for i, ob := range pc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			tag = fmt.Sprintf("outbound-%d", i)
		}
		proto, err := model.NormalizeProxyOutboundProtocol(ob.Protocol)
		if err != nil {
			proto = strings.TrimSpace(ob.Protocol)
		}
		if firstOutbound == "" {
			firstOutbound = tag
		}
		outNodeID := instNodeID + ":out:" + tag
		spec := structToMap(ob)
		if spec == nil {
			spec = map[string]any{}
		}
		spec["tag"] = tag
		spec["protocol"] = proto

		label := fmt.Sprintf("%s (%s)", tag, proto)
		if target := strings.TrimSpace(ob.Target); target != "" {
			label = fmt.Sprintf("%s (%s -> %s)", tag, proto, target)
		}
		addNode(model.GraphNode{
			ID:       outNodeID,
			Kind:     "outbound",
			ParentID: instNodeID,
			Label:    label,
			Status:   instState,
			Spec:     spec,
		})

		srcID := bindTransportOutbound(outNodeID, ob.Backend, ob.Endpoint, transportIDs, spec, addEdge)
		if target := strings.TrimSpace(ob.Target); target != "" && (proto == "cluster" || isLogicalTarget(target, peerByID)) {
			addInstancePeerTargetEdge(srcID, target, ob.Mode, spec, peerByID, addNode, addEdge)
		}
	}

	globalDefault := ""
	if pc.Routing != nil {
		globalDefault = strings.TrimSpace(pc.Routing.DefaultOutbound)
	}
	if globalDefault == "" {
		globalDefault = firstOutbound
	}

	if pc.Routing != nil && len(pc.Routing.Rules) > 0 {
		routerNodeID := instNodeID + ":router"
		addNode(model.GraphNode{
			ID:       routerNodeID,
			Kind:     "router",
			ParentID: instNodeID,
			Label:    "Proxy Router",
			Status:   instState,
			Spec:     structToMap(pc.Routing),
		})
		for _, in := range inbounds {
			addEdge(model.GraphEdge{
				ID:     "edge:" + instNodeID + ":in:" + in.tag + "->" + routerNodeID,
				Source: instNodeID + ":in:" + in.tag,
				Target: routerNodeID,
				Kind:   "route",
				Label:  "dispatch",
				State:  "active",
			})
		}
		for i, rule := range pc.Routing.Rules {
			outTag := strings.TrimSpace(rule.Outbound)
			if outTag == "" {
				continue
			}
			addEdge(model.GraphEdge{
				ID:     fmt.Sprintf("edge:%s:rule:%d->%s", instNodeID, i, outTag),
				Source: routerNodeID,
				Target: instNodeID + ":out:" + outTag,
				Kind:   "route",
				Label:  summarizeProxyRule(rule),
				State:  "active",
				Spec:   structToMap(rule),
			})
		}
		if globalDefault != "" {
			addEdge(model.GraphEdge{
				ID:     "edge:" + routerNodeID + "->default:" + globalDefault,
				Source: routerNodeID,
				Target: instNodeID + ":out:" + globalDefault,
				Kind:   "route",
				Label:  "default",
				State:  "active",
			})
		}
	} else if len(inbounds) > 0 {
		for _, in := range inbounds {
			outTag := in.defaultOutbound
			if outTag == "" {
				outTag = globalDefault
			}
			if outTag == "" {
				continue
			}
			addEdge(model.GraphEdge{
				ID:     "edge:" + instNodeID + ":in:" + in.tag + "->" + instNodeID + ":out:" + outTag,
				Source: instNodeID + ":in:" + in.tag,
				Target: instNodeID + ":out:" + outTag,
				Kind:   "route",
				Label:  "default",
				State:  "active",
			})
		}
	}
}

func bindTransportOutbound(
	outNodeID, backend, endpoint string,
	transportIDs map[string]string,
	spec map[string]any,
	addEdge func(model.GraphEdge),
) string {
	for _, key := range []string{strings.TrimSpace(backend), strings.TrimSpace(endpoint)} {
		if key == "" {
			continue
		}
		if trID, ok := transportIDs[key]; ok {
			addEdge(model.GraphEdge{
				ID:     "edge:" + outNodeID + "->" + trID,
				Source: outNodeID,
				Target: trID,
				Kind:   "bind",
				Label:  "nexxara:" + key,
				State:  "active",
				Spec:   spec,
			})
			return trID
		}
	}
	return outNodeID
}

func bindTransportInbound(
	inNodeID, backend, endpoint string,
	transportIDs map[string]string,
	spec map[string]any,
	addEdge func(model.GraphEdge),
) {
	for _, key := range []string{strings.TrimSpace(backend), strings.TrimSpace(endpoint)} {
		if key == "" {
			continue
		}
		if trID, ok := transportIDs[key]; ok {
			addEdge(model.GraphEdge{
				ID:     "edge:" + trID + "->" + inNodeID,
				Source: trID,
				Target: inNodeID,
				Kind:   "bind",
				Label:  "nexxara:" + key,
				State:  "active",
				Spec:   spec,
			})
			return
		}
	}
}

func addInstancePeerTargetEdge(
	srcID, target, mode string,
	spec map[string]any,
	peerByID map[string]model.DiagPeerStatus,
	addNode func(model.GraphNode),
	addEdge func(model.GraphEdge),
) {
	baseTarget := strings.SplitN(target, "#", 2)[0]
	lookupID := strings.TrimPrefix(baseTarget, "peer:")
	st, hasLive := peerByID[lookupID]

	peerNodeID := "peer:" + target
	label := target
	if !strings.Contains(target, ":") {
		label = "Peer " + shortID(target)
	}
	pStatus := "configured"
	edgeLabel := strings.TrimSpace(mode)
	if edgeLabel == "" {
		edgeLabel = "cluster"
	}
	edgeMetrics := map[string]any{"mode": mode}
	if hasLive {
		peerNodeID = "peer:" + st.PeerID
		label = "Peer " + shortID(st.PeerID)
		pStatus = st.State
		edgeLabel = fmt.Sprintf("%s · %dms", st.ActivePath, st.DirectRTTMs)
		edgeMetrics["activePath"] = st.ActivePath
		edgeMetrics["directRttMs"] = st.DirectRTTMs
		edgeMetrics["relayRttMs"] = st.RelayRTTMs
	}
	addNode(model.GraphNode{
		ID:     peerNodeID,
		Kind:   "peer",
		Label:  label,
		Status: pStatus,
		Spec:   map[string]any{"peerId": lookupID, "target": target},
	})
	addEdge(model.GraphEdge{
		ID:      "edge:" + srcID + "->" + peerNodeID,
		Source:  srcID,
		Target:  peerNodeID,
		Kind:    "tunnel",
		Label:   edgeLabel,
		State:   pStatus,
		Spec:    spec,
		Metrics: edgeMetrics,
	})
}

func isLogicalTarget(target string, peerByID map[string]model.DiagPeerStatus) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	lower := strings.ToLower(t)
	for _, prefix := range []string{"service:", "egress:", "peer:", "hop:", "signal:", "relay:", "tag:", "chain:"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	base := strings.SplitN(t, "#", 2)[0]
	if _, ok := peerByID[base]; ok {
		return true
	}
	if _, _, err := net.SplitHostPort(t); err != nil {
		return true
	}
	return false
}

func splitHostPortInt(addr string) (string, int, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, false
	}
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, false
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p <= 0 {
		return h, 0, false
	}
	return h, p, true
}

func summarizeForwardRule(r model.ForwardRouteRule) string {
	var parts []string
	if len(r.Networks) > 0 {
		parts = append(parts, strings.Join(r.Networks, "/"))
	}
	if len(r.Inbounds) > 0 {
		parts = append(parts, "in:"+strings.Join(r.Inbounds, ","))
	}
	if len(parts) == 0 {
		return "match"
	}
	return strings.Join(parts, " ")
}

func summarizeProxyRule(r model.ProxyRouteRule) string {
	var parts []string
	if len(r.Domains) > 0 {
		parts = append(parts, fmt.Sprintf("domain(%d)", len(r.Domains)))
	}
	if len(r.CIDRs) > 0 {
		parts = append(parts, fmt.Sprintf("cidr(%d)", len(r.CIDRs)))
	}
	if len(r.Ports) > 0 {
		parts = append(parts, "port:"+strings.Join(r.Ports, ","))
	}
	if len(r.Protocols) > 0 {
		parts = append(parts, strings.Join(r.Protocols, "/"))
	}
	if len(r.Networks) > 0 {
		parts = append(parts, strings.Join(r.Networks, "/"))
	}
	if len(r.Inbounds) > 0 {
		parts = append(parts, "in:"+strings.Join(r.Inbounds, ","))
	}
	if len(parts) == 0 {
		return "match"
	}
	return strings.Join(parts, " ")
}
