package graph

import (
	"fmt"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func summarizeForwardInstanceOverview(
	instID string,
	fc *model.ForwardConfig,
	listenPortOwners map[int][]string,
) (inbounds []map[string]any, outbounds []map[string]any) {
	if fc == nil {
		return nil, nil
	}
	for i, in := range fc.Inbounds {
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", i)
		}
		proto, err := model.NormalizeForwardInboundProtocol(in.Protocol)
		if err != nil {
			proto = in.Protocol
		}
		nets, _ := model.EffectiveForwardNetworks(in.Networks)
		sum := map[string]any{
			"tag":      tag,
			"protocol": proto,
			"networks": nets,
		}
		if proto == "listen" {
			host, port, _ := splitHostPortInt(in.Listen)
			sum["listen"] = in.Listen
			sum["port"] = port
			if port > 0 && isLocalOrWildcardHost(host) {
				listenPortOwners[port] = append(listenPortOwners[port], instID)
			}
		} else {
			sum["endpoint"] = in.Endpoint
			if in.Backend != "" {
				sum["backend"] = in.Backend
			}
		}
		if in.DefaultOutbound != "" {
			sum["defaultOutbound"] = in.DefaultOutbound
		}
		inbounds = append(inbounds, sum)
	}
	for i, ob := range fc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			tag = fmt.Sprintf("outbound-%d", i)
		}
		proto, err := model.NormalizeForwardOutboundProtocol(ob.Protocol)
		if err != nil {
			proto = ob.Protocol
		}
		sum := map[string]any{
			"tag":      tag,
			"protocol": proto,
			"target":   ob.Target,
		}
		if ob.Endpoint != "" {
			sum["endpoint"] = ob.Endpoint
		}
		if ob.Backend != "" {
			sum["backend"] = ob.Backend
		}
		if ob.Mode != "" {
			sum["mode"] = ob.Mode
		}
		outbounds = append(outbounds, sum)
	}
	return inbounds, outbounds
}

func summarizeProxyInstanceOverview(
	instID string,
	pc *model.ProxyConfig,
	listenPortOwners map[int][]string,
) (inbounds []map[string]any, outbounds []map[string]any) {
	if pc == nil {
		return nil, nil
	}
	for i, in := range pc.Inbounds {
		tag := strings.TrimSpace(in.Tag)
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", i)
		}
		proto, err := model.NormalizeProxyInboundProtocol(in.Protocol)
		if err != nil {
			proto = "mixed"
		}
		sum := map[string]any{
			"tag":      tag,
			"protocol": proto,
		}
		if proto == "cluster" || proto == "transport" {
			nets, _ := model.EffectiveProxyNetworks(in.Networks)
			sum["endpoint"] = in.Endpoint
			sum["networks"] = nets
			if in.Backend != "" {
				sum["backend"] = in.Backend
			}
		} else {
			host, port, _ := splitHostPortInt(in.Listen)
			sum["listen"] = in.Listen
			sum["port"] = port
			if port > 0 && isLocalOrWildcardHost(host) {
				listenPortOwners[port] = append(listenPortOwners[port], instID)
			}
		}
		inbounds = append(inbounds, sum)
	}

	for i, ob := range pc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		if tag == "" {
			tag = fmt.Sprintf("outbound-%d", i)
		}
		proto, err := model.NormalizeProxyOutboundProtocol(ob.Protocol)
		if err != nil {
			proto = ob.Protocol
		}
		sum := map[string]any{
			"tag":      tag,
			"protocol": proto,
		}
		if ob.Target != "" {
			sum["target"] = ob.Target
		}
		if ob.Endpoint != "" {
			sum["endpoint"] = ob.Endpoint
		}
		if ob.Backend != "" {
			sum["backend"] = ob.Backend
		}
		outbounds = append(outbounds, sum)
	}
	return inbounds, outbounds
}

func emitNativeOverviewEdges(
	instID string,
	sc *model.ServiceConfig,
	peerByID map[string]model.DiagPeerStatus,
	listenPortOwners map[int][]string,
	addNode func(model.GraphNode),
	addEdge func(model.GraphEdge),
) {
	if sc == nil {
		return
	}
	emitTargetOrCascade := func(outTag, target string) {
		target = strings.TrimSpace(target)
		if target == "" {
			return
		}
		if isLogicalTarget(target, peerByID) {
			emitOverviewTargetEdge(instID, outTag, target, peerByID, addNode, addEdge)
			return
		}
		if host, port, ok := splitHostPortInt(target); ok && isLoopbackHost(host) && port > 0 {
			for _, targetInst := range listenPortOwners[port] {
				if targetInst == instID {
					continue
				}
				addEdge(model.GraphEdge{
					ID:     fmt.Sprintf("edge:cascade:%s->%s:%d:%s", instID, targetInst, port, outTag),
					Source: instID,
					Target: targetInst,
					Kind:   "cascade",
					Label:  fmt.Sprintf("%s -> :%d", outTag, port),
					State:  "configured",
					Spec:   map[string]any{"outboundTag": outTag, "port": port},
				})
			}
		}
	}

	switch sc.EffectiveEngine() {
	case model.EngineForward:
		fc, err := sc.DecodeForwardConfig()
		if err != nil {
			return
		}
		for i, ob := range fc.Outbounds {
			tag := strings.TrimSpace(ob.Tag)
			if tag == "" {
				tag = fmt.Sprintf("outbound-%d", i)
			}
			emitTargetOrCascade(tag, ob.Target)
		}
	case model.EngineProxy:
		pc, err := sc.DecodeProxyConfig()
		if err != nil {
			return
		}
		for i, ob := range pc.Outbounds {
			tag := strings.TrimSpace(ob.Tag)
			if tag == "" {
				tag = fmt.Sprintf("outbound-%d", i)
			}
			proto, _ := model.NormalizeProxyOutboundProtocol(ob.Protocol)
			if proto == "cluster" || isLogicalTarget(ob.Target, peerByID) {
				emitOverviewTargetEdge(instID, tag, ob.Target, peerByID, addNode, addEdge)
			}
		}
	}
}

func emitOverviewTargetEdge(
	instID, outTag, target string,
	peerByID map[string]model.DiagPeerStatus,
	addNode func(model.GraphNode),
	addEdge func(model.GraphEdge),
) {
	target = strings.TrimSpace(target)
	if target == "" {
		return
	}
	baseTarget := strings.SplitN(target, "#", 2)[0]
	lookupID := strings.TrimPrefix(baseTarget, "peer:")
	if p, known := peerByID[lookupID]; known {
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
		return
	}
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
