package graph

import (
	"context"
	"fmt"
	"sort"
	"strings"
	stduuid "uuid"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// CompileMeshGraph compiles a multi-node logical mesh graph (supporting ordinary standard Xray
// clients, paired Nexxara P2P/Hybrid/Relay links, 0x05 transit chains, 0x06 named outlets,
// and egress allowlist/default-deny policies) into per-node validated native Xray configs without
// performing any cross-node privileged push.
func CompileMeshGraph(spec model.MeshGraphSpec) model.MeshCompileResult {
	res := model.MeshCompileResult{
		Valid: true,
		Nodes: make(map[string]model.MeshCompiledNode, len(spec.Nodes)),
	}
	defaultMode := strings.TrimSpace(spec.DefaultMode)
	if defaultMode == "" {
		defaultMode = "hybrid"
	}

	nodeMap, nodeIssues := validateAndIndexMeshNodes(spec.Nodes)
	if len(nodeIssues) > 0 {
		res.Valid = false
		res.Issues = append(res.Issues, nodeIssues...)
		return res
	}

	links, linkIssues := normalizeAndValidateMeshLinks(spec.Links, nodeMap, defaultMode)
	if len(linkIssues) > 0 {
		res.Valid = false
		res.Issues = append(res.Issues, linkIssues...)
		return res
	}

	ctx := context.Background()
	for _, n := range spec.Nodes {
		compiled, issues := compileSingleMeshNode(ctx, spec, n, nodeMap, links)
		if len(issues) > 0 {
			res.Valid = false
			res.Issues = append(res.Issues, issues...)
			continue
		}
		res.Nodes[n.ID] = compiled
	}
	return res
}

func validateAndIndexMeshNodes(nodes []model.MeshNodeSpec) (map[string]model.MeshNodeSpec, []model.ValidateIssue) {
	nodeMap := make(map[string]model.MeshNodeSpec, len(nodes))
	var issues []model.ValidateIssue
	for _, n := range nodes {
		if !isSafeMeshIdent(n.ID) {
			issues = append(issues, model.ValidateIssue{
				Level:   "error",
				Path:    "mesh",
				Field:   "id",
				Message: fmt.Sprintf("invalid node id %q (must be 1-64 chars of [A-Za-z0-9._-] without leading dot or '..')", n.ID),
			})
			continue
		}
		for _, pf := range []struct{ name, val string }{
			{"keyPath", n.KeyPath},
			{"certPath", n.CertPath},
			{"caCertPath", n.CACertPath},
		} {
			if pf.val != "" && !isSafeRelativeOrCleanPath(pf.val) {
				issues = append(issues, model.ValidateIssue{
					Level:   "error",
					Path:    n.ID,
					Field:   pf.name,
					Message: fmt.Sprintf("unsafe path %q in %s (parent directory traversal is forbidden)", pf.val, pf.name),
				})
			}
		}
		for _, out := range n.Outlets {
			if !isSafeMeshIdent(out.Name) {
				issues = append(issues, model.ValidateIssue{
					Level:   "error",
					Path:    n.ID,
					Field:   "outlets.name",
					Message: fmt.Sprintf("invalid outlet name %q (must be 1-64 chars of [A-Za-z0-9._-])", out.Name),
				})
			}
		}
		role := strings.ToLower(strings.TrimSpace(n.Role))
		switch role {
		case "entry", "transit", "egress", "gateway":
			n.Role = role
		default:
			issues = append(issues, model.ValidateIssue{
				Level:   "error",
				Path:    n.ID,
				Field:   "role",
				Message: fmt.Sprintf("invalid mesh node role %q (allowed: entry, transit, egress, gateway)", n.Role),
			})
		}
		nodeMap[n.ID] = n
	}
	return nodeMap, issues
}

func normalizeAndValidateMeshLinks(rawLinks []model.MeshLinkSpec, nodeMap map[string]model.MeshNodeSpec, defaultMode string) ([]model.MeshLinkSpec, []model.ValidateIssue) {
	links := make([]model.MeshLinkSpec, len(rawLinks))
	var issues []model.ValidateIssue
	for i, l := range rawLinks {
		if l.Mode == "" {
			l.Mode = defaultMode
		}
		if l.UUID == "" {
			l.UUID = stduuid.NewV4().String()
		}
		if _, ok := nodeMap[l.FromNode]; !ok {
			issues = append(issues, model.ValidateIssue{
				Level: "error", Path: l.FromNode, Message: fmt.Sprintf("link[%d] unknown fromNode %q", i, l.FromNode),
			})
		}
		if _, ok := nodeMap[l.ToNode]; !ok {
			issues = append(issues, model.ValidateIssue{
				Level: "error", Path: l.ToNode, Message: fmt.Sprintf("link[%d] unknown toNode %q", i, l.ToNode),
			})
		}
		for _, via := range l.ViaNodes {
			if _, ok := nodeMap[via]; !ok {
				issues = append(issues, model.ValidateIssue{
					Level: "error", Path: via, Message: fmt.Sprintf("link[%d] unknown viaNode %q", i, via),
				})
			}
		}
		if ep := strings.TrimSpace(l.TargetEndpoint); ep != "" && !isSafeMeshIdent(ep) {
			issues = append(issues, model.ValidateIssue{
				Level:   "error",
				Path:    l.ToNode,
				Field:   "targetEndpoint",
				Message: fmt.Sprintf("link[%d] invalid targetEndpoint %q", i, l.TargetEndpoint),
			})
		}
		links[i] = l
	}
	return links, issues
}

func compileSingleMeshNode(
	ctx context.Context,
	spec model.MeshGraphSpec,
	n model.MeshNodeSpec,
	nodeMap map[string]model.MeshNodeSpec,
	links []model.MeshLinkSpec,
) (model.MeshCompiledNode, []model.ValidateIssue) {
	var (
		inbounds  []any
		outbounds []any
		rules     []any
	)

	// 1. Standard external Xray client inbounds (so ordinary Xray/v2rayN/Clash clients connect directly).
	for _, ext := range n.ExternalInbounds {
		inbounds = append(inbounds, cloneMap(ext))
	}

	// 2. Incoming mesh links, transit chain authorization, and named outlets.
	clients, outletClients, _, allowChain := collectIncomingMeshLinks(n, nodeMap, links)
	if len(clients) > 0 {
		inbounds = append(inbounds, buildMeshVLESSInbound("mesh-vless-in", "mesh", clients))
	}
	outletInbounds, outletRules := buildMeshOutletInbounds(n.Outlets, outletClients)
	inbounds = append(inbounds, outletInbounds...)
	rules = append(rules, outletRules...)

	// 3. Outgoing mesh links -> VLESS outbounds over network="nexxara".
	meshOutbounds := buildMeshOutbounds(n.ID, nodeMap, links)
	outbounds = append(outbounds, meshOutbounds...)

	// Default local socks inbound for entry/gateway nodes if user didn't specify externalInbounds.
	if len(inbounds) == 0 && (strings.EqualFold(n.Role, "entry") || strings.EqualFold(n.Role, "gateway")) {
		inbounds = append(inbounds, map[string]any{
			"tag":      "socks-in",
			"protocol": "socks",
			"listen":   "127.0.0.1",
			"port":     1080,
			"settings": map[string]any{"udp": true},
		})
	}

	mgrYAML, rtYAML, err := buildMeshManagerAndRuntimeYAML(n, spec.Nodes, allowChain)
	if err != nil {
		return model.MeshCompiledNode{}, []model.ValidateIssue{{
			Level: "error", Path: "manager.yaml", Message: err.Error(),
		}}
	}

	// Pure cluster-layer transit/infra nodes with no data-plane inbounds or outgoing mesh links
	// only need manager.yaml + runtime/cluster.yaml (hop forwarding runs on the cluster data bus).
	if len(inbounds) == 0 && len(meshOutbounds) == 0 {
		return model.MeshCompiledNode{
			NodeID:             n.ID,
			PeerID:             n.PeerID,
			Role:               nodeMap[n.ID].Role,
			Tier:               n.Tier,
			Infra:              dedupStrings(n.Infra),
			Exports:            append([]model.ClusterExport(nil), n.Exports...),
			Tags:               dedupStrings(n.Tags),
			ManagerPath:        "manager.yaml",
			ManagerClusterYAML: mgrYAML,
			ClusterRuntimePath: "runtime/cluster.yaml",
			ClusterRuntimeYAML: rtYAML,
		}, nil
	}

	outbounds = append(outbounds,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	)

	if len(clients) > 0 {
		rules = appendEgressPolicyRules(rules, "mesh-vless-in", n.AllowIPs, n.AllowPorts, n.DefaultDeny)
	}

	var routing map[string]any
	if len(rules) > 0 {
		routing = map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		}
	}

	sc := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     true,
		InstanceID: n.ID,
		Engine:     model.EngineXray,
		Inbounds:   anySliceToMapSlice(inbounds),
		Outbounds:  anySliceToMapSlice(outbounds),
		Routing:    routing,
		Xray:       map[string]any{"log": map[string]any{"loglevel": "warning"}},
	}

	svcPath := "service/" + n.ID + ".yaml"
	if err := sc.Checkout(ctx); err != nil {
		return model.MeshCompiledNode{}, []model.ValidateIssue{{
			Level:   "error",
			Path:    svcPath,
			Tag:     string(model.ConfigTagService),
			Message: err.Error(),
		}}
	}
	yml, err := yaml.Marshal(sc)
	if err != nil {
		return model.MeshCompiledNode{}, []model.ValidateIssue{{
			Level: "error", Path: svcPath, Message: err.Error(),
		}}
	}
	return model.MeshCompiledNode{
		NodeID:             n.ID,
		PeerID:             n.PeerID,
		Role:               nodeMap[n.ID].Role,
		Tier:               n.Tier,
		Infra:              dedupStrings(n.Infra),
		Exports:            append([]model.ClusterExport(nil), n.Exports...),
		Tags:               dedupStrings(n.Tags),
		ServicePath:        svcPath,
		ServiceYAML:        string(yml),
		ServiceConfig:      sc,
		ManagerPath:        "manager.yaml",
		ManagerClusterYAML: mgrYAML,
		ClusterRuntimePath: model.RuntimeRelPath("cluster.yaml"),
		ClusterRuntimeYAML: rtYAML,
	}, nil
}

// buildMeshManagerAndRuntimeYAML renders the immutable manager.yaml skeleton and mutable
// runtime/cluster.yaml config from the node's 5-axis mesh declaration and seed peers in the mesh.
func buildMeshManagerAndRuntimeYAML(n model.MeshNodeSpec, allNodes []model.MeshNodeSpec, allowChain bool) (string, string, error) {
	tier := model.ClusterTier(strings.ToLower(strings.TrimSpace(string(n.Tier))))
	if tier == "" {
		tier = model.ClusterTierMember
	}
	nodeName := strings.TrimSpace(n.Name)
	if nodeName == "" {
		nodeName = n.ID
	}
	keyPath := strings.TrimSpace(n.KeyPath)
	if keyPath == "" {
		keyPath = "./" + n.ID + ".key"
	}
	certPath := strings.TrimSpace(n.CertPath)
	if certPath == "" {
		certPath = "./" + n.ID + ".crt"
	}
	caCertPath := strings.TrimSpace(n.CACertPath)
	if caCertPath == "" {
		caCertPath = "./ca.crt"
	}

	var infra []string
	hasSignal := false
	hasRelay := false
	hasHop := false
	if tier != model.ClusterTierLeaf {
		infra = dedupStrings(n.Infra)
		if allowChain {
			infra = dedupStrings(append(infra, model.ClusterInfraHop))
		}
		for _, capName := range infra {
			c := strings.TrimSpace(capName)
			if strings.EqualFold(c, model.ClusterInfraSignal) {
				hasSignal = true
			}
			if strings.EqualFold(c, model.ClusterInfraRelay) {
				hasRelay = true
			}
			if strings.EqualFold(c, model.ClusterInfraHop) {
				hasHop = true
			}
		}
	}
	hasSignalOrRelay := hasSignal || hasRelay

	var seeds []model.ClusterSeedSpec
	for _, peer := range allNodes {
		if peer.ID == n.ID {
			continue
		}
		pt := model.ClusterTier(strings.ToLower(strings.TrimSpace(string(peer.Tier))))
		if pt != model.ClusterTierSeed {
			continue
		}
		seedName := strings.TrimSpace(peer.Name)
		if seedName == "" {
			seedName = peer.ID
		}
		seeds = append(seeds, model.ClusterSeedSpec{
			PeerID: peer.PeerID,
			Name:   seedName,
			Addrs:  []string{"tcp://<" + peer.ID + "-host>:5203"},
		})
	}
	sort.Slice(seeds, func(i, j int) bool { return seeds[i].Name < seeds[j].Name })

	clusterCfg := &model.ClusterConfig{
		Enable:   true,
		NodeName: nodeName,
		Tier:     tier,
	}
	rtCfg := model.ClusterRuntimeConfig{
		Exports: append([]model.ClusterExport(nil), n.Exports...),
		Tags:    dedupStrings(n.Tags),
		Seeds:   seeds,
	}
	if hasHop {
		rtCfg.Hop = &model.ClusterHopCapabilityConfig{Enable: true}
	}
	switch {
	case tier == model.ClusterTierLeaf:
		rtCfg.Reachability = "outbound_only"
	case tier == model.ClusterTierSeed || hasSignalOrRelay:
		rtCfg.Reachability = "public"
		clusterCfg.Listen = []model.ListenEndpointConfig{
			{Addr: "tcp://" + model.DefaultClusterListenAddr},
			{Addr: "udp://" + model.DefaultClusterListenAddr},
		}
	}
	if hasSignalOrRelay {
		caps := &model.ClusterCapabilitiesConfig{}
		if hasSignal {
			caps.Signal = &model.ClusterSignalCapabilityConfig{Enable: true}
		}
		if hasRelay {
			caps.Relay = &model.ClusterRelayCapabilityConfig{Enable: true}
		}
		clusterCfg.Capabilities = caps
	}

	mgrCfg := &model.ManagerConfig{
		ConfigTag: model.ConfigTagManager,
		Identity: &model.IdentityConfig{
			KeyPath:    keyPath,
			CertPath:   certPath,
			CACertPath: caCertPath,
		},
		Cluster: clusterCfg,
	}
	rawMgr, err := yaml.Marshal(mgrCfg)
	if err != nil {
		return "", "", err
	}
	rawRT, err := yaml.Marshal(&rtCfg)
	if err != nil {
		return "", "", err
	}
	return string(rawMgr), string(rawRT), nil
}

func collectIncomingMeshLinks(
	n model.MeshNodeSpec,
	nodeMap map[string]model.MeshNodeSpec,
	links []model.MeshLinkSpec,
) (clients []any, outletClients map[string][]any, allowedPeers []string, allowChain bool) {
	allowChain = n.AllowChainForward || strings.EqualFold(n.Role, "transit")
	for _, capName := range n.Infra {
		if strings.EqualFold(strings.TrimSpace(capName), model.ClusterInfraHop) {
			allowChain = true
			break
		}
	}
	outletClients = make(map[string][]any)
	seenAllowed := make(map[string]bool)
	addAllowed := func(pid string) {
		if pid != "" && !seenAllowed[pid] {
			seenAllowed[pid] = true
			allowedPeers = append(allowedPeers, pid)
		}
	}

	for _, l := range links {
		for viaIdx, viaID := range l.ViaNodes {
			if viaID != n.ID {
				continue
			}
			allowChain = true
			if viaIdx == 0 {
				addAllowed(resolveMeshNodePeer(nodeMap, l.FromNode))
			} else {
				addAllowed(resolveMeshNodePeer(nodeMap, l.ViaNodes[viaIdx-1]))
			}
		}

		if l.ToNode != n.ID {
			continue
		}
		// Authorize both direct initiator (for P2P shortcut) and last transit hop (for full chain).
		addAllowed(resolveMeshNodePeer(nodeMap, l.FromNode))
		if len(l.ViaNodes) > 0 {
			addAllowed(resolveMeshNodePeer(nodeMap, l.ViaNodes[len(l.ViaNodes)-1]))
		}
		ep := strings.TrimSpace(l.TargetEndpoint)
		if ep != "" {
			outletClients[ep] = append(outletClients[ep], map[string]any{"id": l.UUID})
		} else {
			clients = append(clients, map[string]any{"id": l.UUID})
		}
	}
	return clients, outletClients, allowedPeers, allowChain
}

func buildMeshVLESSInbound(tag, endpointKey string, clients []any) map[string]any {
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    clients,
			"decryption": "none",
		},
		"streamSettings": map[string]any{
			"network":         "nexxara",
			"nexxaraSettings": map[string]any{"backend": "cluster", "endpoint": endpointKey},
		},
	}
}

func buildMeshOutletInbounds(outlets []model.MeshOutletSpec, outletClients map[string][]any) (inbounds []any, rules []any) {
	if len(outletClients) == 0 {
		return nil, nil
	}
	outletSpecMap := make(map[string]model.MeshOutletSpec, len(outlets))
	for _, out := range outlets {
		if ep := strings.TrimSpace(out.Name); ep != "" {
			outletSpecMap[ep] = out
		}
	}
	epNames := make([]string, 0, len(outletClients))
	for ep := range outletClients {
		epNames = append(epNames, ep)
	}
	sort.Strings(epNames)

	for _, ep := range epNames {
		inTag := "mesh-outlet-" + ep
		inbounds = append(inbounds, buildMeshVLESSInbound(inTag, "mesh#"+ep, outletClients[ep]))
		if ospec, ok := outletSpecMap[ep]; ok {
			rules = appendEgressPolicyRules(rules, inTag, ospec.AllowIPs, ospec.AllowPorts, ospec.DefaultDeny)
		}
	}
	return inbounds, rules
}

func buildMeshOutbounds(nodeID string, nodeMap map[string]model.MeshNodeSpec, links []model.MeshLinkSpec) []any {
	var outbounds []any
	for _, l := range links {
		if l.FromNode != nodeID {
			continue
		}
		dst := nodeMap[l.ToNode]
		targetPeer := resolveMeshNodePeer(nodeMap, dst.ID)
		nexTarget := targetPeer
		if len(l.ViaNodes) > 0 {
			hops := make([]string, 0, len(l.ViaNodes)+1)
			for _, via := range l.ViaNodes {
				hops = append(hops, resolveMeshNodePeer(nodeMap, via))
			}
			hops = append(hops, targetPeer)
			nexTarget = "chain:" + strings.Join(hops, ",")
		}
		outTag := "to-" + dst.ID
		if ep := strings.TrimSpace(l.TargetEndpoint); ep != "" {
			nexTarget = nexTarget + "#" + ep
			outTag = outTag + "-" + ep
		}
		outbounds = append(outbounds, map[string]any{
			"tag":      outTag,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": targetPeer,
						"port":    443,
						"users":   []any{map[string]any{"id": l.UUID, "encryption": "none"}},
					},
				},
			},
			"streamSettings": map[string]any{
				"network": "nexxara",
				"nexxaraSettings": map[string]any{
					"backend":  "cluster",
					"endpoint": "mesh",
					"target":   nexTarget,
					"mode":     l.Mode,
				},
			},
		})
	}
	return outbounds
}

func appendEgressPolicyRules(rules []any, inboundTag string, allowIPs []string, allowPorts string, defaultDeny bool) []any {
	if len(allowIPs) > 0 {
		rule := map[string]any{
			"type":        "field",
			"inboundTag":  []any{inboundTag},
			"ip":          stringsToAny(allowIPs),
			"outboundTag": "direct",
		}
		if strings.TrimSpace(allowPorts) != "" {
			rule["port"] = strings.TrimSpace(allowPorts)
		}
		rules = append(rules, rule)
	}
	if defaultDeny {
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []any{inboundTag},
			"network":     "tcp,udp",
			"outboundTag": "block",
		})
	}
	return rules
}

func resolveMeshNodePeer(nodeMap map[string]model.MeshNodeSpec, id string) string {
	if n, ok := nodeMap[id]; ok && n.PeerID != "" {
		return n.PeerID
	}
	return id
}
