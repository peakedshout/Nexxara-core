package graph

import (
	"context"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func mustForwardSC(t *testing.T, id string, trs []model.XrayTransportBackendConfig, fc *model.ForwardConfig) *model.ServiceConfig {
	t.Helper()
	sc := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     true,
		InstanceID: id,
		Transports: trs,
	}
	if err := sc.SetForwardConfig(fc); err != nil {
		t.Fatalf("SetForwardConfig: %v", err)
	}
	return sc
}

func mustProxySC(t *testing.T, id string, pc *model.ProxyConfig) *model.ServiceConfig {
	t.Helper()
	sc := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     true,
		InstanceID: id,
	}
	if err := sc.SetProxyConfig(pc); err != nil {
		t.Fatalf("SetProxyConfig: %v", err)
	}
	return sc
}

func TestBuildAndCompileInstanceGraph_NativeForwardEngineWithRouting(t *testing.T) {
	sc := mustForwardSC(t, "fwd-edge",
		[]model.XrayTransportBackendConfig{
			{
				Name: "ssh-hop",
				Type: "ssh_forward",
				Mode: "ssh",
				SSH: &model.SSHTransportConfig{
					Addr:           "127.0.0.1:2222",
					Username:       "ops",
					PrivateKeyPath: "./id_ed25519",
				},
			},
		},
		&model.ForwardConfig{
			Inbounds: []model.ForwardInboundConfig{
				{Tag: "nas-in", Protocol: "listen", Listen: "127.0.0.1:15000", Networks: []string{"tcp", "udp"}},
				{Tag: "ssh-in", Protocol: "listen", Listen: "127.0.0.1:15001"},
				{Tag: "web-ep", Protocol: "cluster", Endpoint: "service:web"},
			},
			Outbounds: []model.ForwardOutboundConfig{
				{Tag: "nas-out", Protocol: "cluster", Target: "service:nas", Mode: "auto"},
				{Tag: "ssh-out", Protocol: "transport", Backend: "ssh-hop", Target: "10.0.0.5:22"},
				{Tag: "local-web", Protocol: "direct", Target: "127.0.0.1:8080"},
			},
			Routing: &model.ForwardRoutingConfig{
				DefaultOutbound: "nas-out",
				Rules: []model.ForwardRouteRule{
					{Inbounds: []string{"ssh-in"}, Outbound: "ssh-out"},
					{Inbounds: []string{"web-ep"}, Outbound: "local-web"},
				},
			},
		},
	)

	doc := BuildInstanceGraph("service/fwd.yaml", sc, &model.ViewManagerLinkUnit{State: "ready"}, nil, nil)
	nodeKinds := make(map[string]string, len(doc.Nodes))
	nodeByID := make(map[string]model.GraphNode, len(doc.Nodes))
	for _, n := range doc.Nodes {
		nodeKinds[n.ID] = n.Kind
		nodeByID[n.ID] = n
	}
	if gotPort := nodeByID["inst:service/fwd.yaml:in:nas-in"].Spec["port"]; gotPort != 15000 {
		t.Fatalf("forward listen inbound spec.port = %v, want 15000", gotPort)
	}

	for id, wantKind := range map[string]string{
		"inst:service/fwd.yaml":               "instance",
		"inst:service/fwd.yaml:in:nas-in":     "inbound",
		"inst:service/fwd.yaml:out:nas-out":   "outbound",
		"inst:service/fwd.yaml:ext:nas-in":    "external_client",
		"inst:service/fwd.yaml:router":        "router",
		"peer:service:nas":                    "peer",
		"inst:service/fwd.yaml:in:ssh-in":     "inbound",
		"inst:service/fwd.yaml:out:ssh-out":   "outbound",
		"inst:service/fwd.yaml:tr:ssh-hop":    "transport",
		"inst:service/fwd.yaml:in:web-ep":     "inbound",
		"inst:service/fwd.yaml:out:local-web": "outbound",
	} {
		if got := nodeKinds[id]; got != wantKind {
			t.Fatalf("node %q kind = %q, want %q", id, got, wantKind)
		}
	}

	// Round-trip compile back to unified YAML and validate!
	compiled := CompileInstanceGraph(context.Background(), "", doc)
	if !compiled.Valid {
		t.Fatalf("CompileInstanceGraph(forward) failed: %+v", compiled.Issues)
	}
	if compiled.ServiceConfig.EffectiveEngine() != model.EngineForward {
		t.Fatalf("compiled engine = %q, want forward", compiled.ServiceConfig.EffectiveEngine())
	}
}

func TestBuildAndCompileInstanceGraph_NativeProxyEngine(t *testing.T) {
	sc := mustProxySC(t, "proxy-gw", &model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{
			{Tag: "mixed-in", Protocol: "mixed", Listen: "127.0.0.1:1080"},
			{Tag: "jp-ep", Protocol: "cluster", Endpoint: "egress:jp", Networks: []string{"tcp", "udp"}},
		},
		Outbounds: []model.ProxyOutboundConfig{
			{Tag: "hk-exit", Protocol: "cluster", Target: "egress:hk", Mode: "auto"},
			{Tag: "direct", Protocol: "direct", BlockPrivate: true},
			{Tag: "block", Protocol: "block"},
		},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "direct",
			Rules: []model.ProxyRouteRule{
				{Domains: []string{"suffix:example.com"}, Outbound: "hk-exit"},
				{CIDRs: []string{"10.0.0.0/8"}, Outbound: "block"},
			},
		},
	})

	doc := BuildInstanceGraph("service/proxy.yaml", sc, &model.ViewManagerLinkUnit{State: "ready"}, nil, nil)
	nodeKinds := make(map[string]string, len(doc.Nodes))
	nodeByID := make(map[string]model.GraphNode, len(doc.Nodes))
	for _, n := range doc.Nodes {
		nodeKinds[n.ID] = n.Kind
		nodeByID[n.ID] = n
	}
	if gotPort := nodeByID["inst:service/proxy.yaml:in:mixed-in"].Spec["port"]; gotPort != 1080 {
		t.Fatalf("proxy mixed inbound spec.port = %v, want 1080", gotPort)
	}

	for id, wantKind := range map[string]string{
		"inst:service/proxy.yaml":              "instance",
		"inst:service/proxy.yaml:in:mixed-in":  "inbound",
		"inst:service/proxy.yaml:ext:mixed-in": "external_client",
		"inst:service/proxy.yaml:in:jp-ep":     "inbound",
		"inst:service/proxy.yaml:router":       "router",
		"inst:service/proxy.yaml:out:hk-exit":  "outbound",
		"inst:service/proxy.yaml:out:direct":   "outbound",
		"inst:service/proxy.yaml:out:block":    "outbound",
		"peer:egress:hk":                       "peer",
	} {
		if got := nodeKinds[id]; got != wantKind {
			t.Fatalf("node %q kind = %q, want %q", id, got, wantKind)
		}
	}

	// Round-trip compile back to unified YAML and validate!
	compiled := CompileInstanceGraph(context.Background(), "", doc)
	if !compiled.Valid {
		t.Fatalf("CompileInstanceGraph(proxy) failed: %+v", compiled.Issues)
	}
	if compiled.ServiceConfig.EffectiveEngine() != model.EngineProxy {
		t.Fatalf("compiled engine = %q, want proxy", compiled.ServiceConfig.EffectiveEngine())
	}
}

func TestBuildInstancesGraph_IncludesNativeEnginesAndCascades(t *testing.T) {
	services := map[string]*model.ServiceConfig{
		"service/fwd.yaml": mustForwardSC(t, "fwd-1", nil, &model.ForwardConfig{
			Inbounds: []model.ForwardInboundConfig{
				{Tag: "in-proxy", Protocol: "listen", Listen: "127.0.0.1:15000", DefaultOutbound: "to-proxy"},
				{Tag: "in-nas", Protocol: "listen", Listen: "127.0.0.1:15001", DefaultOutbound: "to-nas"},
			},
			Outbounds: []model.ForwardOutboundConfig{
				{Tag: "to-proxy", Protocol: "direct", Target: "127.0.0.1:1080"},
				{Tag: "to-nas", Protocol: "cluster", Target: "service:nas"},
			},
		}),
		"service/proxy.yaml": mustProxySC(t, "proxy-1", &model.ProxyConfig{
			Inbounds: []model.ProxyInboundConfig{
				{Tag: "mixed-in", Protocol: "mixed", Listen: "127.0.0.1:1080"},
			},
			Outbounds: []model.ProxyOutboundConfig{
				{Tag: "hk", Protocol: "cluster", Target: "egress:hk"},
			},
		}),
	}

	doc := BuildInstancesGraph(nil, services, nil, nil)
	nodeByID := make(map[string]model.GraphNode, len(doc.Nodes))
	for _, n := range doc.Nodes {
		nodeByID[n.ID] = n
	}

	fwdNode, ok := nodeByID["inst:service/fwd.yaml"]
	if !ok {
		t.Fatalf("missing forward instance node")
	}
	if fwdNode.Spec["engine"] != model.EngineForward {
		t.Fatalf("forward node engine = %v, want forward", fwdNode.Spec["engine"])
	}
	if ins, _ := fwdNode.Spec["inbounds"].([]map[string]any); len(ins) != 2 {
		t.Fatalf("forward node inbounds count = %d, want 2", len(ins))
	}
	if outs, _ := fwdNode.Spec["outbounds"].([]map[string]any); len(outs) != 2 {
		t.Fatalf("forward node outbounds count = %d, want 2", len(outs))
	}

	proxyNode, ok := nodeByID["inst:service/proxy.yaml"]
	if !ok {
		t.Fatalf("missing proxy instance node")
	}
	if proxyNode.Spec["engine"] != model.EngineProxy {
		t.Fatalf("proxy node engine = %v, want proxy", proxyNode.Spec["engine"])
	}
	if ins, _ := proxyNode.Spec["inbounds"].([]map[string]any); len(ins) != 1 {
		t.Fatalf("proxy node inbounds count = %d, want 1", len(ins))
	}
	if outs, _ := proxyNode.Spec["outbounds"].([]map[string]any); len(outs) != 1 {
		t.Fatalf("proxy node outbounds count = %d, want 1", len(outs))
	}

	var sawCascade, sawFwdTunnel, sawProxyTunnel bool
	for _, e := range doc.Edges {
		if e.Kind == "cascade" && e.Source == "inst:service/fwd.yaml" && e.Target == "inst:service/proxy.yaml" {
			sawCascade = true
		}
		if e.Kind == "tunnel" && e.Source == "inst:service/fwd.yaml" && e.Target == "ext:target:service:nas" {
			sawFwdTunnel = true
		}
		if e.Kind == "tunnel" && e.Source == "inst:service/proxy.yaml" && e.Target == "ext:target:egress:hk" {
			sawProxyTunnel = true
		}
	}
	if !sawCascade || !sawFwdTunnel || !sawProxyTunnel {
		t.Fatalf("missing expected edges: cascade=%v fwdTunnel=%v proxyTunnel=%v (edges=%+v)", sawCascade, sawFwdTunnel, sawProxyTunnel, doc.Edges)
	}
}

func TestCompileInstanceGraph_PreservesXrayExtrasAndLogger(t *testing.T) {
	orig := &model.ServiceConfig{
		ConfigTag:  model.ConfigTagService,
		Enable:     true,
		InstanceID: "xray-dns-inst",
		Engine:     model.EngineXray,
		Inbounds: []map[string]any{
			{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 10808},
		},
		Outbounds: []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
		},
		Xray: map[string]any{
			"log":     map[string]any{"loglevel": "debug"},
			"dns":     map[string]any{"servers": []any{"1.1.1.1"}},
			"fakedns": []any{map[string]any{"ipPool": "198.18.0.0/15", "poolSize": 65535}},
			"policy":  map[string]any{"system": map[string]any{"statsInboundUplink": true}},
		},
		Logger: &model.LoggerConfig{
			LogLevel:    "DEBUG",
			LogFile:     "logs/xray.log",
			MaxSizeMB:   20,
			MaxBackups:  5,
			BufferLines: 512,
		},
	}

	// 1. Direct Build -> Compile round-trip preserves xray extras and logger.
	doc := BuildInstanceGraph("service/xray-dns.yaml", orig, nil, nil, nil)
	compiled := CompileInstanceGraph(context.Background(), "", doc)
	if !compiled.Valid {
		t.Fatalf("CompileInstanceGraph failed: %+v", compiled.Issues)
	}
	if compiled.ServiceConfig.Xray["dns"] == nil || compiled.ServiceConfig.Xray["fakedns"] == nil || compiled.ServiceConfig.Xray["policy"] == nil {
		t.Fatalf("expected xray dns/fakedns/policy preserved, got %+v", compiled.ServiceConfig.Xray)
	}
	if compiled.ServiceConfig.Logger == nil || compiled.ServiceConfig.Logger.LogFile != "logs/xray.log" || compiled.ServiceConfig.Logger.MaxSizeMB != 20 {
		t.Fatalf("expected logger preserved, got %+v", compiled.ServiceConfig.Logger)
	}

	// 2. Even if an L2 client omits xray/logger from the instance node Spec, preserveExistingInstanceMeta restores them.
	for i := range doc.Nodes {
		if doc.Nodes[i].Kind == "instance" {
			delete(doc.Nodes[i].Spec, "xray")
			delete(doc.Nodes[i].Spec, "logger")
		}
	}
	preserveExistingInstanceMeta(&doc, orig)
	compiled2 := CompileInstanceGraph(context.Background(), "", doc)
	if !compiled2.Valid {
		t.Fatalf("CompileInstanceGraph after preserveExistingInstanceMeta failed: %+v", compiled2.Issues)
	}
	if compiled2.ServiceConfig.Xray["dns"] == nil || compiled2.ServiceConfig.Logger == nil || compiled2.ServiceConfig.Logger.MaxBackups != 5 {
		t.Fatalf("expected existing xray/logger restored, got xray=%+v logger=%+v", compiled2.ServiceConfig.Xray, compiled2.ServiceConfig.Logger)
	}

	// 3. Native proxy/forward without logger and without an instance node in the submitted GraphDocument
	// must still inherit existing.EffectiveEngine() instead of falling back to xray.
	nativeNoLogger := mustProxySC(t, "proxy-no-logger", &model.ProxyConfig{
		Inbounds:  []model.ProxyInboundConfig{{Tag: "mixed-in", Protocol: "mixed", Listen: "127.0.0.1:10808"}},
		Outbounds: []model.ProxyOutboundConfig{{Tag: "direct", Protocol: "direct"}},
	})
	nativeDoc := BuildInstanceGraph("service/proxy-nolog.yaml", nativeNoLogger, nil, nil, nil)
	strippedNodes := make([]model.GraphNode, 0, len(nativeDoc.Nodes))
	for _, n := range nativeDoc.Nodes {
		if n.Kind != "instance" {
			strippedNodes = append(strippedNodes, n)
		}
	}
	nativeDoc.Nodes = strippedNodes
	preserveExistingInstanceMeta(&nativeDoc, nativeNoLogger)
	compiled3 := CompileInstanceGraph(context.Background(), "", nativeDoc)
	if !compiled3.Valid || compiled3.ServiceConfig.EffectiveEngine() != model.EngineProxy {
		t.Fatalf("expected native proxy without logger or instance node to preserve engine=proxy, valid=%v issues=%+v", compiled3.Valid, compiled3.Issues)
	}
}
