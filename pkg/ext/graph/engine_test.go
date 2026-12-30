package graph_test

import (
	"context"
	"strings"
	"testing"

	_ "github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter" // register native Xray validator
	"github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestInstanceGraphRoundTripAndStandardXrayClientIngress(t *testing.T) {
	// Native Xray service accepting standard upstream Xray clients (Trojan TCP + Socks)
	// and forwarding over the node-shared cluster data bus.
	yamlCfg := `_nexxara: service
enable: true
instanceId: edge-gw
engine: xray
xray:
  log:
    loglevel: warning
inbounds:
  - tag: trojan-in
    protocol: trojan
    listen: 0.0.0.0
    port: 8443
    settings:
      clients:
        - password: standard-xray-client-pass
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 1080
    settings:
      udp: true
outbounds:
  - tag: to-exit
    protocol: vless
    settings:
      vnext:
        - address: peer-exit-01
          port: 443
          users:
            - id: 11111111-2222-3333-4444-555555555555
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        backend: cluster
        endpoint: mesh
        target: peer-exit-01
        mode: hybrid
  - tag: direct
    protocol: freedom
routing:
  domainStrategy: AsIs
  rules:
    - type: field
      inboundTag: [trojan-in, socks-in]
      outboundTag: to-exit
`
	var sc model.ServiceConfig
	if err := model.LoadConfig(context.Background(), []byte(yamlCfg), &sc); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := sc.Checkout(context.Background()); err != nil {
		t.Fatalf("Checkout: %v", err)
	}

	// 1. Derive visual + editable graph from native Xray config.
	doc := graph.BuildInstanceGraph("service/edge-gw.yaml", &sc, nil, []model.DiagPeerStatus{
		{PeerID: "peer-exit-01", State: "DIRECT_ACTIVE", ActivePath: "direct_udp", DirectRTTMs: 14},
	}, nil)

	var hasExternalClient, hasTunnelEdge, hasRouter bool
	for _, n := range doc.Nodes {
		if n.Kind == "external_client" {
			hasExternalClient = true
		}
		if n.Kind == "router" {
			hasRouter = true
		}
	}
	for _, e := range doc.Edges {
		if e.Kind == "tunnel" && e.Target == "peer:peer-exit-01" {
			hasTunnelEdge = true
		}
	}
	if !hasExternalClient || !hasTunnelEdge || !hasRouter {
		t.Fatalf("missing expected graph elements: externalClient=%v tunnel=%v router=%v", hasExternalClient, hasTunnelEdge, hasRouter)
	}

	// 2. Compile editable graph back to native Xray YAML & validate via official Xray infra/conf.
	compiled := graph.CompileInstanceGraph(context.Background(), "", doc)
	if !compiled.Valid {
		t.Fatalf("CompileInstanceGraph failed: %+v", compiled.Issues)
	}
	if !strings.Contains(compiled.ServiceYAML, "trojan-in") || !strings.Contains(compiled.ServiceYAML, "nexxara") {
		t.Fatalf("unexpected compiled YAML:\n%s", compiled.ServiceYAML)
	}

	// 3. Layout save & load via os.Root.
	dir := t.TempDir()
	wantLayout := &model.GraphLayout{
		Positions: map[string]model.GraphPosition{
			"inst:service/edge-gw.yaml:in:trojan-in": {X: 100, Y: 220},
		},
		Notes: map[string]string{"inst:service/edge-gw.yaml": "Standard Xray clients ingress"},
	}
	if err := graph.SaveLayout(dir, wantLayout); err != nil {
		t.Fatalf("SaveLayout: %v", err)
	}
	gotLayout, err := graph.LoadLayout(dir)
	if err != nil {
		t.Fatalf("LoadLayout: %v", err)
	}
	if gotLayout.Positions["inst:service/edge-gw.yaml:in:trojan-in"].X != 100 {
		t.Fatalf("layout mismatch: %+v", gotLayout)
	}
}

func TestMeshGraphCompileMultiNodeWithStandardXrayClientAndRestrictedEgress(t *testing.T) {
	spec := model.MeshGraphSpec{
		DefaultMode: "hybrid",
		Nodes: []model.MeshNodeSpec{
			{
				ID:     "edge-entry",
				PeerID: "peer-edge-111",
				Role:   "gateway",
				// Standard Xray clients (e.g. v2rayN / Shadowrocket / Clash) connect here directly!
				ExternalInbounds: []map[string]any{
					{
						"tag":      "standard-vless-in",
						"protocol": "vless",
						"listen":   "0.0.0.0",
						"port":     443,
						"settings": map[string]any{
							"clients":    []any{map[string]any{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}},
							"decryption": "none",
						},
					},
				},
			},
			{
				ID:     "egress-hk",
				PeerID: "peer-egress-222",
				Role:   "egress",
			},
			{
				ID:          "private-egress",
				PeerID:      "peer-private-333",
				Role:        "egress",
				Tier:        model.ClusterTierMember,
				Infra:       []string{model.ClusterInfraHop, "hop", " "},
				Exports:     []model.ClusterExport{{Kind: model.ClusterExportService, Name: "corp-db", Address: "192.168.1.10", Port: 8080}},
				Tags:        []string{"lan", "rack-a", "lan"},
				AllowIPs:    []string{"192.168.1.10/32"},
				AllowPorts:  "22,8080",
				DefaultDeny: true,
			},
		},
		Links: []model.MeshLinkSpec{
			{FromNode: "edge-entry", ToNode: "egress-hk", Mode: "hybrid"},
			{FromNode: "edge-entry", ToNode: "private-egress", Mode: "p2p_only"},
		},
	}

	res := graph.CompileMeshGraph(spec)
	if !res.Valid {
		t.Fatalf("CompileMeshGraph failed: %+v", res.Issues)
	}
	if len(res.Nodes) != 3 {
		t.Fatalf("expected 3 compiled nodes, got %d", len(res.Nodes))
	}
	if !strings.Contains(res.Nodes["edge-entry"].ServiceYAML, "standard-vless-in") {
		t.Fatalf("expected standard Xray client inbound on edge-entry:\n%s", res.Nodes["edge-entry"].ServiceYAML)
	}
	if !strings.Contains(res.Nodes["private-egress"].ServiceYAML, "cluster") || !strings.Contains(res.Nodes["private-egress"].ServiceYAML, "block") {
		t.Fatalf("expected cluster backend and default-deny block rule on private-egress:\n%s", res.Nodes["private-egress"].ServiceYAML)
	}
	pe := res.Nodes["private-egress"]
	if pe.Role != "egress" || pe.Tier != model.ClusterTierMember || len(pe.Infra) != 1 || pe.Infra[0] != "hop" || len(pe.Exports) != 1 || pe.Exports[0].Name != "corp-db" {
		t.Fatalf("expected clean tier/infra/exports on compiled node, got role=%q tier=%q infra=%v exports=%+v", pe.Role, pe.Tier, pe.Infra, pe.Exports)
	}
	if len(pe.Tags) != 2 || pe.Tags[0] != "lan" || pe.Tags[1] != "rack-a" {
		t.Fatalf("expected deduplicated tags on compiled node, got tags=%v", pe.Tags)
	}

	// Verify strict role validation rejects removed/unknown roles without aliases.
	for _, badRole := range []string{"nas", "exit", "client", "internal", ""} {
		badRes := graph.CompileMeshGraph(model.MeshGraphSpec{
			Nodes: []model.MeshNodeSpec{{ID: "bad", PeerID: "peer-bad", Role: badRole}},
		})
		if badRes.Valid {
			t.Fatalf("expected role %q to be rejected", badRole)
		}
	}

	// Verify path traversal and unsafe identifiers in node IDs, keyPaths, and outlets are rejected.
	for _, badNode := range []model.MeshNodeSpec{
		{ID: "../escape", PeerID: "p1", Role: "entry"},
		{ID: "bad/id", PeerID: "p1", Role: "entry"},
		{ID: "ok-node", PeerID: "p1", Role: "egress", KeyPath: "../../etc/passwd"},
		{ID: "ok-node", PeerID: "p1", Role: "egress", Outlets: []model.MeshOutletSpec{{Name: "a#b"}}},
	} {
		badRes := graph.CompileMeshGraph(model.MeshGraphSpec{
			Nodes: []model.MeshNodeSpec{badNode},
		})
		if badRes.Valid {
			t.Fatalf("expected unsafe mesh node spec %+v to be rejected", badNode)
		}
	}
}

func TestCompileInstanceLink_PreservesExistingNativeXrayConfig(t *testing.T) {
	fromOrig := &model.ServiceConfig{
		ConfigTag: model.ConfigTagService,
		Enable:    true,
		Engine:    model.EngineXray,
		Inbounds: []map[string]any{
			{"tag": "existing-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10808},
		},
		Outbounds: []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
		},
	}
	toOrig := &model.ServiceConfig{
		ConfigTag: model.ConfigTagService,
		Enable:    true,
		Engine:    model.EngineXray,
		Inbounds: []map[string]any{
			{"tag": "existing-http", "protocol": "http", "listen": "127.0.0.1", "port": 10809},
		},
		Outbounds: []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
		},
	}
	dryRun := true
	res := graph.CompileInstanceLink(context.Background(), t.TempDir(), model.InstanceLinkRequest{
		FromPath:   "service/from.yaml",
		ToPath:     "service/to.yaml",
		LinkType:   "nxrpc_forward",
		ListenAddr: "127.0.0.1:19443",
		NodeName:   "link-keep",
		DryRun:     &dryRun,
	}, fromOrig, toOrig)
	if !res.Valid {
		t.Fatalf("CompileInstanceLink failed: %+v", res.Issues)
	}
	if !strings.Contains(res.From.ServiceYAML, "existing-socks") {
		t.Fatalf("CompileInstanceLink wiped existing from inbound:\n%s", res.From.ServiceYAML)
	}
	if !strings.Contains(res.To.ServiceYAML, "existing-http") {
		t.Fatalf("CompileInstanceLink wiped existing to inbound:\n%s", res.To.ServiceYAML)
	}
}
