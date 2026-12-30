package graph_test

import (
	"context"
	"testing"

	_ "github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestCompileInstanceGraph_BidirectionalBindEmptyRouteAndWarnings(t *testing.T) {
	// 1. Reversed bind edges (inbound -> transport AND transport -> outbound) + empty-spec inbound -> outbound route.
	doc := model.GraphDocument{
		Version:      "1",
		Scope:        "instance",
		InstancePath: "service/edge-bind.yaml",
		InstanceID:   "edge-bind-inst",
		Nodes: []model.GraphNode{
			{
				ID:    "tr:mesh",
				Kind:  "transport",
				Label: "mesh",
				Spec: map[string]any{
					"name": "mesh",
					"type": "nxrpc_forward",
					"key":  "0123456789abcdef0123456789abcdef",
					"networks": []any{
						map[string]any{"network": "tcp", "address": "127.0.0.1:19443"},
					},
				},
			},
			{
				ID:    "in:vless",
				Kind:  "inbound",
				Label: "vless-in",
				Spec: map[string]any{
					"tag":      "vless-in",
					"protocol": "vless",
					"settings": map[string]any{
						"clients":    []any{map[string]any{"id": "11111111-1111-4111-8111-111111111111"}},
						"decryption": "none",
					},
				},
			},
			{
				ID:    "out:peer",
				Kind:  "outbound",
				Label: "peer-out",
				Spec: map[string]any{
					"tag":      "peer-out",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{
							map[string]any{
								"address": "peer-dst",
								"port":    443,
								"users":   []any{map[string]any{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none"}},
							},
						},
					},
				},
			},
			{
				ID:    "peer:dst",
				Kind:  "peer",
				Label: "peer-dst",
				Spec:  map[string]any{"peerId": "peer-dst"},
			},
		},
		Edges: []model.GraphEdge{
			// Reversed inbound -> transport bind edge!
			{ID: "e-bind-in", Source: "in:vless", Target: "tr:mesh", Kind: "bind"},
			// Reversed transport -> outbound bind edge!
			{ID: "e-bind-out", Source: "tr:mesh", Target: "out:peer", Kind: "bind"},
			// Tunnel edge should still enrich reversed-bound outbound target!
			{ID: "e-tun", Source: "tr:mesh", Target: "peer:dst", Kind: "tunnel"},
			// Empty-spec inbound -> outbound route edge should synthesize a field rule!
			{ID: "e-route", Source: "in:vless", Target: "out:peer", Kind: "route"},
		},
	}

	res := graph.CompileInstanceGraph(context.Background(), "", doc)
	if !res.Valid {
		t.Fatalf("expected valid compile for bidirectional bind graph, issues=%+v", res.Issues)
	}
	if len(res.Issues) != 0 {
		t.Fatalf("expected 0 warnings for clean graph, got %+v", res.Issues)
	}

	native := res.ServiceConfig.EffectiveNativeXray()
	in0 := native["inbounds"].([]any)[0].(map[string]any)
	inNex := in0["streamSettings"].(map[string]any)["nexxaraSettings"].(map[string]any)
	if inNex["endpoint"] != "mesh" {
		t.Fatalf("expected reversed inbound->transport bind to set endpoint=mesh, got %+v", inNex)
	}
	out0 := native["outbounds"].([]any)[0].(map[string]any)
	outNex := out0["streamSettings"].(map[string]any)["nexxaraSettings"].(map[string]any)
	if outNex["endpoint"] != "mesh" || outNex["target"] != "peer-dst" {
		t.Fatalf("expected reversed transport->outbound bind + tunnel enrich to set endpoint=mesh target=peer-dst, got %+v", outNex)
	}

	routing, ok := native["routing"].(map[string]any)
	if !ok {
		t.Fatalf("expected synthesized routing block from empty-spec inbound->outbound route edge")
	}
	rules, _ := routing["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("expected 1 synthesized routing rule, got %+v", rules)
	}
	rule0 := rules[0].(map[string]any)
	if rule0["type"] != "field" || rule0["outboundTag"] != "peer-out" {
		t.Fatalf("unexpected synthesized rule: %+v", rule0)
	}
}

func TestCompileInstanceGraph_RouterStaleRuleClearAndDanglingWarnings(t *testing.T) {
	// Deleting all router -> outbound rule edges while keeping inbound -> router dispatch clears stale router.spec.rules.
	doc := model.GraphDocument{
		Version:      "1",
		Scope:        "instance",
		InstancePath: "service/edge-router.yaml",
		InstanceID:   "edge-router",
		Nodes: []model.GraphNode{
			{
				ID:    "in:socks",
				Kind:  "inbound",
				Label: "socks-in",
				Spec: map[string]any{
					"tag":      "socks-in",
					"protocol": "socks",
					"listen":   "127.0.0.1",
					"port":     10808,
					"settings": map[string]any{"udp": true},
				},
			},
			{
				ID:    "router:main",
				Kind:  "router",
				Label: "Router",
				Spec: map[string]any{
					"domainStrategy": "AsIs",
					"rules": []any{
						map[string]any{"type": "field", "inboundTag": []any{"socks-in"}, "outboundTag": "direct"},
					},
				},
			},
			{
				ID:    "out:direct",
				Kind:  "outbound",
				Label: "direct",
				Spec:  map[string]any{"tag": "direct", "protocol": "freedom"},
			},
		},
		Edges: []model.GraphEdge{
			// Visual dispatch edge: valid, must NOT produce a warning, and triggers stale rule clear when no rule edges exist.
			{ID: "e-dispatch", Source: "in:socks", Target: "router:main", Kind: "route"},
			// Dangling bind edge + dangling route edge -> should surface warning issues!
			{ID: "e-bad-bind", Source: "ghost:a", Target: "ghost:b", Kind: "bind"},
			{ID: "e-bad-route", Source: "router:main", Target: "ghost:out", Kind: "route"},
		},
	}

	res := graph.CompileInstanceGraph(context.Background(), "", doc)
	if !res.Valid {
		t.Fatalf("expected valid compile with warnings, issues=%+v", res.Issues)
	}
	if len(res.Issues) != 2 {
		t.Fatalf("expected exactly 2 warnings (bad-bind + bad-route, zero warning on inbound->router dispatch), got %+v", res.Issues)
	}
	for _, iss := range res.Issues {
		if iss.Level != "warning" {
			t.Fatalf("expected warning severity, got %+v", iss)
		}
	}
	native := res.ServiceConfig.EffectiveNativeXray()
	routing := native["routing"].(map[string]any)
	if _, hasRules := routing["rules"]; hasRules {
		t.Fatalf("expected stale router.spec.rules cleared after deleting all rule edges, got %+v", routing["rules"])
	}
}

func TestCompileInstanceGraph_TunnelBeforeBindAndAsymmetricDanglingBind(t *testing.T) {
	doc := model.GraphDocument{
		Scope:        "instance",
		InstancePath: "service/order-test.yaml",
		InstanceID:   "order-test",
		Nodes: []model.GraphNode{
			{
				ID:    "in:socks",
				Kind:  "inbound",
				Label: "socks-in",
				Spec: map[string]any{
					"tag":      "socks-in",
					"listen":   "127.0.0.1",
					"port":     10809,
					"protocol": "socks",
					"settings": map[string]any{"udp": true},
				},
			},
			{
				ID:    "out:vless",
				Kind:  "outbound",
				Label: "vless-out",
				Spec: map[string]any{
					"tag":      "vless-out",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{
							map[string]any{
								"address": "127.0.0.1",
								"port":    443,
								"users": []any{
									map[string]any{
										"id":         "22222222-2222-2222-2222-222222222222",
										"encryption": "none",
									},
								},
							},
						},
					},
				},
			},
			{
				ID:    "tr:out",
				Kind:  "transport",
				Label: "p2p-out",
				Spec: map[string]any{
					"name": "p2p-out",
					"type": "nxrpc_forward",
					"key":  "0123456789abcdef0123456789abcdef",
					"networks": []any{
						map[string]any{"network": "tcp", "address": "127.0.0.1:19444"},
					},
				},
			},
			{
				ID:    "peer:egress",
				Kind:  "peer",
				Label: "egress-1",
				Spec:  map[string]any{"peerId": "egress:jp"},
			},
		},
		Edges: []model.GraphEdge{
			// Tunnel edge appears BEFORE bind edge; two-pass wiring must still enrich target.
			{ID: "e-tunnel-first", Source: "tr:out", Target: "peer:egress", Kind: "tunnel"},
			{ID: "e-bind-second", Source: "tr:out", Target: "out:vless", Kind: "bind"},
			// Dangling bind to an existing inbound (ghost -> in:socks) and outbound -> inbound bind must emit warnings, not corrupt streamSettings.
			{ID: "e-dangling-in", Source: "ghost:tr", Target: "in:socks", Kind: "bind"},
			{ID: "e-out-to-in", Source: "out:vless", Target: "in:socks", Kind: "bind"},
		},
	}

	res := graph.CompileInstanceGraph(context.Background(), "", doc)
	if !res.Valid {
		t.Fatalf("expected valid compile, issues=%+v", res.Issues)
	}
	if len(res.Issues) != 2 {
		t.Fatalf("expected 2 bind warnings for ghost->inbound and outbound->inbound, got %+v", res.Issues)
	}
	native := res.ServiceConfig.EffectiveNativeXray()
	in0 := native["inbounds"].([]any)[0].(map[string]any)
	if _, corrupted := in0["streamSettings"]; corrupted {
		t.Fatalf("dangling/invalid bind edges must not corrupt inbound streamSettings: %+v", in0["streamSettings"])
	}
	out0 := native["outbounds"].([]any)[0].(map[string]any)
	outNex := out0["streamSettings"].(map[string]any)["nexxaraSettings"].(map[string]any)
	if outNex["endpoint"] != "p2p-out" || outNex["target"] != "egress:jp" {
		t.Fatalf("expected tunnel-before-bind target enrichment, got %+v", outNex)
	}
}

func BenchmarkCompileInstanceGraph(b *testing.B) {
	doc := model.GraphDocument{
		Scope:        "instance",
		InstancePath: "service/bench.yaml",
		InstanceID:   "bench-inst",
		Nodes: []model.GraphNode{
			{
				ID:    "in:socks",
				Kind:  "inbound",
				Label: "socks-in",
				Spec: map[string]any{
					"tag":      "socks-in",
					"listen":   "127.0.0.1",
					"port":     10808,
					"protocol": "socks",
					"settings": map[string]any{"udp": true},
				},
			},
			{
				ID:    "out:direct",
				Kind:  "outbound",
				Label: "direct",
				Spec:  map[string]any{"tag": "direct", "protocol": "freedom"},
			},
		},
		Edges: []model.GraphEdge{
			{ID: "e-route", Source: "in:socks", Target: "out:direct", Kind: "route"},
		},
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res := graph.CompileInstanceGraph(ctx, "", doc)
		if !res.Valid {
			b.Fatalf("compile failed: %+v", res.Issues)
		}
	}
}
