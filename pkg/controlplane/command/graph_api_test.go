package command_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestAPIv1GraphEndToEndCompileApplyLayoutAndSessions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatalf("mkdir service: %v", err)
	}

	apiLn, _ := net.Listen("tcp", "127.0.0.1:0")
	apiAddr := apiLn.Addr().String()
	_ = apiLn.Close()

	inLn, _ := net.Listen("tcp", "127.0.0.1:0")
	inPort := inLn.Addr().(*net.TCPAddr).Port
	_ = inLn.Close()

	const tok = "graph-api-token"
	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  bearerToken: %s
`, dir, tok)
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatalf("write manager.yaml: %v", err)
	}

	srvCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: apiAddr,
	})
	srv, err := command.Init(srvCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init: %v", err)
	}
	defer srv.Close()
	if err := srv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe: %v", err)
	}
	go func() { _ = srv.SDKServe() }()

	cliCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork:     "tcp",
		command.ArgAddress:     apiAddr,
		command.ArgBearerToken: tok,
	})

	// 1. Author a native Xray service strictly via GraphDocument (supporting standard Socks Xray clients!).
	enableTrue := true
	doc := model.GraphDocument{
		Version:    "1",
		Scope:      "instance",
		InstanceID: "graph-socks-app",
		Enable:     &enableTrue,
		Nodes: []model.GraphNode{
			{
				ID:       "in-socks",
				Kind:     "inbound",
				Label:    "socks-in",
				Position: &model.GraphPosition{X: 80, Y: 120},
				Spec: map[string]any{
					"tag":      "socks-in",
					"protocol": "socks",
					"listen":   "127.0.0.1",
					"port":     inPort,
					"settings": map[string]any{"udp": false},
				},
			},
			{
				ID:       "out-direct",
				Kind:     "outbound",
				Label:    "direct",
				Position: &model.GraphPosition{X: 380, Y: 120},
				Spec: map[string]any{
					"tag":      "direct",
					"protocol": "freedom",
				},
			},
		},
		Edges: []model.GraphEdge{
			{
				ID:     "e1",
				Source: "in-socks",
				Target: "out-direct",
				Kind:   "route",
				Spec: map[string]any{
					"type":       "field",
					"inboundTag": []any{"socks-in"},
				},
			},
		},
	}

	// Dry-run compile via POST /api/v1/graph/compile.
	var compiled model.GraphCompileResult
	if err := command.CallAPIv1JSON(cliCtx, http.MethodPost, "/api/v1/graph/compile", doc, &compiled); err != nil {
		t.Fatalf("POST /api/v1/graph/compile: %v", err)
	}
	if !compiled.Valid {
		t.Fatalf("expected valid graph compile, issues=%+v", compiled.Issues)
	}

	// Apply graph to service/from-graph.yaml with hot reload!
	var applyResp map[string]any
	if err := command.CallAPIv1JSON(cliCtx, http.MethodPut, "/api/v1/graph/instances/service/from-graph.yaml?reload=true", doc, &applyResp); err != nil {
		t.Fatalf("PUT /api/v1/graph/instances: %v", err)
	}

	// Wait for the graph-compiled instance to become ready.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		links := srv.SDK().LinkView()
		if len(links) == 1 && links[0].State == "ready" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	// Verify GET /api/v1/graph/topology reflects the live instance + external standard client node.
	var topo model.GraphDocument
	if err := command.CallAPIv1JSON(cliCtx, http.MethodGet, "/api/v1/graph/topology", nil, &topo); err != nil {
		t.Fatalf("GET /api/v1/graph/topology: %v", err)
	}
	hasExtClient := false
	for _, n := range topo.Nodes {
		if n.Kind == "external_client" {
			hasExtClient = true
		}
	}
	if !hasExtClient {
		t.Fatalf("expected external_client node in topology, got %+v", topo.Nodes)
	}

	// Verify layout persisted cleanly via GET /api/v1/graph/layout.
	var layout model.GraphLayout
	if err := command.CallAPIv1JSON(cliCtx, http.MethodGet, "/api/v1/graph/layout", nil, &layout); err != nil {
		t.Fatalf("GET /api/v1/graph/layout: %v", err)
	}
	if layout.Positions["in-socks"].X != 80 {
		t.Fatalf("expected persisted layout position X=80, got %+v", layout.Positions)
	}

	// Verify local-only GET /api/v1/sessions responds cleanly.
	var sessions []map[string]any
	if err := command.CallAPIv1JSON(cliCtx, http.MethodGet, "/api/v1/sessions", nil, &sessions); err != nil {
		t.Fatalf("GET /api/v1/sessions: %v", err)
	}

	// Verify POST /api/v1/graph/compile preserves existing native engine metadata (even without logger or instance node),
	// matching PUT /api/v1/graph/instances/{path}.
	nativeFwdYAML := `_nexxara: service
enable: false
instanceId: fwd-preview
engine: forward
inbounds:
  - tag: in1
    protocol: listen
    listen: 127.0.0.1:18090
outbounds:
  - tag: out1
    protocol: direct
    target: 127.0.0.1:9
`
	if err := command.CallAPIv1RawBody(cliCtx, http.MethodPut, "/api/v1/configs/item?path=service/fwd-preview.yaml", []byte(nativeFwdYAML), nil); err != nil {
		t.Fatalf("PUT native forward config: %v", err)
	}
	strippedFwdDoc := model.GraphDocument{
		Version:      "1",
		Scope:        "instance",
		InstancePath: "service/fwd-preview.yaml",
		InstanceID:   "fwd-preview",
		Nodes: []model.GraphNode{
			{ID: "in1", Kind: "inbound", Label: "in1", Spec: map[string]any{"tag": "in1", "protocol": "listen", "listen": "127.0.0.1:18090", "port": 18090}},
			{ID: "out1", Kind: "outbound", Label: "out1", Spec: map[string]any{"tag": "out1", "protocol": "direct", "target": "127.0.0.1:9"}},
		},
		Edges: []model.GraphEdge{
			{ID: "e1", Source: "in1", Target: "out1", Kind: "route"},
		},
	}
	var previewRes model.GraphCompileResult
	if err := command.CallAPIv1JSON(cliCtx, http.MethodPost, "/api/v1/graph/compile", strippedFwdDoc, &previewRes); err != nil {
		t.Fatalf("POST /api/v1/graph/compile (native forward): %v", err)
	}
	if !previewRes.Valid || previewRes.ServiceConfig == nil || previewRes.ServiceConfig.EffectiveEngine() != model.EngineForward {
		t.Fatalf("expected /compile preview to preserve engine=forward, valid=%v issues=%+v", previewRes.Valid, previewRes.Issues)
	}

	// Verify POST /api/v1/graph/mesh/compile compiles a multi-node mesh cleanly.
	var meshRes model.MeshCompileResult
	if err := command.CallAPIv1JSON(cliCtx, http.MethodPost, "/api/v1/graph/mesh/compile", model.MeshGraphSpec{
		Nodes: []model.MeshNodeSpec{
			{ID: "entry-a", PeerID: "peer-a", Role: "entry"},
			{ID: "egress-b", PeerID: "peer-b", Role: "egress"},
		},
		Links: []model.MeshLinkSpec{
			{FromNode: "entry-a", ToNode: "egress-b", Mode: "hybrid"},
		},
	}, &meshRes); err != nil {
		t.Fatalf("POST /api/v1/graph/mesh/compile: %v", err)
	}
	if !meshRes.Valid || len(meshRes.Nodes) != 2 {
		t.Fatalf("unexpected mesh compile result: %+v", meshRes)
	}
}
