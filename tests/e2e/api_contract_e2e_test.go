package e2e_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	cgraph "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/sdk"
)

// TestE2E_OpenAPIContractIntegrity validates that every $ref in api/openapi.yaml resolves,
// proxy/{subpath} declares all CRUD methods, and Graph enums include cluster_node/cluster_seed/federation.
func TestE2E_OpenAPIContractIntegrity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	comps, _ := doc["components"].(map[string]any)
	schemas, _ := comps["schemas"].(map[string]any)
	if len(schemas) < 30 {
		t.Fatalf("expected comprehensive component schemas (>=30), got %d", len(schemas))
	}

	// Recursively verify every $ref resolves under #/components/schemas/.
	var walkRefs func(v any)
	walkRefs = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				name := strings.TrimPrefix(ref, "#/components/schemas/")
				if _, exists := schemas[name]; !exists {
					t.Errorf("broken $ref %q in openapi.yaml", ref)
				}
			}
			for _, child := range x {
				walkRefs(child)
			}
		case []any:
			for _, child := range x {
				walkRefs(child)
			}
		}
	}
	walkRefs(doc)

	// Verify proxy/{subpath} declares get, post, put, delete.
	paths, _ := doc["paths"].(map[string]any)
	proxyItem, _ := paths["/api/v1/cluster/nodes/{peerId}/proxy/{subpath}"].(map[string]any)
	for _, m := range []string{"get", "post", "put", "delete"} {
		if _, ok := proxyItem[m]; !ok {
			t.Errorf("openapi proxy path missing HTTP method %q", m)
		}
	}

	// Verify every JSON 200 response carries a content schema.
	for p, pi := range paths {
		pm, _ := pi.(map[string]any)
		for method, op := range pm {
			if method == "parameters" {
				continue
			}
			opm, _ := op.(map[string]any)
			resps, _ := opm["responses"].(map[string]any)
			if r200, ok := resps["200"].(map[string]any); ok {
				if _, hasContent := r200["content"]; !hasContent {
					t.Errorf("openapi %s %s 200 response missing content schema", strings.ToUpper(method), p)
				}
			}
		}
	}

	// Verify GraphNode, Cluster, and MeshNodeSpec schemas align with the 3-tier (seed/member/leaf) baseline.
	txt := string(raw)
	for _, kw := range []string{"cluster_seed", "cluster_member", "cluster_leaf", "federation", "STREAMING_NOT_SUPPORTED", "viaNodes", "targetEndpoint", "defaultDeny", "ClusterExport", "ClusterCapabilityGrant", "/api/v1/cluster/grant", "/api/v1/cluster/policy", "[entry, transit, egress, gateway]"} {
		if !strings.Contains(txt, kw) {
			t.Errorf("openapi.yaml missing expected keyword %q", kw)
		}
	}
}

// TestE2E_RawConfigCheckoutWithETagAndOptimisticLock validates raw YAML checkout and ETag optimistic locking.
func TestE2E_RawConfigCheckoutWithETagAndOptimisticLock(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	origYAML := "# Preserve this comment!\n_nexxara: service\nenable: false\ninstanceId: raw-demo\n"
	if err := os.WriteFile(filepath.Join(dir, "service", "raw.yaml"), []byte(origYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "raw-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer node.Stop()

	base := "http://" + node.Addr()
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/configs/item?path=service/raw.yaml&raw=true", nil)
	req.Header.Set("Authorization", "Bearer raw-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("raw GET status=%d body=%s", resp.StatusCode, string(body))
	}
	if string(body) != origYAML {
		t.Fatalf("raw YAML altered:\ngot:  %q\nwant: %q", string(body), origYAML)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" || resp.Header.Get("X-Config-Path") != "service/raw.yaml" {
		t.Fatalf("missing ETag=%q or X-Config-Path=%q", etag, resp.Header.Get("X-Config-Path"))
	}

	// Mismatched If-Match must return 412 Precondition Failed.
	putBad, _ := http.NewRequest(http.MethodPut, base+"/api/v1/configs/item?path=service/raw.yaml", strings.NewReader(origYAML))
	putBad.Header.Set("Authorization", "Bearer raw-tok")
	putBad.Header.Set("If-Match", `"sha256-stale"`)
	badResp, err := http.DefaultClient.Do(putBad)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale ETag, got %d", badResp.StatusCode)
	}

	// Matching If-Match succeeds and returns updated ETag.
	updatedYAML := origYAML + "# second comment\n"
	putOK, _ := http.NewRequest(http.MethodPut, base+"/api/v1/configs/item?path=service/raw.yaml", strings.NewReader(updatedYAML))
	putOK.Header.Set("Authorization", "Bearer raw-tok")
	putOK.Header.Set("If-Match", etag)
	okResp, err := http.DefaultClient.Do(putOK)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on matching ETag, got %d", okResp.StatusCode)
	}
	if okResp.Header.Get("ETag") == "" || okResp.Header.Get("ETag") == etag {
		t.Fatalf("expected refreshed ETag after save, got %q", okResp.Header.Get("ETag"))
	}
}

// TestE2E_ClusterProxyRejectsStreamingEndpoints validates that cluster proxy rejects streaming endpoints.
func TestE2E_ClusterProxyRejectsStreamingEndpoints(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "proxy-tok"},
			Identity: &model.IdentityConfig{ClusterToken: "tok"},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "proxy-guard-test",
				NodeName:    "seed-1",
				Tier:        model.ClusterTierSeed,
				Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer node.Stop()

	base := "http://" + node.Addr()
	// Discover local cluster peerId.
	stReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/cluster/status", nil)
	stReq.Header.Set("Authorization", "Bearer proxy-tok")
	stResp, err := http.DefaultClient.Do(stReq)
	if err != nil {
		t.Fatal(err)
	}
	var st model.ClusterStatusView
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	stResp.Body.Close()

	for _, sub := range []string{"events", "events/", "coordinator/events", "logs?follow=true", "instances/service/app.yaml/logs?follow=true", "instances/service/app.yaml/logs/?follow=1"} {
		req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/cluster/nodes/"+st.LocalPeerID+"/proxy/"+sub, nil)
		req.Header.Set("Authorization", "Bearer proxy-tok")
		req.Header.Set("X-Target-Authorization", "Bearer proxy-tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		bs, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented || !strings.Contains(string(bs), "STREAMING_NOT_SUPPORTED") {
			t.Fatalf("proxy %s: expected 501 STREAMING_NOT_SUPPORTED, got %d %s", sub, resp.StatusCode, string(bs))
		}
	}

	// Synchronous structured log snapshot queries (/logs without follow=true) MUST succeed over cluster proxy.
	logReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/cluster/nodes/"+st.LocalPeerID+"/proxy/logs?tail=50", nil)
	logReq.Header.Set("Authorization", "Bearer proxy-tok")
	logReq.Header.Set("X-Target-Authorization", "Bearer proxy-tok")
	logResp, err := http.DefaultClient.Do(logReq)
	if err != nil {
		t.Fatal(err)
	}
	var snap model.LogSnapshot
	if err := json.NewDecoder(logResp.Body).Decode(&snap); err != nil {
		logResp.Body.Close()
		t.Fatalf("decode proxied LogSnapshot: %v", err)
	}
	logResp.Body.Close()
	if logResp.StatusCode != http.StatusOK || snap.Source != "node" || snap.Capacity <= 0 {
		t.Fatalf("proxy /logs snapshot failed: status=%d snap=%+v", logResp.StatusCode, snap)
	}
	_ = cluster.ErrNodeRevoked
}

// TestE2E_MeshGraphCompile_Transit0x05_And_MultiOutlet0x06 validates transit and multi-outlet mesh compilation.
func TestE2E_MeshGraphCompile_Transit0x05_And_MultiOutlet0x06(t *testing.T) {
	idEntry, _ := identity.Generate()
	idTransit, _ := identity.Generate()
	idEgress, _ := identity.Generate()

	res := cgraph.CompileMeshGraph(model.MeshGraphSpec{
		DefaultMode: "hybrid",
		Nodes: []model.MeshNodeSpec{
			{ID: "edge", PeerID: idEntry.PeerID, Role: "entry"},
			{ID: "relay-hop", PeerID: idTransit.PeerID, Role: "transit"},
			{
				ID:     "corp-egress",
				PeerID: idEgress.PeerID,
				Role:   "egress",
				Outlets: []model.MeshOutletSpec{
					{Name: "db-outlet", AllowIPs: []string{"10.0.1.10/32"}, AllowPorts: "5432", DefaultDeny: true},
				},
			},
		},
		Links: []model.MeshLinkSpec{
			{
				FromNode:       "edge",
				ToNode:         "corp-egress",
				ViaNodes:       []string{"relay-hop"},
				TargetEndpoint: "db-outlet",
				Mode:           "hybrid",
			},
		},
	})
	if !res.Valid {
		t.Fatalf("expected valid mesh compile, got issues: %+v", res.Issues)
	}

	edgeYAML := res.Nodes["edge"].ServiceYAML
	wantChainTarget := "chain:" + idTransit.PeerID + "," + idEgress.PeerID + "#db-outlet"
	if !strings.Contains(edgeYAML, wantChainTarget) {
		t.Fatalf("expected edge YAML to contain 0x05+0x06 target %q:\n%s", wantChainTarget, edgeYAML)
	}

	transitRT := res.Nodes["relay-hop"].ClusterRuntimeYAML
	if !strings.Contains(transitRT, "hop") {
		t.Fatalf("expected transit node clusterRuntimeYaml to enable hop capability:\n%s", transitRT)
	}

	srvYAML := res.Nodes["corp-egress"].ServiceYAML
	if !strings.Contains(srvYAML, "mesh#db-outlet") || !strings.Contains(srvYAML, "10.0.1.10/32") || !strings.Contains(srvYAML, "block") {
		t.Fatalf("expected egress node YAML to expose mesh#db-outlet with allowlist and default-deny block:\n%s", srvYAML)
	}
}
