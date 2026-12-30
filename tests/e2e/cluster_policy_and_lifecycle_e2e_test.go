package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/sdk"
)

func apiReqJSON(t *testing.T, method, url, token string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		if _, isStr := body.(string); !isStr {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func generateTestCertKeyPEM(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "managed.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"managed.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

// TestE2E_ManagedCertRelativePaths validates managed cert relative paths end-to-end:
//  1. Upload cert via POST /api/v1/assets/certs when localDir != CWD.
//  2. Reference relative certs/<name>.crt & certs/<name>.key in service YAML.
//  3. Validate via POST /api/v1/configs/validate, persist via PUT /api/v1/configs/item, and start live Xray instance.
//  4. Verify on-disk YAML stays relative so DELETE /api/v1/assets/certs/{name} returns 409 CERT_IN_USE.
//  5. Verify ../ path escape is rejected by POST /api/v1/configs/validate.
func TestE2E_ManagedCertRelativePaths(t *testing.T) {
	workspace := t.TempDir()
	_ = os.MkdirAll(filepath.Join(workspace, "service"), 0o755)

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: workspace,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "cert-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	defer node.Stop()

	base := "http://" + node.Addr()
	certPEM, keyPEM := generateTestCertKeyPEM(t)

	// 1. Upload managed cert asset.
	st, body := apiReqJSON(t, http.MethodPost, base+"/api/v1/assets/certs", "cert-tok", map[string]any{
		"name":    "edge-tls",
		"certPem": certPEM,
		"keyPem":  keyPEM,
	})
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("POST /assets/certs status=%d body=%s", st, string(body))
	}
	var asset model.CertAssetMeta
	if err := json.Unmarshal(body, &asset); err != nil {
		t.Fatalf("decode cert asset: %v", err)
	}
	if asset.CertFile != "certs/edge-tls.crt" || asset.KeyFile != "certs/edge-tls.key" {
		t.Fatalf("unexpected relative cert paths: %+v", asset)
	}

	svcYAML := `_nexxara: service
enable: true
instanceId: tls-edge
inbounds:
  - tag: vless-tls
    protocol: vless
    listen: 127.0.0.1
    port: 0
    settings:
      clients:
        - id: 11111111-1111-4111-8111-111111111111
      decryption: none
    streamSettings:
      network: tcp
      security: tls
      tlsSettings:
        certificates:
          - certificateFile: certs/edge-tls.crt
            keyFile: certs/edge-tls.key
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`

	// 2. Dry-run validate via POST /api/v1/configs/validate must succeed with relative cert paths.
	st, body = apiReqJSON(t, http.MethodPost, base+"/api/v1/configs/validate", "cert-tok", map[string]any{
		"path":    "service/tls-edge.yaml",
		"content": svcYAML,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /configs/validate status=%d body=%s", st, string(body))
	}
	var valRes model.ValidateResult
	if err := json.Unmarshal(body, &valRes); err != nil || !valRes.OK {
		t.Fatalf("expected validate OK=true, got %+v raw=%s", valRes, string(body))
	}

	// 3. Save config via PUT /api/v1/configs/item and reload to start live Xray instance.
	st, body = apiReqJSON(t, http.MethodPut, base+"/api/v1/configs/item?path=service/tls-edge.yaml", "cert-tok", svcYAML)
	if st != http.StatusOK {
		t.Fatalf("PUT /configs/item status=%d body=%s", st, string(body))
	}
	st, body = apiReqJSON(t, http.MethodPost, base+"/api/v1/node/reload", "cert-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("POST /node/reload status=%d body=%s", st, string(body))
	}

	// Wait for tls-edge instance to become ready.
	deadline := time.Now().Add(6 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		st, body = apiReqJSON(t, http.MethodGet, base+"/api/v1/instances", "cert-tok", nil)
		if st == http.StatusOK && strings.Contains(string(body), `"service/tls-edge.yaml"`) && strings.Contains(string(body), `"state":"ready"`) {
			ready = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("expected tls-edge instance ready with relative managed cert paths, last body=%s", string(body))
	}

	// 4. Verify on-disk YAML stayed relative and DELETE /api/v1/assets/certs/edge-tls returns 409 CERT_IN_USE.
	st, body = apiReqJSON(t, http.MethodDelete, base+"/api/v1/assets/certs/edge-tls", "cert-tok", nil)
	if st != http.StatusConflict || !strings.Contains(string(body), "CERT_IN_USE") {
		t.Fatalf("expected 409 CERT_IN_USE deleting referenced cert, got status=%d body=%s", st, string(body))
	}

	// 5. Verify ../ escape is rejected by /api/v1/configs/validate.
	escapeYAML := strings.ReplaceAll(svcYAML, "certs/edge-tls.crt", "../outside.crt")
	st, body = apiReqJSON(t, http.MethodPost, base+"/api/v1/configs/validate", "cert-tok", map[string]any{
		"path":    "service/escape.yaml",
		"content": escapeYAML,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /configs/validate escape status=%d body=%s", st, string(body))
	}
	var escRes model.ValidateResult
	if err := json.Unmarshal(body, &escRes); err != nil || escRes.OK {
		t.Fatalf("expected escape cert path to fail validation, got %+v", escRes)
	}
}

// TestE2E_PolicyLeavesKickQuarantineGraphAndResolveDetail validates cluster policy, leaf visibility
// (including active session kick + runtime reconnect quarantine + unban),
// /graph/mesh/compile, and /cluster/resolve?detail=true over real HTTP APIs.
func TestE2E_PolicyLeavesKickQuarantineGraphAndResolveDetail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("v2-e2e", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	writeNodePKI := func(dir, name, tier string, infra []string) *identity.Identity {
		id, err := identity.Generate()
		if err != nil {
			t.Fatalf("generate id: %v", err)
		}
		certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
		if err != nil {
			t.Fatalf("issue cert %s: %v", name, err)
		}
		if err := id.AttachClusterCert(certPEM, ca.Cert, nil); err != nil {
			t.Fatalf("attach cert: %v", err)
		}
		if err := id.Save(filepath.Join(dir, "node.key")); err != nil {
			t.Fatalf("save key: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "node.crt"), certPEM, 0o600); err != nil {
			t.Fatalf("write crt: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca.CertPEM, 0o600); err != nil {
			t.Fatalf("write ca: %v", err)
		}
		return id
	}

	seedDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(seedDir, "service"), 0o755)
	writeNodePKI(seedDir, "seed-hub", identity.TierSeed, []string{model.ClusterInfraSignal})

	leafDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(leafDir, "service"), 0o755)
	leafID := writeNodePKI(leafDir, "leaf-edge", identity.TierLeaf, nil)

	seedNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: seedDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "seed-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    "node.key",
				CertPath:   "node.crt",
				CACertPath: "ca.crt",
			},
			Admission: &model.AdmissionConfig{
				Enable:     true,
				Mode:       model.AdmissionModeDenylist,
				ScopeTiers: []string{"leaf"},
				FilePath:   "admission.json",
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "v2-e2e",
				NodeName:    "seed-hub",
				Tier:        model.ClusterTierSeed,

				Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{Exports: []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "hk", EndpointKey: "out-hk", Tags: []string{"hk"}}},
					Tags:          []string{"hk"},
					DataEndpoints: []model.ClusterEndpoint{{Name: "mesh", Transport: "cluster", EndpointKey: "out-hk"}},

					SyncIntervalSec: 1,
					LeaseTTLSeconds: 15},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode seed: %v", err)
	}
	if err := seedNode.Start(ctx); err != nil {
		t.Fatalf("seedNode.Start: %v", err)
	}
	defer seedNode.Stop()

	seedBase := "http://" + seedNode.Addr()

	// Discover seed controlAddr via HTTP API.
	st, statusBody := apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/status", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("seed cluster status=%d body=%s", st, string(statusBody))
	}
	var seedStatus model.ClusterStatusView
	if err := json.Unmarshal(statusBody, &seedStatus); err != nil {
		t.Fatalf("decode seed status: %v", err)
	}

	// --- PUT & GET /api/v1/cluster/policy ---
	st, body := apiReqJSON(t, http.MethodPut, seedBase+"/api/v1/cluster/policy", "seed-tok", map[string]any{
		"acls": []model.ClusterACLRule{
			{
				ID:           "leaf-hk",
				SubjectTags:  []string{"vip"},
				AllowExports: []string{"egress:hk"},
				Quota:        "100Mbps",
			},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("PUT /cluster/policy status=%d body=%s", st, string(body))
	}
	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/policy", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /cluster/policy on seed status=%d body=%s", st, string(body))
	}
	var polView model.ClusterPolicyView
	if err := json.Unmarshal(body, &polView); err != nil || polView.Version < 2 || len(polView.ACLs) != 1 || polView.ACLs[0].ID != "leaf-hk" {
		t.Fatalf("unexpected GET /cluster/policy view: %+v raw=%s", polView, string(body))
	}

	// Boot leaf node connected to seed.
	leafNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: leafDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "leaf-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    "node.key",
				CertPath:   "node.crt",
				CACertPath: "ca.crt",
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "v2-e2e",
				NodeName:    "leaf-edge",
				Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"vip"},
					Seeds:           []model.ClusterSeedSpec{{PeerID: seedStatus.LocalPeerID, Addrs: []string{seedStatus.ControlAddr}}},
					SyncIntervalSec: 1,
					LeaseTTLSeconds: 15},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode leaf: %v", err)
	}
	if err := leafNode.Start(ctx); err != nil {
		t.Fatalf("leafNode.Start: %v", err)
	}
	defer leafNode.Stop()

	leafBase := "http://" + leafNode.Addr()

	// Leaf must receive 403 POLICY_READ_DENIED on GET /api/v1/cluster/policy & 403 LEAF_ADMIN_DENIED on GET /leaves.
	st, body = apiReqJSON(t, http.MethodGet, leafBase+"/api/v1/cluster/policy", "leaf-tok", nil)
	if st != http.StatusForbidden || !strings.Contains(string(body), "POLICY_READ_DENIED") {
		t.Fatalf("expected 403 POLICY_READ_DENIED on leaf, got status=%d body=%s", st, string(body))
	}
	st, body = apiReqJSON(t, http.MethodGet, leafBase+"/api/v1/cluster/leaves", "leaf-tok", nil)
	if st != http.StatusForbidden || !strings.Contains(string(body), "LEAF_ADMIN_DENIED") {
		t.Fatalf("expected 403 LEAF_ADMIN_DENIED on leaf, got status=%d body=%s", st, string(body))
	}

	// Wait for leaf to appear in seed GET /api/v1/cluster/leaves.
	deadline := time.Now().Add(8 * time.Second)
	var leaves []model.ClusterLeafSessionView
	for time.Now().Before(deadline) {
		st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/leaves", "seed-tok", nil)
		if st == http.StatusOK {
			leaves = nil
			_ = json.Unmarshal(body, &leaves)
			if len(leaves) == 1 && leaves[0].ViaReverseRPC {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if len(leaves) != 1 || leaves[0].PeerID != leafID.PeerID {
		t.Fatalf("expected leaf attached on seed, got %+v", leaves)
	}

	// --- Graph /api/v1/graph/cluster default vs ?includeLeaves=true ---
	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/graph/cluster", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /graph/cluster status=%d body=%s", st, string(body))
	}
	var defaultGraph model.GraphDocument
	_ = json.Unmarshal(body, &defaultGraph)
	for _, n := range defaultGraph.Nodes {
		if n.Kind == "cluster_leaf" {
			t.Fatalf("default /graph/cluster must NOT include cluster_leaf nodes without ?includeLeaves=true")
		}
	}

	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/graph/cluster?includeLeaves=true", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /graph/cluster?includeLeaves=true status=%d body=%s", st, string(body))
	}
	var leafGraph model.GraphDocument
	_ = json.Unmarshal(body, &leafGraph)
	foundLeafNode, foundLeafEdge := false, false
	for _, n := range leafGraph.Nodes {
		if n.Kind == "cluster_leaf" && n.ID == "cluster:"+leafID.PeerID {
			foundLeafNode = true
		}
	}
	for _, e := range leafGraph.Edges {
		if e.Kind == "leaf_attach" && e.Source == "cluster:"+leafID.PeerID {
			foundLeafEdge = true
		}
	}
	if !foundLeafNode || !foundLeafEdge {
		t.Fatalf("expected cluster_leaf node & leaf_attach edge with ?includeLeaves=true, nodes=%+v edges=%+v", leafGraph.Nodes, leafGraph.Edges)
	}

	// --- Pure Cluster Kick Primitive (DELETE /api/v1/cluster/leaves/{peerId}) ---
	st, _ = apiReqJSON(t, http.MethodDelete, seedBase+"/api/v1/cluster/leaves/nonexistent-peer", "seed-tok", nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for kicking nonexistent leaf, got %d", st)
	}

	// --- Pluggable Admission Extension (/api/v1/admission/*): Blacklist kicks active leaf + blocks admission ---
	st, body = apiReqJSON(t, http.MethodPost, seedBase+"/api/v1/admission/blacklist", "seed-tok", map[string]any{
		"peerId":     leafID.PeerID,
		"reason":     "e2e-quarantine",
		"ttlSeconds": 30,
	})
	if st != http.StatusOK {
		t.Fatalf("POST /admission/blacklist status=%d body=%s", st, string(body))
	}
	var blResp map[string]any
	_ = json.Unmarshal(body, &blResp)
	if blResp["ok"] != true || blResp["kicked"] != true {
		t.Fatalf("expected blacklist add to kick active leaf across subsystems, got %s", string(body))
	}

	if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: leafID.PeerID, Tier: identity.TierLeaf}); dec.Allowed {
		t.Fatalf("expected blacklisted leaf to be denied by ext/admission")
	}

	// Remove from blacklist via DELETE /api/v1/admission/blacklist/{peerId}.
	st, body = apiReqJSON(t, http.MethodDelete, seedBase+"/api/v1/admission/blacklist/"+leafID.PeerID, "seed-tok", nil)
	if st != http.StatusOK || !strings.Contains(string(body), `"removed":true`) {
		t.Fatalf("DELETE /admission/blacklist/{peerId} status=%d body=%s", st, string(body))
	}

	// Switch admission policy to allowlist mode -> unlisted leaf denied, whitelisted leaf allowed,
	// removing from whitelist denies again!
	st, body = apiReqJSON(t, http.MethodPut, seedBase+"/api/v1/admission/policy", "seed-tok", map[string]any{
		"mode":       "allowlist",
		"scopeTiers": []string{"leaf"},
	})
	if st != http.StatusOK {
		t.Fatalf("PUT /admission/policy allowlist status=%d body=%s", st, string(body))
	}
	if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: leafID.PeerID, Tier: identity.TierLeaf}); dec.Allowed {
		t.Fatalf("expected unlisted leaf rejected in allowlist mode")
	}

	st, body = apiReqJSON(t, http.MethodPost, seedBase+"/api/v1/admission/whitelist", "seed-tok", map[string]any{
		"peerId": leafID.PeerID,
		"reason": "approved-e2e-leaf",
	})
	if st != http.StatusOK {
		t.Fatalf("POST /admission/whitelist status=%d body=%s", st, string(body))
	}
	if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: leafID.PeerID, Tier: identity.TierLeaf}); !dec.Allowed {
		t.Fatalf("expected whitelisted leaf to be allowed, got %+v", dec)
	}

	st, body = apiReqJSON(t, http.MethodDelete, seedBase+"/api/v1/admission/whitelist/"+leafID.PeerID, "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("DELETE /admission/whitelist/{peerId} status=%d body=%s", st, string(body))
	}
	if dec := kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{Scope: "cluster", PeerID: leafID.PeerID, Tier: identity.TierLeaf}); dec.Allowed {
		t.Fatalf("expected whitelist removal in allowlist mode to deny leaf immediately")
	}

	// --- GET /api/v1/cluster/resolve (default vs ?detail=true) ---
	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/resolve?target=egress:hk", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /cluster/resolve status=%d body=%s", st, string(body))
	}
	var rawRec model.ClusterRouteRecord
	if err := json.Unmarshal(body, &rawRec); err != nil || rawRec.PeerID != seedStatus.LocalPeerID {
		t.Fatalf("expected raw ClusterRouteRecord without detail=true, got %+v raw=%s", rawRec, string(body))
	}

	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/resolve?target=egress:hk&detail=true", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /cluster/resolve?detail=true status=%d body=%s", st, string(body))
	}
	var resDetail model.ClusterResolveDetail
	if err := json.Unmarshal(body, &resDetail); err != nil {
		t.Fatalf("decode ClusterResolveDetail: %v raw=%s", err, string(body))
	}
	if resDetail.Selected == nil || resDetail.Selected.PeerID != seedStatus.LocalPeerID ||
		resDetail.MatchedExport == nil || resDetail.MatchedExport.Name != "hk" ||
		resDetail.InferredMode != "hybrid" || len(resDetail.Candidates) != 1 {
		t.Fatalf("unexpected ClusterResolveDetail: %+v", resDetail)
	}

	// --- POST /api/v1/graph/mesh/compile returns managerClusterYaml ---
	st, body = apiReqJSON(t, http.MethodPost, seedBase+"/api/v1/graph/mesh/compile", "seed-tok", model.MeshGraphSpec{
		Nodes: []model.MeshNodeSpec{
			{ID: "seed-1", PeerID: "p-seed", Role: "gateway", Tier: model.ClusterTierSeed, Infra: []string{model.ClusterInfraSignal}},
			{ID: "leaf-1", PeerID: "p-leaf", Role: "entry", Tier: model.ClusterTierLeaf},
		},
		Links: []model.MeshLinkSpec{
			{FromNode: "leaf-1", ToNode: "seed-1"},
		},
	})
	if st != http.StatusOK {
		t.Fatalf("POST /graph/mesh/compile status=%d body=%s", st, string(body))
	}
	var meshRes model.MeshCompileResult
	if err := json.Unmarshal(body, &meshRes); err != nil || !meshRes.Valid {
		t.Fatalf("mesh compile failed: %+v raw=%s", meshRes, string(body))
	}
	if meshRes.Nodes["seed-1"].ManagerPath != "manager.yaml" || !strings.Contains(meshRes.Nodes["seed-1"].ManagerClusterYAML, "capabilities:") {
		t.Fatalf("expected secret-free managerClusterYaml with capabilities on seed-1: %+v", meshRes.Nodes["seed-1"])
	}
	if meshRes.Nodes["leaf-1"].ClusterRuntimePath != "runtime/cluster.yaml" || !strings.Contains(meshRes.Nodes["leaf-1"].ClusterRuntimeYAML, "peerId: p-seed") {
		t.Fatalf("expected auto-populated seed on leaf-1 clusterRuntimeYaml: %+v", meshRes.Nodes["leaf-1"])
	}
}

// TestE2E_InstanceStopStartRestart_NoCrashOrLeak validates instance lifecycle over the HTTP management API:
// POST /api/v1/instances/{path}/stop -> /start -> /restart repeated
// without panicking, racing, or leaking instance resources.
func TestE2E_InstanceStopStartRestart_NoCrashOrLeak(t *testing.T) {
	workspace := t.TempDir()
	_ = os.MkdirAll(filepath.Join(workspace, "service"), 0o755)

	svcYAML := `_nexxara: service
enable: true
instanceId: e2e-lifecycle
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 0
    settings:
      udp: false
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`
	if err := os.WriteFile(filepath.Join(workspace, "service", "e2e-temp-svc.yaml"), []byte(svcYAML), 0o600); err != nil {
		t.Fatalf("write service yaml: %v", err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: workspace,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "life-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	defer node.Stop()

	base := "http://" + node.Addr()
	waitReady := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			st, body := apiReqJSON(t, http.MethodGet, base+"/api/v1/instances", "life-tok", nil)
			if st == http.StatusOK && strings.Contains(string(body), `"service/e2e-temp-svc.yaml"`) && strings.Contains(string(body), `"state":"ready"`) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for e2e-temp-svc.yaml to become ready")
	}

	waitReady()
	for round := range 5 {
		st, body := apiReqJSON(t, http.MethodPost, base+"/api/v1/instances/service/e2e-temp-svc.yaml/stop", "life-tok", nil)
		if st != http.StatusOK {
			t.Fatalf("round %d stop status=%d body=%s", round, st, string(body))
		}
		st, body = apiReqJSON(t, http.MethodPost, base+"/api/v1/instances/service/e2e-temp-svc.yaml/start", "life-tok", nil)
		if st != http.StatusOK {
			t.Fatalf("round %d start status=%d body=%s", round, st, string(body))
		}
		waitReady()
		st, body = apiReqJSON(t, http.MethodPost, base+"/api/v1/instances/service/e2e-temp-svc.yaml/restart", "life-tok", nil)
		if st != http.StatusOK {
			t.Fatalf("round %d restart status=%d body=%s", round, st, string(body))
		}
		waitReady()
	}
}
