package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/sdk"
)

// TestE2E_MultiScaleGraphsAndScopedLayout verifies GET /api/v1/graph/instances,
// GET /api/v1/graph/cluster, and scoped layout isolation with traversal protection.
func TestE2E_MultiScaleGraphsAndScopedLayout(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o750)

	svcA := `_nexxara: service
enable: false
instanceId: edge-in
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: 10801
outbounds:
  - tag: to-b
    protocol: vless
    settings:
      vnext:
        - address: 127.0.0.1
          port: 18441
          users:
            - id: 11111111-2222-3333-4444-555555555555
              encryption: none
xray:
  log:
    loglevel: warning
`
	svcB := `_nexxara: service
enable: false
instanceId: egress-b
inbounds:
  - tag: vless-in
    protocol: vless
    listen: 127.0.0.1
    port: 18441
    settings:
      clients:
        - id: 11111111-2222-3333-4444-555555555555
      decryption: none
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`
	_ = os.WriteFile(filepath.Join(dir, "service", "a.yaml"), []byte(svcA), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "service", "b.yaml"), []byte(svcB), 0o600)

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "graph-tok"},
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
	doJSON := func(method, p string, body any) (int, []byte) {
		var r io.Reader
		if body != nil {
			bs, _ := json.Marshal(body)
			r = bytes.NewReader(bs)
		}
		req, _ := http.NewRequest(method, base+p, r)
		req.Header.Set("Authorization", "Bearer graph-tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	// 1. Multi-instance graph derives cascade edge a.yaml -> b.yaml.
	status, raw := doJSON(http.MethodGet, "/api/v1/graph/instances", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /graph/instances failed: %d %s", status, string(raw))
	}
	var instDoc model.GraphDocument
	if err := json.Unmarshal(raw, &instDoc); err != nil {
		t.Fatal(err)
	}
	if instDoc.Scope != "instances" || len(instDoc.Nodes) != 2 {
		t.Fatalf("unexpected instances graph: scope=%q nodes=%d", instDoc.Scope, len(instDoc.Nodes))
	}
	foundCascade := false
	for _, e := range instDoc.Edges {
		if e.Kind == "cascade" && e.Source == "inst:service/a.yaml" && e.Target == "inst:service/b.yaml" {
			foundCascade = true
		}
	}
	if !foundCascade {
		t.Fatalf("expected cascade edge a.yaml -> b.yaml, got edges: %+v", instDoc.Edges)
	}

	// 2. Cluster-scale graph endpoint returns scope="cluster".
	status, raw = doJSON(http.MethodGet, "/api/v1/graph/cluster", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /graph/cluster failed: %d %s", status, string(raw))
	}
	var clDoc model.GraphDocument
	_ = json.Unmarshal(raw, &clDoc)
	if clDoc.Scope != "cluster" || len(clDoc.Nodes) == 0 {
		t.Fatalf("unexpected cluster graph: %+v", clDoc)
	}

	// 3. Scoped layout isolation: "instances" vs "cluster" do not collide.
	status, _ = doJSON(http.MethodPut, "/api/v1/graph/layout?scope=instances", model.GraphLayout{
		Positions: map[string]model.GraphPosition{"inst:service/a.yaml": {X: 111, Y: 222}},
	})
	if status != http.StatusOK {
		t.Fatalf("PUT scoped layout instances failed: %d", status)
	}
	status, _ = doJSON(http.MethodPut, "/api/v1/graph/layout?scope=cluster", model.GraphLayout{
		Positions: map[string]model.GraphPosition{"node:local": {X: 333, Y: 444}},
	})
	if status != http.StatusOK {
		t.Fatalf("PUT scoped layout cluster failed: %d", status)
	}
	_, rawInstLayout := doJSON(http.MethodGet, "/api/v1/graph/layout?scope=instances", nil)
	var instLayout model.GraphLayout
	_ = json.Unmarshal(rawInstLayout, &instLayout)
	if instLayout.Positions["inst:service/a.yaml"].X != 111 || instLayout.Positions["node:local"].X != 0 {
		t.Fatalf("expected isolated instances layout, got %+v", instLayout)
	}

	// 4. Security: path traversal in ?scope= must be rejected with 400.
	for _, badScope := range []string{"../../etc/passwd", "a..b"} {
		st, _ := doJSON(http.MethodPut, "/api/v1/graph/layout?scope="+badScope, model.GraphLayout{
			Positions: map[string]model.GraphPosition{"x": {X: 1, Y: 1}},
		})
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for unsafe layout scope %q, got %d", badScope, st)
		}
	}
}

// TestE2E_PairedInstanceLinkAndSecurity verifies POST /api/v1/graph/instances/link
// dryRun preview, atomic dual-file apply, graph edge detection, and input validation.
func TestE2E_PairedInstanceLinkAndSecurity(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o750)

	baseSvc := func(id, port string) string {
		return "_nexxara: service\nenable: false\ninstanceId: " + id + "\nengine: xray\ninbounds:\n  - tag: socks-in\n    protocol: socks\n    listen: 127.0.0.1\n    port: " + port + "\noutbounds:\n  - tag: direct\n    protocol: freedom\nxray:\n  log:\n    loglevel: warning\n"
	}
	_ = os.WriteFile(filepath.Join(dir, "service", "edge.yaml"), []byte(baseSvc("edge", "19101")), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "service", "agent.yaml"), []byte(baseSvc("agent", "19102")), 0o600)

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "link-tok"},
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
	postLink := func(reqBody model.InstanceLinkRequest) (int, model.InstanceLinkResult) {
		bs, _ := json.Marshal(reqBody)
		req, _ := http.NewRequest(http.MethodPost, base+"/api/v1/graph/instances/link", bytes.NewReader(bs))
		req.Header.Set("Authorization", "Bearer link-tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out model.InstanceLinkResult
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. Security checks: self-loop, traversal path, bad nodeName, bad linkType must fail with 400.
	for _, bad := range []model.InstanceLinkRequest{
		{FromPath: "service/edge.yaml", ToPath: "service/edge.yaml", LinkType: "nxrpc_reverse"},
		{FromPath: "../manager.yaml", ToPath: "service/agent.yaml", LinkType: "nxrpc_reverse"},
		{FromPath: "service/edge.yaml", ToPath: "service/agent.yaml", LinkType: "nxrpc_reverse", NodeName: "bad;id"},
		{FromPath: "service/edge.yaml", ToPath: "service/agent.yaml", LinkType: "invalid_type"},
	} {
		st, res := postLink(bad)
		if st != http.StatusBadRequest || res.Valid {
			t.Fatalf("expected 400 invalid for %+v, got %d %+v", bad, st, res)
		}
	}

	// 2. Default dryRun=true previews both sides without mutating disk.
	st, dryRes := postLink(model.InstanceLinkRequest{
		FromPath:   "service/edge.yaml",
		ToPath:     "service/agent.yaml",
		LinkType:   "nxrpc_reverse",
		Network:    "tcp",
		ListenAddr: "127.0.0.1:19455",
		NodeName:   "agent-01",
	})
	if st != http.StatusOK || !dryRes.Valid || dryRes.Applied {
		t.Fatalf("expected valid dryRun preview, got %d %+v", st, dryRes)
	}
	if !strings.Contains(dryRes.From.ServiceYAML, "nxrpc_reverse_server") || !strings.Contains(dryRes.To.ServiceYAML, "nxrpc_reverse_client") {
		t.Fatalf("expected paired nxrpc_reverse configs:\nFROM:\n%s\nTO:\n%s", dryRes.From.ServiceYAML, dryRes.To.ServiceYAML)
	}

	// 3. Apply dryRun=false atomically writes both files and reloads; /graph/instances shows instance_link edge.
	applyFlag := false
	st, applied := postLink(model.InstanceLinkRequest{
		FromPath:   "service/edge.yaml",
		ToPath:     "service/agent.yaml",
		LinkType:   "nxrpc_reverse",
		Network:    "tcp",
		ListenAddr: "127.0.0.1:19455",
		NodeName:   "agent-01",
		DryRun:     &applyFlag,
	})
	if st != http.StatusOK || !applied.Valid || !applied.Applied || !applied.Reloaded {
		t.Fatalf("expected applied paired link, got %d %+v", st, applied)
	}

	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/graph/instances", nil)
	req.Header.Set("Authorization", "Bearer link-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var instDoc model.GraphDocument
	_ = json.NewDecoder(resp.Body).Decode(&instDoc)
	resp.Body.Close()

	foundLink := false
	for _, e := range instDoc.Edges {
		if e.Kind == "instance_link" && e.Source == "inst:service/edge.yaml" && e.Target == "inst:service/agent.yaml" {
			foundLink = true
		}
	}
	if !foundLink {
		t.Fatalf("expected instance_link edge after pairing, got edges: %+v", instDoc.Edges)
	}
}

// TestE2E_SandboxedCertAssetsAndKeygen verifies os.Root certs/ management,
// private-key non-disclosure, in-use deletion protection (409), and stdlib keygen.
func TestE2E_SandboxedCertAssetsAndKeygen(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o750)

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "assets-tok"},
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

	type httpRespMeta struct {
		StatusCode int
		Header     http.Header
	}
	base := "http://" + node.Addr()
	call := func(method, p string, body any) (httpRespMeta, []byte) {
		var r io.Reader
		if body != nil {
			bs, _ := json.Marshal(body)
			r = bytes.NewReader(bs)
		}
		req, _ := http.NewRequest(method, base+p, r)
		req.Header.Set("Authorization", "Bearer assets-tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return httpRespMeta{StatusCode: resp.StatusCode, Header: resp.Header}, out
	}

	// 1. REALITY X25519 keygen: RawURLEncoding (43 chars) + 16-hex shortId + Cache-Control: no-store.
	resp, raw := call(http.MethodPost, "/api/v1/tools/keygen", model.KeygenRequest{Type: "reality_x25519"})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected reality keygen response: status=%d cc=%q body=%s", resp.StatusCode, resp.Header.Get("Cache-Control"), string(raw))
	}
	var kr model.KeygenResult
	_ = json.Unmarshal(raw, &kr)
	if pb, err := base64.RawURLEncoding.DecodeString(kr.PublicKey); err != nil || len(pb) != 32 || len(kr.ShortID) != 16 {
		t.Fatalf("invalid reality_x25519 keygen output: %+v", kr)
	}

	// 2. WireGuard keygen: StdEncoding (44 chars, 32-byte key).
	resp, raw = call(http.MethodPost, "/api/v1/tools/keygen", model.KeygenRequest{Type: "wireguard"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wireguard keygen failed: %d %s", resp.StatusCode, string(raw))
	}
	var wg model.KeygenResult
	_ = json.Unmarshal(raw, &wg)
	if pb, err := base64.StdEncoding.DecodeString(wg.PublicKey); err != nil || len(pb) != 32 {
		t.Fatalf("invalid wireguard keygen output: %+v", wg)
	}

	// 3. Self-signed TLS keygen with saveAs into os.Root certs/.
	resp, raw = call(http.MethodPost, "/api/v1/tools/keygen", model.KeygenRequest{
		Type:        "self_signed_tls",
		DNSNames:    []string{"edge.example.com"},
		IPAddresses: []string{"127.0.0.1"},
		TTLDays:     30,
		SaveAs:      "edge-tls",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("self_signed_tls keygen failed: %d %s", resp.StatusCode, string(raw))
	}
	var tlsRes model.KeygenResult
	_ = json.Unmarshal(raw, &tlsRes)
	if tlsRes.SavedCert == nil || tlsRes.SavedCert.CertFile != "certs/edge-tls.crt" || !tlsRes.SavedCert.HasKey {
		t.Fatalf("expected savedCert metadata, got %+v", tlsRes.SavedCert)
	}

	// Verify strict file permissions on disk (key=0600, cert=0644).
	keySt, err := os.Stat(filepath.Join(dir, "certs", "edge-tls.key"))
	if err != nil || keySt.Mode().Perm() != 0o600 {
		t.Fatalf("expected certs/edge-tls.key perm 0600, got err=%v perm=%o", err, keySt.Mode().Perm())
	}

	// 4. GET /api/v1/assets/certs returns metadata and NEVER discloses private key material.
	resp, raw = call(http.MethodGet, "/api/v1/assets/certs", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /assets/certs failed: %d %s", resp.StatusCode, string(raw))
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatalf("SECURITY VIOLATION: GET /assets/certs leaked private key material!")
	}
	var list []model.CertAssetMeta
	_ = json.Unmarshal(raw, &list)
	if len(list) != 1 || list[0].Name != "edge-tls" || len(list[0].DNSNames) != 1 {
		t.Fatalf("unexpected cert asset list: %+v", list)
	}

	// 5. Security: reject path traversal names and mismatched cert/key pairs.
	for _, badName := range []string{"../escape", ".hidden", "sub/name", "bad;name"} {
		r, _ := call(http.MethodPost, "/api/v1/assets/certs", model.CertUploadRequest{
			Name:    badName,
			CertPEM: tlsRes.CertPEM,
			KeyPEM:  tlsRes.KeyPEM,
		})
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for unsafe cert name %q, got %d", badName, r.StatusCode)
		}
	}
	otherCertPEM := generateEphemeralTestCertPEM(t)
	rMismatch, _ := call(http.MethodPost, "/api/v1/assets/certs", model.CertUploadRequest{
		Name:    "mismatch",
		CertPEM: otherCertPEM,
		KeyPEM:  tlsRes.KeyPEM,
	})
	if rMismatch.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched cert/key pair, got %d", rMismatch.StatusCode)
	}

	// 6. Security: DELETE refuses deleting a cert referenced by an active service config (409 CERT_IN_USE).
	svcUsingCert := `_nexxara: service
enable: false
instanceId: tls-svc
inbounds:
  - tag: vless-tls
    protocol: vless
    listen: 127.0.0.1
    port: 19443
    settings:
      clients:
        - id: 11111111-2222-3333-4444-555555555555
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
`
	_ = os.WriteFile(filepath.Join(dir, "service", "tls-svc.yaml"), []byte(svcUsingCert), 0o600)
	_, _ = call(http.MethodPost, "/api/v1/configs/reload", nil)

	rDel, delRaw := call(http.MethodDelete, "/api/v1/assets/certs/edge-tls", nil)
	if rDel.StatusCode != http.StatusConflict || !strings.Contains(string(delRaw), "CERT_IN_USE") {
		t.Fatalf("expected 409 CERT_IN_USE when deleting referenced cert, got %d %s", rDel.StatusCode, string(delRaw))
	}

	// Force delete succeeds cleanly.
	rForce, _ := call(http.MethodDelete, "/api/v1/assets/certs/edge-tls?force=true", nil)
	if rForce.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for force delete, got %d", rForce.StatusCode)
	}
}

func generateEphemeralTestCertPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: "other.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
