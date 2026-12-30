package sdk_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/sdk"
)

// TestEmbedNodeHandlerMount simulates mounting Nexxara-core's /api/v1/* and /metrics
// directly onto an external HTTP server alongside a custom Web UI on the same port.
func TestEmbedNodeHandlerMount(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatal(err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "web-embed-token"},
		},
		ForceBuiltin: true,
		// ListenAddr intentionally empty -> handler-only embed mode!
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer node.Stop()

	if node.Addr() != "" {
		t.Fatalf("expected empty Addr in handler-only mode, got %q", node.Addr())
	}

	// Simulate an embedded UI host mux combining frontend "/" with embedded Nexxara "/api/v1/" & "/metrics".
	webMux := http.NewServeMux()
	webMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>Embedded Host UI</html>"))
	})
	webMux.Handle("/api/v1/", node.Handler())
	webMux.Handle("/metrics", node.Handler())

	ts := httptest.NewServer(webMux)
	defer ts.Close()

	// 1. Frontend page served cleanly on same port.
	uiResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	uiBody, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if !strings.Contains(string(uiBody), "Embedded Host UI") {
		t.Fatalf("unexpected UI response: %s", string(uiBody))
	}

	// 2. /api/v1/info returns apiVersion, minApiVersion, and compiled extensions.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/info", nil)
	req.Header.Set("Authorization", "Bearer web-embed-token")
	apiResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/info: %v", err)
	}
	defer apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/info, got %d", apiResp.StatusCode)
	}
	var info sdk.NodeInfo
	if err := json.NewDecoder(apiResp.Body).Decode(&info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.APIVersion != sdk.APIVersion || info.MinAPIVersion != sdk.MinAPIVersion {
		t.Fatalf("unexpected apiVersion negotiation fields: %+v", info)
	}
	foundGraph := false
	for _, ext := range info.Extensions {
		if ext.Name == "graph" {
			foundGraph = true
		}
	}
	if !foundGraph {
		t.Fatalf("expected graph extension in /api/v1/info: %+v", info.Extensions)
	}
}

// TestJSONBridgeStartStopNode verifies the language-agnostic handle-based JSON lifecycle
// bridge (suitable for cgo C-shared, gomobile, desktop/mobile shells, or IPC wrappers).
func TestJSONBridgeStartStopNode(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatal(err)
	}
	reqBytes, _ := json.Marshal(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			API:      &model.APIConfig{BearerToken: "flutter-local-tok"},
		},
	})

	respStr, err := sdk.StartNodeJSON(string(reqBytes))
	if err != nil {
		t.Fatalf("StartNodeJSON: %v", err)
	}
	var started sdk.StartResponseJSON
	if err := json.Unmarshal([]byte(respStr), &started); err != nil {
		t.Fatalf("unmarshal start response: %v", err)
	}
	defer func() { _ = sdk.StopNode(started.HandleID) }()

	if started.HandleID == "" || started.Info.Addr == "" || started.Info.APIVersion != sdk.APIVersion {
		t.Fatalf("unexpected FFI start response: %+v", started)
	}

	// Verify Flutter HTTP client can talk to the ephemeral bound port directly.
	req, _ := http.NewRequest(http.MethodGet, "http://"+started.Info.Addr+"/api/v1/info", nil)
	req.Header.Set("Authorization", "Bearer flutter-local-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP GET ephemeral node /api/v1/info: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on ephemeral FFI node, got %d", resp.StatusCode)
	}

	if _, err := sdk.NodeInfoJSON(started.HandleID); err != nil {
		t.Fatalf("NodeInfoJSON: %v", err)
	}
	if _, err := sdk.NodeStatusJSON(started.HandleID); err != nil {
		t.Fatalf("NodeStatusJSON: %v", err)
	}
	valJSON, err := sdk.ValidateConfigJSON(dir, "service/bad.yaml", "not: valid")
	if err != nil || !strings.Contains(valJSON, `"ok":false`) {
		t.Fatalf("unexpected ValidateConfigJSON: err=%v json=%s", err, valJSON)
	}
	if err := sdk.StopNode(started.HandleID); err != nil {
		t.Fatalf("StopNode: %v", err)
	}
}

// TestSDKNodePureHandlerIgnoresAPIListenAddrAndTLS ensures pure Handler() embedding
// never binds a TCP port or loads unused TLS files even when manager.yaml specifies them.
func TestSDKNodePureHandlerIgnoresAPIListenAddrAndTLS(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatal(err)
	}
	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			API: &model.APIConfig{
				ListenAddr:  "127.0.0.1:1",
				TLS:         true,
				CertFile:    "./does-not-exist.crt",
				KeyFile:     "./does-not-exist.key",
				BearerToken: "embed-only-tok",
			},
		},
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatalf("pure Handler Start should ignore api.listenAddr/tls: %v", err)
	}
	defer func() { _ = node.Stop() }()

	if addr := node.Addr(); addr != "" {
		t.Fatalf("expected empty Addr in pure Handler mode, got %q", addr)
	}
	srv := httptest.NewServer(node.Handler())
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer embed-only-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/health via mounted handler: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/health, got %d", resp.StatusCode)
	}
}

// TestSDKNodeListenAddrHonorsAPITLSFromConfig verifies that when ListenAddr is set
// and NodeOptions.EnableTLS is not explicitly specified, APIConfig.TLS/CertFile/KeyFile is honored.
func TestSDKNodeListenAddrHonorsAPITLSFromConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "certs", "api.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "certs", "api.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Key:      "0123456789abcdef0123456789abcdef",
			API: &model.APIConfig{
				TLS:         true,
				CertFile:    "./certs/api.crt",
				KeyFile:     "./certs/api.key",
				BearerToken: "sdk-tls-tok",
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode TLS: %v", err)
	}
	if err := node.Start(context.Background()); err != nil {
		t.Fatalf("Start TLS node: %v", err)
	}
	defer func() { _ = node.Stop() }()

	httpsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:   3 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+node.Addr()+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer sdk-tls-tok")
	resp, err := httpsClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET /api/v1/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS status = %d, want 200", resp.StatusCode)
	}
}
