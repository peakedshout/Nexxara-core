package command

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
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func generateTestSelfSignedCert(t *testing.T, certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		t.Fatalf("mkdir cert dir: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func TestAPIConfigListenAddrFromManagerYAML(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	// Intentionally set legacy addr=127.0.0.1:5202 alongside api.listenAddr=127.0.0.1:0
	// to prove builtin linkMode=0 never collides with internal addr.
	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := `_nexxara: manager
localDir: .
addr: 127.0.0.1:5202
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  listenAddr: 127.0.0.1:0
  bearerToken: cfg-listen-tok
`
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := Init(ctx, mgrPath)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if err := srv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe: %v", err)
	}
	go func() { _ = srv.SDKServe() }()

	listenAddr := srv.ListenAddr()
	if listenAddr == "" || strings.HasSuffix(listenAddr, ":0") {
		t.Fatalf("expected resolved ephemeral listen address, got %q", listenAddr)
	}

	req, _ := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer cfg-listen-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", resp.StatusCode)
	}

	// Wait briefly for SDKServe manager startup and verify WorkAddress is "in-process".
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sReq, _ := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/api/v1/node/status", nil)
		sReq.Header.Set("Authorization", "Bearer cfg-listen-tok")
		sResp, sErr := http.DefaultClient.Do(sReq)
		if sErr == nil && sResp.StatusCode == http.StatusOK {
			var view model.ManagerView
			_ = json.NewDecoder(sResp.Body).Decode(&view)
			_ = sResp.Body.Close()
			if view.WorkAddress == "in-process" {
				return
			}
		} else if sResp != nil {
			_ = sResp.Body.Close()
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("node status did not report WorkAddress=in-process in time")
}

func TestAPIConfigCLIOverridesManagerYAML(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	// manager.yaml points api.listenAddr to an occupied port, while CLI ArgAddress overrides it to 127.0.0.1:0.
	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  listenAddr: %s
  bearerToken: override-tok
`, occupied.Addr().String())
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = context.WithValue(ctx, Args, map[string]string{
		ArgNetwork: "tcp",
		ArgAddress: "127.0.0.1:0",
	})

	srv, err := Init(ctx, mgrPath)
	if err != nil {
		t.Fatalf("Init with CLI override: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if err := srv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe with CLI override: %v", err)
	}
	if srv.ListenAddr() == occupied.Addr().String() {
		t.Fatalf("CLI override did not take precedence over api.listenAddr")
	}
}

func TestAPIConfigNonLoopbackListenAddrEnforcesAuthPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := `_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  listenAddr: 0.0.0.0:0
`
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := Init(ctx, mgrPath)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if err := srv.AsyncServe(); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected non-loopback unauthenticated error, got %v", err)
	}
}

func TestAPIConfigTLSFromManagerYAML_RelativePaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	generateTestSelfSignedCert(t, filepath.Join(dir, "certs", "api.crt"), filepath.Join(dir, "certs", "api.key"))

	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := `_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  listenAddr: 127.0.0.1:0
  tls: true
  certFile: ./certs/api.crt
  keyFile: ./certs/api.key
  bearerToken: tls-secret
`
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := Init(ctx, mgrPath)
	if err != nil {
		t.Fatalf("Init TLS from manager.yaml: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if err := srv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe TLS: %v", err)
	}
	go func() { _ = srv.SDKServe() }()

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+srv.ListenAddr()+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tls-secret")
	resp, err := httpsClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET /api/v1/health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS health status = %d, want 200", resp.StatusCode)
	}

	// Plain HTTP against the TLS listener must not succeed with 200.
	plainResp, plainErr := http.Get("http://" + srv.ListenAddr() + "/api/v1/health")
	if plainErr == nil {
		_ = plainResp.Body.Close()
		if plainResp.StatusCode == http.StatusOK {
			t.Fatal("expected plain HTTP request to TLS listener to fail")
		}
	}
}

func TestAPIConfigCLICertOverridesManagerYAML(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	cliCert := filepath.Join(dir, "cli-api.crt")
	cliKey := filepath.Join(dir, "cli-api.key")
	generateTestSelfSignedCert(t, cliCert, cliKey)

	// manager.yaml references a nonexistent cert path; CLI ArgCertFile/ArgKeyFile must override it.
	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := `_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  listenAddr: 127.0.0.1:0
  tls: true
  certFile: ./certs/nonexistent.crt
  keyFile: ./certs/nonexistent.key
  bearerToken: tls-override
`
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = context.WithValue(ctx, Args, map[string]string{
		ArgNetwork:  "tcp",
		ArgCertFile: cliCert,
		ArgKeyFile:  cliKey,
	})

	srv, err := Init(ctx, mgrPath)
	if err != nil {
		t.Fatalf("Init with CLI cert override: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if err := srv.AsyncServe(); err != nil {
		t.Fatalf("AsyncServe with CLI cert override: %v", err)
	}

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+srv.ListenAddr()+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tls-override")
	resp, err := httpsClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET with CLI cert override: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}
