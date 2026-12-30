package xrayadapter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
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
		Subject:      pkix.Name{CommonName: "edge.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"edge.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		t.Fatalf("mkdir certs: %v", err)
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

func TestConcurrentNewRuntimeFromNative_RaceSafe(t *testing.T) {
	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			native := map[string]any{
				"log": map[string]any{"loglevel": "none"},
				"inbounds": []any{
					map[string]any{
						"tag":      "socks-in",
						"protocol": "socks",
						"listen":   "127.0.0.1",
						"port":     0,
						"settings": map[string]any{"udp": false},
					},
				},
				"outbounds": []any{
					map[string]any{"tag": "direct", "protocol": "freedom"},
				},
			}
			rt, err := NewRuntimeFromNative("concurrent-inst", native, nil)
			if err != nil {
				errCh <- err
				return
			}
			if err := rt.Close(); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent NewRuntimeFromNative failed: %v", err)
	}
}

func TestResolveWorkspaceCertPaths_RelativeAbsoluteAndEscape(t *testing.T) {
	workspace := t.TempDir()
	certFile := filepath.Join(workspace, "certs", "edge-tls.crt")
	keyFile := filepath.Join(workspace, "certs", "edge-tls.key")
	generateTestSelfSignedCert(t, certFile, keyFile)

	makeNative := func(certRef, keyRef string) map[string]any {
		return map[string]any{
			"log": map[string]any{"loglevel": "none"},
			"inbounds": []any{
				map[string]any{
					"tag":      "vless-tls",
					"protocol": "vless",
					"listen":   "127.0.0.1",
					"port":     0,
					"settings": map[string]any{
						"clients":    []any{map[string]any{"id": "11111111-1111-4111-8111-111111111111"}},
						"decryption": "none",
					},
					"streamSettings": map[string]any{
						"network":  "tcp",
						"security": "tls",
						"tlsSettings": map[string]any{
							"certificates": []any{
								map[string]any{
									"certificateFile": certRef,
									"keyFile":         keyRef,
								},
							},
						},
					},
				},
			},
			"outbounds": []any{
				map[string]any{"tag": "direct", "protocol": "freedom"},
			},
		}
	}

	// 1. Relative workspace paths resolve in memory even when CWD != workspace, without mutating caller map.
	relNative := makeNative("certs/edge-tls.crt", "certs/edge-tls.key")
	if err := ValidateNativeConfigWithBaseDir("tls-rel", workspace, relNative, nil); err != nil {
		t.Fatalf("ValidateNativeConfigWithBaseDir failed for workspace-relative certs: %v", err)
	}
	rt, err := NewRuntimeFromNativeWithBaseDir("tls-rel", workspace, relNative, nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNativeWithBaseDir failed: %v", err)
	}
	_ = rt.Close()

	// Verify caller map was NOT mutated (keeps relative path for YAML persistence and CERT_IN_USE checks).
	in0 := relNative["inbounds"].([]any)[0].(map[string]any)
	cert0 := in0["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"].([]any)[0].(map[string]any)
	if cert0["certificateFile"] != "certs/edge-tls.crt" {
		t.Fatalf("expected caller map to remain unmutated, got %v", cert0["certificateFile"])
	}

	// 2. Absolute cert paths remain supported unchanged.
	absNative := makeNative(certFile, keyFile)
	if err := ValidateNativeConfigWithBaseDir("tls-abs", workspace, absNative, nil); err != nil {
		t.Fatalf("ValidateNativeConfigWithBaseDir failed for absolute certs: %v", err)
	}

	// 3. Parent directory traversal escape is strictly rejected by os.Root sandbox.
	outsideDir := t.TempDir()
	outsideCert := filepath.Join(outsideDir, "outside.crt")
	outsideKey := filepath.Join(outsideDir, "outside.key")
	generateTestSelfSignedCert(t, outsideCert, outsideKey)

	escapeNative := makeNative("../outside.crt", "certs/edge-tls.key")
	if err := ValidateNativeConfigWithBaseDir("tls-escape", workspace, escapeNative, nil); !errors.Is(err, model.ErrPathEscapesWorkspace) {
		t.Fatalf("expected ErrPathEscapesWorkspace for ../ escape, got: %v", err)
	}

	// 4. Symlink escape pointing outside workspace is also rejected.
	linkPath := filepath.Join(workspace, "certs", "evil-link.crt")
	if err := os.Symlink(outsideCert, linkPath); err == nil {
		symNative := makeNative("certs/evil-link.crt", "certs/edge-tls.key")
		if err := ValidateNativeConfigWithBaseDir("tls-symlink", workspace, symNative, nil); !errors.Is(err, model.ErrPathEscapesWorkspace) {
			t.Fatalf("expected ErrPathEscapesWorkspace for symlink escape, got: %v", err)
		}
	}
}
