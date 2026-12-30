package command_test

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
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func generateTestCertPair(t *testing.T, cn string, isCA bool) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		DNSNames:              []string{cn},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func TestAPIv1_SystemAndCACertProtection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	certsDir := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		t.Fatalf("MkdirAll certs: %v", err)
	}

	clusterCA, err := identity.GenerateCA("test-cluster", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caCertFile := filepath.Join(certsDir, "ca.crt")
	caKeyFile := filepath.Join(certsDir, "ca.key")
	if err := clusterCA.SaveCA(caCertFile, caKeyFile); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	caCrt, err := os.ReadFile(caCertFile)
	if err != nil {
		t.Fatalf("ReadFile ca.crt: %v", err)
	}

	nodeID, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	nodeCertFile := filepath.Join(certsDir, "node.crt")
	nodeKeyFile := filepath.Join(certsDir, "node.key")
	if err := nodeID.Save(nodeKeyFile); err != nil {
		t.Fatalf("nodeID.Save: %v", err)
	}
	nodeCrt, _, err := clusterCA.SignNodeCert(nodeID.PublicKey, "test-node", "seed", nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert: %v", err)
	}
	if err := os.WriteFile(nodeCertFile, nodeCrt, 0o644); err != nil {
		t.Fatalf("write node.crt: %v", err)
	}

	apiCrt, apiKey := generateTestCertPair(t, "api-tls", false)
	offlineCACrt, offlineCAKey := generateTestCertPair(t, "offline-ca", true)
	bizCrt, bizKey := generateTestCertPair(t, "edge.example.com", false)

	writePair := func(name string, crt, key []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(certsDir, name+".crt"), crt, 0o644); err != nil {
			t.Fatalf("write %s.crt: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(certsDir, name+".key"), key, 0o600); err != nil {
			t.Fatalf("write %s.key: %v", name, err)
		}
	}
	writePair("api-tls", apiCrt, apiKey)
	writePair("offline-ca", offlineCACrt, offlineCAKey)

	// Mix relative (ca, api-tls) and absolute (node) paths to verify both normalize cleanly.
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
identity:
  caCertPath: certs/ca.crt
  caKeyPath: certs/ca.key
  certPath: %s
  keyPath: %s
api:
  certFile: certs/api-tls.crt
  keyFile: certs/api-tls.key
`, dir, filepath.Join(certsDir, "node.crt"), filepath.Join(certsDir, "node.key"))
	mgrPath := filepath.Join(dir, "manager.yaml")
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatalf("write manager.yaml: %v", err)
	}

	srvCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: "127.0.0.1:0",
	})
	cmdSrv, err := command.Init(srvCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init: %v", err)
	}
	defer cmdSrv.Close()

	doJSON := func(method, target string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&body).Encode(payload); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, target, &body)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		cmdSrv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Upload normal business TLS cert (must succeed and be non-protected).
	rec := doJSON(http.MethodPost, "/api/v1/assets/certs", model.CertUploadRequest{
		Name:    "edge-tls",
		CertPEM: string(bizCrt),
		KeyPEM:  string(bizKey),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upload edge-tls failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. GET /api/v1/assets/certs must mark ca, node, api-tls, offline-ca as protected=true, and edge-tls as protected=false.
	rec = doJSON(http.MethodGet, "/api/v1/assets/certs", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list certs failed: %d %s", rec.Code, rec.Body.String())
	}
	var list []model.CertAssetMeta
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode cert list: %v", err)
	}
	gotProtected := make(map[string]bool, len(list))
	for _, m := range list {
		gotProtected[m.Name] = m.Protected
	}
	for _, name := range []string{"ca", "node", "api-tls", "offline-ca"} {
		if !gotProtected[name] {
			t.Fatalf("expected cert %q to be marked protected=true, got map=%+v", name, gotProtected)
		}
	}
	if gotProtected["edge-tls"] {
		t.Fatalf("expected business cert edge-tls to have protected=false")
	}

	// 3. DELETE (with and without ?force=true), POST overwrite, and keygen(saveAs) must all return 403 SYSTEM_CERT_PROTECTED.
	for _, name := range []string{"ca", "CA", "node", "api-tls", "offline-ca"} {
		for _, suffix := range []string{"", "?force=true"} {
			rec = doJSON(http.MethodDelete, "/api/v1/assets/certs/"+name+suffix, nil)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SYSTEM_CERT_PROTECTED"`) {
				t.Fatalf("DELETE %s%s expected 403 SYSTEM_CERT_PROTECTED, got %d %s", name, suffix, rec.Code, rec.Body.String())
			}
		}
		rec = doJSON(http.MethodPost, "/api/v1/assets/certs", model.CertUploadRequest{
			Name:    name,
			CertPEM: string(bizCrt),
			KeyPEM:  string(bizKey),
		})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SYSTEM_CERT_PROTECTED"`) {
			t.Fatalf("POST overwrite %s expected 403 SYSTEM_CERT_PROTECTED, got %d %s", name, rec.Code, rec.Body.String())
		}
		rec = doJSON(http.MethodPost, "/api/v1/tools/keygen", model.KeygenRequest{
			Type:     "self_signed_tls",
			DNSNames: []string{"evil.example.com"},
			SaveAs:   name,
		})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SYSTEM_CERT_PROTECTED"`) {
			t.Fatalf("keygen saveAs=%s expected 403 SYSTEM_CERT_PROTECTED, got %d %s", name, rec.Code, rec.Body.String())
		}
	}

	// 4. Verify protected cert/key files on disk were never modified or removed.
	for name, wantCrt := range map[string][]byte{
		"ca":         caCrt,
		"node":       nodeCrt,
		"api-tls":    apiCrt,
		"offline-ca": offlineCACrt,
	} {
		got, err := os.ReadFile(filepath.Join(certsDir, name+".crt"))
		if err != nil {
			t.Fatalf("protected cert %s.crt disappeared: %v", name, err)
		}
		if !bytes.Equal(got, wantCrt) {
			t.Fatalf("protected cert %s.crt was modified on disk!", name)
		}
	}

	// 5. Normal business cert edge-tls can still be deleted cleanly.
	rec = doJSON(http.MethodDelete, "/api/v1/assets/certs/edge-tls", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE edge-tls failed: %d %s", rec.Code, rec.Body.String())
	}
}
