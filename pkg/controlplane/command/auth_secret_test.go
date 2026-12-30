package command

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
)

func TestAPIAuthWithHashedPasswordAndBearerToken(t *testing.T) {
	const (
		rawPass  = "Admin#Pass:2026"
		rawToken = "tok-high-entropy-9876543210abcdef"
	)
	argonPass, err := pcrypto.HashSecret(pcrypto.SecretAlgoArgon2id, rawPass)
	if err != nil {
		t.Fatal(err)
	}
	shaToken, err := pcrypto.HashSecret(pcrypto.SecretAlgoSHA256, rawToken)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	mgrPath := filepath.Join(dir, "manager.yaml")
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: .
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  listenAddr: 127.0.0.1:0
  username: ops
  password: %q
  bearerToken: %q
`, argonPass, shaToken)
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

	base := "http://" + srv.ListenAddr()

	// 1. Direct Bearer auth using raw token succeeds; presenting the stored hash string fails.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("raw bearer token failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	badReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/health", nil)
	badReq.Header.Set("Authorization", "Bearer "+shaToken)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when sending stored hash string as bearer token, err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 2. POST /api/v1/auth/login with argon2id password succeeds and issues session token.
	loginBody, _ := json.Marshal(map[string]string{"username": "ops", "password": rawPass})
	loginResp, err := http.Post(base+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("argon2id password login failed: err=%v resp=%v", err, loginResp)
	}
	var loginOut struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginOut)
	_ = loginResp.Body.Close()
	if loginOut.Token == "" {
		t.Fatal("expected non-empty session token")
	}

	// Wrong password fails with 401.
	badLoginBody, _ := json.Marshal(map[string]string{"username": "ops", "password": argonPass})
	badLoginResp, err := http.Post(base+"/api/v1/auth/login", "application/json", bytes.NewReader(badLoginBody))
	if err != nil || badLoginResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when sending stored argon2id hash as password, err=%v resp=%v", err, badLoginResp)
	}
	_ = badLoginResp.Body.Close()

	// 3. POST /api/v1/auth/login with bearerToken exchange succeeds against sha256-hashed bearerToken.
	tokBody, _ := json.Marshal(map[string]string{"bearerToken": rawToken})
	tokResp, err := http.Post(base+"/api/v1/auth/login", "application/json", bytes.NewReader(tokBody))
	if err != nil || tokResp.StatusCode != http.StatusOK {
		t.Fatalf("sha256 bearerToken login exchange failed: err=%v resp=%v", err, tokResp)
	}
	_ = tokResp.Body.Close()

	// 4. BasicAuth works with argon2id password.
	basicReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/health", nil)
	basicReq.SetBasicAuth("ops", rawPass)
	basicResp, err := http.DefaultClient.Do(basicReq)
	if err != nil || basicResp.StatusCode != http.StatusOK {
		t.Fatalf("BasicAuth with argon2id failed: err=%v resp=%v", err, basicResp)
	}
	_ = basicResp.Body.Close()
}
