package e2e_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/sdk"
)

// TestE2E_PluggableMultiTenantAuth_RBAC_And_AuditSink exercises the kernel security plugin hooks:
//   - Pluggable Authenticator mapping custom tokens to multi-tenant/multi-role/multi-group AuthPrincipal
//   - Pluggable Authorizer enforcing RBAC (viewer allowed GET /info, denied POST /node/reload with 403)
//   - Pluggable AuditSink capturing structured allow/deny audit events with TenantID, Roles, Groups.
func TestE2E_PluggableMultiTenantAuth_RBAC_And_AuditSink(t *testing.T) {
	reg := kernel.DefaultRegistry()

	unregAuth := reg.RegisterAuthenticator("e2e-multi-tenant", func(r *http.Request) (kernel.AuthPrincipal, bool, error) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch tok {
		case "tok-tenantA-viewer":
			return kernel.AuthPrincipal{
				Username: "alice",
				Role:     "viewer",
				Roles:    []string{"viewer"},
				TenantID: "tenant-a",
				Groups:   []string{"ops-ro", "team-hk"},
				Method:   "oidc-test",
			}, true, nil
		case "tok-tenantA-admin":
			return kernel.AuthPrincipal{
				Username: "bob",
				Role:     "admin",
				Roles:    []string{"admin", "operator"},
				TenantID: "tenant-a",
				Groups:   []string{"ops-rw"},
				Method:   "oidc-test",
			}, true, nil
		default:
			return kernel.AuthPrincipal{}, false, nil
		}
	})
	defer unregAuth()

	restoreAuthz := reg.SetAuthorizer(func(p kernel.AuthPrincipal, action, resource string, r *http.Request) (bool, string) {
		if p.HasRole("admin") {
			return true, ""
		}
		if r.Method == http.MethodGet && p.HasRole("viewer") {
			return true, ""
		}
		return false, "viewer role is read-only"
	})
	defer restoreAuthz()

	var (
		auditMu sync.Mutex
		audits  []kernel.AuditEvent
	)
	unregAudit := reg.RegisterAuditSink("e2e-audit", func(ev kernel.AuditEvent) {
		auditMu.Lock()
		audits = append(audits, ev)
		auditMu.Unlock()
	})
	defer unregAudit()

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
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
	cli := &http.Client{Timeout: 5 * time.Second}
	call := func(method, path, token string) (httpRespMeta, []byte) {
		req, _ := http.NewRequest(method, "http://"+node.Addr()+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return httpRespMeta{StatusCode: resp.StatusCode, Header: resp.Header}, body
	}

	// 1. Unauthenticated request is rejected (401) because pluggable authenticator is active.
	if resp, _ := call(http.MethodGet, "/api/v1/auth/me", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 2. Viewer GET /api/v1/auth/me succeeds (200) and returns full multi-tenant principal.
	resp, body := call(http.MethodGet, "/api/v1/auth/me", "tok-tenantA-viewer")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET /auth/me expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var gotP kernel.AuthPrincipal
	if err := json.Unmarshal(body, &gotP); err != nil {
		t.Fatal(err)
	}
	if gotP.Username != "alice" || gotP.TenantID != "tenant-a" || !gotP.InGroup("team-hk") {
		t.Fatalf("unexpected principal: %+v", gotP)
	}

	// 3. Viewer POST /api/v1/node/reload is denied with 403 Forbidden by Authorizer.
	if resp, body := call(http.MethodPost, "/api/v1/node/reload", "tok-tenantA-viewer"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST /node/reload expected 403, got %d: %s", resp.StatusCode, string(body))
	}

	// 4. Admin POST /api/v1/node/reload succeeds (200).
	if resp, body := call(http.MethodPost, "/api/v1/node/reload", "tok-tenantA-admin"); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin POST /node/reload expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// 5. AuditSink captured all 4 decisions including tenant & denial reason.
	auditMu.Lock()
	defer auditMu.Unlock()
	if len(audits) < 4 {
		t.Fatalf("expected >=4 audit events, got %d", len(audits))
	}
	foundDeny := false
	for _, ev := range audits {
		if ev.Subject == "alice" && ev.TenantID == "tenant-a" && !ev.Allowed && strings.Contains(ev.Reason, "read-only") {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatalf("expected viewer denial audit event with tenant-a, got %+v", audits)
	}
}
