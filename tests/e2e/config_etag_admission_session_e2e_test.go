package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

func apiReqRaw(t *testing.T, method, rawURL, token string, headers map[string]string, rawBody []byte) (int, http.Header, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if rawBody != nil {
		bodyReader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, rawURL, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	bs, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, bs
}

// TestE2E_ConfigPutETagConsistentWithDiskCanonicalBytes verifies that PUT /api/v1/configs/item
// computes ETag from the canonicalized on-disk bytes saved by Editor, so consecutive PUTs with
// If-Match never falsely fail with 412 CONFIG_CONFLICT.
func TestE2E_ConfigPutETagConsistentWithDiskCanonicalBytes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	initYAML := `_nexxara: service
enable: false
instanceId: etag-v1
inbounds:
  - tag: socks-in
    listen: 127.0.0.1
    port: 10808
    protocol: socks
outbounds:
  - tag: direct
    protocol: freedom
`
	if err := os.WriteFile(filepath.Join(dir, "service", "etag-test.yaml"), []byte(initYAML), 0o600); err != nil {
		t.Fatalf("write initial yaml: %v", err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "etag-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(ctx); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	defer node.Stop()

	base := "http://" + node.Addr()
	itemURL := base + "/api/v1/configs/item?path=service/etag-test.yaml"

	// 1. Initial GET raw -> etag1
	st, hdr, _ := apiReqRaw(t, http.MethodGet, itemURL+"&raw=true", "etag-tok", nil, nil)
	if st != http.StatusOK {
		t.Fatalf("initial GET status=%d", st)
	}
	etag1 := hdr.Get("ETag")
	if etag1 == "" {
		t.Fatalf("expected non-empty initial ETag")
	}

	// 2. First PUT with intentionally reordered YAML fields & extra blank lines + If-Match: etag1
	reorderedV2 := `
instanceId: etag-v2
enable: false
_nexxara: service
outbounds:
  - protocol: freedom
    tag: direct
inbounds:
  - protocol: socks
    port: 10808
    listen: 127.0.0.1
    tag: socks-in
`
	st, hdr, body := apiReqRaw(t, http.MethodPut, itemURL, "etag-tok", map[string]string{"If-Match": etag1}, []byte(reorderedV2))
	if st != http.StatusOK {
		t.Fatalf("first PUT status=%d body=%s", st, string(body))
	}
	etag2 := hdr.Get("ETag")
	var putResp map[string]any
	if err := json.Unmarshal(body, &putResp); err != nil || putResp["etag"] != etag2 {
		t.Fatalf("first PUT body etag mismatch: header=%q body=%s", etag2, string(body))
	}

	// Verify GET raw returns the exact same etag2.
	st, hdr, _ = apiReqRaw(t, http.MethodGet, itemURL+"&raw=true", "etag-tok", nil, nil)
	if st != http.StatusOK || hdr.Get("ETag") != etag2 {
		t.Fatalf("GET after first PUT: status=%d getETag=%q want=%q", st, hdr.Get("ETag"), etag2)
	}

	// 3. Second consecutive PUT using etag2 directly -> MUST succeed (200 OK), never 412!
	reorderedV3 := strings.ReplaceAll(reorderedV2, "etag-v2", "etag-v3")
	st, hdr, body = apiReqRaw(t, http.MethodPut, itemURL, "etag-tok", map[string]string{"If-Match": etag2}, []byte(reorderedV3))
	if st != http.StatusOK {
		t.Fatalf("second consecutive PUT with previous PUT ETag failed: status=%d body=%s", st, string(body))
	}
	etag3 := hdr.Get("ETag")
	if etag3 == "" || etag3 == etag2 {
		t.Fatalf("expected updated etag3 != etag2, got etag3=%q etag2=%q", etag3, etag2)
	}

	// Verify GET raw matches etag3.
	st, hdr, _ = apiReqRaw(t, http.MethodGet, itemURL+"&raw=true", "etag-tok", nil, nil)
	if st != http.StatusOK || hdr.Get("ETag") != etag3 {
		t.Fatalf("GET after second PUT: status=%d getETag=%q want=%q", st, hdr.Get("ETag"), etag3)
	}

	// 4. Stale If-Match (etag1) must still be rejected with 412 CONFIG_CONFLICT.
	st, _, body = apiReqRaw(t, http.MethodPut, itemURL, "etag-tok", map[string]string{"If-Match": etag1}, []byte(reorderedV3))
	if st != http.StatusPreconditionFailed || !strings.Contains(string(body), "CONFIG_CONFLICT") {
		t.Fatalf("expected 412 CONFIG_CONFLICT for stale ETag, got status=%d body=%s", st, string(body))
	}
}

// TestE2E_MonitorInfoJSONCamelCaseWithRealTraffic verifies that GET /api/v1/instances and
// GET /api/v1/node/status serialize MonitorInfo with OpenAPI camelCase keys (rCount, wCount,
// rSpeed, wSpeed) and report non-zero counters after real proxied traffic.
func TestE2E_MonitorInfoJSONCamelCaseWithRealTraffic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	echoPort := startTaggedEcho(t, "TRAFFIC:")
	proxyPort := freePort(t)

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	svcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: monitor-traffic
engine: xray
inbounds:
  - tag: doko-in
    protocol: dokodemo-door
    listen: 127.0.0.1
    port: %d
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: direct
    protocol: freedom
`, proxyPort, echoPort)
	if err := os.WriteFile(filepath.Join(dir, "service", "traffic.yaml"), []byte(svcYAML), 0o600); err != nil {
		t.Fatalf("write svc yaml: %v", err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "mon-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(ctx); err != nil {
		t.Fatalf("node.Start: %v", err)
	}
	defer node.Stop()

	base := "http://" + node.Addr()

	// Wait for instance to become ready.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		st, body := apiReqJSON(t, http.MethodGet, base+"/api/v1/instances", "mon-tok", nil)
		if st == http.StatusOK && strings.Contains(string(body), `"state":"ready"`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Send real TCP traffic through the Xray dokodemo-door proxy.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	payload := strings.Repeat("nexxara-monitor-traffic-", 32) + "\n"
	if _, err := conn.Write([]byte(payload)); err != nil {
		_ = conn.Close()
		t.Fatalf("write proxy payload: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	wantPrefix := "TRAFFIC:" + payload
	gotBuf := make([]byte, len(wantPrefix))
	if _, err := io.ReadFull(conn, gotBuf); err != nil {
		_ = conn.Close()
		t.Fatalf("read echoed payload: %v", err)
	}
	_ = conn.Close()
	if string(gotBuf) != wantPrefix {
		t.Fatalf("echo mismatch")
	}

	// Poll /api/v1/instances and /api/v1/node/status until monitor counters sync (>0).
	var instBody, statusBody []byte
	var instNonZero, statusNonZero bool
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var st int
		st, instBody = apiReqJSON(t, http.MethodGet, base+"/api/v1/instances", "mon-tok", nil)
		if st == http.StatusOK {
			var list []map[string]any
			if json.Unmarshal(instBody, &list) == nil && len(list) == 1 {
				if inM, ok := list[0]["inMonitor"].(map[string]any); ok {
					rc, _ := inM["rCount"].(float64)
					wc, _ := inM["wCount"].(float64)
					if rc > 0 && wc > 0 {
						instNonZero = true
					}
				}
			}
		}
		st, statusBody = apiReqJSON(t, http.MethodGet, base+"/api/v1/node/status", "mon-tok", nil)
		if st == http.StatusOK {
			var mv map[string]any
			if json.Unmarshal(statusBody, &mv) == nil {
				if inM, ok := mv["inMonitor"].(map[string]any); ok {
					rc, _ := inM["rCount"].(float64)
					wc, _ := inM["wCount"].(float64)
					if rc > 0 && wc > 0 {
						statusNonZero = true
					}
				}
			}
		}
		if instNonZero && statusNonZero {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if !instNonZero {
		t.Fatalf("expected non-zero camelCase inMonitor.rCount/wCount in /api/v1/instances, got: %s", string(instBody))
	}
	if !statusNonZero {
		t.Fatalf("expected non-zero camelCase inMonitor.rCount/wCount in /api/v1/node/status, got: %s", string(statusBody))
	}
	for _, forbidden := range []string{`"RCount"`, `"WCount"`, `"RSpeed"`, `"WSpeed"`} {
		if strings.Contains(string(instBody), forbidden) || strings.Contains(string(statusBody), forbidden) {
			t.Fatalf("found legacy PascalCase MonitorInfo key %s in API output:\ninstances=%s\nstatus=%s", forbidden, string(instBody), string(statusBody))
		}
	}
}

// TestE2E_Admission_TTLExpiryAndPersistenceAcrossRestart verifies TTL-scoped blacklist expiry
// and os.Root-sandboxed persistence of admission policy & entries across node restarts.
func TestE2E_Admission_TTLExpiryAndPersistenceAcrossRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("adm-persist", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca.CertPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}

	makeLeaf := func(name string) *identity.Identity {
		id, err := identity.Generate()
		if err != nil {
			t.Fatalf("generate id: %v", err)
		}
		certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, identity.TierLeaf, nil, 24*time.Hour)
		if err != nil {
			t.Fatalf("sign %s: %v", name, err)
		}
		if err := id.AttachClusterCert(certPEM, ca.Cert, nil); err != nil {
			t.Fatalf("attach cert: %v", err)
		}
		return id
	}
	tempLeaf := makeLeaf("leaf-ttl")
	permLeaf := makeLeaf("leaf-perm")

	startSeed := func() (*sdk.Node, string) {
		n, err := sdk.NewNode(sdk.NodeOptions{
			Config: &model.ManagerConfig{
				LocalDir: dir,
				Addr:     "127.0.0.1:0",
				Key:      "0123456789abcdef0123456789abcdef",
				LinkMode: 0,
				API:      &model.APIConfig{BearerToken: "adm-tok"},
				Admission: &model.AdmissionConfig{
					Enable:     true,
					Mode:       model.AdmissionModeDenylist,
					ScopeTiers: []string{"leaf"},
					FilePath:   "admission.json",
				},
			},
			ListenAddr:   "127.0.0.1:0",
			ForceBuiltin: true,
		})
		if err != nil {
			t.Fatalf("NewNode: %v", err)
		}
		if err := n.Start(ctx); err != nil {
			t.Fatalf("node.Start: %v", err)
		}
		return n, "http://" + n.Addr()
	}

	isAdmitted := func(id *identity.Identity) bool {
		return kernel.DefaultRegistry().AdmitPeer(kernel.PeerAdmissionRequest{
			Scope:  "cluster",
			PeerID: id.PeerID,
			Tier:   identity.TierLeaf,
		}).Allowed
	}

	// Boot 1: add 1s TTL ban for tempLeaf + permanent ban for permLeaf.
	n1, base1 := startSeed()
	st, body := apiReqJSON(t, http.MethodPost, base1+"/api/v1/admission/blacklist", "adm-tok", map[string]any{
		"peerId":     tempLeaf.PeerID,
		"reason":     "short-ttl",
		"ttlSeconds": 1,
	})
	if st != http.StatusOK {
		n1.Stop()
		t.Fatalf("ban tempLeaf status=%d body=%s", st, string(body))
	}
	st, body = apiReqJSON(t, http.MethodPost, base1+"/api/v1/admission/blacklist", "adm-tok", map[string]any{
		"peerId": permLeaf.PeerID,
		"reason": "permanent-ban",
	})
	if st != http.StatusOK {
		n1.Stop()
		t.Fatalf("ban permLeaf status=%d body=%s", st, string(body))
	}

	// Both must be rejected immediately.
	if isAdmitted(tempLeaf) {
		n1.Stop()
		t.Fatalf("expected tempLeaf rejected during 1s TTL")
	}
	if isAdmitted(permLeaf) {
		n1.Stop()
		t.Fatalf("expected permLeaf rejected while permanently banned")
	}

	// Wait for 1s TTL to expire -> tempLeaf succeeds automatically without manual unban!
	time.Sleep(1300 * time.Millisecond)
	if !isAdmitted(tempLeaf) {
		n1.Stop()
		t.Fatalf("expected tempLeaf admitted after TTL expiry")
	}
	n1.Stop()

	// Boot 2 on same workspace -> permanent ban must persist from admission.json!
	n2, base2 := startSeed()
	defer n2.Stop()

	st, body = apiReqJSON(t, http.MethodGet, base2+"/api/v1/admission/blacklist", "adm-tok", nil)
	if st != http.StatusOK || !strings.Contains(string(body), permLeaf.PeerID) {
		t.Fatalf("expected persisted blacklist to retain permLeaf after restart, status=%d body=%s", st, string(body))
	}
	if isAdmitted(permLeaf) {
		t.Fatalf("expected permLeaf STILL rejected after manager restart")
	}
	if !isAdmitted(tempLeaf) {
		t.Fatalf("expected expired tempLeaf admitted after restart")
	}
}

// TestE2E_ServerEnforcedIdleRevocationAndClusterStepUpLogin validates:
//   - Single-node GET /api/v1/info exposes Layer-2 sessionIdleMinutes (without Step-Up leakage)
//   - Single-node POST /api/v1/auth/login supports bearerToken exchange and server-side idle cap clamping
//   - Cross-node GET /api/v1/cluster/nodes/{peerId}/summary advertises stepUpTtlMinutes & stepUpIdleMinutes
//   - Cross-node POST /api/v1/cluster/nodes/{peerId}/proxy/auth/login issues a real short-lived,
//     idle-expiring, revocable nxs1.* Step-Up token clamped by target's cluster.stepUp* limits
//   - Cross-node POST .../proxy/auth/logout permanently revokes the Step-Up token on the target
//   - Per-peer brute-force rate limiting returns 429 TOO_MANY_REQUESTS across cluster proxy login
func TestE2E_ServerEnforcedIdleRevocationAndClusterStepUpLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("stepup-e2e", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	writePKI := func(dir, name, tier string) *identity.Identity {
		id, err := identity.Generate()
		if err != nil {
			t.Fatalf("generate id: %v", err)
		}
		certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, nil, 24*time.Hour)
		if err != nil {
			t.Fatalf("sign %s: %v", name, err)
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
	writePKI(seedDir, "seed-hub", identity.TierSeed)

	memDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(memDir, "service"), 0o755)
	memID := writePKI(memDir, "member-edge", identity.TierMember)

	seedNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: seedDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API: &model.APIConfig{
				BearerToken:        "seed-tok",
				SessionTTLMinutes:  120,
				SessionIdleMinutes: 10,
			},
			Identity: &model.IdentityConfig{
				KeyPath:    "node.key",
				CertPath:   "node.crt",
				CACertPath: "ca.crt",
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "stepup-e2e",
				NodeName:    "seed-hub",
				Tier:        model.ClusterTierSeed,
				Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{SyncIntervalSec: 1,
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
	st, body := apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/status", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("seed cluster status=%d body=%s", st, string(body))
	}
	var seedClusterSt model.ClusterStatusView
	_ = json.Unmarshal(body, &seedClusterSt)

	memNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: memDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API: &model.APIConfig{
				Username:           "edge-admin",
				Password:           "edge-secret",
				BearerToken:        "edge-bearer-secret",
				SessionTTLMinutes:  240,
				SessionIdleMinutes: 30,
			},
			Identity: &model.IdentityConfig{
				KeyPath:    "node.key",
				CertPath:   "node.crt",
				CACertPath: "ca.crt",
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "stepup-e2e",
				NodeName:    "member-edge",
				Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
					Visibility:        "summary",
					StepUpTTLMinutes:  20,
					StepUpIdleMinutes: 5,
					SyncIntervalSec:   1,
					LeaseTTLSeconds:   15,
					Seeds:             []model.ClusterSeedSpec{{Name: "seed-hub", Addrs: []string{seedClusterSt.ControlAddr}}}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("NewNode member: %v", err)
	}
	if err := memNode.Start(ctx); err != nil {
		t.Fatalf("memNode.Start: %v", err)
	}
	defer memNode.Stop()

	// Wait until member-edge attaches its outbound_only ReverseRpc channel to seed-hub.
	deadline := time.Now().Add(8 * time.Second)
	attached := false
	for time.Now().Before(deadline) {
		st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/status", "seed-tok", nil)
		if st == http.StatusOK {
			var cur model.ClusterStatusView
			if json.Unmarshal(body, &cur) == nil && cur.ReversePeers >= 1 {
				attached = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !attached {
		t.Fatalf("member-edge did not attach to seed-hub")
	}

	// 1. Single-node /api/v1/info exposes Layer-2 sessionIdleMinutes (zero stepUp leakage).
	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/info", "seed-tok", nil)
	if st != http.StatusOK || !strings.Contains(string(body), `"sessionIdleMinutes":10`) || strings.Contains(string(body), "stepUp") {
		t.Fatalf("unexpected /api/v1/info response: status=%d body=%s", st, string(body))
	}

	// 2. Single-node bearerToken exchange via POST /api/v1/auth/login clamps idleMinutes to server cap (10m = 600s).
	st, body = apiReqJSON(t, http.MethodPost, seedBase+"/api/v1/auth/login", "", map[string]any{
		"bearerToken": "seed-tok",
		"idleMinutes": 60,
	})
	if st != http.StatusOK {
		t.Fatalf("local bearer login status=%d body=%s", st, string(body))
	}
	var localLogin struct {
		Token              string `json:"token"`
		IdleTimeoutSeconds int64  `json:"idleTimeoutSeconds"`
	}
	_ = json.Unmarshal(body, &localLogin)
	if !strings.HasPrefix(localLogin.Token, "nxs1.") || localLogin.IdleTimeoutSeconds != 600 {
		t.Fatalf("expected nxs1 token clamped to 600s idle, got %+v", localLogin)
	}

	// 3. Cross-node summary advertises member-edge's Step-Up policy BEFORE Step-Up login.
	st, body = apiReqJSON(t, http.MethodGet, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/summary", "seed-tok", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /cluster/nodes/{id}/summary status=%d body=%s", st, string(body))
	}
	var memSum model.ClusterNodeSummary
	_ = json.Unmarshal(body, &memSum)
	if memSum.StepUpTTLMinutes != 20 || memSum.StepUpIdleMinutes != 5 {
		t.Fatalf("expected summary stepUp limits 20/5, got %+v", memSum)
	}

	// 4. Cross-node POST .../proxy/auth/login exchanges member-edge bearerToken for a short-lived nxs1.* Step-Up token.
	loginPayload, _ := json.Marshal(map[string]any{
		"bearerToken": "edge-bearer-secret",
		"ttlMinutes":  120, // attempts to exceed 20m cap -> clamped to 20m
		"idleMinutes": 60,  // attempts to exceed 5m cap -> clamped to 5m (300s)
	})
	st, _, body = apiReqRaw(t, http.MethodPost, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/proxy/auth/login", "seed-tok", map[string]string{
		"Content-Type": "application/json",
	}, loginPayload)
	if st != http.StatusOK {
		t.Fatalf("proxy /auth/login status=%d body=%s", st, string(body))
	}
	var stepUpLogin struct {
		Token              string `json:"token"`
		ExpiresAt          string `json:"expiresAt"`
		IdleTimeoutSeconds int64  `json:"idleTimeoutSeconds"`
		IdleExpiresAt      string `json:"idleExpiresAt"`
	}
	_ = json.Unmarshal(body, &stepUpLogin)
	if !strings.HasPrefix(stepUpLogin.Token, "nxs1.") || stepUpLogin.IdleTimeoutSeconds != 300 || stepUpLogin.IdleExpiresAt == "" {
		t.Fatalf("expected Step-Up nxs1 token clamped to 300s idle, got %+v raw=%s", stepUpLogin, string(body))
	}
	expTime, err := time.Parse(time.RFC3339, stepUpLogin.ExpiresAt)
	if err != nil || time.Until(expTime) > 21*time.Minute {
		t.Fatalf("expected Step-Up expiresAt <= 20m, got %q (err=%v)", stepUpLogin.ExpiresAt, err)
	}

	// 5. Use the Step-Up nxs1.* token in X-Target-Authorization for /proxy/node/status and /proxy/auth/me.
	stepUpHdr := map[string]string{"X-Target-Authorization": "Bearer " + stepUpLogin.Token}
	st, _, body = apiReqRaw(t, http.MethodGet, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/proxy/node/status", "seed-tok", stepUpHdr, nil)
	if st != http.StatusOK || !strings.Contains(string(body), `"inMonitor"`) {
		t.Fatalf("proxy /node/status with Step-Up token failed: status=%d body=%s", st, string(body))
	}
	st, _, body = apiReqRaw(t, http.MethodGet, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/proxy/auth/me", "seed-tok", stepUpHdr, nil)
	if st != http.StatusOK || !strings.Contains(string(body), `"idleTimeoutSeconds":300`) {
		t.Fatalf("proxy /auth/me with Step-Up token failed: status=%d body=%s", st, string(body))
	}

	// 6. Revoke the Step-Up token via POST .../proxy/auth/logout -> subsequent calls immediately return 401.
	st, _, body = apiReqRaw(t, http.MethodPost, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/proxy/auth/logout", "seed-tok", stepUpHdr, nil)
	if st != http.StatusOK {
		t.Fatalf("proxy /auth/logout status=%d body=%s", st, string(body))
	}
	st, _, body = apiReqRaw(t, http.MethodGet, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/proxy/node/status", "seed-tok", stepUpHdr, nil)
	if st != http.StatusUnauthorized || !strings.Contains(string(body), "STEP_UP_AUTH_INVALID") {
		t.Fatalf("expected 401 STEP_UP_AUTH_INVALID after proxy logout, got status=%d body=%s", st, string(body))
	}

	// 7. Per-peer brute-force rate limiting triggers 429 TOO_MANY_REQUESTS on repeated invalid proxy logins.
	badPayload, _ := json.Marshal(map[string]any{"username": "edge-admin", "password": "wrong"})
	got429 := false
	for range 12 {
		st, _, _ = apiReqRaw(t, http.MethodPost, seedBase+"/api/v1/cluster/nodes/"+memID.PeerID+"/proxy/auth/login", "seed-tok", map[string]string{
			"Content-Type": "application/json",
		}, badPayload)
		if st == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected 429 TOO_MANY_REQUESTS from per-peer brute-force limiter on proxy /auth/login")
	}
}
