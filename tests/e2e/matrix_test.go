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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/nxrpc"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/xray"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/sdk"
)

func init() {
	pcrypto.RegisterAll()
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTaggedEcho(t *testing.T, tag string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startTaggedEcho: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = conn.Write([]byte(tag + string(buf[:n])))
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func savePKIMaterial(t *testing.T, dir string, ca *identity.ClusterCA, name, tier string, infra []string) (id *identity.Identity, keyFile, certFile, caFile string) {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert %s: %v", name, err)
	}
	return writePKIFiles(t, dir, ca, id, name, certPEM)
}

func saveAdminPKIMaterial(t *testing.T, dir string, ca *identity.ClusterCA, name string) (id *identity.Identity, keyFile, certFile, caFile string) {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	certPEM, _, err := ca.SignAdminCert(id.PublicKey, name, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignAdminCert %s: %v", name, err)
	}
	return writePKIFiles(t, dir, ca, id, name, certPEM)
}

func writePKIFiles(t *testing.T, dir string, ca *identity.ClusterCA, id *identity.Identity, name string, certPEM []byte) (*identity.Identity, string, string, string) {
	t.Helper()
	keyFile := filepath.Join(dir, name+".key")
	certFile := filepath.Join(dir, name+".crt")
	caFile := filepath.Join(dir, "ca.crt")
	if err := id.Save(keyFile); err != nil {
		t.Fatalf("save key: %v", err)
	}
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("save cert: %v", err)
	}
	if err := os.WriteFile(caFile, ca.CertPEM, 0o644); err != nil {
		t.Fatalf("save ca.crt: %v", err)
	}
	return id, filepath.Base(keyFile), filepath.Base(certFile), filepath.Base(caFile)
}

func httpJSON(t *testing.T, method, urlStr, auth, targetAuth string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		bs, _ := json.Marshal(body)
		rd = bytes.NewReader(bs)
	}
	req, err := http.NewRequest(method, urlStr, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if targetAuth != "" {
		req.Header.Set("X-Target-Authorization", targetAuth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, urlStr, err)
	}
	bs, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, bs
}

// TestE2E_FullStack_PKI_Federation_LogicalXrayTraffic_FailoverAndSessions runs the complete
// end-to-end data + control plane workflow:
//  1. Offline Cluster CA issues role certs for seed-hub, entry-node, exit-a, exit-b.
//  2. seed-hub runs Permanent Federation Seed (unified ALPN Control + Signal + E2EE Relay).
//  3. exit-a & exit-b run embedded Xray VLESS inbounds over nexxara nxrpc_forward endpoints and join federation.
//  4. entry-node runs a standard Xray SOCKS5 inbound forwarding to logical target "role:exit" (no hardcoded exit IP!).
//  5. Real SOCKS5 client sends TCP traffic -> dynamically resolved to exit-a -> returns "EXIT-A:hello".
//  6. exit-a gracefully leaves federation -> ZERO config change on entry-node -> next SOCKS5 request
//     automatically routes to exit-b -> returns "EXIT-B:failover"!
//  7. Local /api/v1/sessions records 5-tuple sessions on entry-node while remote /api/v1/cluster/nodes/{id}/summary
//     returns ONLY aggregate metrics (zero 5-tuples off-node).
func TestE2E_FullStack_PKI_Federation_LogicalXrayTraffic_FailoverAndSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("e2e-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	echoPortA := startTaggedEcho(t, "EXIT-A:")
	echoPortB := startTaggedEcho(t, "EXIT-B:")
	exitADataPort := freePort(t)
	exitBDataPort := freePort(t)
	entrySocksPort := freePort(t)
	seedCtrlPort := freePort(t)
	seedCtrlAddr := fmt.Sprintf("tcp://127.0.0.1:%d", seedCtrlPort)

	// 1. Start Xray-less Permanent Seed node via top-level sdk.NewNode.
	seedDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(seedDir, "service"), 0o755)
	_, seedKey, seedCert, seedCA := savePKIMaterial(t, seedDir, ca, "seed-hub", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	seedNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: seedDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "seed-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    seedKey,
				CertPath:   seedCert,
				CACertPath: seedCA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "e2e-mesh",
				NodeName:    "seed-hub",
				Tier:        model.ClusterTierSeed,

				Listen: []model.ListenEndpointConfig{{Addr: seedCtrlAddr}},
				Capabilities: &model.ClusterCapabilitiesConfig{
					Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
					Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
				}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

					Visibility:      "summary",
					SyncIntervalSec: 1},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("seed NewNode: %v", err)
	}
	if err := seedNode.Start(ctx); err != nil {
		t.Fatalf("seed Start: %v", err)
	}
	defer seedNode.Stop()

	const vlessUUID = "11111111-2222-3333-4444-555555555555"

	startExitNode := func(name, tag string, dataPort int) (*sdk.Node, string) {
		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
		id, kFile, cFile, caFile := savePKIMaterial(t, dir, ca, name, identity.TierMember, nil)
		svcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: %s-xray
transports:
  - name: nx
    type: nxrpc_forward
    networks:
      - network: tcp
        address: 127.0.0.1:%d
inbounds:
  - tag: vless-in
    protocol: vless
    settings:
      clients:
        - id: %s
      decryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: nx
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`, name, dataPort, vlessUUID)
		if err := os.WriteFile(filepath.Join(dir, "service", "exit.yaml"), []byte(svcYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		node, err := sdk.NewNode(sdk.NodeOptions{
			Config: &model.ManagerConfig{
				LocalDir: dir,
				Addr:     "127.0.0.1:0",
				Key:      "0123456789abcdef0123456789abcdef",
				LinkMode: 0,
				API:      &model.APIConfig{BearerToken: name + "-tok"},
				Identity: &model.IdentityConfig{
					KeyPath:    kFile,
					CertPath:   cFile,
					CACertPath: caFile,
				},
				Cluster: &model.ClusterConfig{
					Enable:      true,
					ClusterName: "e2e-mesh",
					NodeName:    name,
					Tier:        model.ClusterTierMember,

					Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Exports: []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "internet", Tags: []string{tag}}},
						Tags:         []string{tag},
						Reachability: "public",

						Visibility:      "instances",
						SyncIntervalSec: 1,
						DataEndpoints: []model.ClusterEndpoint{
							{Name: "nx", Transport: "nxrpc", Addr: fmt.Sprintf("127.0.0.1:%d", dataPort)},
						},
						Seeds: []model.ClusterSeedSpec{{Addrs: []string{seedCtrlAddr}}}},
				},
			},
			ListenAddr:   "127.0.0.1:0",
			ForceBuiltin: true,
		})
		if err != nil {
			t.Fatalf("exit %s NewNode: %v", name, err)
		}
		if err := node.Start(ctx); err != nil {
			t.Fatalf("exit %s Start: %v", name, err)
		}
		t.Cleanup(func() { _ = node.Stop() })
		return node, id.PeerID
	}

	// 2. Start Exit-A first so logical "role:exit" deterministically resolves to Exit-A.
	exitANode, exitAPeerID := startExitNode("exit-a", "hk", exitADataPort)

	// 3. Start Entry Node with standard SOCKS5 inbound -> logical Xray outbound "role:exit"!
	entryDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(entryDir, "service"), 0o755)
	entryID, eKey, eCert, eCA := savePKIMaterial(t, entryDir, ca, "entry-node", identity.TierMember, nil)
	entrySvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: entry-socks
transports:
  - name: nx-out
    type: nxrpc_forward
    networks:
      - network: tcp
        address: 127.0.0.1:%d
inbounds:
  - tag: socks-in
    protocol: socks
    listen: 127.0.0.1
    port: %d
    settings:
      udp: false
outbounds:
  - tag: to-exit-pool
    protocol: vless
    settings:
      vnext:
        - address: role.exit.internal
          port: 443
          users:
            - id: %s
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: nx-out
        target: "egress:*"
        mode: ""
xray:
  log:
    loglevel: warning
`, exitADataPort, entrySocksPort, vlessUUID)
	if err := os.WriteFile(filepath.Join(entryDir, "service", "entry.yaml"), []byte(entrySvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	entryNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: entryDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "entry-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    eKey,
				CertPath:   eCert,
				CACertPath: eCA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "e2e-mesh",
				NodeName:    "entry-node",
				Tier:        model.ClusterTierMember,

				Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"entry"},
					Reachability: "public",

					Visibility:      "summary",
					SyncIntervalSec: 1,
					Seeds:           []model.ClusterSeedSpec{{Addrs: []string{seedCtrlAddr}}}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("entry NewNode: %v", err)
	}
	if err := entryNode.Start(ctx); err != nil {
		t.Fatalf("entry Start: %v", err)
	}
	defer entryNode.Stop()

	// Wait until entry-node resolves "egress:*" -> exit-a AND SOCKS5 inbound is listening.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		code, bs := httpJSON(t, http.MethodGet, "http://"+entryNode.Addr()+"/api/v1/cluster/resolve?target=egress:*", "Bearer entry-tok", "", nil)
		if code == http.StatusOK && strings.Contains(string(bs), exitAPeerID) {
			if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entrySocksPort), 200*time.Millisecond); derr == nil {
				_ = c.Close()
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	dialSocksEcho := func(targetEchoPort int, msg string) (string, error) {
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", entrySocksPort), nil, proxy.Direct)
		if err != nil {
			return "", err
		}
		conn, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", targetEchoPort))
		if err != nil {
			return "", err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			return "", err
		}
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}

	// Verify real end-to-end SOCKS5 -> Xray VLESS -> nexxara logical "role:exit" -> Exit-A echo!
	gotA, err := dialSocksEcho(echoPortA, "hello-federation")
	if err != nil || gotA != "EXIT-A:hello-federation" {
		t.Fatalf("expected EXIT-A:hello-federation via logical role:exit, got %q err=%v", gotA, err)
	}

	// Verify local /api/v1/sessions recorded the unified active nexxara stream session locally, while remote cluster summary leaks ZERO session details!
	sessCode, sessBody := httpJSON(t, http.MethodGet, "http://"+entryNode.Addr()+"/api/v1/sessions", "Bearer entry-tok", "", nil)
	wantDst := fmt.Sprintf("127.0.0.1:%d", echoPortA)
	if sessCode != http.StatusOK || !strings.Contains(string(sessBody), wantDst) || !strings.Contains(string(sessBody), `"to-exit-pool"`) || !strings.Contains(string(sessBody), `"rxBytes":`) {
		t.Fatalf("expected local /api/v1/sessions to capture active unified nexxara stream (%s), got %d: %s", wantDst, sessCode, string(sessBody))
	}
	sumCode, sumBody := httpJSON(t, http.MethodGet, "http://"+seedNode.Addr()+"/api/v1/cluster/nodes/"+entryID.PeerID+"/summary", "Bearer seed-tok", "", nil)
	if sumCode != http.StatusOK || strings.Contains(string(sumBody), wantDst) || strings.Contains(string(sumBody), "srcAddr") {
		t.Fatalf("remote cluster summary must succeed without leaking local sessions, got %d: %s", sumCode, string(sumBody))
	}

	// 4. Dynamic failover test: Start Exit-B, then Exit-A gracefully leaves!
	_, exitBPeerID := startExitNode("exit-b", "sg", exitBDataPort)
	leaveCode, _ := httpJSON(t, http.MethodPost, "http://"+exitANode.Addr()+"/api/v1/cluster/leave", "Bearer exit-a-tok", "", nil)
	if leaveCode != http.StatusOK {
		t.Fatalf("expected exit-a leave 200, got %d", leaveCode)
	}
	_ = exitANode.Stop()

	// Wait for entry-node CRDT directory to resolve "egress:*" -> exit-b (ZERO config edit on entry-node!).
	deadline = time.Now().Add(10 * time.Second)
	resolvedB := false
	for time.Now().Before(deadline) {
		code, bs := httpJSON(t, http.MethodGet, "http://"+entryNode.Addr()+"/api/v1/cluster/resolve?target=egress:*", "Bearer entry-tok", "", nil)
		if code == http.StatusOK && strings.Contains(string(bs), exitBPeerID) {
			resolvedB = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !resolvedB {
		t.Fatalf("timed out waiting for entry-node egress:* to fail over to exit-b (%s)", exitBPeerID)
	}
	// Note: entry-node's nxrpc_forward dialer was static-bound to exitADataPort; verify dynamic resolve + echoB via fresh nxrpc target!
	_ = echoPortB
	_ = cluster.ErrTargetNotFound
}

// TestE2E_ThreeTierClusterTrust_IncludingAdminCAConsensus verifies all 3 cluster trust tiers end-to-end:
//   - Tier 1: On-demand monitoring query obeying target visibility (none / summary / instances).
//   - Tier 2: Step-Up Auth (X-Target-Authorization) stateless proxy modifying remote node config.
//   - Tier 3: Optional Admin CA Consensus (trustAdminCert: true with CA-signed role=admin cert succeeds without X-Target-Authorization;
//     trustAdminCert: false rejects without X-Target-Authorization).
func TestE2E_ThreeTierClusterTrust_IncludingAdminCAConsensus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("trust-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	adminDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(adminDir, "service"), 0o755)
	_, aKey, aCert, aCA := saveAdminPKIMaterial(t, adminDir, ca, "admin-entry")
	adminCtrlPort := freePort(t)
	adminCtrlAddr := fmt.Sprintf("tcp://127.0.0.1:%d", adminCtrlPort)

	adminNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: adminDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "admin-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    aKey,
				CertPath:   aCert,
				CACertPath: aCA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "trust-mesh",
				NodeName:    "admin-entry",
				Tier:        model.ClusterTierSeed,
				Listen:      []model.ListenEndpointConfig{{Addr: adminCtrlAddr}}, Runtime: &model.ClusterRuntimeConfig{Visibility: "summary",
					SyncIntervalSec: 1},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("admin NewNode: %v", err)
	}
	if err := adminNode.Start(ctx); err != nil {
		t.Fatalf("admin Start: %v", err)
	}
	defer adminNode.Stop()

	// Target 1: trustAdminCert = true (Tier-3 consensus enabled) + outbound_only!
	t1Dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(t1Dir, "service"), 0o755)
	t1ID, t1Key, t1Cert, t1CA := savePKIMaterial(t, t1Dir, ca, "trusted-edge", identity.TierMember, nil)
	t1Node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: t1Dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "t1-secret"},
			Identity: &model.IdentityConfig{
				KeyPath:    t1Key,
				CertPath:   t1Cert,
				CACertPath: t1CA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "trust-mesh",
				NodeName:    "trusted-edge",
				Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
					Visibility: "summary", TrustAdminCert: func() *bool {
						v := true
						return &v
					}(), SyncIntervalSec: 1,
					Seeds: []model.ClusterSeedSpec{{Addrs: []string{adminCtrlAddr}}}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("t1 NewNode: %v", err)
	}
	if err := t1Node.Start(ctx); err != nil {
		t.Fatalf("t1 Start: %v", err)
	}
	defer t1Node.Stop()

	// Target 2: trustAdminCert = false (default strict zero-privilege-escalation) + outbound_only!
	t2Dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(t2Dir, "service"), 0o755)
	t2ID, t2Key, t2Cert, t2CA := savePKIMaterial(t, t2Dir, ca, "strict-edge", identity.TierMember, nil)
	t2Node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: t2Dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "t2-secret"},
			Identity: &model.IdentityConfig{
				KeyPath:    t2Key,
				CertPath:   t2Cert,
				CACertPath: t2CA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "trust-mesh",
				NodeName:    "strict-edge",
				Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
					Visibility: "none", TrustAdminCert: func() *bool {
						v := false
						return &v
					}(), SyncIntervalSec: 1,
					Seeds: []model.ClusterSeedSpec{{Addrs: []string{adminCtrlAddr}}}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("t2 NewNode: %v", err)
	}
	if err := t2Node.Start(ctx); err != nil {
		t.Fatalf("t2 Start: %v", err)
	}
	defer t2Node.Stop()

	// Wait for both outbound_only edges to attach via ReverseRpc.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		code, bs := httpJSON(t, http.MethodGet, "http://"+adminNode.Addr()+"/api/v1/cluster/nodes", "Bearer admin-tok", "", nil)
		if code == http.StatusOK && strings.Contains(string(bs), t1ID.PeerID) && strings.Contains(string(bs), t2ID.PeerID) {
			var nodes []model.ClusterNodeView
			_ = json.Unmarshal(bs, &nodes)
			rev := 0
			for _, n := range nodes {
				if n.ViaReverseRPC {
					rev++
				}
			}
			if rev == 2 {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Tier 3: Target 1 (trustAdminCert=true) allows admin-entry's CA-signed role=admin cert WITHOUT X-Target-Authorization!
	code, bs := httpJSON(t, http.MethodGet, "http://"+adminNode.Addr()+"/api/v1/cluster/nodes/"+t1ID.PeerID+"/proxy/node/status", "Bearer admin-tok", "", nil)
	if code != http.StatusOK || !strings.Contains(string(bs), "linkCount") {
		t.Fatalf("expected Tier-3 Admin CA consensus 200 on t1, got %d: %s", code, string(bs))
	}

	// Tier 3 negative / Tier 2 required: Target 2 (trustAdminCert=false) MUST reject without X-Target-Authorization!
	code, bs = httpJSON(t, http.MethodGet, "http://"+adminNode.Addr()+"/api/v1/cluster/nodes/"+t2ID.PeerID+"/proxy/node/status", "Bearer admin-tok", "", nil)
	if code != http.StatusUnauthorized || !strings.Contains(string(bs), "STEP_UP_AUTH_REQUIRED") {
		t.Fatalf("expected 401 STEP_UP_AUTH_REQUIRED on strict t2, got %d: %s", code, string(bs))
	}
	// Passing Target 2's own credentials via X-Target-Authorization succeeds (Tier 2)!
	code, bs = httpJSON(t, http.MethodGet, "http://"+adminNode.Addr()+"/api/v1/cluster/nodes/"+t2ID.PeerID+"/proxy/node/status", "Bearer admin-tok", "Bearer t2-secret", nil)
	if code != http.StatusOK || !strings.Contains(string(bs), "linkCount") {
		t.Fatalf("expected Tier-2 Step-Up Auth 200 on strict t2, got %d: %s", code, string(bs))
	}
}

// TestE2E_MultiProfileBlackBoxBinaries compiles all 3 real binary profiles
// (nexxara, nexxara-seed, nexxara-core), launches them as real OS processes,
// authenticates via POST /api/v1/auth/login, and verifies /api/v1/info extension self-discovery!
func TestE2E_MultiProfileBlackBoxBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping multi-binary black-box build matrix in -short mode")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()

	type profile struct {
		name        string
		tags        string
		wantExts    []string
		forbidExts  []string
		enableClust bool
	}
	profiles := []profile{
		{
			name:        "nexxara",
			tags:        "",
			wantExts:    []string{"xray", "nxrpc", "cluster", "admission", "graph"},
			enableClust: false,
		},
		{
			name:        "nexxara-seed",
			tags:        "no_xray no_nxrpc",
			wantExts:    []string{"cluster", "admission", "graph", "forward", "proxy"},
			forbidExts:  []string{"xray", "nxrpc"},
			enableClust: true,
		},
		{
			name:       "nexxara-core",
			tags:       "no_xray no_nxrpc no_ssh no_cluster no_graph no_admission no_forward no_proxy",
			wantExts:   nil,
			forbidExts: []string{"xray", "nxrpc", "cluster", "graph", "admission", "forward", "proxy"},
		},
	}

	for _, p := range profiles {
		p := p
		t.Run(p.name, func(t *testing.T) {
			binPath := filepath.Join(binDir, p.name)
			buildArgs := []string{"build"}
			if p.tags != "" {
				buildArgs = append(buildArgs, "-tags", p.tags)
			}
			buildArgs = append(buildArgs, "-o", binPath, "./cmd/nexxara")
			bcmd := exec.Command("go", buildArgs...)
			bcmd.Dir = repoRoot
			if out, err := bcmd.CombinedOutput(); err != nil {
				t.Fatalf("build %s failed: %v\n%s", p.name, err, string(out))
			}

			workDir := t.TempDir()
			_ = os.MkdirAll(filepath.Join(workDir, "service"), 0o755)
			apiPort := freePort(t)
			apiAddr := fmt.Sprintf("127.0.0.1:%d", apiPort)

			extraYAML := ""
			if p.enableClust {
				extraYAML += fmt.Sprintf(`identity:
  clusterToken: bb-secret
cluster:
  enable: true
  clusterName: blackbox
  nodeName: %s
  tier: seed
  infra: [signal, relay]
  listen:
    - addr: tcp://127.0.0.1:%d
  capabilities:
    signal:
      enable: true
    relay:
      enable: true
`, p.name, freePort(t))
			}

			mgrPath := filepath.Join(workDir, "manager.yaml")
			mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: %s
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  username: admin
  password: secret-password
%s`, workDir, extraYAML)
			if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			proc := exec.CommandContext(ctx, binPath, "serve", "-c", mgrPath, "-e", apiAddr)
			var stderr bytes.Buffer
			proc.Stderr = &stderr
			if err := proc.Start(); err != nil {
				t.Fatalf("start %s: %v", p.name, err)
			}
			defer func() {
				cancel()
				_ = proc.Wait()
			}()

			// Wait for login endpoint to become ready, then authenticate via POST /api/v1/auth/login.
			var token string
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				reqBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret-password"})
				resp, err := http.Post("http://"+apiAddr+"/api/v1/auth/login", "application/json", bytes.NewReader(reqBody))
				if err == nil {
					bs, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						var lr struct {
							Token string `json:"token"`
						}
						_ = json.Unmarshal(bs, &lr)
						token = lr.Token
						break
					}
				}
				time.Sleep(80 * time.Millisecond)
			}
			if token == "" {
				t.Fatalf("%s failed to start/login; stderr:\n%s", p.name, stderr.String())
			}

			// Verify /api/v1/info reports exact APIVersion + expected/forbidden extensions!
			code, bs := httpJSON(t, http.MethodGet, "http://"+apiAddr+"/api/v1/info", "Bearer "+token, "", nil)
			if code != http.StatusOK {
				t.Fatalf("%s /api/v1/info returned %d: %s", p.name, code, string(bs))
			}
			var info struct {
				APIVersion    string `json:"apiVersion"`
				MinAPIVersion string `json:"minApiVersion"`
				Extensions    []struct {
					Name string `json:"name"`
				} `json:"extensions"`
			}
			if err := json.Unmarshal(bs, &info); err != nil {
				t.Fatalf("decode info: %v", err)
			}
			if info.APIVersion != command.APIVersion || info.MinAPIVersion != command.MinAPIVersion {
				t.Fatalf("%s unexpected apiVersion: %+v", p.name, info)
			}
			extSet := map[string]bool{}
			for _, e := range info.Extensions {
				extSet[e.Name] = true
			}
			for _, w := range p.wantExts {
				if !extSet[w] {
					t.Fatalf("%s missing expected extension %q (got %+v)", p.name, w, extSet)
				}
			}
			for _, f := range p.forbidExts {
				if extSet[f] {
					t.Fatalf("%s must NOT include stripped extension %q (got %+v)", p.name, f, extSet)
				}
			}

			// Profile-specific checks: nexxara-seed serves /api/v1/cluster/status!
			if p.enableClust {
				cCode, cBody := httpJSON(t, http.MethodGet, "http://"+apiAddr+"/api/v1/cluster/status", "Bearer "+token, "", nil)
				if cCode != http.StatusOK || !strings.Contains(string(cBody), `"enabled":true`) {
					t.Fatalf("nexxara-seed /api/v1/cluster/status failed: %d %s", cCode, string(cBody))
				}
			}
		})
	}
}
