package e2e

import (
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

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

type e2eSessionRecord struct {
	ID            uint64 `json:"id"`
	Network       string `json:"network"`
	PeerID        string `json:"peerId"`
	PathType      string `json:"pathType"`
	PathTransport string `json:"pathTransport"`
	PeerAddr      string `json:"peerAddr"`
	RemotePeerID  string `json:"remotePeerId"`
	RelayPeerID   string `json:"relayPeerId"`
	Active        bool   `json:"active"`
}

// TestE2E_DataBus_Wildcard_P2P_Relay_And_Observability verifies the full data-plane P2P &
// observability contract across 3 isolated black-box `nexxara` OS processes:
//  1. Seed boots with dual-stack tcp:// + udp:// listeners and dual-port auxProbe endpoints.
//  2. Outbound-only Exit Member exposes live Xray VLESS endpoint `egress:hk-01`.
//  3. Outbound-only Leaf Client routes wildcard `egress:*` (mode: auto -> real P2P hole-punching)
//     AND prefix-glob `egress:hk*` (mode: relay -> forced E2EE Relay) through Xray to a backend echo server.
//  4. Live HTTP inspection verifies:
//     - GET /api/v1/sessions exposes pathType ("p2p" & "relay"), remotePeerId, and relayPeerId;
//     - GET /api/v1/cluster/status & /api/v1/cluster/nodes expose natType ("public" / "cone");
//     - GET /metrics exposes nexxara_cluster_data_streams_total and nexxara_cluster_punch_attempts_total.
func TestE2E_DataBus_Wildcard_P2P_Relay_And_Observability(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "nexxara")
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/nexxara")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build nexxara: %v\n%s", err, out)
	}

	// Backend TCP echo server behind Exit Member.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	seedAPIPort := freeLocalPort(t)
	seedClusterPort := freeLocalPort(t)
	seedAuxPort := freeLocalPort(t)
	exitAPIPort := freeLocalPort(t)
	leafAPIPort := freeLocalPort(t)
	leafP2PPort := freeLocalPort(t)
	leafRelayPort := freeLocalPort(t)

	// 1. Initialize CA & Seed node.
	seedDir := filepath.Join(workDir, "seed")
	if err := os.MkdirAll(filepath.Join(seedDir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "ca", "init", "--cluster", "p2p-e2e-mesh", "--out", seedDir)
	runBin(t, binPath, "ca", "sign",
		"--ca-cert", filepath.Join(seedDir, "ca.crt"),
		"--ca-key", filepath.Join(seedDir, "ca.key"),
		"--key", filepath.Join(seedDir, "node.key"),
		"--name", "seed-1",
		"--tier", "seed",
		"--infra", "signal,relay",
		"--out", filepath.Join(seedDir, "node.crt"),
	)

	const seedToken = "p2p-e2e-seed-token"
	seedYAML := fmt.Sprintf(`_nexxara: manager
localDir: .
addr: 127.0.0.1:0
linkMode: 0
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
  caKeyPath: ./ca.key
api:
  listenAddr: 127.0.0.1:%d
  bearerToken: %s
cluster:
  enable: true
  clusterName: p2p-e2e-mesh
  nodeName: seed-1
  tier: seed
  listen:
    - addr: tcp://127.0.0.1:%d
      advertise: 127.0.0.1
    - addr: udp://127.0.0.1:%d
  capabilities:
    signal:
      enable: true
      auxProbe:
        - addr: tcp://127.0.0.1:%d
          advertise: 127.0.0.1
        - addr: udp://127.0.0.1:%d
    relay:
      enable: true
`, seedAPIPort, seedToken, seedClusterPort, seedClusterPort, seedAuxPort, seedAuxPort)
	seedCfgPath := filepath.Join(seedDir, "manager.yaml")
	if err := os.WriteFile(seedCfgPath, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	seedRTYAML := `reachability: public
leaseTtlSeconds: 15
syncIntervalSec: 1
acls:
  - id: allow-all-leaves
    subjectTags: ["client"]
    allowExports: ["egress:*", "service:*"]
    quota: "200Mbps"
`
	if err := model.WriteWorkspaceFile(seedDir, model.RuntimeRelPath("cluster.yaml"), []byte(seedRTYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	seedAPI := fmt.Sprintf("http://127.0.0.1:%d", seedAPIPort)
	stopSeed := startNexxaraProc(t, binPath, seedCfgPath, seedAPI, seedToken)
	defer stopSeed()

	var seedStatus model.ClusterStatusView
	if err := getJSON(seedAPI+"/api/v1/cluster/status", seedToken, &seedStatus); err != nil {
		t.Fatalf("seed status: %v", err)
	}
	if seedStatus.NATType != "public" {
		t.Fatalf("expected seed status natType=public, got %q", seedStatus.NATType)
	}

	// 2. Enroll Exit Member and Leaf Client via Join Tokens.
	seedEndpoint := fmt.Sprintf("127.0.0.1:%d", seedAPIPort)
	exitInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "member", "--name", "exit-hk", "--uses", "1")
	var exitInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(exitInvOut), &exitInv); err != nil {
		t.Fatalf("unmarshal exit invite: %v\n%s", err, exitInvOut)
	}
	leafInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "leaf", "--name", "leaf-client", "--tags", "client", "--uses", "1")
	var leafInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(leafInvOut), &leafInv); err != nil {
		t.Fatalf("unmarshal leaf invite: %v\n%s", err, leafInvOut)
	}

	exitDir := filepath.Join(workDir, "exit")
	leafDir := filepath.Join(workDir, "leaf")
	runBin(t, binPath, "join", exitInv.JoinToken, exitDir,
		"--api-listen", fmt.Sprintf("127.0.0.1:%d", exitAPIPort),
		"--reachability", "outbound_only")
	runBin(t, binPath, "join", leafInv.JoinToken, leafDir,
		"--api-listen", fmt.Sprintf("127.0.0.1:%d", leafAPIPort),
		"--reachability", "outbound_only")

	exitCfgPath := filepath.Join(exitDir, "manager.yaml")
	leafCfgPath := filepath.Join(leafDir, "manager.yaml")
	exitToken := readBearerTokenFromYAML(t, exitCfgPath)
	leafToken := readBearerTokenFromYAML(t, leafCfgPath)

	const vlessUUID = "22222222-2222-2222-2222-222222222222"

	// 3. Configure Xray exit service ("egress:hk-01") on outbound-only Exit Member.
	exitSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: exit-hk-01
engine: xray
inbounds:
  - tag: vless-exit
    protocol: vless
    settings:
      clients:
        - id: "%s"
      decryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: "egress:hk-01"
outbounds:
  - tag: direct
    protocol: freedom
`, vlessUUID)
	if err := os.WriteFile(filepath.Join(exitDir, "service", "exit.yaml"), []byte(exitSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Configure Xray client on outbound-only Leaf with:
	//    - Entry 1: target "egress:*" + mode "auto" (wildcard expansion + real P2P hole-punching!)
	//    - Entry 2: target "egress:hk*" + mode "relay" (prefix glob + forced E2EE Relay!)
	leafSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: leaf-client-entry
engine: xray
inbounds:
  - tag: entry-p2p
    listen: 127.0.0.1
    port: %d
    protocol: dokodemo-door
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
  - tag: entry-relay
    listen: 127.0.0.1
    port: %d
    protocol: dokodemo-door
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: out-p2p
    protocol: vless
    settings:
      vnext:
        - address: nexxara.local
          port: 1
          users:
            - id: "%s"
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        target: "egress:*"
        mode: "auto"
  - tag: out-relay
    protocol: vless
    settings:
      vnext:
        - address: nexxara.local
          port: 1
          users:
            - id: "%s"
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        target: "egress:hk*"
        mode: "relay"
routing:
  rules:
    - type: field
      inboundTag: ["entry-p2p"]
      outboundTag: out-p2p
    - type: field
      inboundTag: ["entry-relay"]
      outboundTag: out-relay
`, leafP2PPort, echoPort, leafRelayPort, echoPort, vlessUUID, vlessUUID)
	if err := os.WriteFile(filepath.Join(leafDir, "service", "client.yaml"), []byte(leafSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	exitAPI := fmt.Sprintf("http://127.0.0.1:%d", exitAPIPort)
	leafAPI := fmt.Sprintf("http://127.0.0.1:%d", leafAPIPort)
	stopExit := startNexxaraProc(t, binPath, exitCfgPath, exitAPI, exitToken)
	defer stopExit()
	stopLeaf := startNexxaraProc(t, binPath, leafCfgPath, leafAPI, leafToken)
	defer stopLeaf()

	var exitPeerID string
	waitCond(t, 12*time.Second, "seed discovers live export egress:hk-01", func() bool {
		var nodes []model.ClusterNodeView
		if err := getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &nodes); err != nil {
			return false
		}
		for _, n := range nodes {
			if n.NodeName == "exit-hk" {
				for _, exp := range n.Exports {
					if exp.Kind == model.ClusterExportEgress && exp.Name == "hk-01" {
						exitPeerID = n.PeerID
						return true
					}
				}
			}
		}
		return false
	})
	waitCond(t, 12*time.Second, "leaf acquires capability grant and discovers egress:hk-01", func() bool {
		var st model.ClusterStatusView
		if err := getJSON(leafAPI+"/api/v1/cluster/status", leafToken, &st); err != nil || !st.HasGrant {
			return false
		}
		var nodes []model.ClusterNodeView
		if err := getJSON(leafAPI+"/api/v1/cluster/nodes", leafToken, &nodes); err != nil {
			return false
		}
		for _, n := range nodes {
			if n.NodeName == "exit-hk" {
				for _, exp := range n.Exports {
					if exp.Kind == model.ClusterExportEgress && exp.Name == "hk-01" {
						return true
					}
				}
			}
		}
		return false
	})

	// 5. Send real traffic over wildcard egress:* (P2P!) and egress:hk* (forced Relay!).
	assertEchoThroughProxy(t, leafP2PPort, "e2e-wildcard-p2p-traffic")
	assertEchoThroughProxy(t, leafRelayPort, "e2e-wildcard-forced-relay-traffic")

	// 6. Verify /api/v1/sessions exposes BOTH pathType=p2p and pathType=relay with peer attribution!
	var sessions []e2eSessionRecord
	if err := getJSON(leafAPI+"/api/v1/sessions", leafToken, &sessions); err != nil {
		t.Fatalf("GET /api/v1/sessions: %v", err)
	}
	var sawP2P, sawRelay bool
	for _, s := range sessions {
		if s.PathType == "p2p" && (s.PathTransport == "quic" || s.PathTransport == "tcp") && s.PeerAddr != "" && s.RemotePeerID == exitPeerID && s.RelayPeerID == "" {
			sawP2P = true
		}
		if s.PathType == "relay" && (s.PathTransport == "quic" || s.PathTransport == "tcp") && s.PeerAddr != "" && s.RemotePeerID == exitPeerID && s.RelayPeerID == seedStatus.LocalPeerID {
			sawRelay = true
		}
	}
	if !sawP2P || !sawRelay {
		t.Fatalf("expected both p2p and relay session records with pathTransport+peerAddr (exitPeer=%s seedPeer=%s), got: %+v", exitPeerID, seedStatus.LocalPeerID, sessions)
	}

	// 7. Verify /api/v1/cluster/status and /api/v1/cluster/nodes expose natType.
	var leafStatus model.ClusterStatusView
	if err := getJSON(leafAPI+"/api/v1/cluster/status", leafToken, &leafStatus); err != nil {
		t.Fatalf("leaf status: %v", err)
	}
	if leafStatus.NATType != "cone" {
		t.Fatalf("expected leaf natType=cone after dual-port probe, got %q", leafStatus.NATType)
	}
	var seedNodes []model.ClusterNodeView
	if err := getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &seedNodes); err != nil {
		t.Fatalf("seed nodes: %v", err)
	}
	var sawSeedPublic bool
	for _, n := range seedNodes {
		if n.PeerID == seedStatus.LocalPeerID && n.NATType == "public" {
			sawSeedPublic = true
		}
	}
	if !sawSeedPublic {
		t.Fatalf("expected seed node view to report natType=public, got: %+v", seedNodes)
	}

	// 8. Verify Prometheus /metrics on Leaf exposes data stream & per-proto punch attempt counters.
	metricsBody := getText(t, leafAPI+"/metrics", leafToken)
	for _, want := range []string{
		`nexxara_cluster_data_streams_total{path="p2p"} 1`,
		`nexxara_cluster_data_streams_total{path="relay"} 1`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Fatalf("expected Prometheus /metrics to contain %q, got:\n%s", want, metricsBody)
		}
	}
	if !strings.Contains(metricsBody, `nexxara_cluster_punch_attempts_total{proto="udp",result="ok"} 1`) &&
		!strings.Contains(metricsBody, `nexxara_cluster_punch_attempts_total{proto="tcp",result="ok"} 1`) {
		t.Fatalf("expected per-proto punch ok counter in /metrics, got:\n%s", metricsBody)
	}
}

// TestE2E_LinkMode1_SubprocessSessionAggregation_And_ClusterBusGuard verifies:
//  1. linkMode: 1 subprocess servants report their local Xray sessions back to Manager's
//     GET /api/v1/sessions via callSLocalSessions ReverseRpc aggregation.
//  2. Starting a linkMode: 1 service referencing the Manager-only shared cluster data bus
//     (backend: cluster) fails with a clear, actionable launch error instead of silently failing.
func TestE2E_LinkMode1_SubprocessSessionAggregation_And_ClusterBusGuard(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "nexxara")
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/nexxara")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build nexxara: %v\n%s", err, out)
	}

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	apiPort := freeLocalPort(t)
	dokoPort := freeLocalPort(t)
	nodeDir := filepath.Join(workDir, "lm1-node")
	if err := os.MkdirAll(filepath.Join(nodeDir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}

	const apiToken = "lm1-e2e-token"
	mgrYAML := fmt.Sprintf(`_nexxara: manager
localDir: .
addr: 127.0.0.1:0
linkMode: 1
api:
  listenAddr: 127.0.0.1:%d
  bearerToken: %s
logger:
  logLevel: INFO
`, apiPort, apiToken)
	mgrCfgPath := filepath.Join(nodeDir, "manager.yaml")
	if err := os.WriteFile(mgrCfgPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Service 1: standard Xray dokodemo -> freedom running inside an isolated linkMode=1 subprocess!
	svcOK := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: lm1-doko
engine: xray
inbounds:
  - tag: doko-in
    listen: 127.0.0.1
    port: %d
    protocol: dokodemo-door
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    access: ""
    loglevel: info
`, dokoPort, echoPort)
	if err := os.WriteFile(filepath.Join(nodeDir, "service", "doko.yaml"), []byte(svcOK), 0o600); err != nil {
		t.Fatal(err)
	}

	// Service 2: attempts to use backend: cluster in linkMode=1 -> MUST fail with explicit guard error!
	svcBadCluster := `_nexxara: service
enable: true
instanceId: lm1-bad-cluster
engine: xray
inbounds:
  - tag: vless-in
    protocol: vless
    settings:
      clients:
        - id: "33333333-3333-3333-3333-333333333333"
      decryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        backend: cluster
        endpoint: "egress:bad"
outbounds:
  - tag: direct
    protocol: freedom
`
	if err := os.WriteFile(filepath.Join(nodeDir, "service", "bad_cluster.yaml"), []byte(svcBadCluster), 0o600); err != nil {
		t.Fatal(err)
	}

	apiURL := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	stopNode := startNexxaraProc(t, binPath, mgrCfgPath, apiURL, apiToken)
	defer stopNode()

	// 1. Send traffic through linkMode=1 subprocess Xray and verify GET /api/v1/sessions aggregates it!
	assertEchoThroughProxy(t, dokoPort, "linkmode1-subprocess-echo")
	waitCond(t, 8*time.Second, "GET /api/v1/sessions aggregates subprocess servant session records", func() bool {
		var recs []e2eSessionRecord
		if err := getJSON(apiURL+"/api/v1/sessions", apiToken, &recs); err != nil {
			return false
		}
		return len(recs) > 0
	})

	// 2. Verify bad_cluster.yaml failed to launch with explicit linkMode: 0 error message!
	var links []model.ViewManagerLinkUnit
	if err := getJSON(apiURL+"/api/v1/instances", apiToken, &links); err != nil {
		t.Fatalf("GET /api/v1/instances: %v", err)
	}
	var sawGuardErr bool
	for _, u := range links {
		if strings.HasSuffix(u.Path, "bad_cluster.yaml") {
			if strings.Contains(u.LastError, "requires linkMode: 0") {
				sawGuardErr = true
			}
		}
	}
	if !sawGuardErr {
		t.Fatalf("expected bad_cluster.yaml in linkMode=1 to report 'requires linkMode: 0', got links: %+v", links)
	}
}

func getText(t *testing.T, url, token string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("NewRequest %s: %v", url, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	bs, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status %d: %s", url, resp.StatusCode, string(bs))
	}
	return string(bs)
}
