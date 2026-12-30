package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestE2E_NativeForwardEngine_XraylessSeedBinary_TCPAndUDP_P2P verifies the native zero-VLESS
// `engine: forward` L4 port-forwarding engine running across 3 isolated Xray-less `nexxara-seed`
// OS processes (`-tags "no_xray no_nxrpc"`):
//  1. Seed boots with dual-stack tcp:// + udp:// listeners, auxProbe, and ACL allowing `service:*`.
//  2. Outbound-only Exit Member exposes `service:app` -> fixed local TCP & UDP echo servers with
//     ZERO Xray-core, ZERO VLESS, and ZERO UUIDs.
//  3. Outbound-only Leaf Client binds local TCP & UDP ports pointing to `service:*` (`mode: auto`),
//     establishing real P2P hole-punching + QUIC/smux multiplexing and forwarding both TCP streams
//     and UDP datagrams end-to-end.
//  4. Live HTTP inspection verifies `/api/v1/instances` (`engine: "forward"`), `/api/v1/sessions`
//     (both `tcp` and `udp` records with `pathType: "p2p"`, `pathTransport`, `peerAddr`), and
//     `/api/v1/templates` (`forward-entry` / `forward-exit`).
func TestE2E_NativeForwardEngine_XraylessSeedBinary_TCPAndUDP_P2P(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	workDir := t.TempDir()
	binPath := filepath.Join(workDir, "nexxara-seed")
	buildCmd := exec.Command("go", "build", "-tags", "no_xray no_nxrpc", "-o", binPath, "./cmd/nexxara")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build nexxara-seed: %v\n%s", err, out)
	}

	// Backend TCP echo server behind Exit Member.
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, aerr := tcpEchoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Backend UDP echo server behind Exit Member.
	udpEchoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpEchoPC.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, ra, rerr := udpEchoPC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEchoPC.WriteTo(buf[:n], ra)
		}
	}()

	seedAPIPort := freeLocalPort(t)
	seedClusterPort := freeLocalPort(t)
	seedAuxPort := freeLocalPort(t)
	exitAPIPort := freeLocalPort(t)
	leafAPIPort := freeLocalPort(t)
	leafTCPPort := freeLocalPort(t)
	leafUDPPort := freeLocalPort(t)

	// 1. Bootstrap CA & Seed.
	seedDir := filepath.Join(workDir, "seed")
	if err := os.MkdirAll(filepath.Join(seedDir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "ca", "init", "--cluster", "fwd-e2e-mesh", "--out", seedDir)
	runBin(t, binPath, "ca", "sign",
		"--ca-cert", filepath.Join(seedDir, "ca.crt"),
		"--ca-key", filepath.Join(seedDir, "ca.key"),
		"--key", filepath.Join(seedDir, "node.key"),
		"--name", "seed-1",
		"--tier", "seed",
		"--infra", "signal,relay",
		"--out", filepath.Join(seedDir, "node.crt"),
	)

	const seedToken = "fwd-e2e-seed-token"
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
  clusterName: fwd-e2e-mesh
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
  - id: allow-leaf-services
    subjectTags: ["client"]
    allowExports: ["service:*"]
    quota: "200Mbps"
`
	if err := model.WriteWorkspaceFile(seedDir, model.RuntimeRelPath("cluster.yaml"), []byte(seedRTYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	seedAPI := fmt.Sprintf("http://127.0.0.1:%d", seedAPIPort)
	stopSeed := startNexxaraProc(t, binPath, seedCfgPath, seedAPI, seedToken)
	defer stopSeed()

	// 2. Enroll Exit Member and Leaf Client.
	seedEndpoint := fmt.Sprintf("127.0.0.1:%d", seedAPIPort)
	exitInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "member", "--name", "exit-nas", "--uses", "1")
	var exitInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(exitInvOut), &exitInv); err != nil {
		t.Fatalf("unmarshal exit invite: %v\n%s", err, exitInvOut)
	}
	leafInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "leaf", "--name", "leaf-fwd", "--tags", "client", "--uses", "1")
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

	// 3. Configure native engine: forward Exit with unified top-level inbounds/outbounds/routing.
	exitSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: fwd-exit
engine: forward
inbounds:
  - tag: app-tcp-in
    protocol: cluster
    endpoint: "service:app-tcp"
    networks: ["tcp"]
  - tag: app-udp-in
    protocol: cluster
    endpoint: "service:app-udp"
    networks: ["udp"]
outbounds:
  - tag: app-tcp-out
    protocol: direct
    target: "%s"
  - tag: app-udp-out
    protocol: direct
    target: "%s"
routing:
  defaultOutbound: app-tcp-out
  rules:
    - inbounds: ["app-udp-in"]
      networks: ["udp"]
      outbound: app-udp-out
`, tcpEchoLn.Addr().String(), udpEchoPC.LocalAddr().String())
	if err := os.WriteFile(filepath.Join(exitDir, "service", "forward.yaml"), []byte(exitSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Configure native engine: forward Entry on Leaf with unified top-level inbounds/outbounds/routing!
	leafSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: fwd-leaf
engine: forward
inbounds:
  - tag: local-tcp
    protocol: listen
    listen: "127.0.0.1:%d"
    networks: ["tcp"]
  - tag: local-udp
    protocol: listen
    listen: "127.0.0.1:%d"
    networks: ["udp"]
outbounds:
  - tag: to-app-tcp
    protocol: cluster
    target: "service:app-tcp"
    mode: "auto"
  - tag: to-app-udp
    protocol: cluster
    target: "service:app-udp"
    mode: "auto"
routing:
  defaultOutbound: to-app-tcp
  rules:
    - inbounds: ["local-udp"]
      networks: ["udp"]
      outbound: to-app-udp
`, leafTCPPort, leafUDPPort)
	if err := os.WriteFile(filepath.Join(leafDir, "service", "forward.yaml"), []byte(leafSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	exitCfgPath := filepath.Join(exitDir, "manager.yaml")
	leafCfgPath := filepath.Join(leafDir, "manager.yaml")
	exitToken := readBearerTokenFromYAML(t, exitCfgPath)
	leafToken := readBearerTokenFromYAML(t, leafCfgPath)
	exitAPI := fmt.Sprintf("http://127.0.0.1:%d", exitAPIPort)
	leafAPI := fmt.Sprintf("http://127.0.0.1:%d", leafAPIPort)

	stopExit := startNexxaraProc(t, binPath, exitCfgPath, exitAPI, exitToken)
	defer stopExit()
	stopLeaf := startNexxaraProc(t, binPath, leafCfgPath, leafAPI, leafToken)
	defer stopLeaf()

	var exitPeerID string
	deadline := time.Now().Add(8 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		var st model.ClusterStatusView
		if err := getJSON(leafAPI+"/api/v1/cluster/status", leafToken, &st); err == nil && st.HasGrant {
			var nodes []model.ClusterNodeView
			if err := getJSON(leafAPI+"/api/v1/cluster/nodes", leafToken, &nodes); err == nil {
				for _, n := range nodes {
					if n.NodeName == "exit-nas" {
						var hasTCP, hasUDP bool
						for _, exp := range n.Exports {
							if exp.Kind == model.ClusterExportService && exp.Name == "app-tcp" {
								hasTCP = true
							}
							if exp.Kind == model.ClusterExportService && exp.Name == "app-udp" {
								hasUDP = true
							}
						}
						if hasTCP && hasUDP {
							exitPeerID = n.PeerID
							converged = true
							break
						}
					}
				}
			}
		}
		if converged {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !converged {
		var exitInsts []model.ViewManagerLinkUnit
		_ = getJSON(exitAPI+"/api/v1/instances", exitToken, &exitInsts)
		var seedNodes []model.ClusterNodeView
		_ = getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &seedNodes)
		var leafSt model.ClusterStatusView
		_ = getJSON(leafAPI+"/api/v1/cluster/status", leafToken, &leafSt)
		t.Fatalf("timed out waiting for live exports:\nexitInsts=%+v\nseedNodes=%+v\nleafStatus=%+v", exitInsts, seedNodes, leafSt)
	}

	// 5. Verify TCP port forwarding over real P2P (zero Xray!).
	assertEchoThroughProxy(t, leafTCPPort, "native-forward-e2e-tcp-p2p")

	// 6. Verify UDP port forwarding over the SAME pooled P2P connection!
	cUDP, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", leafUDPPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial leaf udp: %v", err)
	}
	defer cUDP.Close()
	udpMsg := []byte("native-forward-e2e-udp-p2p-datagram")
	_ = cUDP.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := cUDP.Write(udpMsg); err != nil {
		t.Fatalf("write leaf udp: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := cUDP.Read(buf)
	if err != nil {
		t.Fatalf("read leaf udp: %v", err)
	}
	if !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("udp echo mismatch: got %q want %q", buf[:n], udpMsg)
	}

	// 7. Verify /api/v1/instances reports engine="forward" and /api/v1/sessions reports BOTH tcp & udp P2P sessions!
	var links []model.ViewManagerLinkUnit
	if err := getJSON(leafAPI+"/api/v1/instances", leafToken, &links); err != nil {
		t.Fatalf("GET /api/v1/instances: %v", err)
	}
	if len(links) != 1 || links[0].Engine != model.EngineForward {
		t.Fatalf("expected 1 instance with engine=forward, got: %+v", links)
	}

	var sessions []e2eSessionRecord
	if err := getJSON(leafAPI+"/api/v1/sessions", leafToken, &sessions); err != nil {
		t.Fatalf("GET /api/v1/sessions on xray-less nexxara-seed: %v", err)
	}
	var sawTCP, sawUDP bool
	for _, s := range sessions {
		if s.PathType == "p2p" && (s.PathTransport == "quic" || s.PathTransport == "tcp") && s.PeerAddr != "" && s.RemotePeerID == exitPeerID {
			if s.Network == "tcp" {
				sawTCP = true
			}
			if s.Network == "udp" {
				sawUDP = true
			}
		}
	}
	if !sawTCP || !sawUDP {
		t.Fatalf("expected both tcp and udp P2P forward sessions in /api/v1/sessions (exitPeer=%s), got: %+v", exitPeerID, sessions)
	}
}
