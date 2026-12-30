package e2e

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
	"syscall"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestE2E_V1Baseline_FullLifecycle_Join_DualStackALPN_XrayDataBus_And_AdmissionKick exercises the
// complete v1 baseline architecture across 3 isolated black-box `nexxara` OS processes:
//  1. Seed node boots with unified top-level `identity:` (incl. caKeyPath), dual-stack URL
//     `cluster.listen` (tcp:// + udp:// with positional advertise inheritance), explicit
//     `capabilities.{signal,relay}`, ACLs, and `ext/admission` denylist governance.
//  2. Seed mints Join Tokens via real `nexxara cluster invite` CLI over /api/v1/cluster/invites.
//  3. Outbound-only Exit Member and Leaf Client enroll in one command via real `nexxara join`
//     over unified ALPN `nexxara-enroll/1` with CA SHA-256 fingerprint pinning, then pass strict
//     `nexxara config check`.
//  4. Exit Member starts a zero-key Xray VLESS inbound bound to `endpoint: "egress:live-hk"` on
//     the node-shared cluster data bus, verifying automatic Live Export propagation to Seed.
//  5. Leaf Client routes real TCP traffic through its zero-key Xray dokodemo->VLESS outbound
//     (`target: "egress:live-hk"`) over Seed-assigned E2EE Relay (`ALPN: nexxara-relay/1` ->
//     `nexxara-relay-e2ee/1`) to the outbound-only Exit Member and back from a backend echo server.
//  6. Stopping the Xray exit instance withdraws `egress:live-hk` live from the cluster directory;
//     restarting it restores traffic; blacklisting the Leaf via `nexxara admission blacklist add`
//     immediately disconnects and blocks further session negotiation.
func TestE2E_V1Baseline_FullLifecycle_Join_DualStackALPN_XrayDataBus_And_AdmissionKick(t *testing.T) {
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

	// Allocate free ports for all 3 nodes.
	seedAPIPort := freeLocalPort(t)
	seedClusterPort := freeLocalPort(t)
	seedAuxPort := freeLocalPort(t)
	exitAPIPort := freeLocalPort(t)
	leafAPIPort := freeLocalPort(t)
	leafEntryPort := freeLocalPort(t)

	// 1. Bootstrap Seed workspace using real `nexxara ca init` and `nexxara ca sign`.
	seedDir := filepath.Join(workDir, "seed")
	if err := os.MkdirAll(filepath.Join(seedDir, "service"), 0o750); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "ca", "init", "--cluster", "v1-e2e-mesh", "--out", seedDir)
	runBin(t, binPath, "ca", "sign",
		"--ca-cert", filepath.Join(seedDir, "ca.crt"),
		"--ca-key", filepath.Join(seedDir, "ca.key"),
		"--key", filepath.Join(seedDir, "node.key"),
		"--name", "seed-1",
		"--tier", "seed",
		"--infra", "signal,relay",
		"--out", filepath.Join(seedDir, "node.crt"),
	)

	const seedToken = "v1-e2e-seed-api-token"
	seedYAML := fmt.Sprintf(`_nexxara: manager
localDir: .
addr: 127.0.0.1:0
linkMode: 0
api:
  listenAddr: 127.0.0.1:%d
  bearerToken: %s
identity:
  keyPath: ./node.key
  certPath: ./node.crt
  caCertPath: ./ca.crt
  caKeyPath: ./ca.key
  crlPath: ./crl.json
cluster:
  enable: true
  driver: federation
  clusterName: v1-e2e-mesh
  nodeName: seed-1
  tier: seed
  listen:
    - addr: tcp://127.0.0.1:%d
      advertise: 127.0.0.1:%d
    - addr: udp://127.0.0.1:%d
  capabilities:
    signal:
      enable: true
      auxProbe:
        - addr: tcp://127.0.0.1:%d
        - addr: udp://127.0.0.1:%d
    relay:
      enable: true
admission:
  enable: true
  mode: denylist
  filePath: runtime/admission.json
logger:
  logLevel: INFO
`, seedAPIPort, seedToken, seedClusterPort, seedClusterPort, seedClusterPort, seedAuxPort, seedAuxPort)

	seedCfgPath := filepath.Join(seedDir, "manager.yaml")
	if err := os.WriteFile(seedCfgPath, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	seedRTYAML := `tags: ["core"]
reachability: public
syncIntervalSec: 1
visibility: summary
acls:
  - id: allow-leaf-live-hk
    subjectTags: ["client"]
    allowExports: ["egress:live-hk"]
    quota: "100MB/s"
`
	if err := model.WriteWorkspaceFile(seedDir, model.RuntimeRelPath("cluster.yaml"), []byte(seedRTYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "config", "check", seedDir)

	seedEndpoint := fmt.Sprintf("127.0.0.1:%d", seedAPIPort)
	seedAPI := "http://" + seedEndpoint
	stopSeed := startNexxaraProc(t, binPath, seedCfgPath, seedAPI, seedToken)
	defer stopSeed()

	// 2. Mint Member and Leaf Join Tokens via real CLI `nexxara cluster invite`.
	memInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "member", "--name", "exit-hk", "--tags", "exit", "--uses", "1")
	var memInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(memInvOut), &memInv); err != nil {
		t.Fatalf("unmarshal member invite: %v\n%s", err, memInvOut)
	}
	leafInvOut := runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken, "-o", "json",
		"cluster", "invite", "--tier", "leaf", "--name", "client-leaf", "--tags", "client", "--uses", "1")
	var leafInv model.ClusterInviteView
	if err := json.Unmarshal([]byte(leafInvOut), &leafInv); err != nil {
		t.Fatalf("unmarshal leaf invite: %v\n%s", err, leafInvOut)
	}

	// 3. Enroll Exit Member via real CLI `nexxara join` + zero-key live-export Xray service.
	exitDir := filepath.Join(workDir, "exit-hk")
	runBin(t, binPath, "join", memInv.JoinToken, exitDir,
		"--api-listen", fmt.Sprintf("127.0.0.1:%d", exitAPIPort),
		"--reachability", "outbound_only",
	)
	const testUUID = "11111111-2222-3333-4444-555555555555"
	exitSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: exit-live-hk
engine: xray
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
        endpoint: "egress:live-hk"
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`, testUUID)
	if err := os.WriteFile(filepath.Join(exitDir, "service", "exit.yaml"), []byte(exitSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "config", "check", exitDir)

	exitAPI := fmt.Sprintf("http://127.0.0.1:%d", exitAPIPort)
	exitToken := readBearerTokenFromYAML(t, filepath.Join(exitDir, "manager.yaml"))
	stopExit := startNexxaraProc(t, binPath, filepath.Join(exitDir, "manager.yaml"), exitAPI, exitToken)
	defer stopExit()

	// Wait until Seed observes exit-hk online with live export "egress:live-hk".
	waitCond(t, 12*time.Second, "seed observes exit-hk live export egress:live-hk", func() bool {
		var nodes []model.ClusterNodeView
		if err := getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &nodes); err != nil {
			return false
		}
		for _, n := range nodes {
			if n.NodeName == "exit-hk" && n.State == model.ClusterNodeOnline {
				for _, exp := range n.Exports {
					if exp.Kind == model.ClusterExportEgress && exp.Name == "live-hk" {
						return true
					}
				}
			}
		}
		return false
	})

	// 4. Enroll Leaf Client via real CLI `nexxara join` + zero-key Xray dokodemo->VLESS outbound.
	leafDir := filepath.Join(workDir, "client-leaf")
	joinLeafOut := runBin(t, binPath, "-o", "json", "join", leafInv.JoinToken, leafDir,
		"--api-listen", fmt.Sprintf("127.0.0.1:%d", leafAPIPort),
	)
	var leafJoinMeta map[string]any
	if err := json.Unmarshal([]byte(joinLeafOut), &leafJoinMeta); err != nil {
		t.Fatalf("unmarshal leaf join output: %v\n%s", err, joinLeafOut)
	}
	leafPeerID, _ := leafJoinMeta["peerId"].(string)
	if leafPeerID == "" {
		t.Fatalf("expected non-empty leaf peerId in join output: %+v", leafJoinMeta)
	}

	leafSvcYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: leaf-entry
engine: xray
inbounds:
  - tag: entry
    protocol: dokodemo-door
    listen: 127.0.0.1
    port: %d
    settings:
      address: 127.0.0.1
      port: %d
      network: tcp
outbounds:
  - tag: to-hk
    protocol: vless
    settings:
      vnext:
        - address: nexxara.local
          port: 1
          users:
            - id: %s
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        target: "egress:live-hk"
        mode: auto
        selector: lowest_rtt
xray:
  log:
    loglevel: warning
`, leafEntryPort, echoPort, testUUID)
	if err := os.WriteFile(filepath.Join(leafDir, "service", "entry.yaml"), []byte(leafSvcYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	runBin(t, binPath, "config", "check", leafDir)

	leafAPI := fmt.Sprintf("http://127.0.0.1:%d", leafAPIPort)
	leafToken := readBearerTokenFromYAML(t, filepath.Join(leafDir, "manager.yaml"))
	stopLeaf := startNexxaraProc(t, binPath, filepath.Join(leafDir, "manager.yaml"), leafAPI, leafToken)
	defer stopLeaf()

	// Wait until Leaf holds an active Seed-signed CapabilityGrant and sees exit-hk.
	waitCond(t, 12*time.Second, "leaf receives active grant and scoped route to exit-hk", func() bool {
		var st model.ClusterStatusView
		if err := getJSON(leafAPI+"/api/v1/cluster/status", leafToken, &st); err != nil || !st.HasGrant {
			return false
		}
		var nodes []model.ClusterNodeView
		if err := getJSON(leafAPI+"/api/v1/cluster/nodes", leafToken, &nodes); err != nil {
			return false
		}
		for _, n := range nodes {
			if n.NodeName == "exit-hk" && n.State == model.ClusterNodeOnline {
				return true
			}
		}
		return false
	})

	// 5. Push real proxy traffic end-to-end: Leaf Xray -> Seed Signal + E2EE Relay -> Exit Xray -> Echo.
	assertEchoThroughProxy(t, leafEntryPort, "hello-v1-baseline-e2e-relay-e2ee")

	// 6. Stop the Xray exit instance and verify Live Export "egress:live-hk" is withdrawn from Seed.
	postJSONNoResp(t, exitAPI+"/api/v1/instances/service/exit.yaml/stop", exitToken)
	waitCond(t, 12*time.Second, "seed withdraws live export egress:live-hk after Xray stop", func() bool {
		var nodes []model.ClusterNodeView
		if err := getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &nodes); err != nil {
			return false
		}
		for _, n := range nodes {
			if n.NodeName == "exit-hk" {
				for _, exp := range n.Exports {
					if exp.Kind == model.ClusterExportEgress && exp.Name == "live-hk" {
						return false
					}
				}
				return true
			}
		}
		return false
	})

	// Restart Xray exit instance and confirm traffic recovers cleanly.
	postJSONNoResp(t, exitAPI+"/api/v1/instances/service/exit.yaml/start", exitToken)
	waitCond(t, 12*time.Second, "seed re-publishes live export egress:live-hk after Xray restart", func() bool {
		var nodes []model.ClusterNodeView
		if err := getJSON(seedAPI+"/api/v1/cluster/nodes", seedToken, &nodes); err != nil {
			return false
		}
		for _, n := range nodes {
			if n.NodeName == "exit-hk" {
				for _, exp := range n.Exports {
					if exp.Kind == model.ClusterExportEgress && exp.Name == "live-hk" {
						return true
					}
				}
			}
		}
		return false
	})
	assertEchoThroughProxy(t, leafEntryPort, "hello-after-live-export-restart")

	// 7. Blacklist the Leaf via real `nexxara admission blacklist add` and verify immediate disconnect & block.
	runBin(t, binPath, "-e", seedEndpoint, "--token", seedToken,
		"admission", "blacklist", "add", leafPeerID, "--reason", "v1-e2e-ban")

	waitCond(t, 8*time.Second, "banned leaf can no longer proxy through cluster", func() bool {
		conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", leafEntryPort), 2*time.Second)
		if derr != nil {
			return true
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("should-be-blocked"))
		buf := make([]byte, 32)
		n, rerr := conn.Read(buf)
		return rerr != nil || n == 0
	})
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeLocalPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func runBin(t *testing.T, bin string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("command failed: %s %s\nerr: %v\noutput:\n%s", bin, strings.Join(args, " "), err, string(out))
	}
	return string(out)
}

func startNexxaraProc(t *testing.T, bin, cfgPath, apiURL, token string) func() {
	t.Helper()
	var logs lockedBuf
	cmd := exec.Command(bin, "serve", "-c", cfgPath)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start nexxara (%s): %v", cfgPath, err)
	}
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		select {
		case err := <-doneCh:
			t.Fatalf("nexxara exited prematurely (%s): %v\nlogs:\n%s", cfgPath, err, logs.String())
		default:
		}
		req, _ := http.NewRequest(http.MethodGet, apiURL+"/api/v1/health", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		t.Fatalf("nexxara API %s did not become ready in time\nlogs:\n%s", apiURL, logs.String())
	}

	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-doneCh
		}
	}
}

func readBearerTokenFromYAML(t *testing.T, cfgPath string) string {
	t.Helper()
	bs, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read %s: %v", cfgPath, err)
	}
	var mc model.ManagerConfig
	if err := model.LoadConfigOnly(bs, &mc); err != nil {
		t.Fatalf("parse %s: %v", cfgPath, err)
	}
	if mc.API == nil || mc.API.BearerToken == "" {
		t.Fatalf("missing api.bearerToken in %s", cfgPath)
	}
	return mc.API.BearerToken
}

func getJSON(url, token string, dst any) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func postJSONNoResp(t *testing.T, url, token string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("new request %s: %v", url, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s failed (%d): %s", url, resp.StatusCode, string(body))
	}
}

func waitCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func assertEchoThroughProxy(t *testing.T, entryPort int, msg string) {
	t.Helper()
	var lastErr error
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryPort), 2*time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			_ = conn.Close()
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		_ = conn.Close()
		if string(got) != msg {
			t.Fatalf("echo mismatch: got %q, want %q", string(got), msg)
		}
		return
	}
	t.Fatalf("echo through proxy failed after retries: %v", lastErr)
}
