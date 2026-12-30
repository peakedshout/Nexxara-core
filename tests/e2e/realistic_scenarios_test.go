package e2e_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport/nxrpcbackend"
	"github.com/peakedshout/Nexxara-core/sdk"
)

func init() {
	pcrypto.RegisterAll()
}

// TestE2E_Realistic_CorporateFirewall_OneWayOutboundOnly_With_Whitelist simulates a real-world
// enterprise/campus intranet behind a strict outbound-only firewall (zero inbound ports, UDP blocked):
//   - External user runs a standard upstream Xray client (VLESS+WS) dialing public Edge-VPS.
//   - Inner-Corp dials out via encrypted nxrpc_reverse (AES-256-GCM) to Edge-VPS.
//   - Inner-Corp enforces strict port whitelist + default blackhole: authorized intranet service
//     succeeds while unauthorized intranet port is deterministically blocked.
func TestE2E_Realistic_CorporateFirewall_OneWayOutboundOnly_With_Whitelist(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const userID = "66666666-7777-8888-9999-aaaaaaaaaaaa"

	allowedGitPort, stopGit := startTaggedEchoTCP(t, "CORP-GIT:")
	defer stopGit()
	forbiddenDBPort, stopDB := startTaggedEchoTCP(t, "CORP-SECRET-DB:")
	defer stopDB()

	revPort := freePort(t)
	revNet := [][]model.NetworkConfig{{{Network: "tcp", Address: fmt.Sprintf("127.0.0.1:%d", revPort)}}}
	cryptos := []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"0123456789abcdef0123456789abcdef"},
	}}

	edgeRevSrv, err := nxrpcbackend.NewReverseServerBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: revNet,
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edgeRevSrv.Close()

	corpRevCli, err := nxrpcbackend.NewReverseClientBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: revNet,
		CryptoConfigs:  cryptos,
		RegisterKey:    "corp-intranet-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer corpRevCli.Close()

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()
	if err := edgeRevSrv.WaitRegistered(waitCtx, "corp-intranet-01"); err != nil {
		t.Fatalf("corp agent registration timeout: %v", err)
	}

	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace("corp-edge-rev", edgeRevSrv)
	_ = reg.Replace("corp-inner-rev", corpRevCli)
	defer reg.Unregister("corp-edge-rev")
	defer reg.Unregister("corp-inner-rev")

	// Inner-Corp node: zero inbound ports, strictly whitelists allowedGitPort, blackholes everything else.
	startNativeXray(t, "corp-inner-xray", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "from-edge",
			"protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": userID}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":         "nexxara",
				"nexxaraSettings": map[string]any{"endpoint": "rev"},
			},
		}},
		"outbounds": []any{
			map[string]any{"tag": "blocked", "protocol": "blackhole"},
			map[string]any{"tag": "allow-intranet", "protocol": "freedom"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{
					"type":        "field",
					"ip":          []any{"127.0.0.1/32"},
					"port":        fmt.Sprintf("%d", allowedGitPort),
					"outboundTag": "allow-intranet",
				},
			},
		},
	}, map[string]string{"rev": "corp-inner-rev"})

	// Public Edge-VPS: standard VLESS+WS ingress -> encrypted nxrpc_reverse -> Inner-Corp.
	edgeWSPort := freePort(t)
	startNativeXray(t, "corp-edge-xray", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "public-ws",
			"protocol": "vless",
			"listen":   "127.0.0.1",
			"port":     edgeWSPort,
			"settings": map[string]any{"clients": []any{map[string]any{"id": userID}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":    "ws",
				"wsSettings": map[string]any{"path": "/corp-vpn"},
			},
		}},
		"outbounds": []any{map[string]any{
			"tag":      "to-corp",
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": "corp.internal",
					"port":    443,
					"users":   []any{map[string]any{"id": userID, "encryption": "none"}},
				}},
			},
			"streamSettings": map[string]any{
				"network": "nexxara",
				"nexxaraSettings": map[string]any{
					"endpoint": "rev",
					"target":   "corp-intranet-01",
					"mode":     "nxrpc_reverse",
				},
			},
		}},
	}, map[string]string{"rev": "corp-edge-rev"})

	// External remote employee laptop running standard upstream Xray client.
	laptopSocksPort := freePort(t)
	startNativeXray(t, "remote-employee-laptop", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "socks-in",
			"protocol": "socks",
			"listen":   "127.0.0.1",
			"port":     laptopSocksPort,
		}},
		"outbounds": []any{map[string]any{
			"tag":      "to-edge",
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": "127.0.0.1",
					"port":    edgeWSPort,
					"users":   []any{map[string]any{"id": userID, "encryption": "none"}},
				}},
			},
			"streamSettings": map[string]any{
				"network":    "ws",
				"wsSettings": map[string]any{"path": "/corp-vpn"},
			},
		}},
	}, nil)

	// Authorized intranet service succeeds.
	if got := dialSocksEcho(t, laptopSocksPort, allowedGitPort, "git-pull"); got != "CORP-GIT:git-pull" {
		t.Fatalf("authorized intranet service failed: got %q", got)
	}

	// Unauthorized DB port must be blocked by default blackhole on Inner-Corp.
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", laptopSocksPort), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", forbiddenDBPort))
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("SELECT *"))
		buf := make([]byte, 128)
		n, rErr := conn.Read(buf)
		_ = conn.Close()
		if rErr == nil && strings.Contains(string(buf[:n]), "CORP-SECRET-DB") {
			t.Fatalf("SECURITY VIOLATION: unauthorized DB port was not blocked, got %q", string(buf[:n]))
		}
	}
}

// TestE2E_Realistic_ConfigHotReload_InvalidRejection_And_ZeroDowntimeSwitch simulates live production
// config editing via /api/v1/config/files/*:
//  1. Live node serves SOCKS5 traffic on Port A.
//  2. Operator submits a broken native Xray config -> API rejects it; Port A continues serving cleanly!
//  3. Operator submits a valid updated config moving SOCKS5 to Port B + triggers reload -> Port B serves immediately!
func TestE2E_Realistic_ConfigHotReload_InvalidRejection_And_ZeroDowntimeSwitch(t *testing.T) {
	echoPort, stopEcho := startTaggedEchoTCP(t, "HOTRELOAD:")
	defer stopEcho()

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	portA := freePort(t)
	portB := freePort(t)

	initialYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: live-gateway
inbounds:
  - tag: socks-a
    protocol: socks
    listen: 127.0.0.1
    port: %d
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`, portA)
	if err := os.WriteFile(filepath.Join(dir, "service", "live.yaml"), []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "ops-token"},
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

	// 1. Verify initial live service on portA.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portA), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if got := dialSocksEcho(t, portA, echoPort, "v1"); got != "HOTRELOAD:v1" {
		t.Fatalf("v1 live traffic failed: %q", got)
	}

	httpCli := &http.Client{Timeout: 5 * time.Second}
	putCfg := func(content string) *http.Response {
		u := fmt.Sprintf("http://%s/api/v1/configs/item?path=service/live.yaml", node.Addr())
		req, _ := http.NewRequest(http.MethodPut, u, strings.NewReader(content))
		req.Header.Set("Authorization", "Bearer ops-token")
		req.Header.Set("Content-Type", "application/x-yaml")
		resp, err := httpCli.Do(req)
		if err != nil {
			t.Fatalf("PUT config failed: %v", err)
		}
		return resp
	}
	reloadInstance := func() *http.Response {
		u := fmt.Sprintf("http://%s/api/v1/instances/service/live.yaml/reload", node.Addr())
		req, _ := http.NewRequest(http.MethodPost, u, nil)
		req.Header.Set("Authorization", "Bearer ops-token")
		resp, err := httpCli.Do(req)
		if err != nil {
			t.Fatalf("POST instances/.../reload failed: %v", err)
		}
		return resp
	}

	// 2. Push intentionally invalid native Xray config -> MUST be rejected (HTTP 4xx) and v1 MUST keep working!
	brokenYAML := `_nexxara: service
enable: true
instanceId: live-gateway
inbounds:
  - tag: broken
    protocol: nonexistent-protocol-xyz
    port: 999999
`
	resp := putCfg(brokenYAML)
	_ = resp.Body.Close()
	if resp.StatusCode < 400 || resp.StatusCode >= 500 {
		t.Fatalf("expected 4xx validation error for broken Xray config, got %d", resp.StatusCode)
	}
	if got := dialSocksEcho(t, portA, echoPort, "v1-still-alive"); got != "HOTRELOAD:v1-still-alive" {
		t.Fatalf("live service disrupted after rejected broken config: %q", got)
	}

	// 3. Push valid v2 config switching to portB + POST /api/v1/configs/reload -> portB serves cleanly!
	updatedYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: live-gateway
inbounds:
  - tag: socks-b
    protocol: socks
    listen: 127.0.0.1
    port: %d
outbounds:
  - tag: direct
    protocol: freedom
xray:
  log:
    loglevel: warning
`, portB)
	resp2 := putCfg(updatedYAML)
	respBody, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for valid config save, got %d: %s", resp2.StatusCode, string(respBody))
	}
	respReload := reloadInstance()
	reloadBody, _ := io.ReadAll(respReload.Body)
	_ = respReload.Body.Close()
	if respReload.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for instance reload, got %d: %s", respReload.StatusCode, string(reloadBody))
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portB), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if got := dialSocksEcho(t, portB, echoPort, "v2-hot-reloaded"); got != "HOTRELOAD:v2-hot-reloaded" {
		t.Fatalf("v2 live traffic after hot-reload failed: %q", got)
	}
}

// TestE2E_Realistic_ConcurrentMixedTraffic_Under_Load runs 20 concurrent client streams
// (mixing 32KB bulk payloads and small interactive messages) over a live tri-mode P2P tunnel
// under `-race`, verifying SHA-256 payload integrity and zero data corruption/leaks.
func TestE2E_Realistic_ConcurrentMixedTraffic_Under_Load(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const userID = "88888888-9999-aaaa-bbbb-cccccccccccc"

	// Raw lossless echo server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := ln.Addr().(*net.TCPAddr).Port

	_ = ctx
	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace("load-cli", mesh)
	_ = reg.Replace("load-exit", mesh)
	defer reg.Unregister("load-cli")
	defer reg.Unregister("load-exit")

	exitRT, err := xrayadapter.NewRuntime(xrayadapter.InstanceSpec{
		InstanceID: "load-exit",
		Inbounds:   []xrayadapter.InboundSpec{{Tag: "vless-in", Protocol: "vless", Clients: []string{userID}, Nexxara: &xrayadapter.NexxaraTransportSpec{EndpointKey: "load-exit"}}},
		Outbounds:  []xrayadapter.OutboundSpec{{Tag: "direct", Protocol: "freedom"}},
	})
	if err != nil || exitRT.Start() != nil {
		t.Fatalf("exit start: %v", err)
	}
	defer exitRT.Close()

	socksPort := freePort(t)
	cliRT, err := xrayadapter.NewRuntime(xrayadapter.InstanceSpec{
		InstanceID: "load-cli",
		Inbounds:   []xrayadapter.InboundSpec{{Tag: "socks-in", Protocol: "socks", Listen: "127.0.0.1", Port: uint32(socksPort)}},
		Outbounds:  []xrayadapter.OutboundSpec{{Tag: "to-exit", Protocol: "vless", Address: "exit.load.internal", Port: 443, UserID: userID, Nexxara: &xrayadapter.NexxaraTransportSpec{EndpointKey: "load-cli", Target: "load-exit", Mode: nxtransport.ModeHybrid}}},
	})
	if err != nil || cliRT.Start() != nil {
		t.Fatalf("cli start: %v", err)
	}
	defer cliRT.Close()

	const workers = 20
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
			if err != nil {
				errCh <- fmt.Errorf("worker %d dial: %w", id, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

			size := 32 * 1024
			if id%2 == 1 {
				size = 256 // mix bulk and small interactive packets
			}
			payload := bytes.Repeat([]byte{byte('A' + (id % 26))}, size)
			wantHash := sha256.Sum256(payload)

			// Write and read concurrently to avoid TCP window deadlock on larger payloads.
			writeErr := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				writeErr <- werr
			}()
			got := make([]byte, size)
			if _, rerr := io.ReadFull(conn, got); rerr != nil {
				errCh <- fmt.Errorf("worker %d read: %w", id, rerr)
				return
			}
			if werr := <-writeErr; werr != nil {
				errCh <- fmt.Errorf("worker %d write: %w", id, werr)
				return
			}
			gotHash := sha256.Sum256(got)
			if wantHash != gotHash {
				errCh <- fmt.Errorf("worker %d hash mismatch: want %s got %s", id, hex.EncodeToString(wantHash[:]), hex.EncodeToString(gotHash[:]))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if snap := cliRT.TrafficSnapshot(); snap.InboundUplink < 10*32*1024 {
		t.Fatalf("expected cumulative uplink stats >= 320KB, got %+v", snap)
	}
}
