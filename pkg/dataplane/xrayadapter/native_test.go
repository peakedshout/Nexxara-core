package xrayadapter_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// TestNativeXrayInlineAndExternalWithNexxaraTransport verifies Plan A:
//  1. Full native Xray YAML/JSON (with sniffing, routing.domainStrategy, VLESS,
//     streamSettings.network="nexxara", and nexxaraSettings) runs live traffic
//     and updates in-process Xray stats counters.
//  2. External `xrayFile` (.json) loads, validates, and runs cleanly.
//  3. Native upstream protocols/features (Trojan/VMess/DNS/Reverse/Sniffing)
//     compile cleanly through official Xray infra/conf without modifying xray-core.
//  4. Invalid native Xray configs are rejected cleanly during validation.
func TestNativeXrayInlineAndExternalWithNexxaraTransport(t *testing.T) {
	// 1. Start a local TCP echo server behind the exit Xray node.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	// 2. Register an in-memory nxtransport mesh simulating the nexxara tunnel plugin.
	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	reg := nxtransport.DefaultRegistry()
	serverKey := "native-test-srv:mesh"
	clientKey := "native-test-cli:mesh"
	if err := reg.Replace(serverKey, mesh); err != nil {
		t.Fatalf("register server transport: %v", err)
	}
	defer reg.Unregister(serverKey)
	if err := reg.Replace(clientKey, mesh); err != nil {
		t.Fatalf("register client transport: %v", err)
	}
	defer reg.Unregister(clientKey)

	const testUUID = "11111111-2222-3333-4444-555555555555"

	// 3. Server side: external xrayFile (.json) with native VLESS inbound over network="nexxara" + freedom outbound.
	tmpDir := t.TempDir()
	exitXrayJSON := fmt.Sprintf(`{
		"log": { "loglevel": "warning" },
		"inbounds": [
			{
				"tag": "vless-in",
				"protocol": "vless",
				"settings": {
					"clients": [{ "id": %q }],
					"decryption": "none"
				},
				"streamSettings": {
					"network": "nexxara",
					"nexxaraSettings": {
						"endpoint": "mesh"
					}
				}
			}
		],
		"outbounds": [
			{
				"tag": "direct",
				"protocol": "freedom"
			}
		]
	}`, testUUID)
	if err := os.WriteFile(filepath.Join(tmpDir, "exit-xray.json"), []byte(exitXrayJSON), 0o600); err != nil {
		t.Fatalf("write exit-xray.json: %v", err)
	}

	exitServiceYAML := `_nexxara: service
enable: true
instanceId: native-exit
xrayFile: ./exit-xray.json
`
	ctx := model.SetBaseDirContext(context.Background(), tmpDir)
	var exitSvc model.ServiceConfig
	if err := model.LoadConfig(ctx, []byte(exitServiceYAML), &exitSvc); err != nil {
		t.Fatalf("LoadConfig exit service: %v", err)
	}
	if err := exitSvc.Checkout(ctx); err != nil {
		t.Fatalf("Checkout exit service: %v", err)
	}
	if !exitSvc.HasNativeXray() {
		t.Fatalf("expected HasNativeXray() == true for xrayFile")
	}

	exitRT, err := xrayadapter.NewRuntimeFromNative("native-exit", exitSvc.EffectiveNativeXray(), map[string]string{"mesh": serverKey})
	if err != nil {
		t.Fatalf("NewRuntimeFromNative exit: %v", err)
	}
	defer exitRT.Close()
	if err := exitRT.Start(); err != nil {
		t.Fatalf("start exit runtime: %v", err)
	}

	// 4. Client side: inline native Xray YAML with dokodemo-door + sniffing + routing + VLESS over network="nexxara".
	clientPort := reserveFreeTCPPort(t)
	clientServiceYAML := fmt.Sprintf(`_nexxara: service
enable: true
instanceId: native-client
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
    sniffing:
      enabled: true
      destOverride: [http, tls]
outbounds:
  - tag: to-exit
    protocol: vless
    settings:
      vnext:
        - address: exit-peer
          port: 443
          users:
            - id: %s
              encryption: none
    streamSettings:
      network: nexxara
      nexxaraSettings:
        endpoint: mesh
        target: %s
        mode: hybrid
routing:
  domainStrategy: AsIs
  rules:
    - type: field
      inboundTag: [entry]
      outboundTag: to-exit
xray:
  log:
    loglevel: warning
`, clientPort, echoAddr.Port, testUUID, serverKey)

	var clientSvc model.ServiceConfig
	if err := model.LoadConfig(ctx, []byte(clientServiceYAML), &clientSvc); err != nil {
		t.Fatalf("LoadConfig client service: %v", err)
	}
	if err := clientSvc.Checkout(ctx); err != nil {
		t.Fatalf("Checkout client service: %v", err)
	}
	if !clientSvc.HasNativeXray() {
		t.Fatalf("expected HasNativeXray() == true for inline native xray YAML")
	}

	clientRT, err := xrayadapter.NewRuntimeFromNative("native-client", clientSvc.EffectiveNativeXray(), map[string]string{"mesh": clientKey})
	if err != nil {
		t.Fatalf("NewRuntimeFromNative client: %v", err)
	}
	defer clientRT.Close()
	if err := clientRT.Start(); err != nil {
		t.Fatalf("start client runtime: %v", err)
	}

	// 5. Push real bytes through dokodemo -> VLESS -> nexxara transport -> VLESS -> freedom -> echo.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", clientPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial client entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("hello-native-xray-over-nexxara")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}

	// Verify in-process traffic counters work on native Xray configs (poll briefly for async counter flush).
	var snap xrayadapter.TrafficSnapshot
	statDeadline := time.Now().Add(time.Second)
	for time.Now().Before(statDeadline) {
		snap = clientRT.TrafficSnapshot()
		if snap.InboundUplink > 0 && snap.InboundDownlink > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if snap.InboundUplink == 0 || snap.InboundDownlink == 0 {
		t.Fatalf("expected non-zero native Xray stats, got %+v", snap)
	}
}

func TestNativeXrayRichUpstreamFeaturesAndValidation(t *testing.T) {
	// Verify rich native Xray features (Trojan + DNS + Sniffing + Routing) compile cleanly.
	richConfig := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"dns": map[string]any{
			"servers": []any{"1.1.1.1"},
		},
		"inbounds": []any{
			map[string]any{
				"tag":      "trojan-in",
				"protocol": "trojan",
				"listen":   "127.0.0.1",
				"port":     18443,
				"settings": map[string]any{
					"clients": []any{map[string]any{"password": "secret"}},
				},
				"sniffing": map[string]any{
					"enabled":      true,
					"destOverride": []any{"http", "tls", "quic"},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []any{"trojan-in"},
					"outboundTag": "direct",
				},
			},
		},
	}
	if err := xrayadapter.ValidateNativeConfig("rich-test", richConfig, nil); err != nil {
		t.Fatalf("ValidateNativeConfig rich upstream features failed: %v", err)
	}

	// Invalid protocol should be rejected cleanly.
	badConfig := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "bad",
				"protocol": "nonexistent-protocol",
				"listen":   "127.0.0.1",
				"port":     1080,
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
	}
	if err := xrayadapter.ValidateNativeConfig("bad-test", badConfig, nil); err == nil {
		t.Fatalf("expected invalid native Xray config to fail validation")
	}

	// Native Xray "env" block must be rejected so config validation never mutates os.Setenv.
	envCfg := map[string]any{
		"env":       map[string]any{"NEXXARA_SHOULD_NOT_SET": "1"},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}
	if err := xrayadapter.ValidateNativeConfig("env-test", envCfg, nil); err == nil {
		t.Fatalf("expected native Xray config with env block to be rejected")
	}

	// Combining network:"nexxara" with inner security:"tls" must be rejected instead of silently downgrading.
	tlsDowngradeCfg := map[string]any{
		"outbounds": []any{
			map[string]any{
				"tag":      "nex-out",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "127.0.0.1",
						"port":    443,
						"users":   []any{map[string]any{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network":  "nexxara",
					"security": "tls",
					"nexxaraSettings": map[string]any{
						"backend": "cluster",
						"target":  "egress:default",
					},
				},
			},
		},
	}
	if err := xrayadapter.ValidateNativeConfig("tls-downgrade-test", tlsDowngradeCfg, nil); err == nil {
		t.Fatalf("expected network:nexxara + security:tls to fail validation instead of silently downgrading")
	}
}

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
