//go:build !race

package e2e_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// TestE2E_NativeXray_ReverseProxy_PortalAndBridge verifies real live bidirectional traffic through
// Xray 26.6's built-in VLESS Reverse Proxy (inbound `reverse.tag` <-> outbound `reverse.tag`),
// both over standard TCP and over the custom `streamSettings.network = "nexxara"` transport.
//
// Gated by !race because upstream xray-core@v1.260327.1-0.20260710210335-64fada32b5b9 spawns
// handler.reverse.Start() in a goroutine right before writing handler.testpre = a.Testpre
// (proxy/vless/outbound/outbound.go:125-131), which triggers the Go race detector without any
// fault in Nexxara (and Nexxara does not modify upstream xray-core source for MPL-2.0 compliance).
func TestE2E_NativeXray_ReverseProxy_PortalAndBridge(t *testing.T) {
	const testUUID = "44444444-5555-6666-7777-888888888888"

	innerEchoPort, stopInner := startTaggedEchoTCP(t, "XRAY-REV:")
	defer stopInner()

	runReverseCase := func(t *testing.T, useNexxaraTransport bool) {
		var portalStream, bridgeStream map[string]any
		var portalKeyMap, bridgeKeyMap map[string]string
		var portalBindPort int

		if !useNexxaraTransport {
			portalBindPort = freePort(t)
			portalStream = map[string]any{"network": "tcp"}
			bridgeStream = map[string]any{"network": "tcp"}
		} else {
			mesh := nxtransport.NewMemoryMesh()
			defer mesh.Close()

			reg := nxtransport.DefaultRegistry()
			_ = reg.Replace("xrev-portal", mesh)
			_ = reg.Replace("xrev-bridge", mesh)
			defer reg.Unregister("xrev-portal")
			defer reg.Unregister("xrev-bridge")

			portalBindPort = 443
			portalStream = map[string]any{
				"network":         "nexxara",
				"nexxaraSettings": map[string]any{"endpoint": "mesh"},
			}
			bridgeStream = map[string]any{
				"network": "nexxara",
				"nexxaraSettings": map[string]any{
					"endpoint": "mesh",
					"target":   "xrev-portal",
					"mode":     "hybrid",
				},
			}
			portalKeyMap = map[string]string{"mesh": "xrev-portal"}
			bridgeKeyMap = map[string]string{"mesh": "xrev-bridge"}
		}

		publicPort := freePort(t)

		bridgeInCfg := map[string]any{
			"tag":      "bridge-in",
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": testUUID, "reverse": map[string]any{"tag": "portal"}}},
				"decryption": "none",
			},
			"streamSettings": portalStream,
		}
		if !useNexxaraTransport {
			bridgeInCfg["listen"] = "127.0.0.1"
			bridgeInCfg["port"] = portalBindPort
		}

		// Public Portal node: accepts external clients on publicPort and forwards into VLESS reverse portal.
		startNativeXray(t, fmt.Sprintf("xray-rev-portal-%v", useNexxaraTransport), map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{
				map[string]any{
					"tag":      "external-in",
					"protocol": "dokodemo-door",
					"listen":   "127.0.0.1",
					"port":     publicPort,
					"settings": map[string]any{
						"address": "127.0.0.1",
						"port":    innerEchoPort,
						"network": "tcp",
					},
				},
				bridgeInCfg,
			},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"type": "field", "inboundTag": []any{"external-in"}, "outboundTag": "portal"},
				},
			},
		}, portalKeyMap)

		// Internal Bridge node: dials out to Portal and relays proxied connections to local service.
		vnextAddr := "127.0.0.1"
		if useNexxaraTransport {
			vnextAddr = "portal.nexxara.internal"
		}
		startNativeXray(t, fmt.Sprintf("xray-rev-bridge-%v", useNexxaraTransport), map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"outbounds": []any{
				map[string]any{
					"tag":      "to-portal",
					"protocol": "vless",
					"settings": map[string]any{
						"address":    vnextAddr,
						"port":       portalBindPort,
						"id":         testUUID,
						"encryption": "none",
						"reverse":    map[string]any{"tag": "bridge"},
					},
					"streamSettings": bridgeStream,
				},
				map[string]any{
					"tag":      "to-local",
					"protocol": "freedom",
					"settings": map[string]any{
						"finalRules": []any{map[string]any{"action": "allow", "network": "tcp,udp"}},
					},
				},
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"type": "field", "inboundTag": []any{"bridge"}, "outboundTag": "to-local"},
				},
			},
		}, bridgeKeyMap)

		// Wait briefly for Bridge to register its control workers with Portal, then verify live traffic.
		var lastErr error
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", publicPort), 2*time.Second)
			if err != nil {
				lastErr = err
				time.Sleep(50 * time.Millisecond)
				continue
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			payload := fmt.Sprintf("hello-xray-reverse-%v", useNexxaraTransport)
			if _, err := conn.Write([]byte(payload)); err != nil {
				_ = conn.Close()
				lastErr = err
				time.Sleep(50 * time.Millisecond)
				continue
			}
			buf := make([]byte, 256)
			n, err := conn.Read(buf)
			_ = conn.Close()
			if err == nil && string(buf[:n]) == "XRAY-REV:"+payload {
				return
			}
			lastErr = fmt.Errorf("read err=%v got=%q", err, string(buf[:n]))
			time.Sleep(80 * time.Millisecond)
		}
		t.Fatalf("Xray native reverse proxy (nexxara=%v) never passed traffic: %v", useNexxaraTransport, lastErr)
	}

	t.Run("StandardTCP", func(t *testing.T) { runReverseCase(t, false) })
	t.Run("OverNexxaraTrimode", func(t *testing.T) { runReverseCase(t, true) })
}
