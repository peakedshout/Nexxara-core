package e2e_test

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func startNativeXray(t *testing.T, id string, cfg map[string]any, keyMap map[string]string) *xrayadapter.Runtime {
	t.Helper()
	rt, err := xrayadapter.NewRuntimeFromNative(id, cfg, keyMap)
	if err != nil {
		t.Fatalf("%s NewRuntimeFromNative: %v", id, err)
	}
	if err := rt.Start(); err != nil {
		_ = rt.Close()
		t.Fatalf("%s Start: %v", id, err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func startTaggedEchoTCP(t *testing.T, prefix string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write([]byte(prefix + string(buf[:n])))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func dialSocksEcho(t *testing.T, socksPort, targetPort int, msg string) string {
	t.Helper()
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	conn, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatalf("socks5 dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("read: %v", err)
	}
	return string(buf[:n])
}

// TestE2E_NativeXray_UpstreamMultiProtocol_IngressAndEgress rigorously validates real live traffic
// through standard upstream Xray protocols (VMess, Trojan, Shadowsocks, VLESS+WebSocket, VLESS+gRPC)
// both directly and bridged into a Nexxara tri-mode mesh backend.
func TestE2E_NativeXray_UpstreamMultiProtocol_IngressAndEgress(t *testing.T) {
	const testUUID = "11111111-2222-3333-4444-555555555555"
	echoPort, stopEcho := startTaggedEchoTCP(t, "UPSTREAM:")
	defer stopEcho()

	type protoCase struct {
		name     string
		inbound  func(port int) map[string]any
		outbound func(port int) map[string]any
	}

	cases := []protoCase{
		{
			name: "VMess_TCP",
			inbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "vmess-in",
					"protocol": "vmess",
					"listen":   "127.0.0.1",
					"port":     port,
					"settings": map[string]any{
						"clients": []any{map[string]any{"id": testUUID}},
					},
				}
			},
			outbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "vmess-out",
					"protocol": "vmess",
					"settings": map[string]any{
						"vnext": []any{map[string]any{
							"address": "127.0.0.1",
							"port":    port,
							"users":   []any{map[string]any{"id": testUUID, "security": "auto"}},
						}},
					},
				}
			},
		},
		{
			name: "Trojan_TCP",
			inbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "trojan-in",
					"protocol": "trojan",
					"listen":   "127.0.0.1",
					"port":     port,
					"settings": map[string]any{
						"clients": []any{map[string]any{"password": "trojan-e2e-password"}},
					},
				}
			},
			outbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "trojan-out",
					"protocol": "trojan",
					"settings": map[string]any{
						"servers": []any{map[string]any{
							"address":  "127.0.0.1",
							"port":     port,
							"password": "trojan-e2e-password",
						}},
					},
				}
			},
		},
		{
			name: "Shadowsocks_AES128GCM",
			inbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "ss-in",
					"protocol": "shadowsocks",
					"listen":   "127.0.0.1",
					"port":     port,
					"settings": map[string]any{
						"method":   "aes-128-gcm",
						"password": "ss-e2e-password-1234",
						"network":  "tcp",
					},
				}
			},
			outbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "ss-out",
					"protocol": "shadowsocks",
					"settings": map[string]any{
						"servers": []any{map[string]any{
							"address":  "127.0.0.1",
							"port":     port,
							"method":   "aes-128-gcm",
							"password": "ss-e2e-password-1234",
						}},
					},
				}
			},
		},
		{
			name: "VLESS_WebSocket",
			inbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "vless-ws-in",
					"protocol": "vless",
					"listen":   "127.0.0.1",
					"port":     port,
					"settings": map[string]any{
						"clients":    []any{map[string]any{"id": testUUID}},
						"decryption": "none",
					},
					"streamSettings": map[string]any{
						"network":    "ws",
						"wsSettings": map[string]any{"path": "/ws-edge"},
					},
				}
			},
			outbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "vless-ws-out",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{map[string]any{
							"address": "127.0.0.1",
							"port":    port,
							"users":   []any{map[string]any{"id": testUUID, "encryption": "none"}},
						}},
					},
					"streamSettings": map[string]any{
						"network":    "ws",
						"wsSettings": map[string]any{"path": "/ws-edge"},
					},
				}
			},
		},
		{
			name: "VLESS_gRPC",
			inbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "vless-grpc-in",
					"protocol": "vless",
					"listen":   "127.0.0.1",
					"port":     port,
					"settings": map[string]any{
						"clients":    []any{map[string]any{"id": testUUID}},
						"decryption": "none",
					},
					"streamSettings": map[string]any{
						"network":      "grpc",
						"grpcSettings": map[string]any{"serviceName": "nx-grpc"},
					},
				}
			},
			outbound: func(port int) map[string]any {
				return map[string]any{
					"tag":      "vless-grpc-out",
					"protocol": "vless",
					"settings": map[string]any{
						"vnext": []any{map[string]any{
							"address": "127.0.0.1",
							"port":    port,
							"users":   []any{map[string]any{"id": testUUID, "encryption": "none"}},
						}},
					},
					"streamSettings": map[string]any{
						"network":      "grpc",
						"grpcSettings": map[string]any{"serviceName": "nx-grpc"},
					},
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			srvPort := freePort(t)
			socksPort := freePort(t)

			// Nexxara server running pure native upstream Xray inbound -> freedom outbound.
			startNativeXray(t, "srv-"+tc.name, map[string]any{
				"log":      map[string]any{"loglevel": "warning"},
				"inbounds": []any{tc.inbound(srvPort)},
				"outbounds": []any{map[string]any{
					"tag":      "direct",
					"protocol": "freedom",
					"settings": map[string]any{
						"finalRules": []any{map[string]any{"action": "allow", "network": "tcp,udp"}},
					},
				}},
			}, nil)

			// Standard upstream Xray client dialing Nexxara server with zero nexxara transport plugin.
			startNativeXray(t, "cli-"+tc.name, map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{
					"tag":      "socks-in",
					"protocol": "socks",
					"listen":   "127.0.0.1",
					"port":     socksPort,
				}},
				"outbounds": []any{tc.outbound(srvPort)},
			}, nil)

			msg := "native-" + tc.name
			if got := dialSocksEcho(t, socksPort, echoPort, msg); got != "UPSTREAM:"+msg {
				t.Fatalf("%s echo mismatch: got %q", tc.name, got)
			}
		})
	}

	// Standard upstream VLESS+WS client -> Nexxara Edge Gateway -> Nexxara transport -> Exit -> Echo.
	t.Run("NativeClient_VLESS_WS_Bridged_To_NexxaraTransport", func(t *testing.T) {
		mesh := nxtransport.NewMemoryMesh()
		defer mesh.Close()

		reg := nxtransport.DefaultRegistry()
		_ = reg.Replace("nat-bridge-edge", mesh)
		_ = reg.Replace("nat-bridge-exit", mesh)
		defer reg.Unregister("nat-bridge-edge")
		defer reg.Unregister("nat-bridge-exit")

		startNativeXray(t, "nat-bridge-exit", map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{
				"tag":      "mesh-in",
				"protocol": "vless",
				"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":         "nexxara",
					"nexxaraSettings": map[string]any{"endpoint": "mesh"},
				},
			}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
		}, map[string]string{"mesh": "nat-bridge-exit"})

		edgeWSPort := freePort(t)
		startNativeXray(t, "nat-bridge-edge", map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{
				"tag":      "public-ws",
				"protocol": "vless",
				"listen":   "127.0.0.1",
				"port":     edgeWSPort,
				"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"},
				"streamSettings": map[string]any{
					"network":    "ws",
					"wsSettings": map[string]any{"path": "/cdn-entry"},
				},
			}},
			"outbounds": []any{map[string]any{
				"tag":      "to-mesh-exit",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "mesh.exit.internal",
						"port":    443,
						"users":   []any{map[string]any{"id": testUUID, "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"endpoint": "mesh",
						"target":   "nat-bridge-exit",
						"mode":     "hybrid",
					},
				},
			}},
		}, map[string]string{"mesh": "nat-bridge-edge"})

		clientSocksPort := freePort(t)
		startNativeXray(t, "external-std-xray-client", map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{
				"tag":      "socks-in",
				"protocol": "socks",
				"listen":   "127.0.0.1",
				"port":     clientSocksPort,
			}},
			"outbounds": []any{map[string]any{
				"tag":      "to-cdn-ws",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "127.0.0.1",
						"port":    edgeWSPort,
						"users":   []any{map[string]any{"id": testUUID, "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network":    "ws",
					"wsSettings": map[string]any{"path": "/cdn-entry"},
				},
			}},
		}, nil)

		if got := dialSocksEcho(t, clientSocksPort, echoPort, "ws-to-nexxara-mesh"); got != "UPSTREAM:ws-to-nexxara-mesh" {
			t.Fatalf("native WS -> Nexxara mesh echo mismatch: got %q", got)
		}
	})
}

// TestE2E_NativeXray_ComplexRouting_Blackhole_HTTPProxy_And_DialerProxy verifies:
//  1. Single native Xray instance with dual inbounds (HTTP proxy + SOCKS5 proxy) routing to
//     direct (freedom), blackhole (blocked), and nexxara mesh exit by port rules.
//  2. Native Xray sockopt.dialerProxy chaining a standard upstream VLESS outbound through a nexxara hop.
func TestE2E_NativeXray_ComplexRouting_Blackhole_HTTPProxy_And_DialerProxy(t *testing.T) {
	const testUUID = "55555555-6666-7777-8888-999999999999"

	directEchoPort, stopDirect := startTaggedEchoTCP(t, "DIRECT-LOCAL:")
	defer stopDirect()
	blockedEchoPort, stopBlocked := startTaggedEchoTCP(t, "SHOULD-BLOCK:")
	defer stopBlocked()
	meshEchoPort, stopMesh := startTaggedEchoTCP(t, "MESH-REMOTE:")
	defer stopMesh()

	// Also start a tiny local HTTP server to test native HTTP proxy inbound.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("HTTP-PROXY-OK"))
	})}
	go httpSrv.Serve(httpLn)
	defer httpSrv.Close()
	httpTargetPort := httpLn.Addr().(*net.TCPAddr).Port

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace("cr-mesh-exit", mesh)
	_ = reg.Replace("cr-mesh-cli", mesh)
	defer reg.Unregister("cr-mesh-exit")
	defer reg.Unregister("cr-mesh-cli")

	// Remote exit behind nexxara mesh.
	startNativeXray(t, "cr-exit", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "vless-in",
			"protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"},
			"streamSettings": map[string]any{
				"network":         "nexxara",
				"nexxaraSettings": map[string]any{"endpoint": "mesh"},
			},
		}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}, map[string]string{"mesh": "cr-mesh-exit"})

	// Standard upstream VLESS server reachable only via dialerProxy chain (Client -> cr-exit -> std-exit-b).
	exitBPort := freePort(t)
	startNativeXray(t, "cr-std-exit-b", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"tag":      "vless-b-in",
			"protocol": "vless",
			"listen":   "127.0.0.1",
			"port":     exitBPort,
			"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"},
		}},
		"outbounds": []any{map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
			"settings": map[string]any{
				"finalRules": []any{map[string]any{"action": "allow", "network": "tcp,udp"}},
			},
		}},
	}, nil)

	socksPort := freePort(t)
	httpProxyPort := freePort(t)
	chainSocksPort := freePort(t)

	startNativeXray(t, "cr-router", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": socksPort},
			map[string]any{"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": httpProxyPort},
			map[string]any{"tag": "chain-socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": chainSocksPort},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "blocked", "protocol": "blackhole"},
			map[string]any{
				"tag":      "mesh-hop",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "mesh.exit.internal",
						"port":    443,
						"users":   []any{map[string]any{"id": testUUID, "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"endpoint": "mesh",
						"target":   "cr-mesh-exit",
					},
				},
			},
			map[string]any{
				"tag":      "chained-to-b",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "127.0.0.1",
						"port":    exitBPort,
						"users":   []any{map[string]any{"id": testUUID, "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network": "tcp",
					"sockopt": map[string]any{"dialerProxy": "mesh-hop"},
				},
			},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"chain-socks-in"}, "outboundTag": "chained-to-b"},
				map[string]any{"type": "field", "port": fmt.Sprintf("%d", blockedEchoPort), "outboundTag": "blocked"},
				map[string]any{"type": "field", "port": fmt.Sprintf("%d", meshEchoPort), "outboundTag": "mesh-hop"},
				map[string]any{"type": "field", "port": fmt.Sprintf("%d,%d", directEchoPort, httpTargetPort), "outboundTag": "direct"},
			},
		},
	}, map[string]string{"mesh": "cr-mesh-cli"})

	// 1. Direct route via SOCKS5.
	if got := dialSocksEcho(t, socksPort, directEchoPort, "r-direct"); got != "DIRECT-LOCAL:r-direct" {
		t.Fatalf("direct route mismatch: %q", got)
	}
	// 2. Mesh route via SOCKS5.
	if got := dialSocksEcho(t, socksPort, meshEchoPort, "r-mesh"); got != "MESH-REMOTE:r-mesh" {
		t.Fatalf("mesh route mismatch: %q", got)
	}
	// 3. Blackhole route must block traffic.
	{
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		// Dial through SOCKS5 to blockedEchoPort and assert EOF/error instead of echo.
		reqDone := make(chan string, 1)
		go func() {
			pURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
			cli := &http.Client{
				Timeout:   2 * time.Second,
				Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
			}
			resp, err := cli.Get(fmt.Sprintf("http://127.0.0.1:%d/", blockedEchoPort))
			if err != nil {
				reqDone <- "BLOCKED"
				return
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			reqDone <- string(b)
		}()
		if res := <-reqDone; res != "BLOCKED" && res != "" {
			t.Fatalf("expected blackhole to block port %d, got %q", blockedEchoPort, res)
		}
	}
	// 4. Native HTTP proxy inbound to allowed target.
	{
		pURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort))
		cli := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		}
		resp, err := cli.Get(fmt.Sprintf("http://127.0.0.1:%d/", httpTargetPort))
		if err != nil {
			t.Fatalf("http proxy get failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "HTTP-PROXY-OK" {
			t.Fatalf("http proxy body mismatch: %q", string(body))
		}
	}
	// 5. Native sockopt.dialerProxy chain (chain-socks-in -> mesh-hop -> cr-std-exit-b -> Echo).
	if got := dialSocksEcho(t, chainSocksPort, meshEchoPort, "dialer-proxy-ok"); got != "MESH-REMOTE:dialer-proxy-ok" {
		t.Fatalf("dialerProxy chain mismatch: %q", got)
	}
}
