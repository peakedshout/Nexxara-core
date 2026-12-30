package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/forward"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/proxy"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport/nxrpcbackend"
	"github.com/peakedshout/Nexxara-core/sdk"
)

func startBenchEchoServer(b *testing.B) (int, func()) {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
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
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func freeBenchPort(b *testing.B) int {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func runXrayStreamThroughputBench(b *testing.B, socksPort, echoPort int, chunkSize int) {
	b.Helper()
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		b.Fatalf("socks5 dialer: %v", err)
	}
	conn, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
	if err != nil {
		b.Fatalf("dial through xray: %v", err)
	}
	defer conn.Close()

	sendBuf := bytes.Repeat([]byte("N"), chunkSize)
	recvBuf := make([]byte, chunkSize)

	// Warmup one roundtrip.
	if _, err := conn.Write(sendBuf); err != nil {
		b.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(conn, recvBuf); err != nil {
		b.Fatalf("warmup read: %v", err)
	}

	b.SetBytes(int64(chunkSize * 2)) // full-duplex roundtrip (TX + RX)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(sendBuf); err != nil {
			b.Fatalf("write: %v", err)
		}
		if _, err := io.ReadFull(conn, recvBuf); err != nil {
			b.Fatalf("read: %v", err)
		}
	}
	b.StopTimer()
}

func startBenchXrayPair(b *testing.B, exitKey, clientKey, target string, mode nxtransport.Mode) (socksPort int, cleanup func()) {
	b.Helper()
	const userID = "11111111-2222-3333-4444-555555555555"
	socksPort = freeBenchPort(b)

	exitRT, err := xrayadapter.NewRuntime(xrayadapter.InstanceSpec{
		InstanceID: "bench-exit",
		Inbounds: []xrayadapter.InboundSpec{{
			Tag:      "vless-in",
			Protocol: "vless",
			Clients:  []string{userID},
			Nexxara:  &xrayadapter.NexxaraTransportSpec{EndpointKey: exitKey},
		}},
		Outbounds: []xrayadapter.OutboundSpec{{Tag: "direct", Protocol: "freedom"}},
	})
	if err != nil {
		b.Fatalf("exit NewRuntime: %v", err)
	}
	if err := exitRT.Start(); err != nil {
		b.Fatalf("exit Start: %v", err)
	}

	clientRT, err := xrayadapter.NewRuntime(xrayadapter.InstanceSpec{
		InstanceID: "bench-client",
		Inbounds: []xrayadapter.InboundSpec{{
			Tag:      "socks-in",
			Protocol: "socks",
			Listen:   "127.0.0.1",
			Port:     uint32(socksPort),
		}},
		Outbounds: []xrayadapter.OutboundSpec{{
			Tag:      "to-exit",
			Protocol: "vless",
			Address:  "bench.exit.internal",
			Port:     443,
			UserID:   userID,
			Nexxara: &xrayadapter.NexxaraTransportSpec{
				EndpointKey: clientKey,
				Target:      target,
				Mode:        mode,
			},
		}},
	})
	if err != nil {
		_ = exitRT.Close()
		b.Fatalf("client NewRuntime: %v", err)
	}
	if err := clientRT.Start(); err != nil {
		_ = clientRT.Close()
		_ = exitRT.Close()
		b.Fatalf("client Start: %v", err)
	}
	return socksPort, func() {
		_ = clientRT.Close()
		_ = exitRT.Close()
	}
}

// BenchmarkDataPlane_XrayOverNxRPCForward_64KB measures real end-to-end full-duplex throughput
// of embedded Xray (SOCKS5 -> VLESS encryption=none) over plaintext nxrpc_forward transport.
func BenchmarkDataPlane_XrayOverNxRPCForward_64KB(b *testing.B) {
	benchmarkXrayOverNxRPCForward(b, nil)
}

// BenchmarkDataPlane_XrayOverNxRPCForward_AES256GCM_64KB measures real end-to-end full-duplex
// throughput of embedded Xray over AES-256-GCM encrypted nxrpc_forward transport.
func BenchmarkDataPlane_XrayOverNxRPCForward_AES256GCM_64KB(b *testing.B) {
	benchmarkXrayOverNxRPCForward(b, []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"0123456789abcdef0123456789abcdef"},
	}})
}

func benchmarkXrayOverNxRPCForward(b *testing.B, cryptos []model.CryptoConfig) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoPort, stopEcho := startBenchEchoServer(b)
	defer stopEcho()

	nxPort := freeBenchPort(b)
	netCfg := [][]model.NetworkConfig{{{Network: "tcp", Address: fmt.Sprintf("127.0.0.1:%d", nxPort)}}}

	srvBE, err := nxrpcbackend.NewForwardBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: netCfg,
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer srvBE.Close()
	cliBE, err := nxrpcbackend.NewForwardBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: netCfg,
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer cliBE.Close()

	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace("bench-nx-srv", srvBE)
	_ = reg.Replace("bench-nx-cli", cliBE)
	defer reg.Unregister("bench-nx-srv")
	defer reg.Unregister("bench-nx-cli")

	socksPort, stopXray := startBenchXrayPair(b, "bench-nx-srv", "bench-nx-cli", "", nxtransport.ModeNxRPC)
	defer stopXray()

	runXrayStreamThroughputBench(b, socksPort, echoPort, 64*1024)
}

func runRawTCPStreamThroughputBench(b *testing.B, dialAddr string, chunkSize int) {
	b.Helper()
	conn, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		b.Fatalf("dial %s: %v", dialAddr, err)
	}
	defer conn.Close()

	sendBuf := bytes.Repeat([]byte("N"), chunkSize)
	recvBuf := make([]byte, chunkSize)

	if _, err := conn.Write(sendBuf); err != nil {
		b.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(conn, recvBuf); err != nil {
		b.Fatalf("warmup read: %v", err)
	}

	b.SetBytes(int64(chunkSize * 2)) // full-duplex roundtrip (TX + RX)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(sendBuf); err != nil {
			b.Fatalf("write: %v", err)
		}
		if _, err := io.ReadFull(conn, recvBuf); err != nil {
			b.Fatalf("read: %v", err)
		}
	}
	b.StopTimer()
}

func setupBenchNxRPCPair(b *testing.B, cryptos []model.CryptoConfig) (srvKey, cliKey string, cleanup func()) {
	b.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	nxPort := freeBenchPort(b)
	netCfg := [][]model.NetworkConfig{{{Network: "tcp", Address: fmt.Sprintf("127.0.0.1:%d", nxPort)}}}

	srvBE, err := nxrpcbackend.NewForwardBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: netCfg,
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		cancel()
		b.Fatal(err)
	}
	cliBE, err := nxrpcbackend.NewForwardBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: netCfg,
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		_ = srvBE.Close()
		cancel()
		b.Fatal(err)
	}
	srvKey = fmt.Sprintf("bench-nx-srv-%d", nxPort)
	cliKey = fmt.Sprintf("bench-nx-cli-%d", nxPort)
	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace(srvKey, srvBE)
	_ = reg.Replace(cliKey, cliBE)
	return srvKey, cliKey, func() {
		reg.Unregister(srvKey)
		reg.Unregister(cliKey)
		_ = cliBE.Close()
		_ = srvBE.Close()
		cancel()
	}
}

// BenchmarkDataPlane_NativeForward_OverNxRPC_64KB measures apples-to-apples full-duplex
// throughput of native zero-VLESS `engine: forward` over plaintext nxrpc_forward.
func BenchmarkDataPlane_NativeForward_OverNxRPC_64KB(b *testing.B) {
	benchmarkNativeForwardOverNxRPC(b, nil)
}

// BenchmarkDataPlane_NativeForward_OverNxRPC_AES256GCM_64KB measures full-duplex throughput
// of native `engine: forward` over AES-256-GCM encrypted nxrpc_forward.
func BenchmarkDataPlane_NativeForward_OverNxRPC_AES256GCM_64KB(b *testing.B) {
	benchmarkNativeForwardOverNxRPC(b, []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"0123456789abcdef0123456789abcdef"},
	}})
}

func benchmarkNativeForwardOverNxRPC(b *testing.B, cryptos []model.CryptoConfig) {
	echoPort, stopEcho := startBenchEchoServer(b)
	defer stopEcho()

	srvKey, cliKey, stopNx := setupBenchNxRPCPair(b, cryptos)
	defer stopNx()

	entryPort := freeBenchPort(b)
	entryAddr := fmt.Sprintf("127.0.0.1:%d", entryPort)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitSvc := &model.ServiceConfig{Enable: true}
	if err := exitSvc.SetForwardConfig(&model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{{
			Tag:      "echo-in",
			Protocol: "cluster",
			Endpoint: srvKey,
			Backend:  srvKey,
			Networks: []string{"tcp"},
		}},
		Outbounds: []model.ForwardOutboundConfig{{
			Tag:      "echo-out",
			Protocol: "direct",
			Target:   fmt.Sprintf("127.0.0.1:%d", echoPort),
		}},
		Routing: &model.ForwardRoutingConfig{DefaultOutbound: "echo-out"},
	}); err != nil {
		b.Fatal(err)
	}
	exitEng, err := kernel.DefaultRegistry().NewEngine(ctx, "bench-fwd-exit", exitSvc)
	if err != nil {
		b.Fatal(err)
	}
	defer exitEng.Close()

	entrySvc := &model.ServiceConfig{Enable: true}
	if err := entrySvc.SetForwardConfig(&model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{{
			Tag:      "echo-in",
			Protocol: "listen",
			Listen:   entryAddr,
			Networks: []string{"tcp"},
		}},
		Outbounds: []model.ForwardOutboundConfig{{
			Tag:      "echo-out",
			Protocol: "cluster",
			Target:   cliKey,
			Endpoint: cliKey,
			Backend:  cliKey,
			Mode:     string(nxtransport.ModeNxRPC),
		}},
		Routing: &model.ForwardRoutingConfig{DefaultOutbound: "echo-out"},
	}); err != nil {
		b.Fatal(err)
	}
	entryEng, err := kernel.DefaultRegistry().NewEngine(ctx, "bench-fwd-entry", entrySvc)
	if err != nil {
		b.Fatal(err)
	}
	defer entryEng.Close()

	runRawTCPStreamThroughputBench(b, entryAddr, 64*1024)
}

// BenchmarkDataPlane_NativeProxy_OverNxRPC_64KB measures apples-to-apples full-duplex
// throughput of native `engine: proxy` (Mixed/SOCKS5 -> dynamic egress) over plaintext nxrpc_forward.
func BenchmarkDataPlane_NativeProxy_OverNxRPC_64KB(b *testing.B) {
	benchmarkNativeProxyOverNxRPC(b, nil)
}

// BenchmarkDataPlane_NativeProxy_OverNxRPC_AES256GCM_64KB measures full-duplex throughput
// of native `engine: proxy` (Mixed/SOCKS5 -> dynamic egress) over AES-256-GCM nxrpc_forward.
func BenchmarkDataPlane_NativeProxy_OverNxRPC_AES256GCM_64KB(b *testing.B) {
	benchmarkNativeProxyOverNxRPC(b, []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"0123456789abcdef0123456789abcdef"},
	}})
}

func benchmarkNativeProxyOverNxRPC(b *testing.B, cryptos []model.CryptoConfig) {
	echoPort, stopEcho := startBenchEchoServer(b)
	defer stopEcho()

	srvKey, cliKey, stopNx := setupBenchNxRPCPair(b, cryptos)
	defer stopNx()

	mixedPort := freeBenchPort(b)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitProxySvc := &model.ServiceConfig{Enable: true}
	if err := exitProxySvc.SetProxyConfig(&model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{{
			Tag:      "egress-in",
			Protocol: "cluster",
			Endpoint: srvKey,
			Backend:  srvKey,
			Networks: []string{"tcp"},
		}},
		Outbounds: []model.ProxyOutboundConfig{{
			Tag:      "direct",
			Protocol: "direct",
		}},
	}); err != nil {
		b.Fatal(err)
	}
	exitEng, err := kernel.DefaultRegistry().NewEngine(ctx, "bench-proxy-exit", exitProxySvc)
	if err != nil {
		b.Fatal(err)
	}
	defer exitEng.Close()

	entryProxySvc := &model.ServiceConfig{Enable: true}
	if err := entryProxySvc.SetProxyConfig(&model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{{
			Tag:      "mixed-in",
			Protocol: "mixed",
			Listen:   mixedAddr,
		}},
		Outbounds: []model.ProxyOutboundConfig{{
			Tag:      "egress",
			Protocol: "cluster",
			Target:   cliKey,
			Endpoint: cliKey,
			Backend:  cliKey,
			Mode:     string(nxtransport.ModeNxRPC),
		}},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "egress",
		},
	}); err != nil {
		b.Fatal(err)
	}
	entryEng, err := kernel.DefaultRegistry().NewEngine(ctx, "bench-proxy-entry", entryProxySvc)
	if err != nil {
		b.Fatal(err)
	}
	defer entryEng.Close()

	runXrayStreamThroughputBench(b, mixedPort, echoPort, 64*1024)
}

// BenchmarkDataPlane_NativeProxy_DirectSplice_64KB measures direct outbound throughput
// through native `engine: proxy` (Mixed/SOCKS5 -> direct TCPConn Linux splice zero-copy).
func BenchmarkDataPlane_NativeProxy_DirectSplice_64KB(b *testing.B) {
	echoPort, stopEcho := startBenchEchoServer(b)
	defer stopEcho()

	mixedPort := freeBenchPort(b)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	directProxySvc := &model.ServiceConfig{Enable: true}
	if err := directProxySvc.SetProxyConfig(&model.ProxyConfig{
		Inbounds: []model.ProxyInboundConfig{{
			Tag:      "mixed-in",
			Protocol: "mixed",
			Listen:   mixedAddr,
		}},
		Outbounds: []model.ProxyOutboundConfig{{
			Tag:      "direct",
			Protocol: "direct",
		}},
		Routing: &model.ProxyRoutingConfig{
			DefaultOutbound: "direct",
		},
	}); err != nil {
		b.Fatal(err)
	}
	entryEng, err := kernel.DefaultRegistry().NewEngine(ctx, "bench-proxy-direct", directProxySvc)
	if err != nil {
		b.Fatal(err)
	}
	defer entryEng.Close()

	runXrayStreamThroughputBench(b, mixedPort, echoPort, 64*1024)
}

// BenchmarkControlPlane_APIv1_InfoAndGraphTopology measures authenticated /api/v1/* handler QPS.
func BenchmarkControlPlane_APIv1_InfoAndGraphTopology(b *testing.B) {
	dir := b.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: dir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "bench-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := node.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer node.Stop()

	client := &http.Client{Timeout: 5 * time.Second}
	urlInfo := "http://" + node.Addr() + "/api/v1/info"
	urlTopo := "http://" + node.Addr() + "/api/v1/graph/topology"

	b.Run("info", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req, _ := http.NewRequest(http.MethodGet, urlInfo, nil)
			req.Header.Set("Authorization", "Bearer bench-tok")
			resp, err := client.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})

	b.Run("graph_topology", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req, _ := http.NewRequest(http.MethodGet, urlTopo, nil)
			req.Header.Set("Authorization", "Bearer bench-tok")
			resp, err := client.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}
