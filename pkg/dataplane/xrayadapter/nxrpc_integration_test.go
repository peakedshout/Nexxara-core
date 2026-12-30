package xrayadapter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport/nxrpcbackend"
)

func init() {
	pcrypto.RegisterAll()
}

// TestXrayOverNexxaraNxRPCForward verifies end-to-end Xray Socks5 -> VLESS(none)
// over "nexxara" (nxrpc forward backend with AES-256-GCM) -> Remote Xray VLESS -> Freedom.
func TestXrayOverNexxaraNxRPCForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	echoHost, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	cryptos := []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"0123456789abcdef0123456789abcdef"},
	}}

	srvBackend, err := nxrpcbackend.NewForwardBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: "127.0.0.1:0"}}},
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		t.Fatalf("new forward server backend: %v", err)
	}
	defer srvBackend.Close()

	srvEP := "xray-nxrpc-fwd-srv"
	if err := nxtransport.DefaultRegistry().Register(srvEP, srvBackend); err != nil {
		t.Fatalf("register srv backend: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(srvEP)

	exitRT, err := NewRuntime(InstanceSpec{
		InstanceID: "nxrpc-exit",
		Inbounds: []InboundSpec{{
			Tag:      "vless-in",
			Protocol: "vless",
			Clients:  []string{testVLESSUUID},
			Nexxara:  &NexxaraTransportSpec{EndpointKey: srvEP, Mode: nxtransport.ModeNxRPC},
		}},
		Outbounds: []OutboundSpec{{Tag: "direct", Protocol: "freedom"}},
	})
	if err != nil {
		t.Fatalf("new exit runtime: %v", err)
	}
	if err := exitRT.Start(); err != nil {
		t.Fatalf("start exit runtime: %v", err)
	}
	defer exitRT.Close()

	cliBackend, err := nxrpcbackend.NewForwardBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: srvBackend.Addr().String()}}},
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		t.Fatalf("new forward client backend: %v", err)
	}
	defer cliBackend.Close()

	cliEP := "xray-nxrpc-fwd-cli"
	if err := nxtransport.DefaultRegistry().Register(cliEP, cliBackend); err != nil {
		t.Fatalf("register cli backend: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(cliEP)

	socksPort := freeTCPPort(t)
	clientRT, err := NewRuntime(InstanceSpec{
		InstanceID: "nxrpc-client",
		Inbounds: []InboundSpec{{
			Tag:      "socks-in",
			Protocol: "socks",
			Listen:   "127.0.0.1",
			Port:     socksPort,
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "to-exit",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: cliEP, Target: srvEP, Mode: nxtransport.ModeNxRPC},
		}},
	})
	if err != nil {
		t.Fatalf("new client runtime: %v", err)
	}
	if err := clientRT.Start(); err != nil {
		t.Fatalf("start client runtime: %v", err)
	}
	defer clientRT.Close()

	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(echoHost, strconv.Itoa(int(echoPort))))
	if err != nil {
		t.Fatalf("socks5 dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	payload := bytes.Repeat([]byte("xray-over-nxrpc-forward-"), 5120) // 120KB
	errCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		errCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("forward echo payload mismatch")
	}
}

// TestXrayOverNexxaraNxRPCReverse verifies end-to-end Xray Dokodemo -> VLESS(none)
// over "nexxara" (nxrpc reverse tunnel with AES-256-GCM) -> Internal Agent VLESS
// with DefaultBlackhole whitelist -> Internal TCP Echo.
func TestXrayOverNexxaraNxRPCReverse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	echoHost, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	cryptos := []model.CryptoConfig{{
		Crypto:  "aes-256-gcm",
		KeyRaws: []string{"fedcba9876543210fedcba9876543210"},
	}}

	revSrv, err := nxrpcbackend.NewReverseServerBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: "127.0.0.1:0"}}},
		CryptoConfigs:  cryptos,
	})
	if err != nil {
		t.Fatalf("new reverse server backend: %v", err)
	}
	defer revSrv.Close()

	srvEP := "xray-nxrpc-rev-srv"
	if err := nxtransport.DefaultRegistry().Register(srvEP, revSrv); err != nil {
		t.Fatalf("register rev server: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(srvEP)

	agentKey := "internal-nas"
	revCli, err := nxrpcbackend.NewReverseClientBackend(ctx, nxrpcbackend.Config{
		NetworkConfigs: [][]model.NetworkConfig{{{Network: "tcp", Address: revSrv.Addr().String()}}},
		CryptoConfigs:  cryptos,
		RegisterKey:    agentKey,
	})
	if err != nil {
		t.Fatalf("new reverse client backend: %v", err)
	}
	defer revCli.Close()

	cliEP := "xray-nxrpc-rev-cli"
	if err := nxtransport.DefaultRegistry().Register(cliEP, revCli); err != nil {
		t.Fatalf("register rev client: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(cliEP)

	// Internal node behind NAT: listens on reverse nxrpc stream, only allows echoPort.
	internalRT, err := NewRuntime(InstanceSpec{
		InstanceID: "internal-node",
		Inbounds: []InboundSpec{{
			Tag:      "vless-rev-in",
			Protocol: "vless",
			Clients:  []string{testVLESSUUID},
			Nexxara:  &NexxaraTransportSpec{EndpointKey: cliEP, Mode: nxtransport.ModeNxRPCReverse},
		}},
		Outbounds: []OutboundSpec{{Tag: "lan-allow", Protocol: "freedom"}},
		Routing: &RoutingSpec{
			DefaultBlackhole: true,
			Rules: []RoutingRule{{
				RuleTag:     "allow-echo",
				IPs:         []string{echoHost},
				Ports:       strconv.Itoa(int(echoPort)),
				OutboundTag: "lan-allow",
			}},
		},
	})
	if err != nil {
		t.Fatalf("new internal runtime: %v", err)
	}
	if err := internalRT.Start(); err != nil {
		t.Fatalf("start internal runtime: %v", err)
	}
	defer internalRT.Close()

	if err := revSrv.WaitRegistered(ctx, agentKey); err != nil {
		t.Fatalf("wait reverse agent register: %v", err)
	}

	// Public ingress node: Dokodemo maps local port -> internal node via reverse nxrpc.
	ingressPort := freeTCPPort(t)
	ingressRT, err := NewRuntime(InstanceSpec{
		InstanceID: "public-ingress",
		Inbounds: []InboundSpec{{
			Tag:           "doko-in",
			Protocol:      "dokodemo",
			Listen:        "127.0.0.1",
			Port:          ingressPort,
			TargetAddress: echoHost,
			TargetPort:    echoPort,
			Networks:      []string{"tcp"},
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "to-nas",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: srvEP, Target: agentKey, Mode: nxtransport.ModeNxRPCReverse},
		}},
	})
	if err != nil {
		t.Fatalf("new ingress runtime: %v", err)
	}
	if err := ingressRT.Start(); err != nil {
		t.Fatalf("start ingress runtime: %v", err)
	}
	defer ingressRT.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ingressPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ingress: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	payload := bytes.Repeat([]byte("xray-over-nxrpc-reverse-"), 5120) // 120KB
	errCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		errCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read reverse echo: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write reverse payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("reverse echo payload mismatch")
	}
}
