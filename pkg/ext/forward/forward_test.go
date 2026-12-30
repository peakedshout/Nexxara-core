package forward

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeUDPAddr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func TestForwardConfigValidationAndEngineInference(t *testing.T) {
	yamlCfg := []byte(`_nexxara: service
enable: true
engine: forward
inbounds:
  - tag: ssh-ep
    protocol: cluster
    endpoint: "service:ssh"
outbounds:
  - tag: local-ssh
    protocol: direct
    target: "127.0.0.1:22"
routing:
  defaultOutbound: local-ssh
`)
	var sc model.ServiceConfig
	if err := model.LoadConfig(context.Background(), yamlCfg, &sc); err != nil {
		t.Fatalf("LoadConfig valid forward: %v", err)
	}
	if sc.EffectiveEngine() != model.EngineForward {
		t.Fatalf("expected engine=forward, got %q", sc.EffectiveEngine())
	}

	// Missing outbounds must fail.
	noOut := &model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{
			{Tag: "in1", Protocol: "listen", Listen: "127.0.0.1:10001"},
		},
	}
	if err := noOut.Validate(); err == nil || !strings.Contains(err.Error(), "at least one outbound") {
		t.Fatalf("expected missing outbound error, got: %v", err)
	}

	// Duplicate listen must fail.
	bad := &model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{
			{Tag: "in1", Protocol: "listen", Listen: "127.0.0.1:10001"},
			{Tag: "in2", Protocol: "listen", Listen: "127.0.0.1:10001"},
		},
		Outbounds: []model.ForwardOutboundConfig{
			{Tag: "out1", Protocol: "cluster", Target: "service:a"},
		},
	}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate listen") {
		t.Fatalf("expected duplicate listen error, got: %v", err)
	}

	// Unsupported network must fail.
	badNet := &model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{
			{Tag: "x", Protocol: "cluster", Endpoint: "service:x", Networks: []string{"sctp"}},
		},
		Outbounds: []model.ForwardOutboundConfig{
			{Tag: "d", Protocol: "direct", Target: "127.0.0.1:80"},
		},
	}
	if err := badNet.Validate(); err == nil || !strings.Contains(err.Error(), "unsupported forward network") {
		t.Fatalf("expected unsupported network error, got: %v", err)
	}

	// Routing rule referencing unknown outbound must fail.
	badRoute := &model.ForwardConfig{
		Inbounds:  []model.ForwardInboundConfig{{Tag: "in1", Protocol: "listen", Listen: "127.0.0.1:10002"}},
		Outbounds: []model.ForwardOutboundConfig{{Tag: "out1", Protocol: "direct", Target: "127.0.0.1:80"}},
		Routing: &model.ForwardRoutingConfig{
			Rules: []model.ForwardRouteRule{{Inbounds: []string{"in1"}, Networks: []string{"tcp"}, Outbound: "missing"}},
		},
	}
	if err := badRoute.Validate(); err == nil || !strings.Contains(err.Error(), "unknown outbound") {
		t.Fatalf("expected unknown routing outbound error, got: %v", err)
	}

	// Legacy protocol aliases and omitted protocol must be rejected.
	for _, badInProto := range []string{"", "nexxara", "raw"} {
		if _, err := model.NormalizeForwardInboundProtocol(badInProto); err == nil {
			t.Fatalf("expected forward inbound protocol %q to be rejected", badInProto)
		}
	}
	for _, badOutProto := range []string{"", "freedom", "nexxara", "raw"} {
		if _, err := model.NormalizeForwardOutboundProtocol(badOutProto); err == nil {
			t.Fatalf("expected forward outbound protocol %q to be rejected", badOutProto)
		}
	}

	// linkMode=1 cluster bus guard.
	if err := checkForwardLinkMode1Guard(1, &sc); err == nil || !strings.Contains(err.Error(), "requires linkMode: 0") {
		t.Fatalf("expected linkMode=1 cluster bus guard error, got: %v", err)
	}
	if err := checkForwardLinkMode1Guard(0, &sc); err != nil {
		t.Fatalf("expected linkMode=0 to pass guard, got: %v", err)
	}
}

func TestForwardEngine_TCPAndUDP_OverMemoryMesh_AndProtocolIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Backend TCP echo server.
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo listen: %v", err)
	}
	defer func() { _ = tcpEchoLn.Close() }()
	go func() {
		for {
			c, aerr := tcpEchoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Backend UDP echo server.
	udpEchoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	defer func() { _ = udpEchoPC.Close() }()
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

	const meshKey = "test-forward-mesh"
	mesh := nxtransport.NewMemoryMesh()
	if err := nxtransport.DefaultRegistry().Replace(meshKey, mesh); err != nil {
		t.Fatalf("register memory mesh: %v", err)
	}
	defer func() {
		nxtransport.DefaultRegistry().Unregister(meshKey)
		_ = mesh.Close()
	}()

	// 1. Start exit engine exposing BOTH TCP ("service:tcp-echo") and UDP ("service:udp-echo")
	// dispatched via unified top-level `routing.rules`.
	exportCfg := &model.ServiceConfig{
		Enable:     true,
		InstanceID: "fwd-export-test",
	}
	if err := exportCfg.SetForwardConfig(&model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{
			{
				Tag:      "tcp-ep",
				Protocol: "cluster",
				Endpoint: "service:tcp-echo",
				Backend:  meshKey,
				Networks: []string{"tcp"},
			},
			{
				Tag:            "udp-ep",
				Protocol:       "cluster",
				Endpoint:       "service:udp-echo",
				Backend:        meshKey,
				Networks:       []string{"udp"},
				IdleTimeoutSec: 5,
			},
		},
		Outbounds: []model.ForwardOutboundConfig{
			{
				Tag:      "tcp-direct",
				Protocol: "direct",
				Target:   tcpEchoLn.Addr().String(),
			},
			{
				Tag:      "udp-direct",
				Protocol: "direct",
				Target:   udpEchoPC.LocalAddr().String(),
			},
		},
		Routing: &model.ForwardRoutingConfig{
			DefaultOutbound: "tcp-direct",
			Rules: []model.ForwardRouteRule{
				{Inbounds: []string{"udp-ep"}, Networks: []string{"udp"}, Outbound: "udp-direct"},
			},
		},
	}); err != nil {
		t.Fatalf("SetForwardConfig export: %v", err)
	}
	exportEng, err := kernel.DefaultRegistry().NewEngine(ctx, "fwd-export-test", exportCfg)
	if err != nil {
		t.Fatalf("NewEngine export: %v", err)
	}
	defer func() { _ = exportEng.Close() }()

	// 2. Start entry engine binding local TCP & UDP ports pointing to those exports via routing.
	entryTCPAddr := freeTCPAddr(t)
	entryUDPAddr := freeUDPAddr(t)
	entryBadUDPAddr := freeUDPAddr(t) // UDP entry pointed at TCP-only export -> must be rejected!

	entryCfg := &model.ServiceConfig{
		Enable:     true,
		InstanceID: "fwd-entry-test",
	}
	if err := entryCfg.SetForwardConfig(&model.ForwardConfig{
		Inbounds: []model.ForwardInboundConfig{
			{
				Tag:      "local-tcp",
				Protocol: "listen",
				Listen:   entryTCPAddr,
				Networks: []string{"tcp"},
			},
			{
				Tag:            "local-udp",
				Protocol:       "listen",
				Listen:         entryUDPAddr,
				Networks:       []string{"udp"},
				IdleTimeoutSec: 5,
			},
			{
				Tag:             "local-udp-to-tcp-only",
				Protocol:        "listen",
				Listen:          entryBadUDPAddr,
				Networks:        []string{"udp"},
				DefaultOutbound: "to-tcp-echo",
				IdleTimeoutSec:  2,
			},
		},
		Outbounds: []model.ForwardOutboundConfig{
			{
				Tag:      "to-tcp-echo",
				Protocol: "cluster",
				Target:   "service:tcp-echo",
				Endpoint: "service:tcp-echo",
				Backend:  meshKey,
			},
			{
				Tag:      "to-udp-echo",
				Protocol: "cluster",
				Target:   "service:udp-echo",
				Endpoint: "service:udp-echo",
				Backend:  meshKey,
			},
		},
		Routing: &model.ForwardRoutingConfig{
			DefaultOutbound: "to-tcp-echo",
			Rules: []model.ForwardRouteRule{
				{Inbounds: []string{"local-udp"}, Networks: []string{"udp"}, Outbound: "to-udp-echo"},
			},
		},
	}); err != nil {
		t.Fatalf("SetForwardConfig entry: %v", err)
	}
	entryEng, err := kernel.DefaultRegistry().NewEngine(ctx, "fwd-entry-test", entryCfg)
	if err != nil {
		t.Fatalf("NewEngine entry: %v", err)
	}
	defer func() { _ = entryEng.Close() }()

	// Verify TCP forwarding + half-close.
	cTCP, err := net.DialTimeout("tcp", entryTCPAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial entry tcp: %v", err)
	}
	msgTCP := []byte("native-forward-tcp-zero-vless-payload")
	_ = cTCP.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := cTCP.Write(msgTCP); err != nil {
		t.Fatalf("write tcp: %v", err)
	}
	if tc, ok := cTCP.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	gotTCP, err := io.ReadAll(cTCP)
	_ = cTCP.Close()
	if err != nil {
		t.Fatalf("read tcp: %v", err)
	}
	if !bytes.Equal(gotTCP, msgTCP) {
		t.Fatalf("tcp echo mismatch: got %q want %q", gotTCP, msgTCP)
	}

	// Verify UDP forwarding preserves datagram boundaries across multiple packets!
	cUDP, err := net.DialTimeout("udp", entryUDPAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial entry udp: %v", err)
	}
	defer func() { _ = cUDP.Close() }()
	buf := make([]byte, 2048)
	for i := 1; i <= 3; i++ {
		pkt := []byte(fmt.Sprintf("native-udp-datagram-%d", i))
		_ = cUDP.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := cUDP.Write(pkt); err != nil {
			t.Fatalf("write udp #%d: %v", i, err)
		}
		n, err := cUDP.Read(buf)
		if err != nil {
			t.Fatalf("read udp #%d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("udp packet #%d mismatch: got %q want %q", i, buf[:n], pkt)
		}
	}

	// Verify protocol isolation: UDP entry targeting TCP-only export MUST NOT get echoed.
	cBadUDP, err := net.DialTimeout("udp", entryBadUDPAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial bad udp: %v", err)
	}
	_ = cBadUDP.SetDeadline(time.Now().Add(300 * time.Millisecond))
	_, _ = cBadUDP.Write([]byte("smuggled-udp"))
	if n, err := cBadUDP.Read(buf); err == nil && n > 0 {
		t.Fatalf("expected TCP-only export to reject UDP stream, got %q", buf[:n])
	}
	_ = cBadUDP.Close()

	// Verify traffic monitors & aggregated local sessions!
	inInfo, outInfo := entryEng.Monitor()
	if inInfo.RCount == 0 || outInfo.WCount == 0 {
		t.Fatalf("expected non-zero forward traffic monitors, got in=%+v out=%+v", inInfo, outInfo)
	}
	recs := kernel.DefaultRegistry().LocalSessions("fwd-entry-test")
	var sawTCP, sawUDP bool
	for _, r := range recs {
		if r.Network == "tcp" {
			sawTCP = true
		}
		if r.Network == "udp" {
			sawUDP = true
		}
	}
	if !sawTCP || !sawUDP {
		t.Fatalf("expected both tcp and udp forward sessions in LocalSessions, got: %+v", recs)
	}
}
