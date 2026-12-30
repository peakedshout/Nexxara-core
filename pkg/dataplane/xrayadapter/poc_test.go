package xrayadapter

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const testVLESSUUID = "66ad4540-b58c-4ad2-9926-ea63445a9b57"

func freeTCPPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc tcp port: %v", err)
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func freeUDPPort(t *testing.T) uint32 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc udp port: %v", err)
	}
	port := uint32(pc.LocalAddr().(*net.UDPAddr).Port)
	_ = pc.Close()
	return port
}

func startTCPEchoServer(t *testing.T) (string, uint32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start tcp echo server: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint32(addr.Port), func() { _ = ln.Close() }
}

func startUDPEchoServer(t *testing.T) (string, uint32, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start udp echo server: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), uint32(addr.Port), func() { _ = pc.Close() }
}

// TestPoCForwardProxyTCP verifies Socks5 -> VLESS(none) over "nexxara" -> VLESS -> Freedom TCP forwarding.
func TestPoCForwardProxyTCP(t *testing.T) {
	echoHost, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	epKey := "poc-fwd-exit"
	if err := nxtransport.DefaultRegistry().Register(epKey, mesh); err != nil {
		t.Fatalf("register transport: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(epKey)

	exitRT, err := NewRuntime(InstanceSpec{
		InstanceID: "exit-node",
		Inbounds: []InboundSpec{{
			Tag:      "vless-in",
			Protocol: "vless",
			Clients:  []string{testVLESSUUID},
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey},
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "direct",
			Protocol: "freedom",
		}},
	})
	if err != nil {
		t.Fatalf("new exit runtime: %v", err)
	}
	if err := exitRT.Start(); err != nil {
		t.Fatalf("start exit runtime: %v", err)
	}
	defer exitRT.Close()

	socksPort := freeTCPPort(t)
	clientRT, err := NewRuntime(InstanceSpec{
		InstanceID: "client-node",
		Inbounds: []InboundSpec{{
			Tag:        "socks-in",
			Protocol:   "socks",
			Listen:     "127.0.0.1",
			Port:       socksPort,
			UDPEnabled: true,
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "to-exit",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey, Target: epKey, Mode: nxtransport.ModeHybrid},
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
		t.Fatalf("socks5 dial echo: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("nexxara-v1-xray-forward-proxy-ok")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
}

// TestPoCReverseProxyWithDefaultBlackhole verifies Dokodemo reverse tunnel and
// default-deny blackhole routing on the internal receiver node.
func TestPoCReverseProxyWithDefaultBlackhole(t *testing.T) {
	allowedHost, allowedPort, stopAllowed := startTCPEchoServer(t)
	defer stopAllowed()
	blockedHost, blockedPort, stopBlocked := startTCPEchoServer(t)
	defer stopBlocked()

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	epKey := "poc-rev-nas"
	if err := nxtransport.DefaultRegistry().Register(epKey, mesh); err != nil {
		t.Fatalf("register transport: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(epKey)

	// Receiver node allows only allowedPort and drops everything else via DefaultBlackhole.
	nasRT, err := NewRuntime(InstanceSpec{
		InstanceID: "home-nas",
		Inbounds: []InboundSpec{{
			Tag:      "vless-in",
			Protocol: "vless",
			Clients:  []string{testVLESSUUID},
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey},
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "lan-allow",
			Protocol: "freedom",
		}},
		Routing: &RoutingSpec{
			DefaultBlackhole: true,
			Rules: []RoutingRule{{
				RuleTag:     "allow-target-port",
				IPs:         []string{allowedHost},
				Ports:       strconv.Itoa(int(allowedPort)),
				OutboundTag: "lan-allow",
			}},
		},
	})
	if err != nil {
		t.Fatalf("new nas runtime: %v", err)
	}
	if err := nasRT.Start(); err != nil {
		t.Fatalf("start nas runtime: %v", err)
	}
	defer nasRT.Close()

	allowEntryPort := freeTCPPort(t)
	blockEntryPort := freeTCPPort(t)
	// Single client instance with two dokodemo inbounds sharing one "nexxara" outbound.
	entryRT, err := NewRuntime(InstanceSpec{
		InstanceID: "rev-entry",
		Inbounds: []InboundSpec{
			{
				Tag:           "map-allowed",
				Protocol:      "dokodemo",
				Listen:        "127.0.0.1",
				Port:          allowEntryPort,
				TargetAddress: allowedHost,
				TargetPort:    allowedPort,
				Networks:      []string{"tcp"},
			},
			{
				Tag:           "map-blocked",
				Protocol:      "dokodemo",
				Listen:        "127.0.0.1",
				Port:          blockEntryPort,
				TargetAddress: blockedHost,
				TargetPort:    blockedPort,
				Networks:      []string{"tcp"},
			},
		},
		Outbounds: []OutboundSpec{{
			Tag:      "to-nas",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey, Target: epKey},
		}},
	})
	if err != nil {
		t.Fatalf("new entry runtime: %v", err)
	}
	if err := entryRT.Start(); err != nil {
		t.Fatalf("start entry runtime: %v", err)
	}
	defer entryRT.Close()

	// 1. Whitelisted port must succeed.
	c1, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", allowEntryPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial allowed entry: %v", err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("reverse-whitelist-ok")
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("write allowed: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("read allowed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got = %q, want %q", got, msg)
	}

	// 2. Non-whitelisted port must be dropped by default blackhole.
	c2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", blockEntryPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial blocked entry: %v", err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c2.Write([]byte("should-be-dropped"))
	buf := make([]byte, 32)
	n, err := c2.Read(buf)
	if err == nil && n > 0 {
		t.Fatalf("expected blocked target to fail via blackhole, but received %q", buf[:n])
	}
}

// TestPoCConnWrapperHalfCloseAndGracefulDrain verifies two things:
//  1. wrapXrayConn preserves CloseWrite() half-close semantics while normalizing net.Addr.
//  2. End-to-end multi-chunk streaming through VLESS over "nexxara" drains cleanly to EOF
//     when the remote server finishes writing and closes its side.
func TestPoCConnWrapperHalfCloseAndGracefulDrain(t *testing.T) {
	// Part 1: Verify wrapXrayConn preserves CloseWrite and normalizes non-TCP net.Addr.
	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	ln, err := mesh.ListenStream(t.Context(), nxtransport.ListenOptions{EndpointKey: "hc-wrap"})
	if err != nil {
		t.Fatalf("listen memory mesh: %v", err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		sc := wrapXrayConn(raw)
		defer sc.Close()
		if _, ok := sc.LocalAddr().(*net.TCPAddr); !ok {
			srvErr <- fmt.Errorf("expected normalized *net.TCPAddr, got %T", sc.LocalAddr())
			return
		}
		bs, err := io.ReadAll(sc)
		if err != nil {
			srvErr <- err
			return
		}
		if _, err := sc.Write([]byte("wrapped:" + string(bs))); err != nil {
			srvErr <- err
			return
		}
		if cw, ok := sc.(nxtransport.CloseWriter); ok {
			_ = cw.CloseWrite()
		}
		srvErr <- nil
	}()

	rawCli, err := mesh.DialStream(t.Context(), nxtransport.DialOptions{EndpointKey: "hc-wrap", Target: "hc-wrap"})
	if err != nil {
		t.Fatalf("dial memory mesh: %v", err)
	}
	cli := wrapXrayConn(rawCli)
	defer cli.Close()
	if _, err := cli.Write([]byte("half-close-ok")); err != nil {
		t.Fatalf("write: %v", err)
	}
	cw, ok := cli.(nxtransport.CloseWriter)
	if !ok {
		t.Fatal("wrapXrayConn dropped CloseWriter capability")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	gotWrap, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("read wrapped reply: %v", err)
	}
	if string(gotWrap) != "wrapped:half-close-ok" {
		t.Fatalf("wrapped reply = %q, want %q", string(gotWrap), "wrapped:half-close-ok")
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("wrap server error: %v", err)
	}

	// Part 2: End-to-end streaming drain through VLESS over "nexxara" until server EOF.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen streaming server: %v", err)
	}
	defer tcpLn.Close()
	wantPayload := bytes.Repeat([]byte("nexxara-v1-stream-chunk-"), 2048) // ~48KB
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				_, _ = c.Write(wantPayload)
			}(conn)
		}
	}()
	srvAddr := tcpLn.Addr().(*net.TCPAddr)

	epKey := "poc-drain"
	if err := nxtransport.DefaultRegistry().Register(epKey, mesh); err != nil {
		t.Fatalf("register transport: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(epKey)

	exitRT, err := NewRuntime(InstanceSpec{
		InstanceID: "drain-exit",
		Inbounds: []InboundSpec{{
			Tag:      "vless-in",
			Protocol: "vless",
			Clients:  []string{testVLESSUUID},
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey},
		}},
		Outbounds: []OutboundSpec{{Tag: "direct", Protocol: "freedom"}},
	})
	if err != nil {
		t.Fatalf("new exit: %v", err)
	}
	if err := exitRT.Start(); err != nil {
		t.Fatalf("start exit: %v", err)
	}
	defer exitRT.Close()

	entryPort := freeTCPPort(t)
	entryRT, err := NewRuntime(InstanceSpec{
		InstanceID: "drain-entry",
		Inbounds: []InboundSpec{{
			Tag:           "doko",
			Protocol:      "dokodemo",
			Listen:        "127.0.0.1",
			Port:          entryPort,
			TargetAddress: srvAddr.IP.String(),
			TargetPort:    uint32(srvAddr.Port),
			Networks:      []string{"tcp"},
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "to-exit",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey, Target: epKey},
		}},
	})
	if err != nil {
		t.Fatalf("new entry: %v", err)
	}
	if err := entryRT.Start(); err != nil {
		t.Fatalf("start entry: %v", err)
	}
	defer entryRT.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read until EOF: %v", err)
	}
	if !bytes.Equal(reply, wantPayload) {
		t.Fatalf("reply len = %d, want %d", len(reply), len(wantPayload))
	}
}

// TestPoCUDPForwarding verifies UDP forwarding via Dokodemo UDP -> VLESS over "nexxara" -> Freedom.
func TestPoCUDPForwarding(t *testing.T) {
	udpHost, udpPort, stopUDP := startUDPEchoServer(t)
	defer stopUDP()

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	epKey := "poc-udp-exit"
	if err := nxtransport.DefaultRegistry().Register(epKey, mesh); err != nil {
		t.Fatalf("register transport: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(epKey)

	exitRT, err := NewRuntime(InstanceSpec{
		InstanceID: "udp-exit",
		Inbounds: []InboundSpec{{
			Tag:      "vless-in",
			Protocol: "vless",
			Clients:  []string{testVLESSUUID},
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey},
		}},
		Outbounds: []OutboundSpec{{Tag: "direct", Protocol: "freedom"}},
	})
	if err != nil {
		t.Fatalf("new udp exit: %v", err)
	}
	if err := exitRT.Start(); err != nil {
		t.Fatalf("start udp exit: %v", err)
	}
	defer exitRT.Close()

	entryUDPPort := freeUDPPort(t)
	entryRT, err := NewRuntime(InstanceSpec{
		InstanceID: "udp-entry",
		Inbounds: []InboundSpec{{
			Tag:           "doko-udp",
			Protocol:      "dokodemo",
			Listen:        "127.0.0.1",
			Port:          entryUDPPort,
			TargetAddress: udpHost,
			TargetPort:    udpPort,
			Networks:      []string{"udp"},
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "to-exit",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: epKey, Target: epKey},
		}},
	})
	if err != nil {
		t.Fatalf("new udp entry: %v", err)
	}
	if err := entryRT.Start(); err != nil {
		t.Fatalf("start udp entry: %v", err)
	}
	defer entryRT.Close()

	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", entryUDPPort))
	if err != nil {
		t.Fatalf("dial udp entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	msg := []byte("nexxara-udp-echo-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("udp echo = %q, want %q", buf[:n], msg)
	}
}

// TestPoCMultiInstanceEmbeddedIsolation verifies two independent embedded Xray
// instance pairs coexist in one process and reloading/closing one never breaks the other.
func TestPoCMultiInstanceEmbeddedIsolation(t *testing.T) {
	echoHost, echoPort, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	mesh1 := nxtransport.NewMemoryMesh()
	defer mesh1.Close()
	mesh2 := nxtransport.NewMemoryMesh()
	defer mesh2.Close()

	ep1, ep2 := "poc-multi-1", "poc-multi-2"
	if err := nxtransport.DefaultRegistry().Register(ep1, mesh1); err != nil {
		t.Fatalf("register ep1: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(ep1)
	if err := nxtransport.DefaultRegistry().Register(ep2, mesh2); err != nil {
		t.Fatalf("register ep2: %v", err)
	}
	defer nxtransport.DefaultRegistry().Unregister(ep2)

	makePair := func(id, ep string, entryPort uint32) (*Runtime, *Runtime) {
		srv, err := NewRuntime(InstanceSpec{
			InstanceID: id + "-srv",
			Inbounds: []InboundSpec{{
				Tag:      "vless-in",
				Protocol: "vless",
				Clients:  []string{testVLESSUUID},
				Nexxara:  &NexxaraTransportSpec{EndpointKey: ep},
			}},
			Outbounds: []OutboundSpec{{Tag: "direct", Protocol: "freedom"}},
		})
		if err != nil {
			t.Fatalf("new %s srv: %v", id, err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("start %s srv: %v", id, err)
		}
		cli, err := NewRuntime(InstanceSpec{
			InstanceID: id + "-cli",
			Inbounds: []InboundSpec{{
				Tag:           "doko",
				Protocol:      "dokodemo",
				Listen:        "127.0.0.1",
				Port:          entryPort,
				TargetAddress: echoHost,
				TargetPort:    echoPort,
				Networks:      []string{"tcp"},
			}},
			Outbounds: []OutboundSpec{{
				Tag:      "to-srv",
				Protocol: "vless",
				UserID:   testVLESSUUID,
				Nexxara:  &NexxaraTransportSpec{EndpointKey: ep, Target: ep},
			}},
		})
		if err != nil {
			t.Fatalf("new %s cli: %v", id, err)
		}
		if err := cli.Start(); err != nil {
			t.Fatalf("start %s cli: %v", id, err)
		}
		return srv, cli
	}

	port1 := freeTCPPort(t)
	port2 := freeTCPPort(t)
	srv1, cli1 := makePair("inst1", ep1, port1)
	defer srv1.Close()
	defer cli1.Close()
	srv2, cli2 := makePair("inst2", ep2, port2)
	defer srv2.Close()
	defer cli2.Close()

	assertEcho := func(port uint32, text string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatalf("dial port %d: %v", port, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte(text)); err != nil {
			t.Fatalf("write port %d: %v", port, err)
		}
		got := make([]byte, len(text))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read port %d: %v", port, err)
		}
		if string(got) != text {
			t.Fatalf("port %d echo = %q, want %q", port, got, text)
		}
	}

	assertEcho(port1, "instance-1-before-reload")
	assertEcho(port2, "instance-2-before-reload")

	// Reload instance 1 onto a new entry port and verify both instances work.
	newPort1 := freeTCPPort(t)
	if err := cli1.Reload(InstanceSpec{
		InstanceID: "inst1-cli",
		Inbounds: []InboundSpec{{
			Tag:           "doko",
			Protocol:      "dokodemo",
			Listen:        "127.0.0.1",
			Port:          newPort1,
			TargetAddress: echoHost,
			TargetPort:    echoPort,
			Networks:      []string{"tcp"},
		}},
		Outbounds: []OutboundSpec{{
			Tag:      "to-srv",
			Protocol: "vless",
			UserID:   testVLESSUUID,
			Nexxara:  &NexxaraTransportSpec{EndpointKey: ep1, Target: ep1},
		}},
	}); err != nil {
		t.Fatalf("reload inst1 cli: %v", err)
	}

	assertEcho(newPort1, "instance-1-after-reload")
	assertEcho(port2, "instance-2-unaffected")

	// Closing instance 1 completely must not affect instance 2.
	_ = cli1.Close()
	_ = srv1.Close()
	assertEcho(port2, "instance-2-still-alive")
}
