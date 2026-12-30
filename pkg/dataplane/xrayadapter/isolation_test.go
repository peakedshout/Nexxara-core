package xrayadapter_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func startTCPEchoServer(t *testing.T) (string, func()) {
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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func dialSOCKS5TCP(t *testing.T, proxyAddr, targetAddr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5 %s: %v", proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// Greeting: VER=5, NMETHODS=1, NO AUTH(0).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		t.Fatalf("socks5 greeting write: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks5 greeting reply: %v resp=%x", err, resp)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("split target %q: %v", targetAddr, err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		_ = conn.Close()
		t.Fatalf("parse port %q: %v", portStr, err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		_ = conn.Close()
		t.Fatalf("expected IPv4 target in test helper, got %q", host)
	}
	req := make([]byte, 10)
	req[0] = 0x05
	req[1] = 0x01 // CONNECT
	req[2] = 0x00
	req[3] = 0x01 // IPv4
	copy(req[4:8], ip)
	binary.BigEndian.PutUint16(req[8:10], port)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatalf("socks5 connect write: %v", err)
	}
	var hdr [10]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("socks5 connect reply: %v hdr=%x", err, hdr)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

func buildSocksDirectNativeMap(port int) map[string]any {
	return map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []any{
			map[string]any{
				"tag":      "socks-in",
				"protocol": "socks",
				"listen":   "127.0.0.1",
				"port":     port,
				"settings": map[string]any{"udp": false},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "direct",
				"protocol": "freedom",
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []any{"socks-in"},
					"outboundTag": "direct",
				},
			},
		},
	}
}

// TestLinkMode0_MultiInstanceSameTagAttributionAndReloadIsolation verifies that two
// in-process Xray instances sharing identical inbound/outbound tags attribute sessions
// exclusively to their own instanceId under concurrent load, and closing or reloading
// one instance never disrupts the sibling's tracking.
func TestLinkMode0_MultiInstanceSameTagAttributionAndReloadIsolation(t *testing.T) {
	echoA, closeA := startTCPEchoServer(t)
	defer closeA()
	echoB, closeB := startTCPEchoServer(t)
	defer closeB()

	portA := reserveFreeTCPPort(t)
	portB := reserveFreeTCPPort(t)

	instA := "iso-multi-a"
	instB := "iso-multi-b"

	rtA, err := xrayadapter.NewRuntimeFromNative(instA, buildSocksDirectNativeMap(portA), nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNative A: %v", err)
	}
	defer rtA.Close()
	if err := rtA.Start(); err != nil {
		t.Fatalf("start A: %v", err)
	}

	rtB, err := xrayadapter.NewRuntimeFromNative(instB, buildSocksDirectNativeMap(portB), nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNative B: %v", err)
	}
	if err := rtB.Start(); err != nil {
		_ = rtB.Close()
		t.Fatalf("start B: %v", err)
	}

	proxyA := fmt.Sprintf("127.0.0.1:%d", portA)
	proxyB := fmt.Sprintf("127.0.0.1:%d", portB)

	sendRoundTrip := func(proxyAddr, targetAddr string, payload []byte) {
		c := dialSOCKS5TCP(t, proxyAddr, targetAddr)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(payload); err != nil {
			t.Errorf("write %s -> %s: %v", proxyAddr, targetAddr, err)
			return
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Errorf("read %s -> %s: %v", proxyAddr, targetAddr, err)
			return
		}
		if !bytes.Equal(buf, payload) {
			t.Errorf("echo mismatch: got %q want %q", buf, payload)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			sendRoundTrip(proxyA, echoA, []byte(fmt.Sprintf("from-A-%d", idx)))
		}(i)
		go func(idx int) {
			defer wg.Done()
			sendRoundTrip(proxyB, echoB, []byte(fmt.Sprintf("from-B-%d", idx)))
		}(i)
	}
	wg.Wait()

	// Wait briefly for closed records to settle.
	time.Sleep(50 * time.Millisecond)

	snapsA := xrayadapter.GlobalSessionTracker().Snapshot(instA)
	snapsB := xrayadapter.GlobalSessionTracker().Snapshot(instB)
	if len(snapsA) < 6 {
		t.Fatalf("expected >= 6 records for %s, got %d", instA, len(snapsA))
	}
	if len(snapsB) < 6 {
		t.Fatalf("expected >= 6 records for %s, got %d", instB, len(snapsB))
	}
	for _, r := range snapsA {
		if r.InstanceID != instA || r.InboundTag != "socks-in" || r.OutboundTag != "direct" || r.DstAddr != echoA {
			t.Fatalf("cross-instance contamination in A: %+v (want inst=%s dst=%s)", r, instA, echoA)
		}
	}
	for _, r := range snapsB {
		if r.InstanceID != instB || r.InboundTag != "socks-in" || r.OutboundTag != "direct" || r.DstAddr != echoB {
			t.Fatalf("cross-instance contamination in B: %+v (want inst=%s dst=%s)", r, instB, echoB)
		}
	}

	// Close B and verify A continues attributing new connections cleanly.
	if err := rtB.Close(); err != nil {
		t.Fatalf("close B: %v", err)
	}
	beforeCount := len(xrayadapter.GlobalSessionTracker().Snapshot(instA))
	sendRoundTrip(proxyA, echoA, []byte("after-B-closed"))
	time.Sleep(50 * time.Millisecond)
	afterA := xrayadapter.GlobalSessionTracker().Snapshot(instA)
	if len(afterA) <= beforeCount {
		t.Fatalf("expected new record on A after closing B: before=%d after=%d", beforeCount, len(afterA))
	}

	// Verify Runtime.Reload preserves per-instance tracking without clobbering A.
	echoAHost, echoAPortStr, _ := net.SplitHostPort(echoA)
	var echoAPort uint32
	_, _ = fmt.Sscanf(echoAPortStr, "%d", &echoAPort)
	portC := reserveFreeTCPPort(t)
	instC := "iso-reload-c"
	specC := xrayadapter.InstanceSpec{
		InstanceID: instC,
		Inbounds: []xrayadapter.InboundSpec{
			{
				Tag:           "doko-c",
				Protocol:      "dokodemo",
				Listen:        "127.0.0.1",
				Port:          uint32(portC),
				TargetAddress: echoAHost,
				TargetPort:    echoAPort,
				Networks:      []string{"tcp"},
			},
		},
		Outbounds: []xrayadapter.OutboundSpec{
			{Tag: "direct-c", Protocol: "freedom"},
		},
	}
	rtC, err := xrayadapter.NewRuntime(specC)
	if err != nil {
		t.Fatalf("NewRuntime C: %v", err)
	}
	defer rtC.Close()
	if err := rtC.Start(); err != nil {
		t.Fatalf("start C: %v", err)
	}
	portC2 := reserveFreeTCPPort(t)
	specC.Inbounds[0].Port = uint32(portC2)
	if err := rtC.Reload(specC); err != nil {
		t.Fatalf("Reload C: %v", err)
	}
	connC, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portC2), 3*time.Second)
	if err != nil {
		t.Fatalf("dial reloaded C: %v", err)
	}
	_, _ = connC.Write([]byte("ping-c"))
	var cbuf [6]byte
	if _, err := io.ReadFull(connC, cbuf[:]); err != nil {
		_ = connC.Close()
		t.Fatalf("read reloaded C: %v", err)
	}
	_ = connC.Close()
	time.Sleep(50 * time.Millisecond)

	snapsC := xrayadapter.GlobalSessionTracker().Snapshot(instC)
	if len(snapsC) == 0 || snapsC[0].InstanceID != instC || snapsC[0].InboundTag != "doko-c" || snapsC[0].OutboundTag != "direct-c" {
		t.Fatalf("expected reloaded instance C session record, got %+v", snapsC)
	}
}

// TestLinkMode0_ActiveLifecycleAndSniffingOverride verifies real-time Active=true tracking
// on a long-lived direct freedom connection, transition to Active=false on close, and
// capture of sniffed HTTP Host domain in DstAddr (both routeOnly=false and routeOnly=true).
func TestLinkMode0_ActiveLifecycleAndSniffingOverride(t *testing.T) {
	for _, routeOnly := range []bool{false, true} {
		name := "override"
		if routeOnly {
			name = "routeOnly"
		}
		t.Run(name, func(t *testing.T) {
			echoAddr, closeEcho := startTCPEchoServer(t)
			defer closeEcho()
			echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
			var echoPort int
			_, _ = fmt.Sscanf(echoPortStr, "%d", &echoPort)

			inPort := reserveFreeTCPPort(t)
			instID := "iso-life-" + name
			native := map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{
					map[string]any{
						"tag":      "doko-in",
						"protocol": "dokodemo-door",
						"listen":   "127.0.0.1",
						"port":     inPort,
						"settings": map[string]any{
							"address": echoHost,
							"port":    echoPort,
							"network": "tcp",
						},
						"sniffing": map[string]any{
							"enabled":      true,
							"destOverride": []any{"http", "tls"},
							"routeOnly":    routeOnly,
						},
					},
				},
				"outbounds": []any{
					map[string]any{
						"tag":      "direct-out",
						"protocol": "freedom",
						"settings": map[string]any{
							// Force redirect back to our local echo server even when destOverride replaces IP with fake domain.
							"redirect": echoAddr,
						},
					},
				},
			}
			rt, err := xrayadapter.NewRuntimeFromNative(instID, native, nil)
			if err != nil {
				t.Fatalf("NewRuntimeFromNative: %v", err)
			}
			defer rt.Close()
			if err := rt.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}

			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", inPort), 3*time.Second)
			if err != nil {
				t.Fatalf("dial dokodemo: %v", err)
			}
			httpPayload := "GET /health HTTP/1.1\r\nHost: sniffed.example.test\r\n\r\n"
			if _, err := conn.Write([]byte(httpPayload)); err != nil {
				_ = conn.Close()
				t.Fatalf("write http payload: %v", err)
			}
			echoBuf := make([]byte, len(httpPayload))
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(conn, echoBuf); err != nil {
				_ = conn.Close()
				t.Fatalf("read echo payload: %v", err)
			}

			// While connection is open, verify Active==true with sniffed domain.
			var activeRec *xrayadapter.LocalSessionRecord
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				for _, r := range xrayadapter.GlobalSessionTracker().Snapshot(instID) {
					if r.Active {
						cp := r
						activeRec = &cp
						break
					}
				}
				if activeRec != nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if activeRec == nil {
				t.Fatalf("expected active session while TCP connection is open; snapshots=%+v", xrayadapter.GlobalSessionTracker().Snapshot(instID))
			}
			if activeRec.Status != "active" || activeRec.StartedAt.IsZero() || !activeRec.EndedAt.IsZero() {
				t.Fatalf("unexpected active session timestamps/status: %+v", activeRec)
			}
			if activeRec.InboundTag != "doko-in" || activeRec.OutboundTag != "direct-out" {
				t.Fatalf("unexpected tags: %+v", activeRec)
			}
			if !strings.Contains(activeRec.DstAddr, "sniffed.example.test") {
				t.Fatalf("expected sniffed domain in DstAddr (routeOnly=%v), got %q", routeOnly, activeRec.DstAddr)
			}

			// Close connection and verify Active transitions to false with valid EndedAt.
			_ = conn.Close()
			var closedRec *xrayadapter.LocalSessionRecord
			deadline = time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				for _, r := range xrayadapter.GlobalSessionTracker().Snapshot(instID) {
					if r.ID == activeRec.ID && !r.Active {
						cp := r
						closedRec = &cp
						break
					}
				}
				if closedRec != nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if closedRec == nil {
				t.Fatalf("expected session %d to transition to closed; snapshots=%+v", activeRec.ID, xrayadapter.GlobalSessionTracker().Snapshot(instID))
			}
			if closedRec.Status != "closed" || closedRec.EndedAt.IsZero() || closedRec.EndedAt.Before(closedRec.StartedAt) {
				t.Fatalf("unexpected closed session fields: %+v", closedRec)
			}
		})
	}
}

type metaAnnotatedTransport struct {
	inner nxtransport.Transport
	meta  nxtransport.StreamPathMeta
}

func (m *metaAnnotatedTransport) DialStream(ctx context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	sc, err := m.inner.DialStream(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &metaAnnotatedStreamConn{StreamConn: sc, meta: m.meta}, nil
}

func (m *metaAnnotatedTransport) ListenStream(ctx context.Context, opts nxtransport.ListenOptions) (net.Listener, error) {
	return m.inner.ListenStream(ctx, opts)
}

func (m *metaAnnotatedTransport) Close() error { return m.inner.Close() }

type metaAnnotatedStreamConn struct {
	nxtransport.StreamConn
	meta nxtransport.StreamPathMeta
}

func (c *metaAnnotatedStreamConn) StreamMeta() nxtransport.StreamPathMeta { return c.meta }

// TestLinkMode0_NexxaraOutboundUnifiedCorrelationNoDuplicates verifies that a non-muxed
// socks -> vless(network: nexxara) connection produces exactly one unified LocalSessionRecord
// on the client instance combining L7 tags/destination with L4 path metadata and byte counts.
func TestLinkMode0_NexxaraOutboundUnifiedCorrelationNoDuplicates(t *testing.T) {
	echoAddr, closeEcho := startTCPEchoServer(t)
	defer closeEcho()

	mesh := nxtransport.NewMemoryMesh()
	defer mesh.Close()
	annotated := &metaAnnotatedTransport{
		inner: mesh,
		meta: nxtransport.StreamPathMeta{
			PathType:      "p2p",
			PathTransport: "quic",
			PeerAddr:      "203.0.113.10:5203",
			RemotePeerID:  "peer-exit-corr",
		},
	}

	reg := nxtransport.DefaultRegistry()
	srvKey := "corr-exit:mesh"
	cliKey := "corr-cli:mesh"
	if err := reg.Replace(srvKey, mesh); err != nil {
		t.Fatalf("register srv transport: %v", err)
	}
	defer reg.Unregister(srvKey)
	if err := reg.Replace(cliKey, annotated); err != nil {
		t.Fatalf("register cli transport: %v", err)
	}
	defer reg.Unregister(cliKey)

	const testUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	exitInst := "iso-corr-exit"
	cliInst := "iso-corr-cli"

	exitNative := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"tag":      "vless-in",
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []any{map[string]any{"id": testUUID}},
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"endpoint": "mesh",
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
	}
	exitRT, err := xrayadapter.NewRuntimeFromNative(exitInst, exitNative, map[string]string{"mesh": srvKey})
	if err != nil {
		t.Fatalf("NewRuntimeFromNative exit: %v", err)
	}
	defer exitRT.Close()
	if err := exitRT.Start(); err != nil {
		t.Fatalf("start exit: %v", err)
	}

	cliPort := reserveFreeTCPPort(t)
	cliNative := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"tag":      "socks-in",
				"protocol": "socks",
				"listen":   "127.0.0.1",
				"port":     cliPort,
				"settings": map[string]any{"udp": false},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "to-exit",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": "exit-peer",
							"port":    443,
							"users": []any{
								map[string]any{
									"id":         testUUID,
									"encryption": "none",
								},
							},
						},
					},
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"endpoint": "mesh",
						"target":   srvKey,
						"mode":     "hybrid",
					},
				},
			},
		},
	}
	cliRT, err := xrayadapter.NewRuntimeFromNative(cliInst, cliNative, map[string]string{"mesh": cliKey})
	if err != nil {
		t.Fatalf("NewRuntimeFromNative client: %v", err)
	}
	defer cliRT.Close()
	if err := cliRT.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}

	payload := bytes.Repeat([]byte("NEXXARA-CORR-"), 320) // > 4 KiB
	conn := dialSOCKS5TCP(t, fmt.Sprintf("127.0.0.1:%d", cliPort), echoAddr)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		_ = conn.Close()
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		_ = conn.Close()
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		_ = conn.Close()
		t.Fatalf("payload mismatch")
	}
	_ = conn.Close()

	// Wait for session to close and settle.
	var snaps []xrayadapter.LocalSessionRecord
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snaps = xrayadapter.GlobalSessionTracker().Snapshot(cliInst)
		if len(snaps) > 0 && !snaps[0].Active {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected exactly 1 unified session record for %s (no L7+L4 duplicate), got %d: %+v", cliInst, len(snaps), snaps)
	}
	r := snaps[0]
	if r.InstanceID != cliInst || r.InboundTag != "socks-in" || r.OutboundTag != "to-exit" || r.DstAddr != echoAddr {
		t.Fatalf("unexpected L7 fields: %+v", r)
	}
	if r.PathType != "p2p" || r.PathTransport != "quic" || r.PeerAddr != "203.0.113.10:5203" || r.RemotePeerID != "peer-exit-corr" {
		t.Fatalf("unexpected L4 path fields: %+v", r)
	}
	if r.RxBytes < uint64(len(payload)) || r.TxBytes < uint64(len(payload)) {
		t.Fatalf("expected rx/tx >= %d, got rx=%d tx=%d", len(payload), r.RxBytes, r.TxBytes)
	}
	if r.Active || r.Status != "closed" || r.EndedAt.IsZero() {
		t.Fatalf("expected closed record with EndedAt, got %+v", r)
	}
}
