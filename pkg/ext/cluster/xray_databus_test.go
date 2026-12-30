package cluster_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func upgradeClientTLS(ctx context.Context, raw net.Conn, cfg *tls.Config) (net.Conn, error) {
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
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

func dialThroughSOCKS5(socksAddr, targetAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	// Greeting: VER=5, NMETHODS=1, NO AUTH(0)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(portNum >> 8), byte(portNum)}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[1] != 0x00 {
		_ = conn.Close()
		return nil, io.ErrUnexpectedEOF
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func allocFreeLoopbackPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return uint32(port)
}

func TestXrayNodeSharedDataBus_DirectAndRelayE2EE_AndLiveExportSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	ca, err := identity.GenerateCA("xray-bus-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-hub", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idExitPublic := issueNodeIdentity(t, ca, "exit-hk", identity.TierMember, nil)
	idExitNAT := issueNodeIdentity(t, ca, "exit-sg-nat", identity.TierMember, nil)
	idLeaf := issueNodeIdentity(t, ca, "client-leaf", identity.TierLeaf, nil)

	// Seed B: signal + relay enabled, ACL grants client-leaf egress:* with 10Mbps quota.
	seedB, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "xray-bus-mesh",
		NodeName:    "seed-hub",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			ACLs: []model.ClusterACLRule{{
				ID:           "allow-client-egress",
				SubjectTags:  []string{"client"},
				AllowExports: []string{"egress:*"},
				Quota:        "10Mbps",
			}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seedB: %v", err)
	}
	seedB.AttachIdentity(idSeed)
	if err := seedB.Start(ctx); err != nil {
		t.Fatalf("Start seedB: %v", err)
	}
	defer seedB.Close()

	// Member C (public exit): NO static Exports in ClusterConfig — relies 100% on Live Export from Xray!
	exitPublic, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "xray-bus-mesh",
		NodeName:    "exit-hk",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seedB.LocalPeerID(), Addrs: seedB.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver exitPublic: %v", err)
	}
	exitPublic.AttachIdentity(idExitPublic)
	if err := exitPublic.Start(ctx); err != nil {
		t.Fatalf("Start exitPublic: %v", err)
	}
	defer exitPublic.Close()

	// Member D (NAT outbound_only exit): NO static Exports — relies on Live Export + Relay E2EE!
	exitNAT, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "xray-bus-mesh",
		NodeName:    "exit-sg-nat",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedB.LocalPeerID(), Addrs: seedB.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver exitNAT: %v", err)
	}
	exitNAT.AttachIdentity(idExitNAT)
	if err := exitNAT.Start(ctx); err != nil {
		t.Fatalf("Start exitNAT: %v", err)
	}
	defer exitNAT.Close()

	// Leaf A (client): connects to Seed B only.
	leafA, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "xray-bus-mesh",
		NodeName:    "client-leaf",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"client"},
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedB.LocalPeerID(), Addrs: seedB.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver leafA: %v", err)
	}
	leafA.AttachIdentity(idLeaf)
	if err := leafA.Start(ctx); err != nil {
		t.Fatalf("Start leafA: %v", err)
	}
	defer leafA.Close()

	// Register each test node's shared DataBus in nxtransport.DefaultRegistry under distinct backend keys.
	// (In real multi-host deployment each host registers under DefaultKey "default" automatically.)
	reg := nxtransport.DefaultRegistry()
	_ = reg.Replace("p3-exit-hk", exitPublic.DataBus())
	_ = reg.Replace("p3-exit-sg", exitNAT.DataBus())
	_ = reg.Replace("p3-leaf-a", leafA.DataBus())
	defer func() {
		reg.Unregister("p3-exit-hk")
		reg.Unregister("p3-exit-sg")
		reg.Unregister("p3-leaf-a")
	}()

	const vlessUUID = "11111111-1111-1111-1111-111111111111"

	// Boot Xray on Member C (public) with zero transport keys/certs -> binds live endpoint "egress:hk"!
	exitPublicRT, err := xrayadapter.NewRuntimeFromNative("exit-hk-xray", map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "vless-in",
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []any{map[string]any{"id": vlessUUID}},
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"backend":  "p3-exit-hk",
						"endpoint": "egress:hk",
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNative exitPublic: %v", err)
	}
	if err := exitPublicRT.Start(); err != nil {
		t.Fatalf("Start exitPublicRT: %v", err)
	}
	defer exitPublicRT.Close()

	// Boot Xray on Member D (NAT outbound_only) -> binds live endpoint "egress:sg"!
	exitNATRT, err := xrayadapter.NewRuntimeFromNative("exit-sg-xray", map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "vless-in",
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    []any{map[string]any{"id": vlessUUID}},
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"backend":  "p3-exit-sg",
						"endpoint": "egress:sg",
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNative exitNAT: %v", err)
	}
	if err := exitNATRT.Start(); err != nil {
		t.Fatalf("Start exitNATRT: %v", err)
	}
	defer exitNATRT.Close()

	// Wait for Live Exports ("egress:hk" & "egress:sg") and ReverseRpc to converge on Seed B + Leaf A.
	deadline := time.Now().Add(6 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		exitPublic.SyncNow(ctx)
		exitNAT.SyncNow(ctx)
		seedB.SyncNow(ctx)
		leafA.SyncNow(ctx)
		_, errHK := seedB.ResolveTarget("egress:hk", "")
		_, errSG := seedB.ResolveTarget("egress:sg", "")
		if errHK == nil && errSG == nil && seedB.Status().ReversePeers >= 1 && leafA.ActiveGrant() != nil {
			converged = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !converged {
		t.Fatalf("expected Live Exports egress:hk and egress:sg to propagate to seedB, nodes=%+v", seedB.Nodes())
	}

	// Boot Xray on Leaf A with two SOCKS5 inbounds: one targeting direct "egress:hk", one targeting NAT "egress:sg"!
	socksHKPort := allocFreeLoopbackPort(t)
	socksSGPort := allocFreeLoopbackPort(t)
	leafRT, err := xrayadapter.NewRuntimeFromNative("leaf-xray", map[string]any{
		"inbounds": []any{
			map[string]any{"tag": "socks-hk", "listen": "127.0.0.1", "port": socksHKPort, "protocol": "socks"},
			map[string]any{"tag": "socks-sg", "listen": "127.0.0.1", "port": socksSGPort, "protocol": "socks"},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "out-hk",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "nexxara.local",
						"port":    1,
						"users":   []any{map[string]any{"id": vlessUUID, "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"backend": "p3-leaf-a",
						"target":  "egress:hk",
					},
				},
			},
			map[string]any{
				"tag":      "out-sg",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{map[string]any{
						"address": "nexxara.local",
						"port":    1,
						"users":   []any{map[string]any{"id": vlessUUID, "encryption": "none"}},
					}},
				},
				"streamSettings": map[string]any{
					"network": "nexxara",
					"nexxaraSettings": map[string]any{
						"backend": "p3-leaf-a",
						"target":  "egress:sg",
					},
				},
			},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"socks-hk"}, "outboundTag": "out-hk"},
				map[string]any{"type": "field", "inboundTag": []any{"socks-sg"}, "outboundTag": "out-sg"},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntimeFromNative leafA: %v", err)
	}
	if err := leafRT.Start(); err != nil {
		t.Fatalf("Start leafRT: %v", err)
	}
	defer leafRT.Close()

	// 1. E2E Xray traffic over DIRECT ALPN nexxara-data/1 with SessionTicket verification!
	socksHKAddr := "127.0.0.1:" + strconv.Itoa(int(socksHKPort))
	cDirect, err := dialThroughSOCKS5(socksHKAddr, echoAddr)
	if err != nil {
		t.Fatalf("SOCKS5 direct egress:hk dial failed: %v", err)
	}
	msg1 := []byte("xray-direct-alpn-data-verified-by-ticket")
	if _, err := cDirect.Write(msg1); err != nil {
		t.Fatalf("direct write: %v", err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(cDirect, got1); err != nil {
		t.Fatalf("direct read: %v", err)
	}
	_ = cDirect.Close()
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("direct echo mismatch: got %q want %q", got1, msg1)
	}

	// 2. E2E Xray traffic over RELAY E2EE mTLS to NAT-behind Member D ("egress:sg")!
	socksSGAddr := "127.0.0.1:" + strconv.Itoa(int(socksSGPort))
	cRelay, err := dialThroughSOCKS5(socksSGAddr, echoAddr)
	if err != nil {
		t.Fatalf("SOCKS5 relay egress:sg dial failed: %v", err)
	}
	msg2 := []byte("xray-relay-e2ee-mtls-verified-by-ticket")
	if _, err := cRelay.Write(msg2); err != nil {
		t.Fatalf("relay write: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(cRelay, got2); err != nil {
		t.Fatalf("relay read: %v", err)
	}
	_ = cRelay.Close()
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("relay echo mismatch: got %q want %q", got2, msg2)
	}

	// 3. Live Export withdrawal: closing exitPublic Xray MUST withdraw "egress:hk" from CRDT!
	if err := exitPublicRT.Close(); err != nil {
		t.Fatalf("close exitPublicRT: %v", err)
	}
	exitPublic.SyncNow(ctx)
	seedB.SyncNow(ctx)
	if _, err := seedB.ResolveTarget("egress:hk", ""); err == nil {
		t.Fatalf("expected closed Xray instance to withdraw live export egress:hk from cluster routes")
	}
}

func TestDataPlaneZeroTrust_RogueLeafBlocked_AndKickTeardown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("zt-data-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-zt", identity.TierSeed, []string{identity.InfraSignal})
	idExit := issueNodeIdentity(t, ca, "exit-zt", identity.TierMember, nil)
	idRogueLeaf := issueNodeIdentity(t, ca, "rogue-leaf", identity.TierLeaf, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "zt-data-mesh",
		NodeName:    "seed-zt",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		}, Runtime:
		// Intentionally NO ACL allowing rogue-leaf!
		&model.ClusterRuntimeConfig{Reachability: "public",

			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seed: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("Start seed: %v", err)
	}
	defer seed.Close()

	exitPeer, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "zt-data-mesh",
		NodeName:    "exit-zt",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver exitPeer: %v", err)
	}
	exitPeer.AttachIdentity(idExit)
	if err := exitPeer.Start(ctx); err != nil {
		t.Fatalf("Start exitPeer: %v", err)
	}
	defer exitPeer.Close()

	// Listen on egress:secret directly on exitPeer's shared DataBus.
	ln, err := exitPeer.DataBus().ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "egress:secret"})
	if err != nil {
		t.Fatalf("ListenStream egress:secret: %v", err)
	}
	defer ln.Close()

	rogueLeaf, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "zt-data-mesh",
		NodeName:    "rogue-leaf",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver rogueLeaf: %v", err)
	}
	rogueLeaf.AttachIdentity(idRogueLeaf)
	if err := rogueLeaf.Start(ctx); err != nil {
		t.Fatalf("Start rogueLeaf: %v", err)
	}
	defer rogueLeaf.Close()

	exitPeer.SyncNow(ctx)
	seed.SyncNow(ctx)
	rogueLeaf.SyncNow(ctx)

	// Rogue leaf knows exitPeer's direct ControlAddr and attempts to dial ALPN nexxara-data/1
	// directly with NO SessionTicket / NO GrantToken -> MUST be rejected at exitPeer's data plane!
	cliTLS, err := idRogueLeaf.ClientTLSConfig("", []string{"nexxara-data/1"})
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	rawExitHP := strings.TrimPrefix(exitPeer.ControlAddrs()[0], "tcp://")
	rawConn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", rawExitHP)
	if err != nil {
		t.Fatalf("raw tcp dial: %v", err)
	}
	tlsConn, err := upgradeClientTLS(ctx, rawConn, cliTLS)
	if err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	defer tlsConn.Close()

	payload := []byte(`{"endpoint":"egress:secret"}`)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	_, _ = tlsConn.Write(hdr[:])
	_, _ = tlsConn.Write(payload)

	var respHdr [4]byte
	if _, err := io.ReadFull(tlsConn, respHdr[:]); err != nil {
		t.Fatalf("read reject frame hdr: %v", err)
	}
	respBody := make([]byte, binary.BigEndian.Uint32(respHdr[:]))
	if _, err := io.ReadFull(tlsConn, respBody); err != nil {
		t.Fatalf("read reject frame body: %v", err)
	}
	if !strings.Contains(string(respBody), "SessionTicket") && !strings.Contains(string(respBody), "CapabilityGrant") {
		t.Fatalf("expected rogue leaf to be rejected for missing ticket/grant, got %q", string(respBody))
	}
}

func TestParseQuotaBytesPerSec(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"10Mbps", 1_250_000},
		{"5MB/s", 5_000_000},
		{"512kbps", 64_000},
		{"100KB/s", 100_000},
		{"1048576", 1_048_576},
		{"vip", 0},
		{"", 0},
	}
	for _, tc := range cases {
		if got := cluster.ParseQuotaBytesPerSec(tc.in); got != tc.want {
			t.Fatalf("ParseQuotaBytesPerSec(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
