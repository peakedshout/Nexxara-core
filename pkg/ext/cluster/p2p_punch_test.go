package cluster_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func startEchoEndpointListener(t *testing.T, ctx context.Context, bus nxtransport.Transport, ep string) net.Listener {
	t.Helper()
	ln, err := bus.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: ep})
	if err != nil {
		t.Fatalf("ListenStream(%q): %v", ep, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln
}

func assertEchoRoundTrip(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
}

func waitDriversConverged(t *testing.T, ctx context.Context, timeout time.Duration, drivers []*cluster.FederationDriver, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, d := range drivers {
			d.SyncNow(ctx)
		}
		if check() {
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for cluster drivers to converge")
}

func TestWildcardExportResolution_AndChainHopValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("wildcard-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-wc", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idExit := issueNodeIdentity(t, ca, "exit-wc", identity.TierMember, nil)
	idHop := issueNodeIdentity(t, ca, "hop-wc", identity.TierMember, []string{identity.InfraHop})
	idClient := issueNodeIdentity(t, ca, "client-wc", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "wildcard-mesh",
		NodeName:    "seed-wc",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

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

	exitNode, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "wildcard-mesh",
		NodeName:    "exit-wc",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver exit: %v", err)
	}
	exitNode.AttachIdentity(idExit)
	if err := exitNode.Start(ctx); err != nil {
		t.Fatalf("Start exit: %v", err)
	}
	defer exitNode.Close()

	hopNode, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "wildcard-mesh",
		NodeName:    "hop-wc",
		Tier:        model.ClusterTierMember,

		Listen:       []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1, Hop: &model.ClusterHopCapabilityConfig{Enable: true}},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver hop: %v", err)
	}
	hopNode.AttachIdentity(idHop)
	if err := hopNode.Start(ctx); err != nil {
		t.Fatalf("Start hop: %v", err)
	}
	defer hopNode.Close()

	clientNode, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "wildcard-mesh",
		NodeName:    "client-wc",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver client: %v", err)
	}
	clientNode.AttachIdentity(idClient)
	if err := clientNode.Start(ctx); err != nil {
		t.Fatalf("Start client: %v", err)
	}
	defer clientNode.Close()

	lnEgress := startEchoEndpointListener(t, ctx, exitNode.DataBus(), "egress:hk-01")
	defer func() { _ = lnEgress.Close() }()
	lnService := startEchoEndpointListener(t, ctx, exitNode.DataBus(), "service:nas-prod")
	defer func() { _ = lnService.Close() }()

	drivers := []*cluster.FederationDriver{seed, exitNode, hopNode, clientNode}
	waitDriversConverged(t, ctx, 6*time.Second, drivers, func() bool {
		_, err1 := seed.ResolveTarget("egress:hk-01", "")
		_, err2 := seed.ResolveTarget("service:nas-prod", "")
		_, err3 := seed.ResolveTarget("hop:*", "")
		return err1 == nil && err2 == nil && err3 == nil
	})

	// All wildcard and prefix glob targets MUST expand to concrete endpoints and succeed!
	for _, target := range []string{"egress:*", "egress:hk*", "service:*", "service:nas*"} {
		sc, err := clientNode.DataBus().DialStream(ctx, nxtransport.DialOptions{
			Target: target,
			Mode:   nxtransport.ModeAuto,
		})
		if err != nil {
			t.Fatalf("DialStream(%q) failed: %v", target, err)
		}
		if sc.PathType() != "direct" {
			t.Fatalf("DialStream(%q) path=%q want direct", target, sc.PathType())
		}
		assertEchoRoundTrip(t, sc, []byte("wildcard-ok-"+target))
		_ = sc.Close()
	}

	// Chain validation: intermediate peer without capabilities.hop MUST be rejected with HOP_NOT_ENABLED.
	_, err = clientNode.RequestConnect(ctx, cluster.ConnectRequest{
		Target: "chain:peer:" + seed.LocalPeerID() + ",egress:hk-01",
		Mode:   "auto",
	})
	if err == nil || (!errors.Is(err, cluster.ErrHopNotEnabled) && !strings.Contains(err.Error(), cluster.ErrHopNotEnabled.Error())) {
		t.Fatalf("expected HOP_NOT_ENABLED for non-hop intermediate peer, got: %v", err)
	}

	// Chain validation: intermediate peer WITH capabilities.hop MUST succeed.
	plan, err := clientNode.RequestConnect(ctx, cluster.ConnectRequest{
		Target: "chain:peer:" + hopNode.LocalPeerID() + ",egress:hk*",
		Mode:   "auto",
	})
	if err != nil {
		t.Fatalf("expected valid hop chain to succeed, got: %v", err)
	}
	if plan.Endpoint != "egress:hk-01" {
		t.Fatalf("expected chain wildcard to resolve to egress:hk-01, got %q", plan.Endpoint)
	}
}

func TestP2P_UDPQuicHolePunch_PooledReuse_ZeroRelayTraffic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("p2p-udp-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-udp", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issueNodeIdentity(t, ca, "peer-a-udp", identity.TierMember, nil)
	idPeerC := issueNodeIdentity(t, ca, "peer-c-udp", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-udp-mesh",
		NodeName:    "seed-udp",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{
				Enable:   true,
				AuxProbe: []model.ListenEndpointConfig{{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"}},
			},
			Relay: &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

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

	peerA, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-udp-mesh",
		NodeName:    "peer-a-udp",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("Start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-udp-mesh",
		NodeName:    "peer-c-udp",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("Start peerC: %v", err)
	}
	defer peerC.Close()

	ln := startEchoEndpointListener(t, ctx, peerC.DataBus(), "egress:udp-exit")
	defer func() { _ = ln.Close() }()

	drivers := []*cluster.FederationDriver{seed, peerA, peerC}
	waitDriversConverged(t, ctx, 8*time.Second, drivers, func() bool {
		_, errSeed := seed.ResolveTarget("egress:udp-exit", "")
		_, errA := peerA.ResolveTarget("egress:udp-exit", "")
		return errSeed == nil && errA == nil && seed.Status().ReversePeers >= 2
	})

	// 1. First stream: real UDP/QUIC NAT-to-NAT hole-punching + wildcard target expansion!
	sc1, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:*",
		Mode:   nxtransport.ModeP2P,
	})
	if err != nil {
		t.Fatalf("UDP P2P DialStream #1 failed: %v", err)
	}
	if sc1.PathType() != "p2p" {
		t.Fatalf("expected pathType=p2p, got %q", sc1.PathType())
	}
	if mp, ok := sc1.(nxtransport.StreamMetaProvider); ok {
		meta := mp.StreamMeta()
		if meta.PathType != "p2p" || meta.PathTransport != "quic" || meta.PeerAddr == "" || meta.RemotePeerID != peerC.LocalPeerID() || meta.RelayPeerID != "" {
			t.Fatalf("unexpected StreamMeta: %+v", meta)
		}
	} else {
		t.Fatalf("expected StreamMetaProvider on returned StreamConn")
	}
	assertEchoRoundTrip(t, sc1, []byte("udp-quic-p2p-stream-1"))

	// Verify ZERO relay bytes and dual-port NAT classification!
	_, paired, relayBytes := seed.RelayStats()
	if paired != 0 || relayBytes != 0 {
		t.Fatalf("expected zero relay usage for P2P, got paired=%d bytes=%d", paired, relayBytes)
	}
	if peerA.LocalNATType() != "cone" {
		t.Fatalf("expected peerA local NATType=cone via dual-port UDP probe, got %q", peerA.LocalNATType())
	}
	m1 := peerA.DataMetricsSnapshot()
	if m1.PunchOK != 1 || m1.PunchOKUDP != 1 || m1.P2PStreams != 1 {
		t.Fatalf("unexpected metrics after 1st UDP P2P stream: %+v", m1)
	}

	// 2. Second stream: MUST reuse pooled P2P QUIC connection in 0ms (no second punch!).
	sc2, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:*",
		Mode:   nxtransport.ModeP2P,
	})
	if err != nil {
		t.Fatalf("UDP P2P pooled DialStream #2 failed: %v", err)
	}
	if sc2.PathType() != "p2p" {
		t.Fatalf("expected pooled stream pathType=p2p, got %q", sc2.PathType())
	}
	assertEchoRoundTrip(t, sc2, []byte("udp-quic-p2p-pooled-stream-2"))
	_ = sc1.Close()
	_ = sc2.Close()

	m2 := peerA.DataMetricsSnapshot()
	if m2.PunchOK != 1 || m2.P2PStreams != 2 {
		t.Fatalf("expected pooled reuse (PunchOK=1, P2PStreams=2), got %+v", m2)
	}
	_, paired, relayBytes = seed.RelayStats()
	if paired != 0 || relayBytes != 0 {
		t.Fatalf("expected zero relay usage after pooled P2P stream, got paired=%d bytes=%d", paired, relayBytes)
	}
}

func TestP2P_TCPOnlyHolePunch_ZeroRelayTraffic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("p2p-tcp-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-tcp", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issueNodeIdentity(t, ca, "peer-a-tcp", identity.TierMember, nil)
	idPeerC := issueNodeIdentity(t, ca, "peer-c-tcp", identity.TierMember, nil)

	// TCP-only Seed (no UDP listener at all).
	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-tcp-mesh",
		NodeName:    "seed-tcp",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{
				Enable:   true,
				AuxProbe: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
			},
			Relay: &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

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

	peerA, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-tcp-mesh",
		NodeName:    "peer-a-tcp",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("Start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-tcp-mesh",
		NodeName:    "peer-c-tcp",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("Start peerC: %v", err)
	}
	defer peerC.Close()

	ln := startEchoEndpointListener(t, ctx, peerC.DataBus(), "service:tcp-app")
	defer func() { _ = ln.Close() }()

	drivers := []*cluster.FederationDriver{seed, peerA, peerC}
	waitDriversConverged(t, ctx, 8*time.Second, drivers, func() bool {
		_, errSeed := seed.ResolveTarget("service:tcp-app", "")
		_, errA := peerA.ResolveTarget("service:tcp-app", "")
		return errSeed == nil && errA == nil && seed.Status().ReversePeers >= 2
	})

	sc, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:tcp*",
		Mode:   nxtransport.ModeP2P,
	})
	if err != nil {
		t.Fatalf("TCP-only P2P DialStream failed: %v", err)
	}

	if sc.PathType() != "p2p" {
		t.Fatalf("expected TCP P2P pathType=p2p, got %q", sc.PathType())
	}
	var firstPeerAddr string
	if mp, ok := sc.(nxtransport.StreamMetaProvider); ok {
		meta := mp.StreamMeta()
		if meta.PathType != "p2p" || meta.PathTransport != "tcp" || meta.PeerAddr == "" || meta.RemotePeerID != peerC.LocalPeerID() {
			t.Fatalf("unexpected TCP P2P StreamMeta: %+v", meta)
		}
		firstPeerAddr = meta.PeerAddr
	}
	assertEchoRoundTrip(t, sc, []byte("tcp-reuseport-p2p-verified"))

	// 2nd stream over TCP P2P MUST reuse the pooled smux v2 session in 0ms (no second TCP punch!).
	sc2, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:tcp*",
		Mode:   nxtransport.ModeP2P,
	})
	if err != nil {
		t.Fatalf("TCP-only P2P pooled smux DialStream #2 failed: %v", err)
	}
	if mp, ok := sc2.(nxtransport.StreamMetaProvider); ok {
		meta := mp.StreamMeta()
		if meta.PathType != "p2p" || meta.PathTransport != "tcp" || meta.PeerAddr != firstPeerAddr {
			t.Fatalf("expected pooled TCP P2P StreamMeta with same peerAddr %q, got %+v", firstPeerAddr, meta)
		}
	}
	assertEchoRoundTrip(t, sc2, []byte("tcp-smux-pooled-stream-2"))
	_ = sc.Close()
	_ = sc2.Close()

	_, paired, relayBytes := seed.RelayStats()
	if paired != 0 || relayBytes != 0 {
		t.Fatalf("expected zero relay traffic on TCP P2P, got paired=%d bytes=%d", paired, relayBytes)
	}
	if peerA.LocalNATType() != "cone" {
		t.Fatalf("expected peerA NATType=cone from dual-port TCP probe, got %q", peerA.LocalNATType())
	}
	m := peerA.DataMetricsSnapshot()
	if m.PunchOK != 1 || m.PunchOKTCP != 1 || m.P2PStreams != 2 {
		t.Fatalf("expected TCP P2P smux reuse (PunchOK=1, PunchOKTCP=1, P2PStreams=2), got %+v", m)
	}
}

func TestP2P_DualStack_UDPBlocked_WinsViaTCPP2P(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("p2p-dual-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-dual", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issueNodeIdentity(t, ca, "peer-a-dual", identity.TierMember, nil)
	idPeerC := issueNodeIdentity(t, ca, "peer-c-dual", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-dual-mesh",
		NodeName:    "seed-dual",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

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

	peerA, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-dual-mesh",
		NodeName:    "peer-a-dual",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("Start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "p2p-dual-mesh",
		NodeName:    "peer-c-dual",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("Start peerC: %v", err)
	}
	defer peerC.Close()

	ln := startEchoEndpointListener(t, ctx, peerC.DataBus(), "egress:dual-exit")
	defer func() { _ = ln.Close() }()

	drivers := []*cluster.FederationDriver{seed, peerA, peerC}
	waitDriversConverged(t, ctx, 8*time.Second, drivers, func() bool {
		_, err := seed.ResolveTarget("egress:dual-exit", "")
		return err == nil && seed.Status().ReversePeers >= 2
	})

	// Simulate firewall blocking peer-to-peer UDP while allowing Seed control/probe and TCP P2P!
	seedAddrSet := map[string]bool{}
	for _, a := range seed.ControlAddrs() {
		seedAddrSet[a] = true
		if u, err := model.NormalizeEndpointURL(a, "tcp"); err == nil {
			seedAddrSet[u.HostPort()] = true
		}
	}
	peerA.SetDialFilter(func(addr string) error {
		if seedAddrSet[addr] {
			return nil
		}
		if strings.HasPrefix(addr, "udp://") {
			return errors.New("simulated udp firewall")
		}
		return nil
	})

	sc, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:*",
		Mode:   nxtransport.ModeP2P,
	})
	if err != nil {
		t.Fatalf("Dual-stack P2P with blocked UDP should succeed via TCP P2P, got: %v", err)
	}
	defer func() { _ = sc.Close() }()
	if sc.PathType() != "p2p" {
		t.Fatalf("expected pathType=p2p, got %q", sc.PathType())
	}
	assertEchoRoundTrip(t, sc, []byte("dual-stack-tcp-p2p-takeover"))

	_, paired, relayBytes := seed.RelayStats()
	if paired != 0 || relayBytes != 0 {
		t.Fatalf("expected zero relay traffic when TCP P2P takes over, got paired=%d bytes=%d", paired, relayBytes)
	}
}

func TestStrictDialModeSemantics_Direct_P2P_Relay_Auto(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("strict-mode-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-mode", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issueNodeIdentity(t, ca, "peer-a-mode", identity.TierMember, nil)
	idPeerC := issueNodeIdentity(t, ca, "peer-c-nat", identity.TierMember, nil)
	idPeerD := issueNodeIdentity(t, ca, "peer-d-pub", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "strict-mode-mesh",
		NodeName:    "seed-mode",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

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

	peerA, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "strict-mode-mesh",
		NodeName:    "peer-a-mode",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("Start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "strict-mode-mesh",
		NodeName:    "peer-c-nat",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("Start peerC: %v", err)
	}
	defer peerC.Close()

	peerD, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "strict-mode-mesh",
		NodeName:    "peer-d-pub",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerD: %v", err)
	}
	peerD.AttachIdentity(idPeerD)
	if err := peerD.Start(ctx); err != nil {
		t.Fatalf("Start peerD: %v", err)
	}
	defer peerD.Close()

	lnNAT := startEchoEndpointListener(t, ctx, peerC.DataBus(), "egress:nat-exit")
	defer func() { _ = lnNAT.Close() }()
	lnPub := startEchoEndpointListener(t, ctx, peerD.DataBus(), "egress:pub-exit")
	defer func() { _ = lnPub.Close() }()

	drivers := []*cluster.FederationDriver{seed, peerA, peerC, peerD}
	waitDriversConverged(t, ctx, 8*time.Second, drivers, func() bool {
		_, err1 := seed.ResolveTarget("egress:nat-exit", "")
		_, err2 := seed.ResolveTarget("egress:pub-exit", "")
		return err1 == nil && err2 == nil && seed.Status().ReversePeers >= 2
	})

	// 1. mode=direct against outbound_only target MUST fail with DIRECT_UNREACHABLE (zero relay!).
	if _, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nat-exit",
		Mode:   nxtransport.ModeDirect,
	}); err == nil || !strings.Contains(err.Error(), cluster.ErrDirectUnreachable.Error()) {
		t.Fatalf("expected DIRECT_UNREACHABLE for mode=direct to outbound_only peer, got: %v", err)
	}
	_, paired0, bytes0 := seed.RelayStats()
	if paired0 != 0 || bytes0 != 0 {
		t.Fatalf("mode=direct failure must not touch relay, got paired=%d bytes=%d", paired0, bytes0)
	}

	// 2. Double-symmetric NAT: mode=p2p MUST fail with P2P_FAILED (zero relay!), while mode=auto falls back to relay!
	if err := peerA.ReportNATHints(ctx, map[string]string{"tcp": "symmetric", "udp": "symmetric"}); err != nil {
		t.Fatalf("ReportNATHints peerA: %v", err)
	}
	if err := peerC.ReportNATHints(ctx, map[string]string{"tcp": "symmetric", "udp": "symmetric"}); err != nil {
		t.Fatalf("ReportNATHints peerC: %v", err)
	}
	if peerA.LocalNATType() != "symmetric" {
		t.Fatalf("expected peerA LocalNATType=symmetric, got %q", peerA.LocalNATType())
	}

	if _, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nat-exit",
		Mode:   nxtransport.ModeP2POnly,
	}); err == nil || !strings.Contains(err.Error(), cluster.ErrP2PFailed.Error()) {
		t.Fatalf("expected P2P_FAILED for mode=p2p_only under double-symmetric NAT, got: %v", err)
	}
	if seed.DataMetricsSnapshot().PunchSymmetricSkip == 0 {
		t.Fatalf("expected seed PunchSymmetricSkip >= 1")
	}
	_, paired1, bytes1 := seed.RelayStats()
	if paired1 != 0 || bytes1 != 0 {
		t.Fatalf("mode=p2p_only MUST NEVER fall back to relay, got paired=%d bytes=%d", paired1, bytes1)
	}

	// Now mode=auto under double-symmetric NAT MUST seamlessly use relay!
	scAutoRelay, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nat-exit",
		Mode:   nxtransport.ModeAuto,
	})
	if err != nil {
		t.Fatalf("mode=auto relay fallback failed: %v", err)
	}
	if scAutoRelay.PathType() != "relay" {
		t.Fatalf("expected pathType=relay under double-symmetric NAT, got %q", scAutoRelay.PathType())
	}
	if mp, ok := scAutoRelay.(nxtransport.StreamMetaProvider); ok {
		meta := mp.StreamMeta()
		if meta.RelayPeerID != seed.LocalPeerID() || meta.RemotePeerID != peerC.LocalPeerID() {
			t.Fatalf("unexpected relay StreamMeta: %+v", meta)
		}
	}
	assertEchoRoundTrip(t, scAutoRelay, []byte("auto-relay-fallback-over-e2ee"))
	_ = scAutoRelay.Close()

	// 3. mode=relay against a PUBLIC target MUST still force relay!
	scForceRelay, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:pub-exit",
		Mode:   nxtransport.ModeRelay,
	})
	if err != nil {
		t.Fatalf("mode=relay to public target failed: %v", err)
	}
	if scForceRelay.PathType() != "relay" {
		t.Fatalf("expected pathType=relay for mode=relay, got %q", scForceRelay.PathType())
	}
	assertEchoRoundTrip(t, scForceRelay, []byte("forced-relay-even-for-public"))
	_ = scForceRelay.Close()

	// 4. Cone NAT but peer-to-peer punch blocked by firewall:
	//    - mode=p2p MUST return P2P_FAILED (no relay fallback!)
	//    - mode=auto MUST fall back to relay after punch fails!
	_ = peerA.ReportNATHints(ctx, map[string]string{"tcp": "cone", "udp": "cone"})
	_ = peerC.ReportNATHints(ctx, map[string]string{"tcp": "cone", "udp": "cone"})

	seedAddrSet := map[string]bool{}
	for _, a := range seed.ControlAddrs() {
		seedAddrSet[a] = true
		if u, err := model.NormalizeEndpointURL(a, "tcp"); err == nil {
			seedAddrSet[u.HostPort()] = true
		}
	}
	blockNonSeed := func(addr string) error {
		if seedAddrSet[addr] {
			return nil
		}
		return errors.New("simulated strict symmetric firewall")
	}
	peerA.SetDialFilter(blockNonSeed)
	peerC.SetDialFilter(blockNonSeed)

	_, pairedBefore, bytesBefore := seed.RelayStats()
	if _, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nat-exit",
		Mode:   nxtransport.ModeP2P,
	}); err == nil || !strings.Contains(err.Error(), cluster.ErrP2PFailed.Error()) {
		t.Fatalf("expected P2P_FAILED when punch is blocked under mode=p2p, got: %v", err)
	}
	_, pairedAfter, bytesAfter := seed.RelayStats()
	if pairedAfter != pairedBefore || bytesAfter != bytesBefore {
		t.Fatalf("mode=p2p timeout MUST NOT touch relay (before=%d/%d after=%d/%d)", pairedBefore, bytesBefore, pairedAfter, bytesAfter)
	}

	scPunchFallback, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nat-exit",
		Mode:   nxtransport.ModeAuto,
	})
	if err != nil {
		t.Fatalf("mode=auto fallback after blocked punch failed: %v", err)
	}
	if scPunchFallback.PathType() != "relay" {
		t.Fatalf("expected fallback pathType=relay, got %q", scPunchFallback.PathType())
	}
	assertEchoRoundTrip(t, scPunchFallback, []byte("punch-blocked-auto-relay-fallback"))
	_ = scPunchFallback.Close()
}

func TestDataMux_DirectTCP_DirectQUIC_And_RelayE2EE_PooledReuse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("mux-all-paths", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-mux", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idTCPExit := issueNodeIdentity(t, ca, "exit-tcp", identity.TierMember, nil)
	idQUICExit := issueNodeIdentity(t, ca, "exit-quic", identity.TierMember, nil)
	idClient := issueNodeIdentity(t, ca, "client-mux", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "mux-all-paths",
		NodeName:    "seed-mux",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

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

	tcpExit, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "mux-all-paths",
		NodeName:    "exit-tcp",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver tcpExit: %v", err)
	}
	tcpExit.AttachIdentity(idTCPExit)
	if err := tcpExit.Start(ctx); err != nil {
		t.Fatalf("Start tcpExit: %v", err)
	}
	defer tcpExit.Close()

	quicExit, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "mux-all-paths",
		NodeName:    "exit-quic",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver quicExit: %v", err)
	}
	quicExit.AttachIdentity(idQUICExit)
	if err := quicExit.Start(ctx); err != nil {
		t.Fatalf("Start quicExit: %v", err)
	}
	defer quicExit.Close()

	client, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "mux-all-paths",
		NodeName:    "client-mux",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver client: %v", err)
	}
	client.AttachIdentity(idClient)
	if err := client.Start(ctx); err != nil {
		t.Fatalf("Start client: %v", err)
	}
	defer client.Close()

	lnTCP := startEchoEndpointListener(t, ctx, tcpExit.DataBus(), "egress:direct-tcp")
	defer func() { _ = lnTCP.Close() }()
	lnQUIC := startEchoEndpointListener(t, ctx, quicExit.DataBus(), "egress:direct-quic")
	defer func() { _ = lnQUIC.Close() }()

	waitDriversConverged(t, ctx, 8*time.Second, []*cluster.FederationDriver{seed, tcpExit, quicExit, client}, func() bool {
		_, e1 := client.ResolveTarget("egress:direct-tcp", "")
		_, e2 := client.ResolveTarget("egress:direct-quic", "")
		return e1 == nil && e2 == nil
	})

	// 1. Direct TCP smux v2 multiplexing (2 streams over 1 pooled TCP+TLS smux session).
	dt1, err := client.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "egress:direct-tcp", Mode: nxtransport.ModeDirect})
	if err != nil {
		t.Fatalf("direct tcp #1: %v", err)
	}
	dt2, err := client.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "egress:direct-tcp", Mode: nxtransport.ModeDirect})
	if err != nil {
		t.Fatalf("direct tcp #2: %v", err)
	}
	for idx, sc := range []nxtransport.StreamConn{dt1, dt2} {
		mp := sc.(nxtransport.StreamMetaProvider).StreamMeta()
		if mp.PathType != "direct" || mp.PathTransport != "tcp" || mp.PeerAddr == "" {
			t.Fatalf("direct tcp #%d unexpected meta: %+v", idx+1, mp)
		}
		assertEchoRoundTrip(t, sc, []byte("direct-tcp-smux"))
		_ = sc.Close()
	}

	// 2. Direct UDP/QUIC native multiplexing (2 streams over 1 pooled QUIC conn).
	dq1, err := client.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "egress:direct-quic", Mode: nxtransport.ModeDirect})
	if err != nil {
		t.Fatalf("direct quic #1: %v", err)
	}
	dq2, err := client.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "egress:direct-quic", Mode: nxtransport.ModeDirect})
	if err != nil {
		t.Fatalf("direct quic #2: %v", err)
	}
	for idx, sc := range []nxtransport.StreamConn{dq1, dq2} {
		mp := sc.(nxtransport.StreamMetaProvider).StreamMeta()
		if mp.PathType != "direct" || mp.PathTransport != "quic" || mp.PeerAddr == "" {
			t.Fatalf("direct quic #%d unexpected meta: %+v", idx+1, mp)
		}
		assertEchoRoundTrip(t, sc, []byte("direct-quic-mux"))
		_ = sc.Close()
	}

	// 3. Relay E2EE smux v2 multiplexing (2 streams multiplexed over ONE single Relay bridge pair!).
	r1, err := client.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "egress:direct-tcp", Mode: nxtransport.ModeRelay})
	if err != nil {
		t.Fatalf("relay mux #1: %v", err)
	}
	r2, err := client.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "egress:direct-tcp", Mode: nxtransport.ModeRelay})
	if err != nil {
		t.Fatalf("relay mux #2: %v", err)
	}
	for idx, sc := range []nxtransport.StreamConn{r1, r2} {
		mp := sc.(nxtransport.StreamMetaProvider).StreamMeta()
		if mp.PathType != "relay" || mp.PeerAddr == "" || mp.RelayPeerID != seed.LocalPeerID() {
			t.Fatalf("relay mux #%d unexpected meta: %+v", idx+1, mp)
		}
		assertEchoRoundTrip(t, sc, []byte("relay-e2ee-smux-reused"))
		_ = sc.Close()
	}
	active, paired, _ := seed.RelayStats()
	if paired != 1 || active != 1 {
		t.Fatalf("expected 2 relay streams multiplexed over exactly 1 active relay bridge pair, got active=%d paired=%d", active, paired)
	}
}

func TestSelfLoopback_AutoDirectMemoryAndExplicitP2PRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("self-loopback-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-sig", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idSelf := issueNodeIdentity(t, ca, "node-self", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "self-loopback-mesh",
		NodeName:    "seed-sig",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seed: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("Start seed: %v", err)
	}
	defer seed.Close()

	selfNode, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "self-loopback-mesh",
		NodeName:    "node-self",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver selfNode: %v", err)
	}
	selfNode.AttachIdentity(idSelf)
	if err := selfNode.Start(ctx); err != nil {
		t.Fatalf("Start selfNode: %v", err)
	}
	defer selfNode.Close()

	ln := startEchoEndpointListener(t, ctx, selfNode.DataBus(), "egress:self-test")
	defer func() { _ = ln.Close() }()

	waitDriversConverged(t, ctx, 8*time.Second, []*cluster.FederationDriver{seed, selfNode}, func() bool {
		rec, e1 := seed.ResolveTarget("egress:self-test", "")
		_, e2 := selfNode.ResolveTarget("egress:self-test", "")
		return e1 == nil && e2 == nil && rec.PeerID == selfNode.LocalPeerID() && seed.Status().ReversePeers >= 1
	})

	// 1. mode=auto dialing self takes 0ms in-memory loopback without touching Seed/Relay.
	autoConn, err := selfNode.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:self-test",
		Mode:   nxtransport.ModeAuto,
	})
	if err != nil {
		t.Fatalf("self auto loopback dial failed: %v", err)
	}
	autoMeta := autoConn.(nxtransport.StreamMetaProvider).StreamMeta()
	if autoMeta.PathType != "local" || autoMeta.PathTransport != "memory" || autoMeta.RemotePeerID != selfNode.LocalPeerID() {
		t.Fatalf("expected local/memory meta for auto self-dial, got %+v", autoMeta)
	}
	assertEchoRoundTrip(t, autoConn, []byte("self-auto-memory-loopback"))
	_ = autoConn.Close()

	// 2. mode=direct dialing self also takes 0ms in-memory loopback.
	directConn, err := selfNode.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:self-test",
		Mode:   nxtransport.ModeDirect,
	})
	if err != nil {
		t.Fatalf("self direct loopback dial failed: %v", err)
	}
	directMeta := directConn.(nxtransport.StreamMetaProvider).StreamMeta()
	if directMeta.PathType != "local" || directMeta.PathTransport != "memory" {
		t.Fatalf("expected local/memory meta for direct self-dial, got %+v", directMeta)
	}
	assertEchoRoundTrip(t, directConn, []byte("self-direct-memory-loopback"))
	_ = directConn.Close()

	// 3. Explicit mode=p2p bypasses memory shortcut and completes REAL Signal + PunchReady + P2P without deadlocking.
	p2pCtx, p2pCancel := context.WithTimeout(ctx, 5*time.Second)
	defer p2pCancel()
	p2pConn, err := selfNode.DataBus().DialStream(p2pCtx, nxtransport.DialOptions{
		Target: "egress:self-test",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("self explicit mode=p2p punch failed (regression on PeerA==PeerC): %v", err)
	}
	p2pMeta := p2pConn.(nxtransport.StreamMetaProvider).StreamMeta()
	if p2pMeta.PathType != "p2p" || p2pMeta.RemotePeerID != selfNode.LocalPeerID() {
		t.Fatalf("expected real p2p path meta for explicit mode=p2p self-dial, got %+v", p2pMeta)
	}
	assertEchoRoundTrip(t, p2pConn, []byte("self-explicit-p2p-punch-ok"))
	_ = p2pConn.Close()

	// 4. Explicit mode=relay bypasses memory shortcut and completes REAL Seed E2EE Relay bridge (PeerA==PeerC).
	relayConn, err := selfNode.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:self-test",
		Mode:   nxtransport.ModeRelay,
	})
	if err != nil {
		t.Fatalf("self explicit mode=relay failed: %v", err)
	}
	relayMeta := relayConn.(nxtransport.StreamMetaProvider).StreamMeta()
	if relayMeta.PathType != "relay" || relayMeta.RelayPeerID != seed.LocalPeerID() {
		t.Fatalf("expected real relay path meta for explicit mode=relay self-dial, got %+v", relayMeta)
	}
	assertEchoRoundTrip(t, relayConn, []byte("self-explicit-relay-ok"))
	_ = relayConn.Close()
}

func TestProbeNAT_WithAndWithoutAuxProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("nat-probe-api-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeedAux := issueNodeIdentity(t, ca, "seed-aux", identity.TierSeed, []string{identity.InfraSignal})
	idMember1 := issueNodeIdentity(t, ca, "member-1", identity.TierMember, nil)

	seedAux, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "nat-probe-api-mesh",
		NodeName:    "seed-aux",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{
				Enable: true,
				AuxProbe: []model.ListenEndpointConfig{
					{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
					{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
				},
			},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seedAux: %v", err)
	}
	seedAux.AttachIdentity(idSeedAux)
	if err := seedAux.Start(ctx); err != nil {
		t.Fatalf("Start seedAux: %v", err)
	}
	defer seedAux.Close()

	member1, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "nat-probe-api-mesh",
		NodeName:    "member-1",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedAux.LocalPeerID(), Addrs: seedAux.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver member1: %v", err)
	}
	member1.AttachIdentity(idMember1)
	if err := member1.Start(ctx); err != nil {
		t.Fatalf("Start member1: %v", err)
	}
	defer member1.Close()

	waitDriversConverged(t, ctx, 8*time.Second, []*cluster.FederationDriver{seedAux, member1}, func() bool {
		for _, n := range member1.Nodes() {
			if n.PeerID == seedAux.LocalPeerID() && len(n.AuxProbeURLs) >= 2 {
				return true
			}
		}
		return false
	})

	res1, err := member1.ProbeNAT(ctx)
	if err != nil {
		t.Fatalf("ProbeNAT (with auxProbe): %v", err)
	}
	if !res1.HasAuxProbe || res1.SignalPeerID != seedAux.LocalPeerID() || res1.P2PReady != "yes" {
		t.Fatalf("unexpected ProbeNAT result with auxProbe: %+v", res1)
	}
	if res1.UDP == nil || res1.UDP.NATType != "cone" || res1.UDP.ObservedPrimary == "" || res1.UDP.ObservedAux == "" {
		t.Fatalf("expected UDP cone reflection with primary+aux, got %+v", res1.UDP)
	}
	if res1.TCP == nil || res1.TCP.NATType != "cone" || res1.TCP.ObservedPrimary == "" || res1.TCP.ObservedAux == "" {
		t.Fatalf("expected TCP cone reflection with primary+aux, got %+v", res1.TCP)
	}

	// Second cluster without auxProbe: reflection works, NATType is unknown, warning explains auxProbe.
	idSeedNoAux := issueNodeIdentity(t, ca, "seed-noaux", identity.TierSeed, []string{identity.InfraSignal})
	idMember2 := issueNodeIdentity(t, ca, "member-2", identity.TierMember, nil)
	seedNoAux, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "nat-probe-noaux",
		NodeName:    "seed-noaux",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seedNoAux: %v", err)
	}
	seedNoAux.AttachIdentity(idSeedNoAux)
	if err := seedNoAux.Start(ctx); err != nil {
		t.Fatalf("Start seedNoAux: %v", err)
	}
	defer seedNoAux.Close()

	member2, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "nat-probe-noaux",
		NodeName:    "member-2",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedNoAux.LocalPeerID(), Addrs: seedNoAux.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver member2: %v", err)
	}
	member2.AttachIdentity(idMember2)
	if err := member2.Start(ctx); err != nil {
		t.Fatalf("Start member2: %v", err)
	}
	defer member2.Close()

	waitDriversConverged(t, ctx, 8*time.Second, []*cluster.FederationDriver{seedNoAux, member2}, func() bool {
		for _, n := range member2.Nodes() {
			if n.PeerID == seedNoAux.LocalPeerID() {
				return true
			}
		}
		return false
	})

	res2, err := member2.ProbeNAT(ctx)
	if err != nil {
		t.Fatalf("ProbeNAT (without auxProbe): %v", err)
	}
	if res2.HasAuxProbe || res2.P2PReady != "unknown" || len(res2.Warnings) == 0 {
		t.Fatalf("expected unknown P2PReady with auxProbe warning, got %+v", res2)
	}
	if res2.UDP == nil || res2.UDP.ObservedPrimary == "" || res2.UDP.NATType != "unknown" {
		t.Fatalf("expected UDP reflection with unknown NATType, got %+v", res2.UDP)
	}

	// Third cluster: UDP auxProbe configured, TCP auxProbe omitted -> UDP=cone, TCP=unknown with missing TCP auxProbe warning and empty TCP.Error.
	idSeedUDPAux := issueNodeIdentity(t, ca, "seed-udp-aux", identity.TierSeed, []string{identity.InfraSignal})
	idMember3 := issueNodeIdentity(t, ca, "member-3", identity.TierMember, nil)
	seedUDPAux, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "nat-probe-udp-only-aux",
		NodeName:    "seed-udp-aux",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{
				Enable: true,
				AuxProbe: []model.ListenEndpointConfig{
					{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
				},
			},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seedUDPAux: %v", err)
	}
	seedUDPAux.AttachIdentity(idSeedUDPAux)
	if err := seedUDPAux.Start(ctx); err != nil {
		t.Fatalf("Start seedUDPAux: %v", err)
	}
	defer seedUDPAux.Close()

	member3, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "nat-probe-udp-only-aux",
		NodeName:    "member-3",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedUDPAux.LocalPeerID(), Addrs: seedUDPAux.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver member3: %v", err)
	}
	member3.AttachIdentity(idMember3)
	if err := member3.Start(ctx); err != nil {
		t.Fatalf("Start member3: %v", err)
	}
	defer member3.Close()

	waitDriversConverged(t, ctx, 8*time.Second, []*cluster.FederationDriver{seedUDPAux, member3}, func() bool {
		for _, n := range member3.Nodes() {
			if n.PeerID == seedUDPAux.LocalPeerID() && len(n.AuxProbeURLs) >= 1 {
				return true
			}
		}
		return false
	})

	res3, err := member3.ProbeNAT(ctx)
	if err != nil {
		t.Fatalf("ProbeNAT (UDP-only auxProbe): %v", err)
	}
	if !res3.HasAuxProbe || res3.P2PReady != "yes" || res3.UDP == nil || res3.UDP.NATType != "cone" {
		t.Fatalf("expected UDP cone + P2PReady=yes, got %+v", res3)
	}
	if res3.TCP == nil || res3.TCP.Error != "" || res3.TCP.ObservedPrimary == "" || res3.TCP.NATType != "unknown" {
		t.Fatalf("expected TCP primary reflection ok with unknown NATType and empty Error, got %+v", res3.TCP)
	}
	foundTCPWarn := false
	for _, w := range res3.Warnings {
		if strings.Contains(w, "TCP auxProbe") {
			foundTCPWarn = true
		}
	}
	if !foundTCPWarn {
		t.Fatalf("expected warning mentioning missing TCP auxProbe, got %+v", res3.Warnings)
	}
}
