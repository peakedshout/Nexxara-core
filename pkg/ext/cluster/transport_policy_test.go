package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func TestNegotiateTransportStage_FullTruthTable(t *testing.T) {
	both := []string{"udp", "tcp"}
	defOrder := []string{"udp", "tcp"}

	type want struct {
		allowed bool
		protos  []string
		reason  string
	}
	rules := []model.ClusterTransportRule{
		model.TransportRuleAuto,
		model.TransportRulePreferUDP,
		model.TransportRulePreferTCP,
		model.TransportRuleOnlyUDP,
		model.TransportRuleOnlyTCP,
		model.TransportRuleDeny,
	}

	// Expected 6x6 transport-policy negotiation matrix.
	matrix := map[model.ClusterTransportRule]map[model.ClusterTransportRule]want{
		model.TransportRuleAuto: {
			model.TransportRuleAuto:      {true, []string{"udp", "tcp"}, ""},
			model.TransportRulePreferUDP: {true, []string{"udp", "tcp"}, ""},
			model.TransportRulePreferTCP: {true, []string{"tcp", "udp"}, ""},
			model.TransportRuleOnlyUDP:   {true, []string{"udp"}, ""},
			model.TransportRuleOnlyTCP:   {true, []string{"tcp"}, ""},
			model.TransportRuleDeny:      {false, nil, "receiver_denied"},
		},
		model.TransportRulePreferUDP: {
			model.TransportRuleAuto:      {true, []string{"udp", "tcp"}, ""},
			model.TransportRulePreferUDP: {true, []string{"udp", "tcp"}, ""},
			model.TransportRulePreferTCP: {true, []string{"tcp", "udp"}, ""}, // receiver wins conflict
			model.TransportRuleOnlyUDP:   {true, []string{"udp"}, ""},
			model.TransportRuleOnlyTCP:   {true, []string{"tcp"}, ""},
			model.TransportRuleDeny:      {false, nil, "receiver_denied"},
		},
		model.TransportRulePreferTCP: {
			model.TransportRuleAuto:      {true, []string{"tcp", "udp"}, ""},
			model.TransportRulePreferUDP: {true, []string{"udp", "tcp"}, ""}, // receiver wins conflict
			model.TransportRulePreferTCP: {true, []string{"tcp", "udp"}, ""},
			model.TransportRuleOnlyUDP:   {true, []string{"udp"}, ""},
			model.TransportRuleOnlyTCP:   {true, []string{"tcp"}, ""},
			model.TransportRuleDeny:      {false, nil, "receiver_denied"},
		},
		model.TransportRuleOnlyUDP: {
			model.TransportRuleAuto:      {true, []string{"udp"}, ""},
			model.TransportRulePreferUDP: {true, []string{"udp"}, ""},
			model.TransportRulePreferTCP: {true, []string{"udp"}, ""},
			model.TransportRuleOnlyUDP:   {true, []string{"udp"}, ""},
			model.TransportRuleOnlyTCP:   {false, nil, "proto_conflict"},
			model.TransportRuleDeny:      {false, nil, "receiver_denied"},
		},
		model.TransportRuleOnlyTCP: {
			model.TransportRuleAuto:      {true, []string{"tcp"}, ""},
			model.TransportRulePreferUDP: {true, []string{"tcp"}, ""},
			model.TransportRulePreferTCP: {true, []string{"tcp"}, ""},
			model.TransportRuleOnlyUDP:   {false, nil, "proto_conflict"},
			model.TransportRuleOnlyTCP:   {true, []string{"tcp"}, ""},
			model.TransportRuleDeny:      {false, nil, "receiver_denied"},
		},
		model.TransportRuleDeny: {
			model.TransportRuleAuto:      {false, nil, "caller_denied"},
			model.TransportRulePreferUDP: {false, nil, "caller_denied"},
			model.TransportRulePreferTCP: {false, nil, "caller_denied"},
			model.TransportRuleOnlyUDP:   {false, nil, "caller_denied"},
			model.TransportRuleOnlyTCP:   {false, nil, "caller_denied"},
			model.TransportRuleDeny:      {false, nil, "caller_denied"},
		},
	}

	for _, c := range rules {
		for _, r := range rules {
			got := NegotiateTransportStage(c, r, both, defOrder)
			exp := matrix[c][r]
			if got.Allowed != exp.allowed || !reflect.DeepEqual(got.Protos, exp.protos) || got.Reason != exp.reason {
				t.Fatalf("Negotiate(%q, %q) = %+v, want %+v", c, r, got, exp)
			}
		}
	}

	// Single-protocol infra subset checks.
	if res := NegotiateTransportStage(model.TransportRuleOnlyUDP, model.TransportRuleAuto, []string{"tcp"}, defOrder); res.Allowed || res.Reason != "infra_unsupported" {
		t.Fatalf("expected infra_unsupported for only_udp over tcp-only infra, got %+v", res)
	}
	if res := NegotiateTransportStage(model.TransportRulePreferUDP, model.TransportRuleAuto, []string{"tcp"}, defOrder); !res.Allowed || !reflect.DeepEqual(res.Protos, []string{"tcp"}) {
		t.Fatalf("expected prefer_udp to degrade to tcp over tcp-only infra, got %+v", res)
	}
	if res := NegotiateTransportStage(model.TransportRuleAuto, model.TransportRuleAuto, both, []string{"tcp", "udp"}); !res.Allowed || !reflect.DeepEqual(res.Protos, []string{"tcp", "udp"}) {
		t.Fatalf("expected auto/auto to follow defaultOrder [tcp,udp], got %+v", res)
	}

	// EffectiveTransportPolicy per-field inheritance.
	nodeDef := &model.ClusterTransportPolicy{P2P: model.TransportRulePreferTCP}
	override := &model.ClusterTransportPolicy{Relay: model.TransportRuleDeny}
	eff := model.EffectiveTransportPolicy(nodeDef, override)
	if eff.Direct != model.TransportRuleAuto || eff.P2P != model.TransportRulePreferTCP || eff.Relay != model.TransportRuleDeny {
		t.Fatalf("unexpected effective merged policy: %+v", eff)
	}

	// Invalid rule validation.
	if err := (&model.ClusterTransportPolicy{P2P: "only_quic"}).Validate(); err == nil {
		t.Fatalf("expected invalid transport rule to fail validation")
	}
}

func startPolicyEchoListener(t *testing.T, ctx context.Context, bus nxtransport.Transport, endpoint string, tp *model.ClusterTransportPolicy) net.Listener {
	t.Helper()
	ln, err := bus.ListenStream(ctx, nxtransport.ListenOptions{
		EndpointKey:     endpoint,
		TransportPolicy: tp,
	})
	if err != nil {
		t.Fatalf("ListenStream %s: %v", endpoint, err)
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
	return ln
}

func assertPolicyEcho(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write echo: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("echo mismatch: got %q want %q", buf, payload)
	}
}

func issuePolicyIdentity(t *testing.T, ca *identity.ClusterCA, name, tier string, infra []string) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert: %v", err)
	}
	if err := id.AttachClusterCert(certPEM, ca.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert: %v", err)
	}
	return id
}

func waitPolicyCluster(t *testing.T, ctx context.Context, timeout time.Duration, drivers []*FederationDriver, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, d := range drivers {
			d.syncWithSeedsOnce(ctx, true)
		}
		if cond() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("cluster did not converge within %s", timeout)
}

func TestTransportPolicy_P2PControl_Deny_TwoLegRelay_And_HotReload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("tp-matrix-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-tp", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issuePolicyIdentity(t, ca, "peer-a", identity.TierMember, nil)
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "tp-matrix-mesh",
		NodeName:    "seed-tp",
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

	peerA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "tp-matrix-mesh",
		NodeName:    "peer-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("Start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "tp-matrix-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("Start peerC: %v", err)
	}
	defer peerC.Close()

	lnTCPOnly := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:tcp-only", &model.ClusterTransportPolicy{
		P2P: model.TransportRuleOnlyTCP,
	})
	defer lnTCPOnly.Close()

	lnUDPOnly := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:udp-only", &model.ClusterTransportPolicy{
		P2P: model.TransportRuleOnlyUDP,
	})
	defer lnUDPOnly.Close()

	lnPreferTCP := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:prefer-tcp", &model.ClusterTransportPolicy{
		P2P: model.TransportRulePreferTCP,
	})
	defer lnPreferTCP.Close()

	lnNoRelay := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:no-relay", &model.ClusterTransportPolicy{
		P2P:   model.TransportRuleDeny,
		Relay: model.TransportRuleDeny,
	})
	defer lnNoRelay.Close()

	lnCrossRelay := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:udp-relay", &model.ClusterTransportPolicy{
		P2P:   model.TransportRuleDeny,
		Relay: model.TransportRuleOnlyUDP,
	})
	defer lnCrossRelay.Close()

	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, peerA, peerC}, func() bool {
		if seed.Status().ReversePeers < 2 {
			return false
		}
		for _, target := range []string{"service:tcp-only", "service:udp-only", "service:prefer-tcp", "service:no-relay", "service:udp-relay"} {
			if _, err := seed.ResolveTarget(target, ""); err != nil {
				return false
			}
			if _, err := peerA.ResolveTarget(target, ""); err != nil {
				return false
			}
		}
		return true
	})

	// 1. P2P only_tcp -> establishes TCP P2P without touching UDP.
	c1, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:tcp-only",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("P2P only_tcp failed: %v", err)
	}
	m1 := c1.(nxtransport.StreamMetaProvider).StreamMeta()
	if m1.PathType != "p2p" || m1.PathTransport != "tcp" {
		t.Fatalf("expected p2p/tcp for only_tcp, got %+v", m1)
	}
	assertPolicyEcho(t, c1, []byte("p2p-only-tcp"))
	_ = c1.Close()

	// 2. P2P only_udp -> establishes QUIC P2P without touching TCP.
	c2, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:udp-only",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("P2P only_udp failed: %v", err)
	}
	m2 := c2.(nxtransport.StreamMetaProvider).StreamMeta()
	if m2.PathType != "p2p" || m2.PathTransport != "quic" {
		t.Fatalf("expected p2p/quic for only_udp, got %+v", m2)
	}
	assertPolicyEcho(t, c2, []byte("p2p-only-udp"))
	_ = c2.Close()

	// 3. Soft preference conflict: caller prefer_udp vs receiver prefer_tcp -> receiver wins, TCP wins.
	peerA.dataBus.evictAllPooledMuxForPeer(peerC.LocalPeerID())
	c3, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:prefer-tcp",
		Mode:            nxtransport.ModeP2POnly,
		TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRulePreferUDP},
	})
	if err != nil {
		t.Fatalf("P2P preference conflict failed: %v", err)
	}
	m3 := c3.(nxtransport.StreamMetaProvider).StreamMeta()
	if m3.PathType != "p2p" || m3.PathTransport != "tcp" {
		t.Fatalf("expected receiver preference (tcp) to win soft conflict, got %+v", m3)
	}
	assertPolicyEcho(t, c3, []byte("p2p-receiver-prefers-tcp"))
	_ = c3.Close()

	// 4. Hard conflict (caller only_udp vs receiver only_tcp):
	//    - mode=p2p -> ErrPolicyDenied
	//    - mode=auto -> skips P2P and falls back cleanly to Relay (cross-stage decoupling!)
	peerA.dataBus.evictAllPooledMuxForPeer(peerC.LocalPeerID())
	_, err = peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:tcp-only",
		Mode:            nxtransport.ModeP2POnly,
		TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRuleOnlyUDP},
	})
	if err == nil || (!errors.Is(err, ErrPolicyDenied) && !strings.Contains(err.Error(), ErrPolicyDenied.Error())) {
		t.Fatalf("expected ErrPolicyDenied on P2P hard conflict, got %v", err)
	}

	c4, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:tcp-only",
		Mode:            nxtransport.ModeAuto,
		TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRuleOnlyUDP, Relay: model.TransportRuleOnlyTCP},
	})
	if err != nil {
		t.Fatalf("mode=auto cross-stage fallback to TCP relay failed: %v", err)
	}
	m4 := c4.(nxtransport.StreamMetaProvider).StreamMeta()
	if m4.PathType != "relay" || m4.PathTransport != "tcp" {
		t.Fatalf("expected relay/tcp fallback on P2P conflict, got %+v", m4)
	}
	assertPolicyEcho(t, c4, []byte("cross-stage-relay-fallback"))
	_ = c4.Close()

	// 5. deny enforcement: service:no-relay forbids both P2P and Relay -> both mode=relay and mode=auto fail with POLICY_DENIED.
	_, pairedBefore, _ := seed.RelayStats()
	for _, m := range []nxtransport.Mode{nxtransport.ModeRelay, nxtransport.ModeAuto} {
		_, derr := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
			Target: "service:no-relay",
			Mode:   m,
		})
		if derr == nil || (!errors.Is(derr, ErrPolicyDenied) && !strings.Contains(derr.Error(), ErrPolicyDenied.Error())) {
			t.Fatalf("mode=%q expected ErrPolicyDenied for relay:deny export, got %v", m, derr)
		}
	}
	_, pairedAfter, _ := seed.RelayStats()
	if pairedAfter != pairedBefore {
		t.Fatalf("relay:deny MUST NOT create relay pairs (before=%d after=%d)", pairedBefore, pairedAfter)
	}

	// 6. Two-leg independent Relay negotiation: A.relay=only_tcp <-> Seed(TCP+UDP) <-> C.relay=only_udp.
	peerA.dataBus.evictAllPooledMuxForPeer(peerC.LocalPeerID())
	c6, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:udp-relay",
		Mode:            nxtransport.ModeRelay,
		TransportPolicy: &model.ClusterTransportPolicy{Relay: model.TransportRuleOnlyTCP},
	})
	if err != nil {
		t.Fatalf("cross-protocol two-leg relay (A=only_tcp <-> R <-> C=only_udp) failed: %v", err)
	}
	m6 := c6.(nxtransport.StreamMetaProvider).StreamMeta()
	if m6.PathType != "relay" || m6.PathTransport != "tcp" {
		t.Fatalf("expected A leg relay/tcp in cross-protocol relay, got %+v", m6)
	}
	assertPolicyEcho(t, c6, []byte("two-leg-cross-proto-relay"))
	_ = c6.Close()

	// 7. Relay server policy enforcement: when Seed sets relay.transportPolicy=only_tcp,
	//    service:udp-relay (C.relay=only_udp) can no longer use Seed as Relay.
	if _, err := seed.PatchRuntimeConfig([]byte(`{"relay": {"transportPolicy": "only_tcp"}}`)); err != nil {
		t.Fatalf("seed PatchRuntimeConfig relay.transportPolicy=only_tcp: %v", err)
	}
	peerA.dataBus.evictAllPooledMuxForPeer(peerC.LocalPeerID())
	if _, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:udp-relay",
		Mode:            nxtransport.ModeRelay,
		TransportPolicy: &model.ClusterTransportPolicy{Relay: model.TransportRuleOnlyTCP},
	}); err == nil {
		t.Fatalf("expected relay to fail when relay server forbids UDP required by receiver")
	}
	// Restore Seed relay policy to auto.
	if _, err := seed.PatchRuntimeConfig([]byte(`{"relay": {"transportPolicy": "auto"}}`)); err != nil {
		t.Fatalf("seed restore relay policy: %v", err)
	}

	// 8. Hot-reload muxPool eviction: establish a pooled QUIC P2P session under auto,
	//    then hot-patch Peer A node policy to p2p: only_tcp -> next stream opens fresh TCP P2P!
	lnAuto := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:auto-pool", nil)
	defer lnAuto.Close()
	waitPolicyCluster(t, ctx, 6*time.Second, []*FederationDriver{seed, peerA, peerC}, func() bool {
		_, e1 := seed.ResolveTarget("service:auto-pool", "")
		_, e2 := peerA.ResolveTarget("service:auto-pool", "")
		return e1 == nil && e2 == nil
	})
	peerA.dataBus.evictAllPooledMuxForPeer(peerC.LocalPeerID())
	c8a, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:auto-pool",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("initial auto p2p dial failed: %v", err)
	}
	m8a := c8a.(nxtransport.StreamMetaProvider).StreamMeta()
	if m8a.PathType != "p2p" || m8a.PathTransport != "quic" {
		t.Fatalf("expected default auto p2p to establish quic first, got %+v", m8a)
	}
	assertPolicyEcho(t, c8a, []byte("before-hot-reload-quic"))
	_ = c8a.Close()

	// Explicit soft preference (prefer_tcp) must NOT silently stick to an unrelated pooled quic
	// session when TCP has not failed: it establishes a TCP P2P session, while keeping the pooled
	// quic session available for auto/prefer_udp callers.
	c8b, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:auto-pool",
		Mode:            nxtransport.ModeP2POnly,
		TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRulePreferTCP},
	})
	if err != nil {
		t.Fatalf("explicit prefer_tcp dial with existing pooled quic failed: %v", err)
	}
	if m8b := c8b.(nxtransport.StreamMetaProvider).StreamMeta(); m8b.PathType != "p2p" || m8b.PathTransport != "tcp" {
		t.Fatalf("expected explicit prefer_tcp to establish tcp p2p instead of sticking to pooled quic, got %+v", m8b)
	}
	assertPolicyEcho(t, c8b, []byte("explicit-prefer-tcp"))
	_ = c8b.Close()

	// Both pooled quic and tcp P2P sessions now coexist: prefer_udp reuses quic and prefer_tcp reuses tcp in 0ms.
	c8b2, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target:          "service:auto-pool",
		Mode:            nxtransport.ModeP2POnly,
		TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRulePreferUDP},
	})
	if err != nil {
		t.Fatalf("coexisting prefer_udp reuse failed: %v", err)
	}
	if m8b2 := c8b2.(nxtransport.StreamMetaProvider).StreamMeta(); m8b2.PathType != "p2p" || m8b2.PathTransport != "quic" {
		t.Fatalf("expected prefer_udp to reuse coexisting pooled quic, got %+v", m8b2)
	}
	_ = c8b2.Close()

	// Hot-patch Peer A to p2p: only_tcp -> old pooled quic session is evicted and new stream uses TCP P2P.
	if _, err := peerA.PatchRuntimeConfig([]byte(`{"transportPolicy": {"p2p": "only_tcp"}}`)); err != nil {
		t.Fatalf("peerA PatchRuntimeConfig p2p=only_tcp: %v", err)
	}
	c8c, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:auto-pool",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("post hot-reload only_tcp p2p dial failed: %v", err)
	}
	if m8c := c8c.(nxtransport.StreamMetaProvider).StreamMeta(); m8c.PathType != "p2p" || m8c.PathTransport != "tcp" {
		t.Fatalf("expected hot-reload only_tcp to evict quic and establish tcp p2p, got %+v", m8c)
	}
	assertPolicyEcho(t, c8c, []byte("after-hot-reload-tcp"))
	_ = c8c.Close()

	// 9. Receiver inbound Gate 3.5 defense-in-depth on existing pooled mux session:
	//    Peer C tightens node policy to p2p: only_udp while Peer A still holds a pooled TCP P2P mux session
	//    (before Peer A refreshes routes) -> Peer C rejects the TCP stream with POLICY_DENIED on inbound handshake.
	if _, err := peerC.PatchRuntimeConfig([]byte(`{"transportPolicy": {"p2p": "only_udp"}}`)); err != nil {
		t.Fatalf("peerC PatchRuntimeConfig p2p=only_udp: %v", err)
	}
	// Dial directly using the existing pooled TCP session before Peer A sees Peer C's new CRDT record:
	// Peer C inbound Gate 3.5 rejects TCP with POLICY_DENIED, Peer A falls back to cold dial -> Signal also sees conflict -> ErrPolicyDenied.
	_, err = peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:auto-pool",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err == nil || (!errors.Is(err, ErrPolicyDenied) && !strings.Contains(err.Error(), ErrPolicyDenied.Error())) {
		t.Fatalf("expected ErrPolicyDenied after receiver tightened policy to only_udp, got %v", err)
	}

	// 10. Signal connect errors must NOT be swallowed into misleading "no signal peer available" messages.
	_, err = peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nonexistent-target-xyz",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err == nil || strings.Contains(err.Error(), "no signal peer available") || !strings.Contains(err.Error(), ErrTargetNotFound.Error()) {
		t.Fatalf("expected underlying target-not-found error instead of swallowed signal message, got %v", err)
	}
}

func BenchmarkNegotiateTransportStage(b *testing.B) {
	both := []string{"udp", "tcp"}
	b.ReportAllocs()
	for b.Loop() {
		res := NegotiateTransportStage(model.TransportRulePreferUDP, model.TransportRulePreferTCP, both, defaultP2PProtoOrder)
		if !res.Allowed || res.Protos[0] != "tcp" {
			b.Fatal("unexpected result")
		}
	}
}

func BenchmarkTargetTransportPolicyZeroAlloc(b *testing.B) {
	id, err := identity.Generate()
	if err != nil {
		b.Fatal(err)
	}
	rt := NewRouteTable("self-id", nil, nil)
	rec := &model.ClusterRouteRecord{
		PeerID:          id.PeerID,
		PublicKey:       id.PublicKey,
		Tier:            model.ClusterTierMember,
		Reachability:    "outbound_only",
		TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRulePreferTCP},
		Exports: []model.ClusterExport{
			{Kind: model.ClusterExportService, Name: "nas", TransportPolicy: &model.ClusterTransportPolicy{Relay: model.TransportRuleDeny}},
			{Kind: model.ClusterExportEgress, Name: "hk"},
		},
		Epoch:       1,
		Seq:         1,
		LeaseTTLSec: 60,
		State:       model.ClusterNodeOnline,
		UpdatedAt:   time.Now().UTC(),
	}
	if err := SignRouteRecord(id, rec); err != nil {
		b.Fatal(err)
	}
	if _, err := rt.Merge(rec, time.Now()); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		eff := rt.TargetTransportPolicy(id.PeerID, "service:nas")
		if eff.P2P != model.TransportRulePreferTCP || eff.Relay != model.TransportRuleDeny {
			b.Fatalf("unexpected eff: %+v", eff)
		}
	}
}

func TestPickPooledMuxPreferenceAndFallbackCooldown(t *testing.T) {
	bus := newClusterDataBus(nil)
	quicSess := &fakeBenchMuxSession{pathType: "p2p", pathTransport: "quic", maxStreams: 32}
	relaySess := &fakeBenchMuxSession{pathType: "relay", pathTransport: "tcp", maxStreams: 32}
	bus.storePooledMux("peer-1", quicSess)
	bus.storePooledMux("peer-1", relaySess)

	autoMatches := []poolStageMatch{
		{pathType: "p2p", allowMask: protoMaskAll, prefBit: protoMaskTCP},
		{pathType: "relay", allowMask: protoMaskAll, prefBit: 0},
	}

	// Without fallback cooldown, prefer_tcp must NOT reuse pooled quic OR downgrade to pooled relay.
	if got := bus.pickPooledMux("peer-1", autoMatches); got != nil {
		t.Fatalf("expected nil (force cold dial for prefer_tcp) without fallback cooldown, got %+v", got)
	}

	// After recording fallback cooldown (TCP failed, UDP won), prefer_tcp reuses pooled quic in 0ms.
	bus.recordPrefFallback("peer-1", "p2p", protoMaskTCP)
	if got := bus.pickPooledMux("peer-1", autoMatches); got != quicSess {
		t.Fatalf("expected pooled quic reuse during active fallback cooldown, got %+v", got)
	}

	// Policy hot-reload clears fallback cooldown so next dial retries preferred protocol.
	bus.evictMuxPoolForPolicyChange(
		model.ClusterTransportPolicy{P2P: model.TransportRuleAuto},
		model.ClusterTransportPolicy{P2P: model.TransportRulePreferTCP},
	)
	bus.storePooledMux("peer-1", quicSess)
	if got := bus.pickPooledMux("peer-1", autoMatches); got != nil {
		t.Fatalf("expected fallback cooldown cleared after policy change, got %+v", got)
	}

	// Once a matching TCP P2P session is stored, prefer_tcp selects TCP immediately.
	tcpSess := &fakeBenchMuxSession{pathType: "p2p", pathTransport: "tcp", maxStreams: 32}
	bus.storePooledMux("peer-1", tcpSess)
	if got := bus.pickPooledMux("peer-1", autoMatches); got != tcpSess {
		t.Fatalf("expected pooled tcpSess when available, got %+v", got)
	}

	// Finding 1 regression: when NAT reordering clears plan.PreferredProto or a single-protocol
	// target overrides planPreferred to "tcp" while local caller policy prefers "udp",
	// recordDialPrefOutcome must record fallback cooldown for localPrefBit (protoMaskUDP) so
	// tryDialPooledMux reuses the healthy pooled TCP session instead of triggering repeated dials.
	bus.recordDialPrefOutcome("peer-nat", "service:nat", "p2p", "", model.ClusterTransportPolicy{P2P: model.TransportRulePreferUDP}, "tcp")
	bus.storePooledMux("peer-nat", tcpSess)
	udpPrefMatches := []poolStageMatch{{pathType: "p2p", allowMask: protoMaskAll, prefBit: protoMaskUDP}}
	if got := bus.pickPooledMux("peer-nat", udpPrefMatches); got != tcpSess {
		t.Fatalf("expected NAT-reordered prefer_udp fallback to reuse pooled tcpSess, got %+v", got)
	}

	directTCPSess := &fakeBenchMuxSession{pathType: "direct", pathTransport: "tcp", maxStreams: 32}
	bus.recordDialPrefOutcome("peer-tcp-only", "service:tcp", "direct", "tcp", model.ClusterTransportPolicy{Direct: model.TransportRulePreferUDP}, "tcp")
	bus.storePooledMux("peer-tcp-only", directTCPSess)
	directUDPMatches := []poolStageMatch{{pathType: "direct", allowMask: protoMaskAll, prefBit: protoMaskUDP}}
	if got := bus.pickPooledMux("peer-tcp-only", directUDPMatches); got != directTCPSess {
		t.Fatalf("expected single-protocol direct target prefer_udp fallback to reuse pooled tcp session, got %+v", got)
	}

	// Finding 2 regression: kickMuxPeer, sweepIdleMux, and closeAllMux must clean up prefFallback.
	bus.kickMuxPeer("peer-nat")
	bus.p2pMu.RLock()
	_, natStillPresent := bus.prefFallback[muxPrefFallbackKey{peerID: "peer-nat", pathType: "p2p", prefBit: protoMaskUDP}]
	bus.p2pMu.RUnlock()
	if natStillPresent {
		t.Fatal("expected kickMuxPeer to clear prefFallback for kicked peer")
	}

	bus.sweepIdleMux(time.Now().Add(muxPrefFallbackTTL + time.Second))
	bus.p2pMu.RLock()
	remainingAfterSweep := len(bus.prefFallback)
	bus.p2pMu.RUnlock()
	if remainingAfterSweep != 0 {
		t.Fatalf("expected sweepIdleMux to prune expired prefFallback entries, got %d remaining", remainingAfterSweep)
	}

	bus.recordPrefFallback("peer-close", "p2p", protoMaskTCP)
	bus.closeAllMux()
	bus.p2pMu.RLock()
	remainingAfterClose := len(bus.prefFallback)
	bus.p2pMu.RUnlock()
	if remainingAfterClose != 0 {
		t.Fatalf("expected closeAllMux to clear prefFallback, got %d remaining", remainingAfterClose)
	}
}

func TestTrackedAndQuotaConnCloseWriterSemantics(t *testing.T) {
	bus := newClusterDataBus(nil)

	// Non-CloseWriter conn (like *smux.Stream / net.Pipe) MUST NOT falsely advertise nxtransport.CloseWriter,
	// otherwise forward/proxy pipeTCP invokes a no-op CloseWrite() on EOF and leaks smux streams forever.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	trackedNoCW := bus.trackConn("peer-1", c1)
	if _, ok := trackedNoCW.(nxtransport.CloseWriter); ok {
		t.Fatal("trackedDataConn must NOT implement nxtransport.CloseWriter when wrapping non-CloseWriter")
	}
	quotaNoCW := newQuotaLimitedConn(trackedNoCW, 1024*1024)
	if _, ok := quotaNoCW.(nxtransport.CloseWriter); ok {
		t.Fatal("QuotaLimitedConn must NOT implement nxtransport.CloseWriter when wrapping non-CloseWriter")
	}
	_ = quotaNoCW.Close()

	// Real CloseWriter conn (like *net.TCPConn / *PooledQuicStreamConn) MUST preserve nxtransport.CloseWriter.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		ac, _ := ln.Accept()
		done <- ac
	}()
	tc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer tc.Close()
	if ac := <-done; ac != nil {
		defer ac.Close()
	}

	trackedCW := bus.trackConn("peer-2", tc)
	if _, ok := trackedCW.(nxtransport.CloseWriter); !ok {
		t.Fatal("trackedDataConn must preserve nxtransport.CloseWriter when wrapping *net.TCPConn")
	}
	quotaCW := newQuotaLimitedConn(trackedCW, 1024*1024)
	if _, ok := quotaCW.(nxtransport.CloseWriter); !ok {
		t.Fatal("QuotaLimitedConn must preserve nxtransport.CloseWriter when wrapping CloseWriter")
	}
	_ = quotaCW.Close()
}

func TestSmuxP2P_SequentialStreamsBeyondLimitAndDeadSessionRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("smux-recovery-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-sr", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issuePolicyIdentity(t, ca, "peer-a", identity.TierMember, nil)
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "smux-recovery-mesh",
		NodeName:    "seed-sr",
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

	peerA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "smux-recovery-mesh",
		NodeName:    "peer-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
			TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRuleOnlyTCP},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("Start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "smux-recovery-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
			TransportPolicy: &model.ClusterTransportPolicy{P2P: model.TransportRuleOnlyTCP},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("Start peerC: %v", err)
	}
	defer peerC.Close()

	ln := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:smux-test", nil)
	defer ln.Close()
	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, peerA, peerC}, func() bool {
		_, e1 := seed.ResolveTarget("service:smux-test", "")
		_, e2 := peerA.ResolveTarget("service:smux-test", "")
		return e1 == nil && e2 == nil
	})

	// 1. Open and close 12 sequential TCP P2P (smux) streams (> default MaxStreamsPerSmux=8).
	// Verify every stream preserves real CloseWriter (*smux.Stream), cleans up promptly, and never stalls.
	for i := 0; i < 12; i++ {
		c, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
			Target: "service:smux-test",
			Mode:   nxtransport.ModeP2POnly,
		})
		if err != nil {
			t.Fatalf("smux stream #%d dial failed: %v", i, err)
		}
		if _, ok := c.(nxtransport.CloseWriter); !ok {
			_ = c.Close()
			t.Fatalf("smux stream #%d should preserve *smux.Stream CloseWriter", i)
		}
		assertPolicyEcho(t, c, []byte(fmt.Sprintf("smux-msg-%d", i)))
		_ = c.Close()
	}

	// 2. Simulate abrupt underlying connection drop on Peer C's server-side mux session.
	// Verify Peer A immediately detects/evicts the broken session and establishes a fresh TCP P2P connection.
	peerC.dataBus.kickMuxPeer(peerA.LocalPeerID())
	cAfterDrop, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:smux-test",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("post-disconnect TCP P2P recovery dial failed: %v", err)
	}
	assertPolicyEcho(t, cAfterDrop, []byte("recovered-after-drop"))
	_ = cAfterDrop.Close()

	// 3. Simulate a silently blackholed (half-open) pooled mux session whose OpenStream hangs:
	// even when a caller has a short timeout (1.7s < muxStreamOpenTimeout=2s), tryDialPooledMux
	// must evict the wedged session so the very next dial succeeds cleanly via cold dial.
	peerA.dataBus.evictAllPooledMuxForPeer(peerC.LocalPeerID())
	hangingSess := &fakeHangingMuxSession{pathType: "p2p", pathTransport: "tcp", maxStreams: 8}
	peerA.dataBus.storePooledMux(peerC.LocalPeerID(), hangingSess)

	shortCtx, shortCancel := context.WithTimeout(ctx, 1700*time.Millisecond)
	_, shortErr := peerA.DataBus().DialStream(shortCtx, nxtransport.DialOptions{
		Target: "service:smux-test",
		Mode:   nxtransport.ModeP2POnly,
	})
	shortCancel()
	if shortErr == nil {
		t.Fatal("expected short-timeout dial on hanging mux session to fail")
	}
	if !hangingSess.IsClosed() {
		t.Fatal("expected hanging pooled mux session to be evicted & closed after >= muxStaleEvictWindow")
	}

	cRecovered, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:smux-test",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("dial after evicting hanging mux session failed: %v", err)
	}
	assertPolicyEcho(t, cRecovered, []byte("recovered-after-blackhole"))
	_ = cRecovered.Close()
}

type fakeHangingMuxSession struct {
	pathType      string
	pathTransport string
	maxStreams    int
	closed        atomic.Bool
}

func (f *fakeHangingMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *fakeHangingMuxSession) NumStreams() int        { return 0 }
func (f *fakeHangingMuxSession) MaxStreams() int        { return f.maxStreams }
func (f *fakeHangingMuxSession) IsClosed() bool         { return f.closed.Load() }
func (f *fakeHangingMuxSession) Close() error           { f.closed.Store(true); return nil }
func (f *fakeHangingMuxSession) PathType() string       { return f.pathType }
func (f *fakeHangingMuxSession) PathTransport() string  { return f.pathTransport }
func (f *fakeHangingMuxSession) PeerAddr() string       { return "127.0.0.1:5203" }
func (f *fakeHangingMuxSession) RelayPeerID() string    { return "" }
func (f *fakeHangingMuxSession) IdleTTL() time.Duration { return 60 * time.Second }
func (f *fakeHangingMuxSession) LastActive() time.Time  { return time.Now() }

func BenchmarkPickPooledMuxWithPolicy(b *testing.B) {
	bus := newClusterDataBus(nil)
	quicSess := &fakeBenchMuxSession{pathType: "p2p", pathTransport: "quic", maxStreams: 32}
	tcpSess := &fakeBenchMuxSession{pathType: "p2p", pathTransport: "tcp", maxStreams: 32}
	bus.storePooledMux("peer-1", quicSess)
	bus.storePooledMux("peer-1", tcpSess)

	matches := []poolStageMatch{{pathType: "p2p", allowMask: protoMaskAll, prefBit: protoMaskTCP}}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		got := bus.pickPooledMux("peer-1", matches)
		if got != tcpSess {
			b.Fatal("expected tcpSess")
		}
	}
}

type fakeBenchMuxSession struct {
	pathType      string
	pathTransport string
	maxStreams    int
}

func (f *fakeBenchMuxSession) OpenStream(context.Context) (net.Conn, error) { return nil, nil }
func (f *fakeBenchMuxSession) NumStreams() int                              { return 1 }
func (f *fakeBenchMuxSession) MaxStreams() int                              { return f.maxStreams }
func (f *fakeBenchMuxSession) IsClosed() bool                               { return false }
func (f *fakeBenchMuxSession) Close() error                                 { return nil }
func (f *fakeBenchMuxSession) PathType() string                             { return f.pathType }
func (f *fakeBenchMuxSession) PathTransport() string                        { return f.pathTransport }
func (f *fakeBenchMuxSession) PeerAddr() string                             { return "127.0.0.1:5203" }
func (f *fakeBenchMuxSession) RelayPeerID() string                          { return "" }
func (f *fakeBenchMuxSession) IdleTTL() time.Duration                       { return 60 * time.Second }
func (f *fakeBenchMuxSession) LastActive() time.Time                        { return time.Now() }
