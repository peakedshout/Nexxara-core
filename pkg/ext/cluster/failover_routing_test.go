package cluster

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func TestControlLink_DiscoverAddrsModesAndSeedPriority(t *testing.T) {
	ca, err := identity.GenerateCA("ctrl-link-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	seed1ID := issueReverseTestIdentity(t, ca, "seed-1", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	seed2ID := issueReverseTestIdentity(t, ca, "seed-2", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	leafID := issueReverseTestIdentity(t, ca, "leaf-a", identity.TierLeaf, nil)

	newLeaf := func(cl *model.ClusterControlLinkPolicy, seeds []model.ClusterSeedSpec) *FederationDriver {
		t.Helper()
		drv, derr := NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "ctrl-link-test",
			NodeName:    "leaf-a",
			Tier:        model.ClusterTierLeaf,
			Runtime: &model.ClusterRuntimeConfig{
				Seeds:       seeds,
				ControlLink: cl,
			},
		}, nil)
		if derr != nil {
			t.Fatalf("NewFederationDriver: %v", derr)
		}
		drv.AttachIdentity(leafID)
		seed1Rec := &model.ClusterRouteRecord{
			PeerID:       seed1ID.PeerID,
			ClusterName:  "ctrl-link-test",
			NodeName:     "seed-1",
			Tier:         model.ClusterTierSeed,
			Infra:        []string{model.ClusterInfraSignal},
			Reachability: "public",
			ControlAddr:  "tcp://127.0.0.1:15203",
			ControlAddrs: []string{"tcp://127.0.0.1:15203", "udp://127.0.0.1:15203"},
			State:        model.ClusterNodeOnline,
			Seq:          1,
			LeaseTTLSec:  30,
			UpdatedAt:    time.Now().UTC(),
		}
		seed2Rec := &model.ClusterRouteRecord{
			PeerID:       seed2ID.PeerID,
			ClusterName:  "ctrl-link-test",
			NodeName:     "seed-2",
			Tier:         model.ClusterTierSeed,
			Infra:        []string{model.ClusterInfraSignal},
			Reachability: "public",
			ControlAddr:  "tcp://127.0.0.1:15213",
			ControlAddrs: []string{"tcp://127.0.0.1:15213", "udp://127.0.0.1:15213"},
			State:        model.ClusterNodeOnline,
			Seq:          1,
			LeaseTTLSec:  30,
			UpdatedAt:    time.Now().UTC(),
		}
		drv.routes.ReplaceScopedView([]*model.ClusterRouteRecord{seed1Rec, seed2Rec}, time.Now())
		return drv
	}

	// 1. Default discoverAddrs="same_scheme": TCP-only configured seed MUST NEVER silently add udp://,
	//    while still discovering peer TCP seed addresses.
	leafDefault := newLeaf(nil, []model.ClusterSeedSpec{{Addrs: []string{"tcp://127.0.0.1:15203"}}})
	defer leafDefault.Close()
	gotDefault := leafDefault.candidateLeafLandingAddrs()
	for _, a := range gotDefault {
		if strings.HasPrefix(a, "udp://") {
			t.Fatalf("default same_scheme must not silently add udp:// to TCP-only seeds, got %v", gotDefault)
		}
	}
	if len(gotDefault) != 2 || gotDefault[0] != "tcp://127.0.0.1:15203" || gotDefault[1] != "tcp://127.0.0.1:15213" {
		t.Fatalf("unexpected default same_scheme addrs: %v", gotDefault)
	}

	// 2. Explicit discoverAddrs="all": discovers both tcp:// and udp:// automatically.
	leafAll := newLeaf(&model.ClusterControlLinkPolicy{DiscoverAddrs: "all"}, []model.ClusterSeedSpec{{Addrs: []string{"tcp://127.0.0.1:15203"}}})
	defer leafAll.Close()
	gotAll := leafAll.candidateLeafLandingAddrs()
	hasUDP := false
	for _, a := range gotAll {
		if a == "udp://127.0.0.1:15203" {
			hasUDP = true
		}
	}
	if !hasUDP {
		t.Fatalf("expected discoverAddrs=all to include udp://127.0.0.1:15203, got %v", gotAll)
	}

	// 3. Explicit discoverAddrs="off": strictly preserves ONLY configured seeds[] in exact priority order.
	leafOff := newLeaf(&model.ClusterControlLinkPolicy{DiscoverAddrs: "off"}, []model.ClusterSeedSpec{
		{Addrs: []string{"tcp://127.0.0.1:15213"}},
		{Addrs: []string{"tcp://127.0.0.1:15203"}},
	})
	defer leafOff.Close()
	gotOff := leafOff.candidateSignalAddrs()
	if len(gotOff) != 2 || gotOff[0] != "tcp://127.0.0.1:15213" || gotOff[1] != "tcp://127.0.0.1:15203" {
		t.Fatalf("discoverAddrs=off must strictly preserve configured seed priority, got %v", gotOff)
	}

	// 4. Explicit transport="tcp_only" hard-blocks udp:// even when present in seeds or discoverAddrs="all".
	leafTCPOnly := newLeaf(&model.ClusterControlLinkPolicy{Transport: "tcp_only", DiscoverAddrs: "all"}, []model.ClusterSeedSpec{
		{Addrs: []string{"udp://127.0.0.1:15203", "tcp://127.0.0.1:15203"}},
	})
	defer leafTCPOnly.Close()
	for _, a := range leafTCPOnly.candidateSignalAddrs() {
		if strings.HasPrefix(a, "udp://") {
			t.Fatalf("transport=tcp_only must filter out all udp:// addrs, got %v", leafTCPOnly.candidateSignalAddrs())
		}
	}

	// 5. transport="prefer_tcp" keeps seed priority across anchors while putting tcp before udp within each anchor.
	leafPrefTCP := newLeaf(&model.ClusterControlLinkPolicy{Transport: "prefer_tcp", DiscoverAddrs: "off"}, []model.ClusterSeedSpec{
		{Addrs: []string{"udp://127.0.0.1:15213", "tcp://127.0.0.1:15213"}},
		{Addrs: []string{"udp://127.0.0.1:15203", "tcp://127.0.0.1:15203"}},
	})
	defer leafPrefTCP.Close()
	gotPref := leafPrefTCP.candidateSignalAddrs()
	wantPref := []string{"tcp://127.0.0.1:15213", "udp://127.0.0.1:15213", "tcp://127.0.0.1:15203", "udp://127.0.0.1:15203"}
	if len(gotPref) != len(wantPref) {
		t.Fatalf("prefer_tcp got %v, want %v", gotPref, wantPref)
	}
	for i := range wantPref {
		if gotPref[i] != wantPref[i] {
			t.Fatalf("prefer_tcp got %v, want %v", gotPref, wantPref)
		}
	}

	// 6. Dual-stack different ports inside the same seeds[] entry (before peerId is known) still group together under prefer_tcp.
	leafDiffPort := newLeaf(&model.ClusterControlLinkPolicy{Transport: "prefer_tcp", DiscoverAddrs: "off"}, []model.ClusterSeedSpec{
		{Addrs: []string{"udp://10.0.0.1:5204", "tcp://10.0.0.1:5203"}},
	})
	defer leafDiffPort.Close()
	gotDiffPort := leafDiffPort.candidateSignalAddrs()
	if len(gotDiffPort) != 2 || gotDiffPort[0] != "tcp://10.0.0.1:5203" || gotDiffPort[1] != "udp://10.0.0.1:5204" {
		t.Fatalf("expected prefer_tcp to group different-port same-seed addrs, got %v", gotDiffPort)
	}

	// 7. Conflicting controlLink.transport=udp_only with TCP-only seeds[] must emit a clear runtime warning.
	leafConflict := newLeaf(&model.ClusterControlLinkPolicy{Transport: "udp_only"}, []model.ClusterSeedSpec{
		{Addrs: []string{"tcp://127.0.0.1:15203"}},
	})
	defer leafConflict.Close()
	warns := leafConflict.ConfigView().Warnings
	if len(warns) == 0 || !strings.Contains(warns[0], `controlLink.transport="udp_only"`) {
		t.Fatalf("expected runtime warning for transport/seeds conflict, got %v", warns)
	}
}

func TestOrderAddrsByHealth_PrioritizesHealthyAndDemotesFailing(t *testing.T) {
	pool := newPeerSessionPool(nil)
	now := time.Now()
	pool.entries["tcp://sv2:5203"] = &peerSessionEntry{
		addr:         "tcp://sv2:5203",
		consecFails:  6,
		backoffUntil: now.Add(10 * time.Second),
	}
	pool.entries["tcp://sv3:5203"] = &peerSessionEntry{
		addr:        "tcp://sv3:5203",
		consecFails: 2,
	}

	got := pool.orderAddrsByHealth([]string{"tcp://sv2:5203", "tcp://sv3:5203", "udp://sv2:5203"})
	want := []string{"udp://sv2:5203", "tcp://sv3:5203", "tcp://sv2:5203"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("orderAddrsByHealth=%v, want %v", got, want)
		}
	}
}

func TestMultiAttemptTimeout_NeverStarvesFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	d0 := multiAttemptTimeout(ctx, 10*time.Second, 0, 2, 0)
	if d0 > 3*time.Second || d0 < 2*time.Second {
		t.Fatalf("expected fresh first-attempt timeout in [2s,3s], got %v", d0)
	}
	dFail := multiAttemptTimeout(ctx, 10*time.Second, 0, 2, 3)
	if dFail > 2*time.Second {
		t.Fatalf("expected failing first-attempt timeout <= 2s, got %v", dFail)
	}
	dLast := multiAttemptTimeout(ctx, 10*time.Second, 1, 2, 0)
	if dLast != 10*time.Second {
		t.Fatalf("expected last-attempt timeout 10s, got %v", dLast)
	}
}

func TestRequestConnect_FailoverToUDPAndAutomaticFailbackToPrimaryTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("failover-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	seedID := issueReverseTestIdentity(t, ca, "seed", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	svcID := issueReverseTestIdentity(t, ca, "svc-node", identity.TierMember, nil)
	leafID := issueReverseTestIdentity(t, ca, "leaf-client", identity.TierLeaf, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "failover-mesh",
		NodeName:    "seed",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0"},
			{Addr: "udp://127.0.0.1:0"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  10,
			ACLs: []model.ClusterACLRule{
				{
					SubjectPeers: []string{"*"},
					AllowExports: []string{"*"},
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("new seed: %v", err)
	}
	seed.AttachIdentity(seedID)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("start seed: %v", err)
	}
	defer seed.Close()

	var tcpAddr, udpAddr string
	for _, a := range seed.ControlAddrs() {
		if strings.HasPrefix(a, "tcp://") {
			tcpAddr = a
		} else if strings.HasPrefix(a, "udp://") {
			udpAddr = a
		}
	}
	if tcpAddr == "" || udpAddr == "" {
		t.Fatalf("expected dual-stack seed addrs, got %v", seed.ControlAddrs())
	}

	svc, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "failover-mesh",
		NodeName:    "svc-node",
		Tier:        model.ClusterTierMember,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			Exports:         []model.ClusterExport{{Kind: model.ClusterExportService, Name: "internal-ssh"}},
			Seeds:           []model.ClusterSeedSpec{{Addrs: []string{tcpAddr}}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  10,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new svc: %v", err)
	}
	svc.AttachIdentity(svcID)
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("start svc: %v", err)
	}
	defer svc.Close()

	// Configure leaf with discoverAddrs="all" + transport="prefer_tcp" + failback=true (default).
	leaf, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "failover-mesh",
		NodeName:    "leaf-client",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Seeds: []model.ClusterSeedSpec{{Addrs: []string{tcpAddr}}},
			ControlLink: &model.ClusterControlLinkPolicy{
				Transport:     "prefer_tcp",
				DiscoverAddrs: "all",
			},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  10,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new leaf: %v", err)
	}
	leaf.AttachIdentity(leafID)
	if err := leaf.Start(ctx); err != nil {
		t.Fatalf("start leaf: %v", err)
	}
	defer leaf.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		addrs := leaf.candidateSignalAddrs()
		hasUDP := false
		for _, a := range addrs {
			if a == udpAddr {
				hasUDP = true
			}
		}
		if hasUDP {
			if _, err := leaf.routes.Resolve("service:internal-ssh", ""); err == nil {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 1. Simulate transient TCP outage: RequestConnect MUST fail over to udp:// immediately.
	var blockTCP atomic.Bool
	blockTCP.Store(true)
	leaf.SetDialFilter(func(addr string) error {
		if blockTCP.Load() && addr == tcpAddr {
			return context.DeadlineExceeded
		}
		return nil
	})
	leaf.pool.recordFailure(tcpAddr)

	reqCtx, reqCancel := context.WithTimeout(ctx, 4*time.Second)
	plan, err := leaf.RequestConnect(reqCtx, ConnectRequest{Target: "service:internal-ssh", Mode: "auto"})
	reqCancel()
	if err != nil || plan == nil || plan.TargetPeerID != svcID.PeerID {
		t.Fatalf("expected failover to healthy UDP seed, got plan=%+v err=%v", plan, err)
	}

	// 2. Restore TCP and expire backoff -> background failback probe MUST recover tcp:// back to priority #1.
	blockTCP.Store(false)
	leaf.pool.mu.Lock()
	if e := leaf.pool.entries[tcpAddr]; e != nil {
		e.backoffUntil = time.Now().Add(-time.Second)
	}
	leaf.pool.mu.Unlock()

	leaf.probeDegradedHigherPriorityAddrs(ctx)
	fbDeadline := time.Now().Add(3 * time.Second)
	var ordered []string
	for time.Now().Before(fbDeadline) {
		ordered = leaf.pool.orderAddrsByHealth(leaf.candidateSignalAddrs())
		if len(ordered) > 0 && ordered[0] == tcpAddr {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(ordered) == 0 || ordered[0] != tcpAddr {
		t.Fatalf("expected automatic failback to primary tcpAddr %s after recovery, got %v", tcpAddr, ordered)
	}
}

func TestNotifyTargetPeerOffer_HonorsControlLinkTransport(t *testing.T) {
	ca, err := identity.GenerateCA("offer-policy-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	sigID := issueReverseTestIdentity(t, ca, "signal-1", identity.TierSeed, []string{model.ClusterInfraSignal})
	targetID := issueReverseTestIdentity(t, ca, "target-1", identity.TierMember, nil)

	sig, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "offer-policy-test",
		NodeName:    "signal-1",
		Tier:        model.ClusterTierSeed,
		Runtime: &model.ClusterRuntimeConfig{
			ControlLink: &model.ClusterControlLinkPolicy{Transport: "tcp_only"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("new signal: %v", err)
	}
	sig.AttachIdentity(sigID)

	var dialed []string
	var mu sync.Mutex
	sig.SetDialFilter(func(addr string) error {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		return context.DeadlineExceeded
	})

	rec := &model.ClusterRouteRecord{
		PeerID:       targetID.PeerID,
		Tier:         model.ClusterTierMember,
		Reachability: "public",
		ControlAddr:  "udp://127.0.0.1:5299",
		ControlAddrs: []string{"udp://127.0.0.1:5299", "tcp://127.0.0.1:5298"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = sig.notifyTargetPeerOffer(ctx, rec, &SessionIncoming{SessionID: "sess-1"})

	mu.Lock()
	defer mu.Unlock()
	for _, a := range dialed {
		if strings.HasPrefix(strings.ToLower(a), "udp://") {
			t.Fatalf("tcp_only Signal must not dial udp:// offer addr %q (dialed=%v)", a, dialed)
		}
	}
	if len(dialed) == 0 {
		t.Fatalf("expected tcp:// control addr to be attempted")
	}
}

func TestDialRelayBridgeURLs_BoundsBlackholeAndFallsBackToUDP(t *testing.T) {
	ca, err := identity.GenerateCA("relay-failover-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	relayID := issueReverseTestIdentity(t, ca, "relay-seed", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	peerAID := issueReverseTestIdentity(t, ca, "peer-a", identity.TierMember, nil)
	peerCID := issueReverseTestIdentity(t, ca, "peer-c", identity.TierMember, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Start a real dual-stack Relay node.
	relayNode, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "relay-failover-test",
		NodeName:    "relay-seed",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0"},
			{Addr: "udp://127.0.0.1:0"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
	}, nil)
	if err != nil {
		t.Fatalf("new relayNode: %v", err)
	}
	relayNode.AttachIdentity(relayID)
	if err := relayNode.Start(ctx); err != nil {
		t.Fatalf("start relayNode: %v", err)
	}
	defer relayNode.Close()

	var udpRelayURL string
	for _, a := range relayNode.ControlAddrs() {
		if strings.HasPrefix(a, "udp://") {
			udpRelayURL = a
		}
	}
	if udpRelayURL == "" {
		t.Fatalf("expected udp relay URL, got %v", relayNode.ControlAddrs())
	}

	// Simulate a blackholed TCP relay endpoint that accepts TCP SYN and stalls TLS handshake.
	blackholeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	defer blackholeLn.Close()
	go func() {
		for {
			c, aerr := blackholeLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-ctx.Done()
			}(c)
		}
	}()
	blackholeTCPURL := "tcp://" + blackholeLn.Addr().String()

	peerA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "relay-failover-test",
		NodeName:    "peer-a",
		Tier:        model.ClusterTierMember,
	}, nil)
	if err != nil {
		t.Fatalf("new peerA: %v", err)
	}
	peerA.AttachIdentity(peerAID)

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "relay-failover-test",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
	}, nil)
	if err != nil {
		t.Fatalf("new peerC: %v", err)
	}
	peerC.AttachIdentity(peerCID)

	now := time.Now().UTC()
	ticket := &SessionTicket{
		SessionID:    "relay-failover-sess-1",
		IssuerPeerID: relayID.PeerID,
		PeerA:        peerAID.PeerID,
		PeerC:        peerCID.PeerID,
		RelayPeerID:  relayID.PeerID,
		Endpoint:     "service:test",
		IssuedAt:     now,
		ExpiresAt:    now.Add(time.Minute),
	}
	if err := SignSessionTicket(relayID, ticket); err != nil {
		t.Fatalf("SignSessionTicket: %v", err)
	}

	// Peer C joins healthy UDP relay URL while Peer A faces [blackholeTCPURL, udpRelayURL]
	// under a tight 2.4s budget: blackhole TCP must be capped (~1.2s) so Peer A falls back to UDP and pairs.
	errCh := make(chan error, 1)
	go func() {
		c, _, cerr := peerC.dialRelayBridgeURLs(ctx, []string{udpRelayURL}, ticket)
		if c != nil {
			_ = c.Close()
		}
		errCh <- cerr
	}()

	dialCtx, dialCancel := context.WithTimeout(ctx, 2400*time.Millisecond)
	defer dialCancel()
	connA, transport, err := peerA.dialRelayBridgeURLs(dialCtx, []string{blackholeTCPURL, udpRelayURL}, ticket)
	if err != nil {
		t.Fatalf("expected relay failover from blackholed TCP to UDP, got err=%v", err)
	}
	defer connA.Close()
	if transport != "quic" {
		t.Fatalf("expected quic transport after TCP blackhole failover, got %q", transport)
	}
	if cerr := <-errCh; cerr != nil {
		t.Fatalf("peerC relay join failed: %v", cerr)
	}
}
