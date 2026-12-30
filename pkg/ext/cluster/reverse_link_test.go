package cluster

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func issueReverseTestIdentity(t *testing.T, ca *identity.ClusterCA, name, tier string, infra []string) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate(%s): %v", name, err)
	}
	certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert(%s): %v", name, err)
	}
	if err := id.AttachClusterCert(certPEM, ca.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert(%s): %v", name, err)
	}
	return id
}

func TestReverseLink_SingleDualStackSeed_DualActiveFailoverHotReloadAndKick(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("dual-rev-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueReverseTestIdentity(t, ca, "seed-dual", identity.TierSeed, []string{model.ClusterInfraSignal})
	idMem := issueReverseTestIdentity(t, ca, "member-out", identity.TierMember, nil)

	// Seed listens on BOTH TCP and UDP (dual-stack).
	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "dual-rev-mesh",
		NodeName:    "seed-dual",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0"},
			{Addr: "udp://127.0.0.1:0"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 5,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  5,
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

	seedAddrs := seed.ControlAddrs()
	if len(seedAddrs) != 2 {
		t.Fatalf("expected 2 dual-stack seed ControlAddrs, got %v", seedAddrs)
	}

	mem, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "dual-rev-mesh",
		NodeName:    "member-out",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Visibility:      "summary",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seedAddrs}},
			LeaseTTLSeconds: 5,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  5,
			// Default ReverseLink nil => mode: auto => dual TCP + QUIC active/standby on single dual-stack Seed.
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver mem: %v", err)
	}
	mem.AttachIdentity(idMem)
	if err := mem.Start(ctx); err != nil {
		t.Fatalf("Start mem: %v", err)
	}
	defer mem.Close()

	waitSlotCount := func(want int, label string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if seed.reversePeerSlotCount(mem.LocalPeerID()) == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s: timed out waiting for reversePeerSlotCount==%d, got %d", label, want, seed.reversePeerSlotCount(mem.LocalPeerID()))
	}

	// 1. Default "auto" mode must establish BOTH TCP and QUIC ReverseRpc slots concurrently.
	waitSlotCount(2, "initial dual-stack attach")

	// Verify both distinct transports ("tcp" and "udp") are active on the Seed.
	seed.revMu.RLock()
	transports := map[string]bool{}
	for _, s := range seed.reversePeers[mem.LocalPeerID()] {
		transports[s.transport] = true
	}
	seed.revMu.RUnlock()
	if !transports["tcp"] || !transports["udp"] {
		t.Fatalf("expected both tcp and udp ReverseRpc slots, got %v", transports)
	}

	// 2. Kill the Primary ReverseRpc slot forcefully on Seed -> QueryNodeSummary MUST seamlessly
	//    fail over to Standby with zero error, and the broken Primary slot must auto-reconnect to 2 slots.
	seed.revMu.RLock()
	primarySlot := seed.reversePeers[mem.LocalPeerID()][0]
	seed.revMu.RUnlock()
	close(primarySlot.kickCh)

	sum, err := seed.QueryNodeSummary(ctx, mem.LocalPeerID())
	if err != nil || sum == nil || sum.PeerID != mem.LocalPeerID() {
		t.Fatalf("expected seamless QueryNodeSummary failover over standby ReverseRpc, got sum=%+v err=%v", sum, err)
	}
	waitSlotCount(2, "primary auto-reconnect after drop")

	// 3. Hot-reload policy to mode="single": Standby must detach cleanly leaving strictly 1 slot.
	rt := mem.runtimeConfig()
	rt.ReverseLink = &model.ClusterReverseLinkPolicy{Mode: "single", PreferTransport: "udp"}
	if _, err := mem.UpdateRuntimeConfig(rt); err != nil {
		t.Fatalf("UpdateRuntimeConfig(single): %v", err)
	}
	waitSlotCount(1, "hot-reload to single mode")

	// Verify preferTransport="udp" selected UDP as the active ReverseRpc transport.
	deadline := time.Now().Add(5 * time.Second)
	gotUDP := false
	for time.Now().Before(deadline) {
		seed.revMu.RLock()
		slots := seed.reversePeers[mem.LocalPeerID()]
		if len(slots) == 1 && slots[0].transport == "udp" {
			gotUDP = true
		}
		seed.revMu.RUnlock()
		if gotUDP {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !gotUDP {
		t.Fatalf("expected preferTransport=udp to attach udp ReverseRpc slot")
	}

	// 4. Hot-reload policy to mode="cross_anchor": with only 1 dual-stack Seed, must stay at 1 slot.
	rt = mem.runtimeConfig()
	rt.ReverseLink = &model.ClusterReverseLinkPolicy{Mode: "cross_anchor", PreferTransport: "udp"}
	if _, err := mem.UpdateRuntimeConfig(rt); err != nil {
		t.Fatalf("UpdateRuntimeConfig(cross_anchor): %v", err)
	}
	time.Sleep(400 * time.Millisecond)
	if got := seed.reversePeerSlotCount(mem.LocalPeerID()); got != 1 {
		t.Fatalf("expected mode=cross_anchor with 1 dual-stack seed to keep 1 slot, got %d", got)
	}

	// 5. Hot-reload back to mode="dual": Standby must spin back up to 2 slots.
	rt = mem.runtimeConfig()
	rt.ReverseLink = &model.ClusterReverseLinkPolicy{Mode: "dual", PreferTransport: "tcp"}
	if _, err := mem.UpdateRuntimeConfig(rt); err != nil {
		t.Fatalf("UpdateRuntimeConfig(dual): %v", err)
	}
	waitSlotCount(2, "hot-reload back to dual mode")

	// 6. DisconnectPeerLocal must evict ALL slots immediately.
	if kicked := seed.DisconnectPeerLocal(mem.LocalPeerID(), "test-dual-kick"); !kicked {
		t.Fatalf("expected DisconnectPeerLocal to report disconnected")
	}
	if got := seed.reversePeerSlotCount(mem.LocalPeerID()); got != 0 {
		t.Fatalf("expected 0 reverse slots immediately after DisconnectPeerLocal, got %d", got)
	}
}

func TestReverseLink_CrossAnchorHA_DualSeedZeroGapFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("cross-anchor-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed1 := issueReverseTestIdentity(t, ca, "seed-1", identity.TierSeed, []string{model.ClusterInfraSignal})
	idSeed2 := issueReverseTestIdentity(t, ca, "seed-2", identity.TierSeed, []string{model.ClusterInfraSignal})
	idMem := issueReverseTestIdentity(t, ca, "member-ha", identity.TierMember, nil)

	startSeed := func(name string, id *identity.Identity) *FederationDriver {
		s, serr := NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "cross-anchor-mesh",
			NodeName:    name,
			Tier:        model.ClusterTierSeed,
			Listen: []model.ListenEndpointConfig{
				{Addr: "tcp://127.0.0.1:0"},
				{Addr: "udp://127.0.0.1:0"},
			},
			Capabilities: &model.ClusterCapabilitiesConfig{
				Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			},
			Runtime: &model.ClusterRuntimeConfig{
				Reachability:    "public",
				LeaseTTLSeconds: 5,
				SyncIntervalSec: 1,
				SeedLostTTLSec:  5,
			},
		}, nil)
		if serr != nil {
			t.Fatalf("NewFederationDriver %s: %v", name, serr)
		}
		s.AttachIdentity(id)
		if serr := s.Start(ctx); serr != nil {
			t.Fatalf("Start %s: %v", name, serr)
		}
		return s
	}

	seed1 := startSeed("seed-1", idSeed1)
	defer seed1.Close()
	seed2 := startSeed("seed-2", idSeed2)
	defer seed2.Close()

	mem, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "cross-anchor-mesh",
		NodeName:    "member-ha",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability: "outbound_only",
			Visibility:   "summary",
			ReverseLink:  &model.ClusterReverseLinkPolicy{Mode: "cross_anchor"},
			Seeds: []model.ClusterSeedSpec{
				{PeerID: seed1.LocalPeerID(), Addrs: seed1.ControlAddrs()},
				{PeerID: seed2.LocalPeerID(), Addrs: seed2.ControlAddrs()},
			},
			LeaseTTLSeconds: 5,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  5,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver mem: %v", err)
	}
	mem.AttachIdentity(idMem)
	if err := mem.Start(ctx); err != nil {
		t.Fatalf("Start mem: %v", err)
	}
	defer mem.Close()

	// Both seed-1 (primary) and seed-2 (standby) must hold 1 ReverseRpc slot each.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if seed1.reversePeerSlotCount(mem.LocalPeerID()) == 1 && seed2.reversePeerSlotCount(mem.LocalPeerID()) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if seed1.reversePeerSlotCount(mem.LocalPeerID()) != 1 || seed2.reversePeerSlotCount(mem.LocalPeerID()) != 1 {
		t.Fatalf("expected 1 reverse slot on each seed, got seed1=%d seed2=%d",
			seed1.reversePeerSlotCount(mem.LocalPeerID()), seed2.reversePeerSlotCount(mem.LocalPeerID()))
	}

	// Shut down seed-1 completely: seed-2 MUST immediately reach member-ha with zero reconnect wait.
	_ = seed1.Close()
	sum, err := seed2.QueryNodeSummary(ctx, mem.LocalPeerID())
	if err != nil || sum == nil || sum.PeerID != mem.LocalPeerID() {
		t.Fatalf("expected immediate QueryNodeSummary via standby seed-2 after seed-1 shutdown, got sum=%+v err=%v", sum, err)
	}
}

func TestReverseLinkPolicy_Validation(t *testing.T) {
	if _, err := (&model.ClusterReverseLinkPolicy{Mode: "bogus"}).Normalize(); err == nil || !strings.Contains(err.Error(), "reverseLink.mode") {
		t.Fatalf("expected invalid mode error, got %v", err)
	}
	if _, err := (&model.ClusterReverseLinkPolicy{PreferTransport: "sctp"}).Normalize(); err == nil || !strings.Contains(err.Error(), "reverseLink.preferTransport") {
		t.Fatalf("expected invalid preferTransport error, got %v", err)
	}
	p, err := (&model.ClusterReverseLinkPolicy{Mode: " CROSS_ANCHOR ", PreferTransport: " UDP "}).Normalize()
	if err != nil || p.Mode != "cross_anchor" || p.PreferTransport != "udp" {
		t.Fatalf("unexpected normalized policy: p=%+v err=%v", p, err)
	}
}
