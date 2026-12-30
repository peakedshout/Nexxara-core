package cluster_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func makeSignedSeedRecord(t *testing.T, id *identity.Identity, epoch int64, seq uint64, updatedAt time.Time, leaseTTLSec int) *model.ClusterRouteRecord {
	t.Helper()
	rec := &model.ClusterRouteRecord{
		PeerID:      id.PeerID,
		ClusterName: "liveness-test",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		Infra:       []string{model.ClusterInfraSignal},
		Epoch:       epoch,
		Seq:         seq,
		LeaseTTLSec: leaseTTLSec,
		State:       model.ClusterNodeOnline,
		UpdatedAt:   updatedAt,
	}
	if err := cluster.SignRouteRecord(id, rec); err != nil {
		t.Fatalf("SignRouteRecord: %v", err)
	}
	return rec
}

func TestRouteTable_SeedLiveness_ClockSkewImmunityAndLeaseAlignment(t *testing.T) {
	seedBehindID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate seedBehindID: %v", err)
	}
	seedAheadID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate seedAheadID: %v", err)
	}
	memberID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate memberID: %v", err)
	}

	const seedLostTTL = 60 * time.Second
	const leaseTTLSec = 30

	t0 := time.Now()

	// Case A: Seed wall clock is 10 minutes BEHIND member.
	rtBehind := cluster.NewRouteTable(memberID.PeerID, nil, nil)
	recBehind := makeSignedSeedRecord(t, seedBehindID, 1, 1, t0.UTC().Add(-10*time.Minute), leaseTTLSec)
	if updated, err := rtBehind.Merge(recBehind, t0); err != nil || !updated {
		t.Fatalf("Merge seedBehind: updated=%v err=%v", updated, err)
	}
	if !rtBehind.HasFreshSeedPulse(t0.Add(15*time.Second), seedLostTTL) {
		t.Fatalf("expected fresh seed pulse despite -10m remote clock skew")
	}

	// Verify leaseTTL (30s) does NOT prematurely mark seed absent or truncate seedLostTTL (60s).
	rtBehind.SweepLeasesWithSeedTTL(t0.Add(35*time.Second), seedLostTTL)
	if rec, ok := rtBehind.Get(seedBehindID.PeerID); !ok || rec.State != model.ClusterNodeOnline {
		t.Fatalf("expected seed to remain ONLINE at 35s (< seedLostTTL 60s), got ok=%v rec=%+v", ok, rec)
	}
	if !rtBehind.HasFreshSeedPulse(t0.Add(55*time.Second), seedLostTTL) {
		t.Fatalf("expected fresh seed pulse at 55s (< seedLostTTL 60s)")
	}

	// Past seedLostTTL (61s), seed transitions to ABSENT and pulse expires.
	rtBehind.SweepLeasesWithSeedTTL(t0.Add(61*time.Second), seedLostTTL)
	if rec, ok := rtBehind.Get(seedBehindID.PeerID); !ok || rec.State != model.ClusterNodeAbsent {
		t.Fatalf("expected seed to become ABSENT past seedLostTTL, got ok=%v rec=%+v", ok, rec)
	}
	if rtBehind.HasFreshSeedPulse(t0.Add(61*time.Second), seedLostTTL) {
		t.Fatalf("expected seed pulse to expire past seedLostTTL (61s)")
	}

	// Case B: Seed wall clock is 10 minutes AHEAD of member.
	rtAhead := cluster.NewRouteTable(memberID.PeerID, nil, nil)
	recAhead := makeSignedSeedRecord(t, seedAheadID, 1, 1, t0.UTC().Add(10*time.Minute), leaseTTLSec)
	if updated, err := rtAhead.Merge(recAhead, t0); err != nil || !updated {
		t.Fatalf("Merge seedAhead: updated=%v err=%v", updated, err)
	}
	if !rtAhead.HasFreshSeedPulse(t0.Add(45*time.Second), seedLostTTL) {
		t.Fatalf("expected fresh seed pulse despite +10m remote clock skew")
	}
	if rtAhead.HasFreshSeedPulse(t0.Add(61*time.Second), seedLostTTL) {
		t.Fatalf("expected +10m ahead seed pulse to still expire locally after 61s")
	}
}

func TestRouteTable_SeedLiveness_StaleRecordReplayDoesNotRenewPulse(t *testing.T) {
	seedID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate seedID: %v", err)
	}
	memberID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate memberID: %v", err)
	}

	const seedLostTTL = 60 * time.Second
	t0 := time.Now()

	rt := cluster.NewRouteTable(memberID.PeerID, nil, nil)
	staleRec := makeSignedSeedRecord(t, seedID, 100, 10, t0.UTC(), 30)
	if updated, err := rt.Merge(staleRec, t0); err != nil || !updated {
		t.Fatalf("initial Merge: updated=%v err=%v", updated, err)
	}

	// Simulate other members continuously re-gossiping the exact same (Epoch=100, Seq=10)
	// Seed record after the Seed has actually gone offline.
	for sec := 5; sec <= 65; sec += 5 {
		now := t0.Add(time.Duration(sec) * time.Second)
		if sec == 20 {
			// Even if the seed was temporarily marked ABSENT locally and another member gossips
			// the stale ONLINE record with the same (Epoch, Seq), lastPulseAt MUST NOT renew.
			rt.MarkSeedAbsent(seedID.PeerID)
		}
		_, err := rt.Merge(staleRec, now)
		if err != nil {
			t.Fatalf("replay Merge at +%ds: %v", sec, err)
		}
	}

	// After 61s without a newer (Epoch, Seq) or direct RPC pulse, HasFreshSeedPulse MUST be false.
	if rt.HasFreshSeedPulse(t0.Add(61*time.Second), seedLostTTL) {
		t.Fatalf("stale Seed record gossip replay artificially renewed lastPulseAt")
	}

	// A strictly newer signed Seed record (Seq=11) DOES prove Seed liveness and renews the pulse.
	freshRec := makeSignedSeedRecord(t, seedID, 100, 11, t0.UTC().Add(-5*time.Minute), 30)
	if updated, err := rt.Merge(freshRec, t0.Add(62*time.Second)); err != nil || !updated {
		t.Fatalf("Merge newer seq=11: updated=%v err=%v", updated, err)
	}
	if !rt.HasFreshSeedPulse(t0.Add(65*time.Second), seedLostTTL) {
		t.Fatalf("expected strictly newer Seed record (Seq=11) to renew fresh pulse")
	}

	// Direct RPC pulse (TouchDirectPulse) restores an ABSENT Seed to ONLINE and renews pulse.
	rt.MarkSeedAbsent(seedID.PeerID)
	rt.TouchDirectPulse(seedID.PeerID, t0.Add(130*time.Second))
	if rec, ok := rt.Get(seedID.PeerID); !ok || rec.State != model.ClusterNodeOnline {
		t.Fatalf("expected TouchDirectPulse to restore ABSENT seed to ONLINE, got ok=%v rec=%+v", ok, rec)
	}
	if !rt.HasFreshSeedPulse(t0.Add(140*time.Second), seedLostTTL) {
		t.Fatalf("expected TouchDirectPulse to refresh HasFreshSeedPulse")
	}
}

func TestFederationDriver_PersistentControlSession_ReuseAndFlappingResistance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("liveness-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-1", identity.TierSeed, []string{model.ClusterInfraSignal})
	idMember := issueNodeIdentity(t, ca, "member-1", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "liveness-mesh",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			LeaseTTLSeconds: 2,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  4},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seed: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("Start seed: %v", err)
	}
	defer seed.Close()

	member, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "liveness-mesh",
		NodeName:    "member-1",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: []string{seed.ControlAddr()}}},
			LeaseTTLSeconds: 2,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  4},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver member: %v", err)
	}
	member.AttachIdentity(idMember)
	if err := member.Start(ctx); err != nil {
		t.Fatalf("Start member: %v", err)
	}
	defer member.Close()

	// 1. Verify persistent control session reuse across multiple syncs and PingPeer probes.
	dialsAfterStart := member.PoolDialCount()
	if dialsAfterStart == 0 {
		t.Fatalf("expected at least 1 initial control dial on Start")
	}
	for i := 0; i < 5; i++ {
		member.SyncNow(ctx)
	}
	for i := 0; i < 3; i++ {
		pid, rttMs, perr := member.PingPeer(ctx, seed.ControlAddr())
		if perr != nil {
			t.Fatalf("PingPeer #%d failed: %v", i, perr)
		}
		if pid != seed.LocalPeerID() || rttMs <= 0 {
			t.Fatalf("PingPeer #%d unexpected result: pid=%q rttMs=%d", i, pid, rttMs)
		}
	}
	if got := member.PoolDialCount(); got != dialsAfterStart {
		t.Fatalf("expected persistent session reuse with dial count staying %d, got %d", dialsAfterStart, got)
	}
	if member.IsDegraded() {
		t.Fatalf("expected healthy member to be non-degraded")
	}

	// 2. Inject transient WAN outage (shorter than SeedLostTTL=4s): member MUST NOT flap to degraded.
	var cut atomic.Bool
	cut.Store(true)
	member.SetDialFilter(func(addr string) error {
		if cut.Load() {
			return errors.New("simulated transient packet loss")
		}
		return nil
	})
	seed.SetDialFilter(func(addr string) error {
		if cut.Load() {
			return errors.New("simulated transient packet loss")
		}
		return nil
	})

	// Wait 1.5s (1-2 background sync ticks failed, still well within SeedLostTTL=4s).
	time.Sleep(1500 * time.Millisecond)
	if member.IsDegraded() {
		t.Fatalf("member prematurely flapped to degraded during transient 1.5s packet loss (< 4s SeedLostTTL)")
	}

	// 3. Sustain disconnect past SeedLostTTL (4s): member MUST accurately enter degraded mode.
	degradeDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(degradeDeadline) {
		if member.IsDegraded() {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !member.IsDegraded() {
		t.Fatalf("expected member to enter degraded mode after sustained disconnect past 4s SeedLostTTL")
	}

	// 4. Restore link: background syncLoop auto-recovers without manual intervention.
	cut.Store(false)
	healDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(healDeadline) {
		if !member.IsDegraded() {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if member.IsDegraded() {
		t.Fatalf("expected member to auto-recover out of degraded mode after link restore")
	}
}

func TestFederationDriver_PoolSecurity_KickAndCRLEvictOutboundSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("sec-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-sec", identity.TierSeed, nil)
	idMember := issueNodeIdentity(t, ca, "member-sec", identity.TierMember, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "sec-mesh",
		NodeName:    "seed-sec",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			LeaseTTLSeconds: 10,
			SyncIntervalSec: 10,
			SeedLostTTLSec:  30},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seed: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("Start seed: %v", err)
	}
	defer seed.Close()

	member, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "sec-mesh",
		NodeName:    "member-sec",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: []string{seed.ControlAddr()}}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 10,
			SeedLostTTLSec:  30},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver member: %v", err)
	}
	member.AttachIdentity(idMember)
	if err := member.Start(ctx); err != nil {
		t.Fatalf("Start member: %v", err)
	}
	defer member.Close()

	beforeKickDials := member.PoolDialCount()
	// Local admission kick MUST evict outbound pooled session.
	if kicked := member.DisconnectPeerLocal(seed.LocalPeerID(), "test-kick"); !kicked {
		t.Fatalf("expected DisconnectPeerLocal to evict active outbound pooled session")
	}
	if _, _, err := member.PingPeer(ctx, seed.ControlAddr()); err != nil {
		t.Fatalf("PingPeer after kick failed: %v", err)
	}
	if afterKickDials := member.PoolDialCount(); afterKickDials <= beforeKickDials {
		t.Fatalf("expected fresh dial after kick eviction, before=%d after=%d", beforeKickDials, afterKickDials)
	}

	// Signed CRL revoking seed MUST evict outbound pooled session and block further RPCs.
	crl, err := ca.SignCRL(2, []string{seed.LocalPeerID()})
	if err != nil {
		t.Fatalf("SignCRL: %v", err)
	}
	if err := member.ApplyCRL(crl); err != nil {
		t.Fatalf("ApplyCRL: %v", err)
	}
	if _, _, err := member.PingPeer(ctx, seed.ControlAddr()); err == nil || (!errors.Is(err, cluster.ErrNodeRevoked) && !strings.Contains(err.Error(), "revoked")) {
		t.Fatalf("expected PingPeer to revoked peer to fail with revocation error, got %v", err)
	}
}

func TestFederationDriver_SeedRestartAndReverseRPCAutoReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("reconnect-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-rec", identity.TierSeed, []string{model.ClusterInfraSignal})
	idOutbound := issueNodeIdentity(t, ca, "out-rec", identity.TierMember, nil)
	idNAT := issueNodeIdentity(t, ca, "nat-rec", identity.TierMember, nil)

	startSeed := func(listenAddr string) *cluster.FederationDriver {
		s, serr := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:       true,
			ClusterName:  "reconnect-mesh",
			NodeName:     "seed-rec",
			Tier:         model.ClusterTierSeed,
			Listen:       []model.ListenEndpointConfig{{Addr: listenAddr}},
			Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}},
			Runtime: &model.ClusterRuntimeConfig{
				Reachability:    "public",
				LeaseTTLSeconds: 4,
				SyncIntervalSec: 1,
				SeedLostTTLSec:  4,
			},
		}, nil)
		if serr != nil {
			t.Fatalf("NewFederationDriver seed: %v", serr)
		}
		s.AttachIdentity(idSeed)
		if serr := s.Start(ctx); serr != nil {
			t.Fatalf("Start seed (%s): %v", listenAddr, serr)
		}
		return s
	}

	seed1 := startSeed("tcp://127.0.0.1:0")
	seedAddr := seed1.ControlAddr()
	seedPID := seed1.LocalPeerID()

	outbound, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "reconnect-mesh",
		NodeName:    "out-rec",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedPID, Addrs: []string{seedAddr}}},
			LeaseTTLSeconds: 4,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  4,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver outbound: %v", err)
	}
	outbound.AttachIdentity(idOutbound)
	if err := outbound.Start(ctx); err != nil {
		t.Fatalf("Start outbound: %v", err)
	}
	defer outbound.Close()

	natPeer, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "reconnect-mesh",
		NodeName:    "nat-rec",
		Tier:        model.ClusterTierMember,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "nat",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedPID, Addrs: []string{seedAddr}}},
			LeaseTTLSeconds: 4,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  4,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver natPeer: %v", err)
	}
	natPeer.AttachIdentity(idNAT)
	if err := natPeer.Start(ctx); err != nil {
		t.Fatalf("Start natPeer: %v", err)
	}
	defer natPeer.Close()

	waitAttached := func(s *cluster.FederationDriver, label string) {
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			nodes := s.Nodes()
			outOK, natOK := false, false
			for _, n := range nodes {
				if n.PeerID == outbound.LocalPeerID() && n.ViaReverseRPC && n.State == model.ClusterNodeOnline {
					outOK = true
				}
				if n.PeerID == natPeer.LocalPeerID() && n.ViaReverseRPC && n.State == model.ClusterNodeOnline {
					natOK = true
				}
			}
			if outOK && natOK && !outbound.IsDegraded() && !natPeer.IsDegraded() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: timed out waiting for outbound_only and nat peers to attach via ReverseRpc", label)
	}

	// 1. Both outbound_only and nat (with listen) members must attach via ReverseRpc on initial Seed.
	waitAttached(seed1, "initial seed")

	// 2. Stop Seed completely and wait until both members detect Seed loss (degraded).
	_ = seed1.Close()
	degradeDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(degradeDeadline) {
		if outbound.IsDegraded() && natPeer.IsDegraded() {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !outbound.IsDegraded() || !natPeer.IsDegraded() {
		t.Fatalf("expected both peers to enter degraded mode while seed is down (out=%v nat=%v)", outbound.IsDegraded(), natPeer.IsDegraded())
	}

	// 3. Restart a brand-new Seed on the exact same address: both members must auto-reconnect
	//    sync AND re-attach ReverseRpc without restarting either member.
	seed2 := startSeed(seedAddr)
	defer seed2.Close()
	waitAttached(seed2, "restarted seed")
}
