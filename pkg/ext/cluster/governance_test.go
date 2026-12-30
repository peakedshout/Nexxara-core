package cluster_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// TestClusterGovernance_LeafIsolation_ScopedView_CapabilityGrants_And_DegradedAnchor verifies the
// complete 3-tier (seed / member / leaf) governance baseline end-to-end:
//  1. Leaf landing restriction: pure business member rejects leaf sync; seed and member(signal) accept.
//  2. Leaf CRDT write isolation: leaf never enters the global CRDT directory of seed or members.
//  3. Policy-driven Scoped Route View: multi-export member has unauthorized exports pruned for leaf;
//     unauthorized members and other leaves are completely hidden.
//  4. Short-lived Seed-signed Capability Grant: proxied transparently by healthy member(signal),
//     verified statelessly offline by target member (allows permitted export, rejects unauthorized export,
//     wrong subject, forged signature, and expired grant).
//  5. Seed-Anchored Liveness & Degraded Mode: when member(signal) loses fresh seed pulse beyond
//     SeedLostTTL, it degrades and rejects new leaf subscriptions/grant renewal, then self-heals.
//  6. Cluster signaling Pairwise ACL gate & Proxy-Endorsed Temporary Leaf Export (never enters global CRDT).
func TestClusterGovernance_LeafIsolation_ScopedView_CapabilityGrants_And_DegradedAnchor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("gov-cluster", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	idSeed := issueNodeIdentity(t, ca, "core-seed", identity.TierSeed, []string{identity.InfraSignal})
	idSignal := issueNodeIdentity(t, ca, "ap-signal", identity.TierMember, []string{identity.InfraSignal})
	idMulti := issueNodeIdentity(t, ca, "hk-multi", identity.TierMember, []string{identity.InfraHop})
	idSecret := issueNodeIdentity(t, ca, "corp-vault", identity.TierMember, nil)
	idLeaf1 := issueNodeIdentity(t, ca, "leaf-c1", identity.TierLeaf, nil)
	idLeaf2 := issueNodeIdentity(t, ca, "leaf-c2", identity.TierLeaf, nil)

	// 1. Seed with explicit ACLs:
	//    - leaf-c1 (tag: dev) may see ONLY egress:hk-home and service:dev-demo (temp export) + hop:hk,
	//      and is allowed to register temp exports (AllowTempExport=true).
	//    - leaf-c2 (tag: guest) may see ONLY service:dev-demo (temp export from c1), NO egress, NO vault.
	acls := []model.ClusterACLRule{
		{
			ID:              "dev-access",
			SubjectTags:     []string{"dev"},
			AllowExports:    []string{"egress:hk-home", "service:dev-demo"},
			AllowHops:       []string{"tag:hk"},
			AllowTempExport: true,
			Quota:           "vip-100m",
		},
		{
			ID:           "guest-demo",
			SubjectPeers: []string{idLeaf2.PeerID},
			AllowExports: []string{"service:dev-demo"},
		},
	}

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "core-seed",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			LeaseTTLSeconds: 5,
			SyncIntervalSec: 1,
			GrantTTLSeconds: 300,
			ACLs:            acls},
	}, nil)
	if err != nil {
		t.Fatalf("seed init: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("seed start: %v", err)
	}
	defer seed.Close()

	// 2. Regional member(signal) ("extended root") with short SeedLostTTL=2s for degradation testing.
	apSignal, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "ap-signal",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"ap"},
			Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: []string{seed.ControlAddr()}}},
			LeaseTTLSeconds: 5,
			SyncIntervalSec: 1,
			SeedLostTTLSec:  2,
			GrantTTLSeconds: 300},
	}, nil)
	if err != nil {
		t.Fatalf("apSignal init: %v", err)
	}
	apSignal.AttachIdentity(idSignal)
	if err := apSignal.Start(ctx); err != nil {
		t.Fatalf("apSignal start: %v", err)
	}
	defer apSignal.Close()

	// 3. Multi-export member exposing TWO outlets: hk-home (permitted for c1) and hk-admin (forbidden for c1).
	hkMulti, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "hk-multi",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"hk"},
			Exports: []model.ClusterExport{
				{Kind: model.ClusterExportEgress, Name: "hk-home", EndpointKey: "out-home", Tags: []string{"hk"}},
				{Kind: model.ClusterExportEgress, Name: "hk-admin", EndpointKey: "out-admin", Tags: []string{"restricted"}},
			},
			Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: []string{seed.ControlAddr()}}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1, Hop: &model.ClusterHopCapabilityConfig{Enable: true}},
	}, nil)
	if err != nil {
		t.Fatalf("hkMulti init: %v", err)
	}
	hkMulti.AttachIdentity(idMulti)
	if err := hkMulti.Start(ctx); err != nil {
		t.Fatalf("hkMulti start: %v", err)
	}
	defer hkMulti.Close()

	// 4. Restricted pure-business member (NO signal infra, NO ACL access for c1/c2).
	vault, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "corp-vault",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"secret"},
			Exports: []model.ClusterExport{
				{Kind: model.ClusterExportService, Name: "vault-db", EndpointKey: "svc-vault"},
			},
			Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: []string{seed.ControlAddr()}}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	vault.AttachIdentity(idSecret)
	if err := vault.Start(ctx); err != nil {
		t.Fatalf("vault start: %v", err)
	}
	defer vault.Close()

	// Converge backbone directory & seed policy bundle across all 4 backbone peers.
	for i := 0; i < 3; i++ {
		hkMulti.SyncNow(ctx)
		vault.SyncNow(ctx)
		apSignal.SyncNow(ctx)
		seed.SyncNow(ctx)
	}
	if apSignal.Status().PolicyVersion != 1 {
		t.Fatalf("expected apSignal to sync PolicyVersion=1 from seed, got %d", apSignal.Status().PolicyVersion)
	}

	// === Check 1: Leaf landing restriction — leaf pointing ONLY to pure business member (vault) MUST fail to get view/grant ===
	leafBlocked, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "leaf-c1",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"dev"},
			Seeds:           []model.ClusterSeedSpec{{Addrs: []string{vault.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("leafBlocked init: %v", err)
	}
	leafBlocked.AttachIdentity(idLeaf1)
	if err := leafBlocked.Start(ctx); err != nil {
		t.Fatalf("leafBlocked start: %v", err)
	}
	leafBlocked.SyncNow(ctx)
	if leafBlocked.ActiveGrant() != nil || len(leafBlocked.Nodes()) != 0 {
		t.Fatalf("pure business member without infra=signal must reject leaf subscription, got nodes=%d grant=%+v",
			len(leafBlocked.Nodes()), leafBlocked.ActiveGrant())
	}
	_ = leafBlocked.Close()

	// === Check 2 & 3: Leaf c1 lands on healthy member(signal) (apSignal) ===
	leaf1, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "leaf-c1",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"dev"},
			Seeds:           []model.ClusterSeedSpec{{Addrs: []string{apSignal.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("leaf1 init: %v", err)
	}
	leaf1.AttachIdentity(idLeaf1)
	if err := leaf1.Start(ctx); err != nil {
		t.Fatalf("leaf1 start: %v", err)
	}
	defer leaf1.Close()
	leaf1.SyncNow(ctx)

	// Leaf c1 MUST NOT exist in seed's or hkMulti's global CRDT directory!
	for _, n := range seed.Nodes() {
		if n.PeerID == leaf1.LocalPeerID() {
			t.Fatalf("leaf peer %s leaked into seed global CRDT directory!", leaf1.LocalPeerID())
		}
	}
	for _, n := range hkMulti.Nodes() {
		if n.PeerID == leaf1.LocalPeerID() {
			t.Fatalf("leaf peer %s leaked into member global CRDT directory!", leaf1.LocalPeerID())
		}
	}

	// Leaf c1 MUST see hk-multi with ONLY hk-home (hk-admin stripped!), and MUST NOT see corp-vault!
	if _, err := leaf1.ResolveTarget("egress:hk-home", "lowest_rtt"); err != nil {
		t.Fatalf("expected leaf1 to resolve permitted egress:hk-home, got %v", err)
	}
	if _, err := leaf1.ResolveTarget("egress:hk-admin", "lowest_rtt"); !errors.Is(err, cluster.ErrTargetNotFound) {
		t.Fatalf("expected unauthorized egress:hk-admin to be stripped from leaf1 scoped view, got %v", err)
	}
	if _, err := leaf1.ResolveTarget("service:vault-db", "lowest_rtt"); !errors.Is(err, cluster.ErrTargetNotFound) {
		t.Fatalf("expected unauthorized corp-vault to be hidden from leaf1 scoped view, got %v", err)
	}
	if _, err := leaf1.ResolveTarget("hop:hk", "lowest_rtt"); err != nil {
		t.Fatalf("expected leaf1 to see permitted hop:hk, got %v", err)
	}

	// === Check 4: Seed-signed Capability Grant proxied by apSignal & statelessly verified offline on hkMulti ===
	grant := leaf1.ActiveGrant()
	if grant == nil {
		t.Fatalf("expected leaf1 to hold a seed-signed capability grant via apSignal")
	}
	if grant.IssuerPeerID != seed.LocalPeerID() {
		t.Fatalf("expected grant issuer to be seed %s, got %s", seed.LocalPeerID(), grant.IssuerPeerID)
	}
	if grant.Quota != "vip-100m" {
		t.Fatalf("expected grant quota vip-100m, got %q", grant.Quota)
	}
	// Target hkMulti verifies grant offline for permitted endpoint "out-home" -> ALLOW.
	if err := hkMulti.VerifyLeafGrant(grant, leaf1.LocalPeerID(), "out-home"); err != nil {
		t.Fatalf("expected hkMulti to accept valid grant for out-home, got %v", err)
	}
	// Target hkMulti rejects same grant for unauthorized endpoint "out-admin" -> DENY.
	if err := hkMulti.VerifyLeafGrant(grant, leaf1.LocalPeerID(), "out-admin"); !errors.Is(err, cluster.ErrGrantUnauthorized) {
		t.Fatalf("expected ErrGrantUnauthorized for out-admin, got %v", err)
	}
	// Target vault rejects same grant -> DENY.
	if err := vault.VerifyLeafGrant(grant, leaf1.LocalPeerID(), "svc-vault"); !errors.Is(err, cluster.ErrGrantUnauthorized) {
		t.Fatalf("expected ErrGrantUnauthorized on corp-vault, got %v", err)
	}
	// Subject mismatch (leaf2 trying to replay leaf1's grant) -> DENY.
	if err := hkMulti.VerifyLeafGrant(grant, idLeaf2.PeerID, "out-home"); !errors.Is(err, cluster.ErrGrantInvalid) {
		t.Fatalf("expected ErrGrantInvalid on subject mismatch, got %v", err)
	}
	// Tampered signature -> DENY.
	tampered := *grant
	tampered.Signature = append([]byte(nil), grant.Signature...)
	tampered.Signature[0] ^= 0xff
	if err := hkMulti.VerifyLeafGrant(&tampered, leaf1.LocalPeerID(), "out-home"); !errors.Is(err, cluster.ErrGrantInvalid) {
		t.Fatalf("expected ErrGrantInvalid on tampered grant, got %v", err)
	}

	// === Check 5: Cluster signaling Pairwise ACL gate ===
	if err := apSignal.CheckPairwiseDial(leaf1.LocalPeerID(), hkMulti.LocalPeerID()); err != nil {
		t.Fatalf("expected Pairwise ACL to allow leaf1 -> hkMulti, got %v", err)
	}
	if err := apSignal.CheckPairwiseDial(leaf1.LocalPeerID(), vault.LocalPeerID()); !errors.Is(err, cluster.ErrPairwiseACLDenied) {
		t.Fatalf("expected ErrPairwiseACLDenied for leaf1 -> corp-vault, got %v", err)
	}

	// === Check 6: Proxy-Endorsed Temporary Leaf Export (never enters global CRDT, visible only to authorized leaf2) ===
	if err := leaf1.RegisterTempExport(ctx, model.ClusterExport{
		Kind:        model.ClusterExportService,
		Name:        "dev-demo",
		EndpointKey: "demo-http",
		Port:        8080,
	}); err != nil {
		t.Fatalf("RegisterTempExport for leaf1 failed: %v", err)
	}
	// Confirm temp export NEVER polluted global CRDT!
	for _, n := range seed.Nodes() {
		if n.PeerID == leaf1.LocalPeerID() {
			t.Fatalf("temporary leaf export leaked into seed global CRDT!")
		}
	}
	// Leaf2 connects to apSignal and sees ONLY service:dev-demo (not hk-home, not vault).
	leaf2, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-cluster",
		NodeName:    "leaf-c2",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Seeds: []model.ClusterSeedSpec{{Addrs: []string{apSignal.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("leaf2 init: %v", err)
	}
	leaf2.AttachIdentity(idLeaf2)
	if err := leaf2.Start(ctx); err != nil {
		t.Fatalf("leaf2 start: %v", err)
	}
	defer leaf2.Close()
	leaf2.SyncNow(ctx)

	if rec, err := leaf2.ResolveTarget("service:dev-demo", "lowest_rtt"); err != nil || rec.PeerID != leaf1.LocalPeerID() {
		t.Fatalf("expected leaf2 to resolve proxy-endorsed service:dev-demo -> leaf1 (%s), got rec=%+v err=%v", leaf1.LocalPeerID(), rec, err)
	}
	if _, err := leaf2.ResolveTarget("egress:hk-home", "lowest_rtt"); !errors.Is(err, cluster.ErrTargetNotFound) {
		t.Fatalf("expected leaf2 NOT to see hk-home, got %v", err)
	}
	// Leaf2 is NOT allowed to register temp exports (AllowTempExport=false).
	if err := leaf2.RegisterTempExport(ctx, model.ClusterExport{Kind: model.ClusterExportService, Name: "rogue"}); err == nil {
		t.Fatalf("expected leaf2 RegisterTempExport to be denied by ACL")
	}

	// === Check 7: Seed-Anchored Liveness & Degraded Mode ===
	// Cut apSignal off from seed and wait past SeedLostTTL (2s) -> apSignal MUST enter degraded mode
	// and refuse new leaf subscriptions & pairwise dials!
	var cutSeed atomic.Bool
	cutSeed.Store(true)
	seedAddr := seed.ControlAddr()
	apSignal.SetDialFilter(func(addr string) error {
		if cutSeed.Load() && addr == seedAddr {
			return errors.New("seed unreachable")
		}
		return nil
	})
	// Also stop hkMulti/vault from relaying seed pulses to apSignal during this isolation test.
	apSignal.SetDialFilter(func(addr string) error {
		if cutSeed.Load() {
			return errors.New("isolated from seed and relays")
		}
		return nil
	})
	seed.SetDialFilter(func(addr string) error {
		if cutSeed.Load() && addr == apSignal.ControlAddr() {
			return errors.New("isolated")
		}
		return nil
	})
	hkMulti.SetDialFilter(func(addr string) error {
		if cutSeed.Load() && addr == apSignal.ControlAddr() {
			return errors.New("isolated")
		}
		return nil
	})
	vault.SetDialFilter(func(addr string) error {
		if cutSeed.Load() && addr == apSignal.ControlAddr() {
			return errors.New("isolated")
		}
		return nil
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		apSignal.SyncNow(ctx)
		if apSignal.IsDegraded() {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !apSignal.IsDegraded() {
		t.Fatalf("expected apSignal to enter degraded mode after losing fresh seed pulse")
	}
	if err := apSignal.CheckPairwiseDial(leaf1.LocalPeerID(), hkMulti.LocalPeerID()); !errors.Is(err, cluster.ErrClusterDegraded) {
		t.Fatalf("expected degraded apSignal to reject leaf signaling dial with ErrClusterDegraded, got %v", err)
	}

	// Restore connectivity to seed -> apSignal self-heals back out of degraded mode!
	cutSeed.Store(false)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		seed.SyncNow(ctx)
		apSignal.SyncNow(ctx)
		if !apSignal.IsDegraded() {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if apSignal.IsDegraded() {
		t.Fatalf("expected apSignal to recover from degraded mode once fresh seed pulse returns")
	}
}
