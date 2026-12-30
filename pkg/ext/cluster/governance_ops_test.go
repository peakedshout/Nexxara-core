package cluster_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func TestGovernanceOps_PolicyReadLeavesKickQuarantineAndResolveDetail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("gov-ops-cluster", 24*time.Hour)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-1", identity.TierSeed, []string{model.ClusterInfraSignal})
	idSignal := issueNodeIdentity(t, ca, "signal-member", identity.TierMember, []string{model.ClusterInfraSignal})
	idEdge := issueNodeIdentity(t, ca, "edge-hk", identity.TierMember, nil)
	idLeaf := issueNodeIdentity(t, ca, "leaf-vip", identity.TierLeaf, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-ops-cluster",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
			ACLs: []model.ClusterACLRule{
				{
					ID:              "vip-rule",
					SubjectTags:     []string{"vip"},
					AllowExports:    []string{"egress:hk"},
					AllowTempExport: true,
					Quota:           "50Mbps",
				},
			}},
	}, nil)
	if err != nil {
		t.Fatalf("new seed: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("start seed: %v", err)
	}
	defer seed.Close()

	seedSpec := []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: []string{seed.ControlAddr()}}}

	signalMember, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-ops-cluster",
		NodeName:    "signal-member",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{Seeds: seedSpec,
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15},
	}, nil)
	if err != nil {
		t.Fatalf("new signalMember: %v", err)
	}
	signalMember.AttachIdentity(idSignal)
	if err := signalMember.Start(ctx); err != nil {
		t.Fatalf("start signalMember: %v", err)
	}
	defer signalMember.Close()

	edgeHK, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-ops-cluster",
		NodeName:    "edge-hk",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Exports:         []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "hk", EndpointKey: "out-hk", Tags: []string{"hk"}}},
			Tags:            []string{"hk"},
			DataEndpoints:   []model.ClusterEndpoint{{Name: "mesh", Transport: "cluster", EndpointKey: "out-hk"}},
			Seeds:           seedSpec,
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15},
	}, nil)
	if err != nil {
		t.Fatalf("new edgeHK: %v", err)
	}
	edgeHK.AttachIdentity(idEdge)
	if err := edgeHK.Start(ctx); err != nil {
		t.Fatalf("start edgeHK: %v", err)
	}
	defer edgeHK.Close()

	leaf, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-ops-cluster",
		NodeName:    "leaf-vip",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"vip"},
			Seeds:           seedSpec,
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15},
	}, nil)
	if err != nil {
		t.Fatalf("new leaf: %v", err)
	}
	leaf.AttachIdentity(idLeaf)
	if err := leaf.Start(ctx); err != nil {
		t.Fatalf("start leaf: %v", err)
	}
	defer leaf.Close()

	// Wait for convergence + leaf ReverseRpc attachment.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		seed.SyncNow(ctx)
		signalMember.SyncNow(ctx)
		edgeHK.SyncNow(ctx)
		leaf.SyncNow(ctx)
		leaves, _ := seed.Leaves()
		if len(leaves) == 1 && leaves[0].ViaReverseRPC && len(leaves[0].AuthorizedExports) > 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	// --- Policy Read ---
	seedPol, err := seed.Policy()
	if err != nil || seedPol.Version != 1 || len(seedPol.ACLs) != 1 || seedPol.ACLs[0].ID != "vip-rule" {
		t.Fatalf("unexpected seed policy: %+v err=%v", seedPol, err)
	}
	memberPol, err := signalMember.Policy()
	if err != nil || memberPol.Version != 1 || len(memberPol.ACLs) != 1 {
		t.Fatalf("expected member to read synced policy v1, got %+v err=%v", memberPol, err)
	}
	if _, err := leaf.Policy(); !errors.Is(err, cluster.ErrPolicyReadDenied) {
		t.Fatalf("expected ErrPolicyReadDenied on leaf, got %v", err)
	}

	// --- ResolveDetail ---
	detail, err := seed.ResolveDetail("egress:hk", "lowest_rtt")
	if err != nil {
		t.Fatalf("ResolveDetail failed: %v", err)
	}
	if detail.Selected == nil || detail.Selected.PeerID != edgeHK.LocalPeerID() {
		t.Fatalf("expected edgeHK selected, got %+v", detail.Selected)
	}
	if detail.MatchedExport == nil || detail.MatchedExport.Name != "hk" || detail.MatchedExport.EndpointKey != "out-hk" {
		t.Fatalf("expected matchedExport hk/out-hk, got %+v", detail.MatchedExport)
	}
	if detail.InferredMode != "relay_only" {
		t.Fatalf("expected inferredMode=relay_only for outbound_only cluster peer, got %q", detail.InferredMode)
	}
	if len(detail.Candidates) != 1 || !detail.Candidates[0].Selected {
		t.Fatalf("unexpected candidates: %+v", detail.Candidates)
	}

	// --- Leaves visibility, access control, Kick + Reconnect Quarantine + Unban ---
	if err := leaf.RegisterTempExport(ctx, model.ClusterExport{Kind: model.ClusterExportService, Name: "dev-http", Port: 8080}); err != nil {
		t.Fatalf("leaf RegisterTempExport failed: %v", err)
	}
	leaves, err := seed.Leaves()
	if err != nil || len(leaves) != 1 {
		t.Fatalf("expected 1 attached leaf on seed, got %+v err=%v", leaves, err)
	}
	if leaves[0].PeerID != leaf.LocalPeerID() || !leaves[0].ViaReverseRPC || leaves[0].Quota != "50Mbps" || len(leaves[0].TempExports) != 1 {
		t.Fatalf("unexpected leaf session view: %+v", leaves[0])
	}
	if _, err := edgeHK.Leaves(); !errors.Is(err, cluster.ErrLeafAdminDenied) {
		t.Fatalf("expected ErrLeafAdminDenied on pure member, got %v", err)
	}
	if _, err := leaf.Leaves(); !errors.Is(err, cluster.ErrLeafAdminDenied) {
		t.Fatalf("expected ErrLeafAdminDenied on leaf, got %v", err)
	}

	// Register an external admission hook (representing pkg/ext/admission or external auth plugin)
	// blocking leaf, then invoke pure KickLeaf primitive to tear down its active session.
	var blocked atomic.Bool
	blocked.Store(true)
	unregAdmit := kernel.DefaultRegistry().RegisterPeerAdmission("test-block-leaf", func(req kernel.PeerAdmissionRequest) kernel.PeerAdmissionDecision {
		if blocked.Load() && req.PeerID == leaf.LocalPeerID() {
			return kernel.PeerAdmissionDecision{Allowed: false, Reason: "blacklisted by admission plugin"}
		}
		return kernel.PeerAdmissionDecision{Allowed: true}
	})
	defer unregAdmit()

	disconnected, err := seed.KickLeaf(leaf.LocalPeerID())
	if err != nil || !disconnected {
		t.Fatalf("KickLeaf failed: disconnected=%v err=%v", disconnected, err)
	}

	// Confirm leaf is immediately gone AND cannot reconnect while blocked by PeerAdmissionHook!
	leavesAfterKick, err := seed.Leaves()
	if err != nil || len(leavesAfterKick) != 0 {
		t.Fatalf("expected 0 leaves immediately after kick, got %+v", leavesAfterKick)
	}
	for range 4 {
		leaf.SyncNow(ctx)
		time.Sleep(150 * time.Millisecond)
	}
	leavesDuringBan, _ := seed.Leaves()
	if len(leavesDuringBan) != 0 {
		t.Fatalf("blocked leaf must NOT be allowed to reconnect while admission hook denies it, got %+v", leavesDuringBan)
	}

	// Also verify a leaf trying to land on signalMember while denied by admission cannot obtain a grant!
	leafViaCoord, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gov-ops-cluster",
		NodeName:    "leaf-vip",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"vip"},
			Seeds:           []model.ClusterSeedSpec{{PeerID: signalMember.LocalPeerID(), Addrs: []string{signalMember.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("new leafViaCoord: %v", err)
	}
	leafViaCoord.AttachIdentity(idLeaf)
	if err := leafViaCoord.Start(ctx); err != nil {
		t.Fatalf("start leafViaCoord: %v", err)
	}
	leafViaCoord.SyncNow(ctx)
	if leafViaCoord.ActiveGrant() != nil {
		t.Fatalf("blocked leaf must NOT receive a grant via another member(signal)!")
	}
	_ = leafViaCoord.Close()

	// Lift block in admission hook -> leaf reconnects cleanly!
	blocked.Store(false)
	deadline = time.Now().Add(6 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		leaf.SyncNow(ctx)
		ls, _ := seed.Leaves()
		if len(ls) == 1 && ls[0].PeerID == leaf.LocalPeerID() {
			reconnected = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("expected leaf to reconnect cleanly after admission hook allows it")
	}
}

func TestLeafLiveExport_AutoTempExport_MultiExport_DataTraffic_And_ACLToggle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("leaf-live-export-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	idSeed := issueNodeIdentity(t, ca, "seed-1", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	idMember := issueNodeIdentity(t, ca, "member-a", identity.TierMember, nil)
	idLeaf := issueNodeIdentity(t, ca, "leaf-share", identity.TierLeaf, nil)

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-live-export-mesh",
		NodeName:    "seed-1",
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
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
			ACLs: []model.ClusterACLRule{
				{
					ID:              "dev-leaf",
					SubjectTags:     []string{"dev"},
					AllowExports:    []string{"service:*"},
					AllowTempExport: false, // starts denied; will be toggled on live
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("new seed: %v", err)
	}
	seed.AttachIdentity(idSeed)
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("start seed: %v", err)
	}
	defer seed.Close()

	member, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-live-export-mesh",
		NodeName:    "member-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new member: %v", err)
	}
	member.AttachIdentity(idMember)
	if err := member.Start(ctx); err != nil {
		t.Fatalf("start member: %v", err)
	}
	defer member.Close()

	leaf, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-live-export-mesh",
		NodeName:    "leaf-share",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Tags:            []string{"dev"},
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new leaf: %v", err)
	}
	leaf.AttachIdentity(idLeaf)
	if err := leaf.Start(ctx); err != nil {
		t.Fatalf("start leaf: %v", err)
	}
	defer leaf.Close()

	waitUntil := func(timeout time.Duration, desc string, cond func() bool) {
		t.Helper()
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			member.SyncNow(ctx)
			leaf.SyncNow(ctx)
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	waitUntil(6*time.Second, "leaf attached via ReverseRpc and member synced", func() bool {
		ls, err := seed.Leaves()
		return err == nil && len(ls) == 1 && ls[0].ViaReverseRPC && leaf.ActiveGrant() != nil
	})

	startEcho := func(endpoint string, prefix []byte) net.Listener {
		t.Helper()
		ln, lerr := leaf.DataBus().ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: endpoint})
		if lerr != nil {
			t.Fatalf("leaf ListenStream(%s): %v", endpoint, lerr)
		}
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 256)
					n, rerr := conn.Read(buf)
					if rerr != nil || n == 0 {
						return
					}
					_, _ = conn.Write(append(append([]byte(nil), prefix...), buf[:n]...))
				}(c)
			}
		}()
		return ln
	}

	// 1. Start TWO live service listeners on leaf while Seed ACL has allowTempExport=false.
	ln1 := startEcho("service:leaf-echo-1", []byte("L1:"))
	defer ln1.Close()
	ln2 := startEcho("service:leaf-echo-2", []byte("L2:"))
	defer ln2.Close()

	leaf.SyncNow(ctx)
	time.Sleep(150 * time.Millisecond)
	if ls, _ := seed.Leaves(); len(ls) != 1 || len(ls[0].TempExports) != 0 {
		t.Fatalf("expected 0 tempExports while allowTempExport=false, got %+v", ls)
	}
	if _, err := member.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "service:leaf-echo-1"}); err == nil {
		t.Fatal("expected dial to denied leaf temp export to fail")
	}

	// 2. Enable allowTempExport=true on Seed ACL -> leaf auto-registers BOTH exports on sync
	//    without ever writing to the global backbone CRDT directory.
	if err := seed.SetACLs([]model.ClusterACLRule{
		{
			ID:              "dev-leaf",
			SubjectTags:     []string{"dev"},
			AllowExports:    []string{"service:*"},
			AllowTempExport: true,
		},
	}); err != nil {
		t.Fatalf("seed SetACLs(allowTempExport=true): %v", err)
	}
	waitUntil(6*time.Second, "leaf auto-registered 2 tempExports on Seed", func() bool {
		ls, err := seed.Leaves()
		return err == nil && len(ls) == 1 && len(ls[0].TempExports) == 2
	})
	for _, n := range member.Nodes() {
		if n.PeerID == leaf.LocalPeerID() {
			t.Fatalf("leaf must NEVER enter member's global backbone CRDT route table")
		}
	}

	// 3. Member dials BOTH leaf services end-to-end and verifies live data traffic!
	dialEcho := func(target, payload, want string) {
		t.Helper()
		c, derr := member.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: target})
		if derr != nil {
			t.Fatalf("member DialStream(%s) failed: %v", target, derr)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, werr := c.Write([]byte(payload)); werr != nil {
			t.Fatalf("write(%s): %v", target, werr)
		}
		got, rerr := io.ReadAll(c)
		if rerr != nil {
			t.Fatalf("read(%s): %v", target, rerr)
		}
		if !bytes.Equal(got, []byte(want)) {
			t.Fatalf("echo(%s) got %q want %q", target, string(got), want)
		}
	}
	dialEcho("service:leaf-echo-1", "hello-1", "L1:hello-1")
	dialEcho("service:leaf-echo-2", "hello-2", "L2:hello-2")

	// 4. Closing ln1 removes ONLY service:leaf-echo-1 from Seed while keeping service:leaf-echo-2 live.
	_ = ln1.Close()
	waitUntil(6*time.Second, "closing ln1 removes leaf-echo-1 and retains leaf-echo-2", func() bool {
		ls, err := seed.Leaves()
		return err == nil && len(ls) == 1 && len(ls[0].TempExports) == 1 && ls[0].TempExports[0].Name == "leaf-echo-2"
	})
	dialEcho("service:leaf-echo-2", "still-alive", "L2:still-alive")

	// 5. Disabling allowTempExport on Seed immediately prunes remaining tempExports in 0ms.
	if err := seed.SetACLs([]model.ClusterACLRule{
		{
			ID:              "dev-leaf",
			SubjectTags:     []string{"dev"},
			AllowExports:    []string{"service:*"},
			AllowTempExport: false,
		},
	}); err != nil {
		t.Fatalf("seed SetACLs(allowTempExport=false): %v", err)
	}
	if ls, _ := seed.Leaves(); len(ls) != 1 || len(ls[0].TempExports) != 0 {
		t.Fatalf("expected immediate tempExport pruning after ACL disabled allowTempExport, got %+v", ls)
	}
	if _, err := member.DataBus().DialStream(ctx, nxtransport.DialOptions{Target: "service:leaf-echo-2"}); err == nil {
		t.Fatal("expected dial to revoked leaf temp export to fail")
	}
}

func TestLeafTempExport_SerializedReload_MultiSeedRenewal_ManualCoexist_And_LeaveCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("leaf-multi-seed-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	idSeed1 := issueNodeIdentity(t, ca, "seed-1", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	idSeed2 := issueNodeIdentity(t, ca, "seed-2", identity.TierSeed, []string{model.ClusterInfraSignal, model.ClusterInfraRelay})
	idLeaf := issueNodeIdentity(t, ca, "leaf-ha", identity.TierLeaf, nil)

	acls := []model.ClusterACLRule{
		{
			ID:              "dev-leaf",
			SubjectTags:     []string{"dev"},
			AllowExports:    []string{"service:*"},
			AllowTempExport: true,
		},
	}

	seed1, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-multi-seed-mesh",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
			ACLs:            acls,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new seed1: %v", err)
	}
	seed1.AttachIdentity(idSeed1)
	if err := seed1.Start(ctx); err != nil {
		t.Fatalf("start seed1: %v", err)
	}
	defer seed1.Close()

	seed2, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-multi-seed-mesh",
		NodeName:    "seed-2",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed1.LocalPeerID(), Addrs: seed1.ControlAddrs()}},
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
			ACLs:            acls,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new seed2: %v", err)
	}
	seed2.AttachIdentity(idSeed2)
	if err := seed2.Start(ctx); err != nil {
		t.Fatalf("start seed2: %v", err)
	}
	defer seed2.Close()

	// Configure reverseLink.mode=single so seed2 has NO ReverseRpc slot for leaf;
	// this explicitly tests secondary-seed renewal and graceful Leave(ctx) cleanup.
	leaf, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-multi-seed-mesh",
		NodeName:    "leaf-ha",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Tags: []string{"dev"},
			Seeds: []model.ClusterSeedSpec{
				{PeerID: seed1.LocalPeerID(), Addrs: seed1.ControlAddrs()},
				{PeerID: seed2.LocalPeerID(), Addrs: seed2.ControlAddrs()},
			},
			ReverseLink:     &model.ClusterReverseLinkPolicy{Mode: "single"},
			SyncIntervalSec: 1,
			LeaseTTLSeconds: 15,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new leaf: %v", err)
	}
	leaf.AttachIdentity(idLeaf)
	if err := leaf.Start(ctx); err != nil {
		t.Fatalf("start leaf: %v", err)
	}
	defer leaf.Close()

	waitCond := func(timeout time.Duration, desc string, cond func() bool) {
		t.Helper()
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			seed1.SyncNow(ctx)
			seed2.SyncNow(ctx)
			leaf.SyncNow(ctx)
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	waitCond(6*time.Second, "leaf attached to seed1", func() bool {
		ls, err := seed1.Leaves()
		return err == nil && len(ls) == 1 && ls[0].ViaReverseRPC
	})

	// 1. Finding 3: manual RegisterTempExport must survive subsequent live ListenStream + SyncNow.
	if err := leaf.RegisterTempExport(ctx, model.ClusterExport{Kind: model.ClusterExportService, Name: "manual-api", Port: 9001}); err != nil {
		t.Fatalf("RegisterTempExport(manual-api): %v", err)
	}

	// 2. Finding 1: rapid concurrent close/re-open listener reload bursts must converge monotonically
	//    to the final active listener without an out-of-order empty snapshot wiping exports.
	var activeLn net.Listener
	for round := 0; round < 6; round++ {
		if activeLn != nil {
			_ = activeLn.Close()
		}
		var lerr error
		activeLn, lerr = leaf.DataBus().ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "service:reload-svc"})
		if lerr != nil {
			t.Fatalf("round %d ListenStream: %v", round, lerr)
		}
	}
	defer activeLn.Close()

	hasExportNames := func(drv *cluster.FederationDriver, want ...string) bool {
		// Verify both via ResolveDetail (works even when seed2 has no ReverseRpc/leafPeers entry).
		for _, target := range want {
			det, err := drv.ResolveDetail(target, "")
			if err != nil || det == nil || det.Selected == nil || det.Selected.PeerID != leaf.LocalPeerID() {
				return false
			}
		}
		return true
	}

	// Verify BOTH seed1 and seed2 have BOTH "service:manual-api" and "service:reload-svc"!
	waitCond(6*time.Second, "both seed1 and seed2 have manual-api and reload-svc", func() bool {
		return hasExportNames(seed1, "service:manual-api", "service:reload-svc") &&
			hasExportNames(seed2, "service:manual-api", "service:reload-svc")
	})

	// 3. Finding 2: graceful Leave(ctx) clears tempExports on BOTH seed1 and seed2 (even seed2 without ReverseRpc!).
	if err := leaf.Leave(ctx); err != nil {
		t.Fatalf("leaf Leave: %v", err)
	}
	for name, drv := range map[string]*cluster.FederationDriver{"seed1": seed1, "seed2": seed2} {
		for _, target := range []string{"service:manual-api", "service:reload-svc"} {
			if _, err := drv.ResolveDetail(target, ""); err == nil {
				t.Fatalf("expected %s to clear %s immediately on leaf Leave(ctx)", name, target)
			}
		}
	}
}
