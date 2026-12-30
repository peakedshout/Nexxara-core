package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func TestPeerKickNotice_SignatureAndAntiSpoof(t *testing.T) {
	ca, err := identity.GenerateCA("anti-escape-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-1", identity.TierSeed, []string{identity.InfraSignal})
	idMember := issuePolicyIdentity(t, ca, "member-rogue", identity.TierMember, nil)

	trustedSeeds := map[string]ed25519.PublicKey{
		idSeed.PeerID: append(ed25519.PublicKey(nil), idSeed.PublicKey...),
	}
	now := time.Now().UTC()

	valid := &PeerKickNotice{
		ClusterName:  "anti-escape-mesh",
		TargetPeerID: "peer-target",
		Reason:       "blacklisted",
		IssuedAt:     now,
		ExpiresAt:    now.Add(kickNoticeTTL),
	}
	if err := SignPeerKickNotice(idSeed, valid); err != nil {
		t.Fatalf("SignPeerKickNotice: %v", err)
	}
	if err := VerifyPeerKickNotice(valid, trustedSeeds, "anti-escape-mesh", now); err != nil {
		t.Fatalf("expected valid Seed kick notice to verify, got: %v", err)
	}

	// Tampered target must fail verification.
	tampered := *valid
	tampered.TargetPeerID = "peer-other"
	if err := VerifyPeerKickNotice(&tampered, trustedSeeds, "anti-escape-mesh", now); err == nil {
		t.Fatal("expected tampered kick notice to fail verification")
	}

	// Cluster mismatch must fail verification.
	if err := VerifyPeerKickNotice(valid, trustedSeeds, "wrong-cluster", now); err == nil {
		t.Fatal("expected cluster-mismatched kick notice to fail verification")
	}

	// Expired notice (beyond clock skew grace) must fail verification.
	if err := VerifyPeerKickNotice(valid, trustedSeeds, "anti-escape-mesh", now.Add(kickNoticeTTL+kickClockSkew+time.Second)); err == nil {
		t.Fatal("expected expired kick notice to fail verification")
	}

	// Forged notice signed by a member (not a Seed) must fail verification.
	forged := &PeerKickNotice{
		ClusterName:  "anti-escape-mesh",
		TargetPeerID: "peer-target",
		Reason:       "spoofed",
		IssuedAt:     now,
		ExpiresAt:    now.Add(kickNoticeTTL),
	}
	if err := SignPeerKickNotice(idMember, forged); err != nil {
		t.Fatalf("SignPeerKickNotice member: %v", err)
	}
	if err := VerifyPeerKickNotice(forged, trustedSeeds, "anti-escape-mesh", now); err == nil {
		t.Fatal("expected member-forged kick notice to be rejected")
	}
}

func TestAntiEscape_SeedKickTerminatesActiveP2P_BlocksDirectBypass_AndAllowsPostKickTicket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("kick-escape-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-b", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issuePolicyIdentity(t, ca, "peer-a", identity.TierMember, nil)
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "kick-escape-mesh",
		NodeName:    "seed-b",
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
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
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

	peerA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "kick-escape-mesh",
		NodeName:    "peer-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("start peerA: %v", err)
	}
	defer peerA.Close()

	// Peer C is public so we can ALSO verify direct no-ticket bypass blocking after Seed kick.
	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "kick-escape-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("start peerC: %v", err)
	}
	defer peerC.Close()

	ln := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:secret", nil)
	defer ln.Close()
	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, peerA, peerC}, func() bool {
		_, e1 := seed.ResolveTarget("service:secret", "")
		_, e2 := peerA.ResolveTarget("service:secret", "")
		return e1 == nil && e2 == nil
	})

	// 1. Establish a live P2P stream between A and C and confirm traffic flows.
	liveConn, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:secret",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("initial P2P dial failed: %v", err)
	}
	defer liveConn.Close()
	assertPolicyEcho(t, liveConn, []byte("before-seed-kick"))

	// Watch liveConn in background for immediate termination when Seed kicks Peer A.
	streamClosedCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := liveConn.Read(buf)
		streamClosedCh <- rerr
	}()

	// 2. Seed kicks Peer A (exact path invoked by admission blacklist / KickPeer).
	seed.DisconnectPeerLocal(peerA.LocalPeerID(), "blacklisted")

	select {
	case rerr := <-streamClosedCh:
		if rerr == nil {
			t.Fatal("expected live P2P stream to close with error after Seed kick")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("active A<->C P2P stream was NOT terminated after Seed broadcast PeerKickNotice")
	}

	// Ensure Peer C itself has processed the broadcast kick notice before testing direct bypass
	// (since Peer A also receives self-kick over its detached ReverseRpc slot concurrently).
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		if peerC.checkSeedKickAdmission(peerA.LocalPeerID(), "", time.Time{}, false) != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 3. Direct no-ticket bypass dial from Peer A straight to public Peer C must be rejected with PEER_KICKED.
	directLim := peerA.negotiateDirectMux(peerC.LocalPeerID(), nil)
	_, bypassErr := peerA.dataBus.dialDirectEndpoint(ctx, peerC.ControlAddrs()[0], peerC.LocalPeerID(), directLim, &dataStreamOpenReq{
		Endpoint: "service:secret",
	})
	if bypassErr == nil || !strings.Contains(bypassErr.Error(), ErrPeerKicked.Error()) {
		t.Fatalf("expected direct no-ticket bypass to be rejected with PEER_KICKED, got: %v", bypassErr)
	}

	// 4. Once A is authorized again on Seed, a fresh post-kick Seed-signed SessionTicket unlocks Peer C immediately.
	time.Sleep(5 * time.Millisecond) // ensure strictly newer IssuedAt on coarse clocks
	reauthConn, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:secret",
		Mode:   nxtransport.ModeDirect,
	})
	if err != nil {
		t.Fatalf("expected post-kick Seed-signed ticket dial to succeed, got: %v", err)
	}
	assertPolicyEcho(t, reauthConn, []byte("after-seed-reauth"))
	_ = reauthConn.Close()
}

func TestAntiEscape_DegradedFailClosedTerminatesActiveP2P_AndRecoversOnSeedReturn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("degraded-escape-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-b", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idPeerA := issuePolicyIdentity(t, ca, "peer-a", identity.TierMember, nil)
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "degraded-escape-mesh",
		NodeName:    "seed-b",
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
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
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

	peerA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "degraded-escape-mesh",
		NodeName:    "peer-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SeedLostTTLSec:  2,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new peerA: %v", err)
	}
	peerA.AttachIdentity(idPeerA)
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("start peerA: %v", err)
	}
	defer peerA.Close()

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "degraded-escape-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SeedLostTTLSec:  2,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("start peerC: %v", err)
	}
	defer peerC.Close()

	ln := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:tethered", nil)
	defer ln.Close()
	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, peerA, peerC}, func() bool {
		_, e1 := seed.ResolveTarget("service:tethered", "")
		_, e2 := peerA.ResolveTarget("service:tethered", "")
		return e1 == nil && e2 == nil
	})

	// Establish a live P2P stream between A and C.
	liveConn, err := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:tethered",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("initial P2P dial failed: %v", err)
	}
	defer liveConn.Close()
	assertPolicyEcho(t, liveConn, []byte("anchored-ok"))

	// Cut both members off from Seed (simulating sustained Seed loss / control tether severed).
	seedHostPorts := make(map[string]bool)
	for _, a := range seed.ControlAddrs() {
		seedHostPorts[canonicalPeerAddr(a)] = true
		if u, uerr := model.NormalizeEndpointURL(a, "tcp"); uerr == nil {
			seedHostPorts[u.HostPort()] = true
		}
	}
	var blockSeed atomic.Bool
	blockSeed.Store(true)
	filter := func(addr string) error {
		if blockSeed.Load() && (seedHostPorts[addr] || seedHostPorts[canonicalPeerAddr(addr)]) {
			return errors.New("simulated seed partition")
		}
		return nil
	}
	peerA.SetDialFilter(filter)
	peerC.SetDialFilter(filter)

	// 1. Short transient outage (< SeedLostTTL=2s): P2P stays alive (Seed restart HA preserved!).
	time.Sleep(500 * time.Millisecond)
	if peerA.IsDegraded() || peerC.IsDegraded() {
		t.Fatalf("peers should not degrade before SeedLostTTL (a=%v c=%v)", peerA.IsDegraded(), peerC.IsDegraded())
	}
	assertPolicyEcho(t, liveConn, []byte("survives-short-seed-restart"))

	// 2. Sustained outage past SeedLostTTL=2s: fail-closed degraded mode MUST terminate active P2P
	//    and refuse all new outbound dials with ErrClusterDegraded!
	closedCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := liveConn.Read(buf)
		closedCh <- rerr
	}()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if peerA.IsDegraded() && peerC.IsDegraded() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !peerA.IsDegraded() || !peerC.IsDegraded() {
		t.Fatalf("expected both peers degraded past SeedLostTTL (a=%v c=%v)", peerA.IsDegraded(), peerC.IsDegraded())
	}
	select {
	case rerr := <-closedCh:
		if rerr == nil {
			t.Fatal("expected live P2P stream to close once degraded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("active P2P stream was NOT terminated when peers entered degraded mode")
	}

	if _, derr := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:tethered",
		Mode:   nxtransport.ModeP2POnly,
	}); !errors.Is(derr, ErrClusterDegraded) {
		t.Fatalf("expected ErrClusterDegraded on outbound dial while degraded, got: %v", derr)
	}

	// 3. Restore Seed connectivity -> peers automatically exit degraded mode and P2P resumes!
	blockSeed.Store(false)
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		peerA.SyncNow(ctx)
		peerC.SyncNow(ctx)
		if !peerA.IsDegraded() && !peerC.IsDegraded() {
			if _, e := seed.ResolveTarget("service:tethered", ""); e == nil {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if peerA.IsDegraded() || peerC.IsDegraded() {
		t.Fatalf("expected peers to recover from degraded mode (a=%v c=%v)", peerA.IsDegraded(), peerC.IsDegraded())
	}

	// Wait briefly for ReverseRpc to re-attach so Seed can signal Peer C.
	var recoveredConn net.Conn
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := peerA.DataBus().DialStream(ctx, nxtransport.DialOptions{
			Target: "service:tethered",
			Mode:   nxtransport.ModeP2POnly,
		})
		if derr == nil {
			recoveredConn = c
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if recoveredConn == nil {
		t.Fatal("expected P2P to recover after Seed re-anchored")
	}
	defer recoveredConn.Close()
	buf := []byte("recovered-after-seed-return")
	_ = recoveredConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := recoveredConn.Write(buf); err != nil {
		t.Fatalf("write recovered: %v", err)
	}
	got := make([]byte, len(buf))
	if _, err := io.ReadFull(recoveredConn, got); err != nil {
		t.Fatalf("read recovered: %v", err)
	}
	if !bytes.Equal(got, buf) {
		t.Fatalf("echo mismatch: got %q want %q", got, buf)
	}
}

func TestAntiEscape_SeedKickOverReverseRpcToZeroACLLeafHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("leaf-kick-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-b", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idMemberA := issuePolicyIdentity(t, ca, "member-a", identity.TierMember, nil)
	idLeafC := issuePolicyIdentity(t, ca, "leaf-c", identity.TierLeaf, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-kick-mesh",
		NodeName:    "seed-b",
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
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
			ACLs: []model.ClusterACLRule{
				{
					// Zero allowExports / allowSignals: leaf-c's scoped view omits Seed,
					// verifying mTLS-cached verifiedSeedKeys still verifies Seed PeerKickNotice!
					SubjectPeers:    []string{"leaf-c"},
					AllowTempExport: true,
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

	memberA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-kick-mesh",
		NodeName:    "member-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new memberA: %v", err)
	}
	memberA.AttachIdentity(idMemberA)
	if err := memberA.Start(ctx); err != nil {
		t.Fatalf("start memberA: %v", err)
	}
	defer memberA.Close()

	leafC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-kick-mesh",
		NodeName:    "leaf-c",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new leafC: %v", err)
	}
	leafC.AttachIdentity(idLeafC)
	if err := leafC.Start(ctx); err != nil {
		t.Fatalf("start leafC: %v", err)
	}
	defer leafC.Close()

	ln := startPolicyEchoListener(t, ctx, leafC.DataBus(), "service:leaf-host", nil)
	defer ln.Close()
	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, memberA, leafC}, func() bool {
		_, err := seed.ResolveTarget("service:leaf-host", "")
		return err == nil && seed.getReversePeer(leafC.LocalPeerID()) != nil
	})

	liveConn, err := memberA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:leaf-host",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("initial member->leaf P2P dial failed: %v", err)
	}
	defer liveConn.Close()
	assertPolicyEcho(t, liveConn, []byte("member-to-leaf-ok"))

	closedCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := liveConn.Read(buf)
		closedCh <- rerr
	}()

	// Seed kicks memberA -> broadcasts PeerKickNotice over ReverseRpc to zero-ACL leafC -> kills P2P.
	seed.DisconnectPeerLocal(memberA.LocalPeerID(), "blacklisted")
	select {
	case rerr := <-closedCh:
		if rerr == nil {
			t.Fatal("expected active member<->leaf P2P stream to terminate after Seed ReverseRpc kick")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("zero-ACL leafC did NOT terminate active P2P stream after Seed broadcast PeerKickNotice over ReverseRpc")
	}
}

func TestAntiEscape_LeafDegradedFailClosedTerminatesActiveP2P_AndRecoversOnSeedReturn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("leaf-degraded-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-b", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	idLeafA := issuePolicyIdentity(t, ca, "leaf-a", identity.TierLeaf, nil)
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-degraded-mesh",
		NodeName:    "seed-b",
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
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
			ACLs: []model.ClusterACLRule{
				{
					SubjectPeers: []string{"leaf-a"},
					AllowExports: []string{"service:leaf-target"},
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

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-degraded-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	if err := peerC.Start(ctx); err != nil {
		t.Fatalf("start peerC: %v", err)
	}
	defer peerC.Close()

	leafA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-degraded-mesh",
		NodeName:    "leaf-a",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SeedLostTTLSec:  2,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new leafA: %v", err)
	}
	leafA.AttachIdentity(idLeafA)
	if err := leafA.Start(ctx); err != nil {
		t.Fatalf("start leafA: %v", err)
	}
	defer leafA.Close()

	ln := startPolicyEchoListener(t, ctx, peerC.DataBus(), "service:leaf-target", nil)
	defer ln.Close()
	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, peerC, leafA}, func() bool {
		_, e1 := seed.ResolveTarget("service:leaf-target", "")
		_, e2 := leafA.ResolveTarget("service:leaf-target", "")
		return e1 == nil && e2 == nil && leafA.ActiveGrant() != nil
	})

	liveConn, err := leafA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:leaf-target",
		Mode:   nxtransport.ModeDirect,
	})
	if err != nil {
		t.Fatalf("initial leaf->member dial failed: %v", err)
	}
	defer liveConn.Close()
	assertPolicyEcho(t, liveConn, []byte("leaf-anchored"))

	// Partition leafA from Seed while peerC stays healthy -> leafA alone must degrade past SeedLostTTL=2s.
	seedHostPorts := make(map[string]bool)
	for _, a := range seed.ControlAddrs() {
		seedHostPorts[canonicalPeerAddr(a)] = true
		if u, uerr := model.NormalizeEndpointURL(a, "tcp"); uerr == nil {
			seedHostPorts[u.HostPort()] = true
		}
	}
	var blockSeed atomic.Bool
	blockSeed.Store(true)
	leafA.SetDialFilter(func(addr string) error {
		if blockSeed.Load() && (seedHostPorts[addr] || seedHostPorts[canonicalPeerAddr(addr)]) {
			return errors.New("simulated leaf seed partition")
		}
		return nil
	})

	closedCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, rerr := liveConn.Read(buf)
		closedCh <- rerr
	}()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if leafA.IsDegraded() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !leafA.IsDegraded() {
		t.Fatal("expected leafA to enter fail-closed degraded mode past SeedLostTTL")
	}
	select {
	case rerr := <-closedCh:
		if rerr == nil {
			t.Fatal("expected leaf active data stream to terminate once degraded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("leafA did NOT terminate active data stream upon entering degraded mode")
	}
	if _, derr := leafA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:leaf-target",
		Mode:   nxtransport.ModeDirect,
	}); !errors.Is(derr, ErrClusterDegraded) {
		t.Fatalf("expected ErrClusterDegraded on degraded leaf dial, got: %v", derr)
	}

	// Restore Seed connectivity -> leafA automatically exits degraded mode and dials cleanly.
	blockSeed.Store(false)
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		leafA.SyncNow(ctx)
		if !leafA.IsDegraded() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if leafA.IsDegraded() {
		t.Fatal("expected leafA to recover from degraded mode after Seed returned")
	}
	recovered, err := leafA.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:leaf-target",
		Mode:   nxtransport.ModeDirect,
	})
	if err != nil {
		t.Fatalf("expected leafA dial to recover after Seed return, got: %v", err)
	}
	assertPolicyEcho(t, recovered, []byte("leaf-recovered"))
	_ = recovered.Close()
}

func TestClockSkew_KickNotice_MultiSeedBypass_Ticket_And_LeafGrant(t *testing.T) {
	ca, err := identity.GenerateCA("skew-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed1 := issuePolicyIdentity(t, ca, "seed-1", identity.TierSeed, []string{identity.InfraSignal})
	idSeed2 := issuePolicyIdentity(t, ca, "seed-2", identity.TierSeed, []string{identity.InfraSignal})
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)
	idLeaf := issuePolicyIdentity(t, ca, "leaf-1", identity.TierLeaf, nil)

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "skew-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			LeaseTTLSeconds: 15,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	peerC.setVerifiedSeedKey(idSeed1.PeerID, idSeed1.PublicKey)
	peerC.setVerifiedSeedKey(idSeed2.PeerID, idSeed2.PublicKey)

	localNow := time.Now().UTC()

	// 1. Seed1's clock is 5 minutes BEHIND Peer C (Peer C is +5m fast):
	//    - Even BEFORE any clock sample, live direct-from-issuer push MUST be accepted.
	//    - Quarantine expiry MUST use Peer C's local clock (+2m), NOT Seed1's -3m wall clock!
	seed1Now := localNow.Add(-5 * time.Minute)
	kickFromSlowSeed := &PeerKickNotice{
		ClusterName:  "skew-mesh",
		TargetPeerID: "peer-slow-target",
		Reason:       "banned-by-slow-seed",
		IssuedAt:     seed1Now,
		ExpiresAt:    seed1Now.Add(kickNoticeTTL),
	}
	if err := SignPeerKickNotice(idSeed1, kickFromSlowSeed); err != nil {
		t.Fatalf("SignPeerKickNotice slow seed: %v", err)
	}
	if err := peerC.applyIncomingPeerKick(kickFromSlowSeed, true); err != nil {
		t.Fatalf("expected direct push from -5m skewed Seed1 to be accepted, got: %v", err)
	}
	if err := peerC.checkSeedKickAdmission("peer-slow-target", "", time.Time{}, false); !errors.Is(err, ErrPeerKicked) {
		t.Fatalf("expected local-clock quarantine to stay active despite Seed1 being -5m behind, got: %v", err)
	}

	// 2. Seed2's clock is 5 minutes AHEAD of Peer C (Peer C is -5m slow):
	//    Record a low-RTT clock sample (+5m) and verify kick notice + short-lived ticket both work!
	seed2Now := localNow.Add(5 * time.Minute)
	peerC.recordPeerClockSample(idSeed2.PeerID, seed2Now, localNow, localNow.Add(10*time.Millisecond))
	kickFromFastSeed := &PeerKickNotice{
		ClusterName:  "skew-mesh",
		TargetPeerID: "peer-fast-target",
		Reason:       "banned-by-fast-seed",
		IssuedAt:     seed2Now,
		ExpiresAt:    seed2Now.Add(kickNoticeTTL),
	}
	if err := SignPeerKickNotice(idSeed2, kickFromFastSeed); err != nil {
		t.Fatalf("SignPeerKickNotice fast seed: %v", err)
	}
	if err := peerC.applyIncomingPeerKick(kickFromFastSeed, false); err != nil {
		t.Fatalf("expected kick from +5m skewed Seed2 to verify with clock offset, got: %v", err)
	}
	if err := peerC.checkSeedKickAdmission("peer-fast-target", "", time.Time{}, false); !errors.Is(err, ErrPeerKicked) {
		t.Fatalf("expected quarantine active for peer-fast-target, got: %v", err)
	}

	// Verify short-lived 45s SessionTicket from +5m skewed Seed2 verifies with adjustedNowForIssuer,
	// and still rejects once genuinely expired in Seed2's clock domain.
	freshTicket := &SessionTicket{
		SessionID:   "sess-skew-ok",
		ClusterName: "skew-mesh",
		PeerA:       "peer-a",
		PeerC:       idPeerC.PeerID,
		Endpoint:    "service:app",
		IssuedAt:    seed2Now,
		ExpiresAt:   seed2Now.Add(45 * time.Second),
	}
	if err := SignSessionTicket(idSeed2, freshTicket); err != nil {
		t.Fatalf("SignSessionTicket: %v", err)
	}
	if err := freshTicket.VerifyForTarget("peer-a", idPeerC.PeerID, "service:app", peerC.trustedSignalKeys(), peerC.adjustedNowForIssuer(idSeed2.PeerID, localNow)); err != nil {
		t.Fatalf("expected +5m skewed fresh ticket to verify with clock compensation, got: %v", err)
	}
	expiredTicket := &SessionTicket{
		SessionID:   "sess-skew-exp",
		ClusterName: "skew-mesh",
		PeerA:       "peer-a",
		PeerC:       idPeerC.PeerID,
		Endpoint:    "service:app",
		IssuedAt:    seed2Now.Add(-3 * time.Minute),
		ExpiresAt:   seed2Now.Add(-2 * time.Minute),
	}
	if err := SignSessionTicket(idSeed2, expiredTicket); err != nil {
		t.Fatalf("SignSessionTicket expired: %v", err)
	}
	if err := expiredTicket.VerifyForTarget("peer-a", idPeerC.PeerID, "service:app", peerC.trustedSignalKeys(), peerC.adjustedNowForIssuer(idSeed2.PeerID, localNow)); !errors.Is(err, ErrTicketExpired) {
		t.Fatalf("expected genuinely expired skewed ticket to fail with ErrTicketExpired, got: %v", err)
	}

	// Verify CapabilityGrant from -5m skewed Seed1 verifies with clock compensation!
	peerC.recordPeerClockSample(idSeed1.PeerID, seed1Now, localNow, localNow.Add(10*time.Millisecond))
	grant := &model.ClusterCapabilityGrant{
		SubPeerID:   idLeaf.PeerID,
		ClusterName: "skew-mesh",
		AllowExports: []model.ClusterGrantExport{
			{PeerID: idPeerC.PeerID, Kind: model.ClusterExportService, Name: "app", EndpointKey: "service:app"},
		},
		IssuedAt:  seed1Now,
		ExpiresAt: seed1Now.Add(2 * time.Minute), // Already in the past in localNow, but fresh in Seed1's clock!
	}
	if err := SignCapabilityGrant(idSeed1, grant); err != nil {
		t.Fatalf("SignCapabilityGrant: %v", err)
	}
	if err := peerC.VerifyLeafGrant(grant, idLeaf.PeerID, "service:app"); err != nil {
		t.Fatalf("expected -5m skewed CapabilityGrant to verify with Seed1 clock offset, got: %v", err)
	}

	// 3. Multi-Seed clock skew anti-bypass:
	//    Seed1 kicked peer-multi at seed1Now; Seed2 (whose clock is +10m faster than Seed1!)
	//    issued a ticket with IssuedAt = seed2Now (strictly > seed1Now).
	//    That cross-Seed ticket MUST NOT bypass Seed1's kick!
	peerC.recordSeedKick("peer-multi", idSeed1.PeerID, seed1Now, kickNoticeTTL, "seed1-ban")
	if err := peerC.checkSeedKickAdmission("peer-multi", idSeed2.PeerID, seed2Now, true); !errors.Is(err, ErrPeerKicked) {
		t.Fatalf("expected cross-Seed faster-clock ticket to be REJECTED against Seed1 kick, got: %v", err)
	}
	// Dual-Seed kick: Seed2 also kicks peer-multi; a post-kick ticket from Seed1 clears Seed1
	// ONLY while Seed2's kick still blocks peer-multi until Seed2 also re-authorizes.
	peerC.recordSeedKick("peer-multi", idSeed2.PeerID, seed2Now, kickNoticeTTL, "seed2-ban")
	if err := peerC.checkSeedKickAdmission("peer-multi", idSeed1.PeerID, seed1Now.Add(time.Millisecond), true); !errors.Is(err, ErrPeerKicked) {
		t.Fatalf("expected peer-multi to stay blocked by Seed2 even after Seed1 post-kick ticket, got: %v", err)
	}
	if err := peerC.checkSeedKickAdmission("peer-multi", idSeed2.PeerID, seed2Now.Add(time.Millisecond), true); err != nil {
		t.Fatalf("expected peer-multi to be unblocked once both Seed1 and Seed2 issued post-kick tickets, got: %v", err)
	}

	// 4. Extreme skew security cap (> maxClockSkewCompensation=15m):
	//    A kick notice 1 hour in the past MUST be rejected even on direct push!
	ancientKick := &PeerKickNotice{
		ClusterName:  "skew-mesh",
		TargetPeerID: "peer-ancient",
		Reason:       "stale",
		IssuedAt:     localNow.Add(-1 * time.Hour),
		ExpiresAt:    localNow.Add(-1*time.Hour + kickNoticeTTL),
	}
	if err := SignPeerKickNotice(idSeed1, ancientKick); err != nil {
		t.Fatalf("SignPeerKickNotice ancient: %v", err)
	}
	if err := peerC.applyIncomingPeerKick(ancientKick, true); err == nil {
		t.Fatal("expected 1-hour-old kick notice beyond maxClockSkewCompensation to be rejected")
	}

	// 5. Leaf evaluateSeedAnchor with local clock 20 minutes ahead of Seed:
	//    Grant ExpiresAt in Seed's wall clock is already in the past relative to Leaf's wall clock,
	//    but grantReceivedAt + grantTTL is fresh locally -> Leaf MUST NOT falsely enter degraded mode!
	leaf, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "skew-mesh",
		NodeName:    "leaf-1",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:   "outbound_only",
			Seeds:          []model.ClusterSeedSpec{{PeerID: idSeed1.PeerID, Addrs: []string{"tcp://127.0.0.1:5203"}}},
			SeedLostTTLSec: 60,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new leaf: %v", err)
	}
	leaf.AttachIdentity(idLeaf)
	leafNow := time.Now()
	leaf.lastLeafAnchorOK.Store(leafNow.UnixNano())
	leaf.grantMu.Lock()
	leaf.activeGrant = &model.ClusterCapabilityGrant{
		SubPeerID: idLeaf.PeerID,
		IssuedAt:  leafNow.UTC().Add(-20 * time.Minute),
		ExpiresAt: leafNow.UTC().Add(-10 * time.Minute), // 10m TTL in Seed clock, but 10m in past of Leaf wall clock!
	}
	leaf.grantReceivedAt = leafNow
	leaf.grantTTL = 10 * time.Minute
	leaf.grantMu.Unlock()

	leaf.evaluateSeedAnchor(leafNow.Add(2 * time.Second))
	if leaf.IsDegraded() {
		t.Fatal("leaf with +20m fast local clock falsely entered degraded mode despite fresh local grant receipt")
	}
	// Once local relative grantTTL elapses (10m+1s), leaf MUST enter degraded mode.
	leaf.lastLeafAnchorOK.Store(leafNow.Add(10 * time.Minute).UnixNano())
	leaf.evaluateSeedAnchor(leafNow.Add(10*time.Minute + time.Second))
	if !leaf.IsDegraded() {
		t.Fatal("expected leaf to enter degraded mode once local relative grantTTL elapsed")
	}
}

func TestAntiEscape_LeafDegradesWhenMemberSignalDegrades_NoReverseRpcBypass(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("leaf-signal-degraded-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-1", identity.TierSeed, []string{identity.InfraSignal})
	idSig := issuePolicyIdentity(t, ca, "member-sig", identity.TierMember, []string{identity.InfraSignal})
	idLeaf := issuePolicyIdentity(t, ca, "leaf-1", identity.TierLeaf, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-signal-degraded-mesh",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
			ACLs: []model.ClusterACLRule{
				{SubjectPeers: []string{"leaf-1"}, AllowTempExport: true},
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

	memberSig, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-signal-degraded-mesh",
		NodeName:    "member-sig",
		Tier:        model.ClusterTierMember,
		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "public",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SeedLostTTLSec:  2,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new memberSig: %v", err)
	}
	memberSig.AttachIdentity(idSig)
	if err := memberSig.Start(ctx); err != nil {
		t.Fatalf("start memberSig: %v", err)
	}
	defer memberSig.Close()

	// Leaf lands ONLY through reachable memberSig (transport stays open even after memberSig degrades).
	leaf, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "leaf-signal-degraded-mesh",
		NodeName:    "leaf-1",
		Tier:        model.ClusterTierLeaf,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: memberSig.LocalPeerID(), Addrs: memberSig.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SeedLostTTLSec:  2,
			SyncIntervalSec: 1,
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

	waitPolicyCluster(t, ctx, 8*time.Second, []*FederationDriver{seed, memberSig, leaf}, func() bool {
		return leaf.ActiveGrant() != nil && memberSig.getReversePeer(leaf.LocalPeerID()) != nil
	})

	// Shut down Seed completely while keeping leaf <-> memberSig transport completely reachable!
	_ = seed.Close()

	// Both memberSig AND leaf MUST enter degraded mode past SeedLostTTL (leaf's rapid ReverseRpc
	// reconnect attempts to degraded memberSig must NOT refresh lastLeafAnchorOK!).
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if memberSig.IsDegraded() && leaf.IsDegraded() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !memberSig.IsDegraded() {
		t.Fatal("expected memberSig to enter degraded mode past SeedLostTTL")
	}
	if !leaf.IsDegraded() {
		t.Fatal("leaf bypassed SeedLostTTL degraded mode via rejected ReverseRpc dials to degraded memberSig")
	}
}

func TestAntiEscape_PunchReadyOfferAndSelfKickDefenseInDepth(t *testing.T) {
	if !isReverseAppError(ErrClusterDegraded) {
		t.Fatal("expected isReverseAppError(ErrClusterDegraded) == true")
	}
	if !isReverseAppError(ErrPeerKicked) {
		t.Fatal("expected isReverseAppError(ErrPeerKicked) == true")
	}

	ca, err := identity.GenerateCA("gate-check-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-1", identity.TierSeed, []string{identity.InfraSignal})
	idSig := issuePolicyIdentity(t, ca, "sig-1", identity.TierMember, []string{identity.InfraSignal})
	idPeerA := issuePolicyIdentity(t, ca, "peer-a", identity.TierMember, nil)
	idPeerC := issuePolicyIdentity(t, ca, "peer-c", identity.TierMember, nil)

	sig, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gate-check-mesh",
		NodeName:    "sig-1",
		Tier:        model.ClusterTierMember,
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{Reachability: "public"},
	}, nil)
	if err != nil {
		t.Fatalf("new sig: %v", err)
	}
	sig.AttachIdentity(idSig)
	sig.setVerifiedSeedKey(idSeed.PeerID, idSeed.PublicKey)

	peerC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gate-check-mesh",
		NodeName:    "peer-c",
		Tier:        model.ClusterTierMember,
		Runtime:     &model.ClusterRuntimeConfig{Reachability: "outbound_only"},
	}, nil)
	if err != nil {
		t.Fatalf("new peerC: %v", err)
	}
	peerC.AttachIdentity(idPeerC)
	peerC.setVerifiedSeedKey(idSeed.PeerID, idSeed.PublicKey)

	now := time.Now().UTC()
	ticket := &SessionTicket{
		SessionID:   "sess-gate-1",
		ClusterName: "gate-check-mesh",
		PeerA:       idPeerA.PeerID,
		PeerC:       idPeerC.PeerID,
		Endpoint:    "service:app",
		IssuedAt:    now,
		ExpiresAt:   now.Add(45 * time.Second),
	}
	if err := SignSessionTicket(idSeed, ticket); err != nil {
		t.Fatalf("SignSessionTicket: %v", err)
	}
	encTicket, err := EncodeSessionTicket(ticket)
	if err != nil {
		t.Fatalf("EncodeSessionTicket: %v", err)
	}

	// 1. coordinatePunchReady must fail-closed when Signal is degraded.
	sig.degraded.Store(true)
	if _, err := sig.coordinatePunchReady(context.Background(), idPeerA.PeerID, &punchReadyReq{
		SessionID: ticket.SessionID,
		PeerID:    idPeerA.PeerID,
		Ticket:    encTicket,
	}); !errors.Is(err, ErrClusterDegraded) {
		t.Fatalf("expected coordinatePunchReady ErrClusterDegraded when degraded, got: %v", err)
	}
	sig.degraded.Store(false)

	// 2. coordinatePunchReady must reject pre-kick ticket once Signal recorded Seed kick for PeerA.
	sig.recordSeedKick(idPeerA.PeerID, idSeed.PeerID, now.Add(time.Millisecond), kickNoticeTTL, "banned")
	if _, err := sig.coordinatePunchReady(context.Background(), idPeerA.PeerID, &punchReadyReq{
		SessionID: ticket.SessionID,
		PeerID:    idPeerA.PeerID,
		Ticket:    encTicket,
	}); !errors.Is(err, ErrPeerKicked) {
		t.Fatalf("expected coordinatePunchReady ErrPeerKicked for kicked PeerA, got: %v", err)
	}

	// 3. validateAndSanitizeIncomingOffer must synchronously reject when target is degraded or kicked.
	offer := &SessionIncoming{Mode: "p2p", Ticket: ticket}
	peerC.degraded.Store(true)
	if err := peerC.validateAndSanitizeIncomingOffer(idSeed.PeerID, offer); !errors.Is(err, ErrClusterDegraded) {
		t.Fatalf("expected validateAndSanitizeIncomingOffer ErrClusterDegraded, got: %v", err)
	}
	peerC.degraded.Store(false)

	peerC.recordSeedKick(idPeerA.PeerID, idSeed.PeerID, now.Add(time.Millisecond), kickNoticeTTL, "banned")
	if err := peerC.validateAndSanitizeIncomingOffer(idSeed.PeerID, offer); !errors.Is(err, ErrPeerKicked) {
		t.Fatalf("expected validateAndSanitizeIncomingOffer ErrPeerKicked, got: %v", err)
	}

	// 4. Verify Seed self-kick reaches an honest ReverseRpc target directly (even with no other peers).
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seedLive, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gate-check-mesh",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Runtime:     &model.ClusterRuntimeConfig{Reachability: "public", LeaseTTLSeconds: 15, SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("new seedLive: %v", err)
	}
	seedLive.AttachIdentity(idSeed)
	if err := seedLive.Start(ctx); err != nil {
		t.Fatalf("start seedLive: %v", err)
	}
	defer seedLive.Close()

	honestA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "gate-check-mesh",
		NodeName:    "peer-a",
		Tier:        model.ClusterTierMember,
		Runtime: &model.ClusterRuntimeConfig{
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedLive.LocalPeerID(), Addrs: seedLive.ControlAddrs()}},
			LeaseTTLSeconds: 15,
			SyncIntervalSec: 1,
		},
	}, nil)
	if err != nil {
		t.Fatalf("new honestA: %v", err)
	}
	honestA.AttachIdentity(idPeerA)
	if err := honestA.Start(ctx); err != nil {
		t.Fatalf("start honestA: %v", err)
	}
	defer honestA.Close()

	waitPolicyCluster(t, ctx, 6*time.Second, []*FederationDriver{seedLive, honestA}, func() bool {
		return seedLive.getReversePeer(honestA.LocalPeerID()) != nil
	})

	// Track a synthetic active data stream on honestA -> Seed kicking honestA MUST push self-kick
	// over honestA's detached ReverseRpc slot and terminate that tracked data stream directly!
	c1, c2 := net.Pipe()
	defer c2.Close()
	tracked := honestA.dataBus.trackConn("some-remote-peer", c1)
	defer tracked.Close()
	selfClosedCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 8)
		_, rerr := c2.Read(buf)
		selfClosedCh <- rerr
	}()

	seedLive.DisconnectPeerLocal(honestA.LocalPeerID(), "self-kick-check")
	select {
	case rerr := <-selfClosedCh:
		if rerr == nil {
			t.Fatal("expected honest target tracked stream to close on Seed self-kick")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("honest target did NOT receive self-kick PeerKickNotice over detached ReverseRpc slot")
	}
}

func TestAntiEscape_DegradedLoopbackAndNonSeedControlRPCKickGates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("ctrl-kick-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeed := issuePolicyIdentity(t, ca, "seed-1", identity.TierSeed, []string{identity.InfraSignal})
	idMemberC := issuePolicyIdentity(t, ca, "member-c", identity.TierMember, []string{identity.InfraSignal})
	idMemberA := issuePolicyIdentity(t, ca, "member-a", identity.TierMember, nil)
	idLeaf := issuePolicyIdentity(t, ca, "leaf-1", identity.TierLeaf, nil)

	memberC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "ctrl-kick-mesh",
		NodeName:    "member-c",
		Tier:        model.ClusterTierMember,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability: "public",
			Visibility:   "summary",
		},
	}, nil)
	if err != nil {
		t.Fatalf("new memberC: %v", err)
	}
	memberC.AttachIdentity(idMemberC)
	if err := memberC.Start(ctx); err != nil {
		t.Fatalf("start memberC: %v", err)
	}
	defer memberC.Close()

	// 1. Degraded local loopback DialStream MUST return ErrClusterDegraded (not a silently closed pipe).
	ln := startPolicyEchoListener(t, ctx, memberC.DataBus(), "service:local-only", nil)
	defer ln.Close()
	memberC.degraded.Store(true)
	if sc, derr := memberC.DataBus().DialStream(ctx, nxtransport.DialOptions{
		Target: "service:local-only",
		Mode:   nxtransport.ModeAuto,
	}); !errors.Is(derr, ErrClusterDegraded) {
		if sc != nil {
			_ = sc.Close()
		}
		t.Fatalf("expected ErrClusterDegraded on degraded local loopback dial, got sc=%v err=%v", sc, derr)
	}
	memberC.degraded.Store(false)

	// 2. Non-Seed memberC with active Seed kick quarantine must reject query, proxy, and temp_export RPCs.
	memberA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "ctrl-kick-mesh",
		NodeName:    "member-a",
		Tier:        model.ClusterTierMember,
		Runtime:     &model.ClusterRuntimeConfig{Reachability: "outbound_only"},
	}, nil)
	if err != nil {
		t.Fatalf("new memberA: %v", err)
	}
	memberA.AttachIdentity(idMemberA)
	if err := memberA.Start(ctx); err != nil {
		t.Fatalf("start memberA: %v", err)
	}
	defer memberA.Close()

	leaf, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "ctrl-kick-mesh",
		NodeName:    "leaf-1",
		Tier:        model.ClusterTierLeaf,
		Runtime:     &model.ClusterRuntimeConfig{Reachability: "outbound_only"},
	}, nil)
	if err != nil {
		t.Fatalf("new leaf: %v", err)
	}
	leaf.AttachIdentity(idLeaf)
	if err := leaf.Start(ctx); err != nil {
		t.Fatalf("start leaf: %v", err)
	}
	defer leaf.Close()

	now := time.Now().UTC()
	memberC.recordSeedKick(memberA.LocalPeerID(), idSeed.PeerID, now, kickNoticeTTL, "banned-member")
	memberC.recordSeedKick(leaf.LocalPeerID(), idSeed.PeerID, now, kickNoticeTTL, "banned-leaf")

	var sum model.ClusterNodeSummary
	if qerr := memberA.callPeerRPC(ctx, memberC.ControlAddrs()[0], rpcQuery, &queryReq{TargetPeerID: memberC.LocalPeerID()}, &sum); qerr == nil || !strings.Contains(qerr.Error(), ErrPeerKicked.Error()) {
		t.Fatalf("expected cluster.query to reject kicked member with PEER_KICKED, got: %v", qerr)
	}

	var presp ProxyResponse
	if perr := memberA.callPeerRPC(ctx, memberC.ControlAddrs()[0], rpcProxy, &proxyReq{
		TargetPeerID: memberC.LocalPeerID(),
		Method:       "GET",
		Subpath:      "node/status",
	}, &presp); perr == nil || !strings.Contains(perr.Error(), ErrPeerKicked.Error()) {
		t.Fatalf("expected cluster.proxy to reject kicked member with PEER_KICKED, got: %v", perr)
	}

	if terr := leaf.callPeerRPC(ctx, memberC.ControlAddrs()[0], rpcTempExport, &tempExportReq{
		LeafPeerID: leaf.LocalPeerID(),
		Exports:    []model.ClusterExport{{Kind: model.ClusterExportService, Name: "rogue-svc"}},
		Replace:    true,
	}, nil); terr == nil || !strings.Contains(terr.Error(), ErrPeerKicked.Error()) {
		t.Fatalf("expected cluster.temp_export to reject kicked leaf with PEER_KICKED, got: %v", terr)
	}
}
