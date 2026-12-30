package cluster_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func TestSessionTicket_CryptoAndBinding(t *testing.T) {
	issuer, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate issuer: %v", err)
	}
	rogue, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate rogue: %v", err)
	}

	now := time.Now().UTC()
	tk := &cluster.SessionTicket{
		SessionID:   "s-unit-1",
		ClusterName: "mesh",
		PeerA:       "peer-a",
		PeerC:       "peer-c",
		Endpoint:    "egress:hk",
		RelayPeerID: "peer-r",
		IssuedAt:    now,
		ExpiresAt:   now.Add(45 * time.Second),
	}
	if err := cluster.SignSessionTicket(issuer, tk); err != nil {
		t.Fatalf("SignSessionTicket: %v", err)
	}

	trusted := map[string]ed25519.PublicKey{issuer.PeerID: issuer.PublicKey}
	if err := tk.VerifyForTarget("peer-a", "peer-c", "egress:hk", trusted, now); err != nil {
		t.Fatalf("VerifyForTarget valid: %v", err)
	}
	if err := tk.VerifyForRelay("peer-r", "peer-a", trusted, now); err != nil {
		t.Fatalf("VerifyForRelay valid: %v", err)
	}
	if err := tk.VerifyForTarget("peer-a", "peer-c", "egress:us", trusted, now); !errors.Is(err, cluster.ErrTicketUnauthorized) {
		t.Fatalf("expected ErrTicketUnauthorized for wrong endpoint, got %v", err)
	}
	if err := tk.VerifyForRelay("peer-other", "peer-a", trusted, now); !errors.Is(err, cluster.ErrTicketUnauthorized) {
		t.Fatalf("expected ErrTicketUnauthorized for wrong relay peer, got %v", err)
	}
	if err := tk.VerifyForTarget("peer-a", "peer-c", "egress:hk", map[string]ed25519.PublicKey{rogue.PeerID: rogue.PublicKey}, now); !errors.Is(err, cluster.ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid for untrusted issuer, got %v", err)
	}
	if err := tk.VerifyForTarget("peer-a", "peer-c", "egress:hk", trusted, now.Add(2*time.Minute)); !errors.Is(err, cluster.ErrTicketExpired) {
		t.Fatalf("expected ErrTicketExpired past TTL, got %v", err)
	}

	tampered := *tk
	tampered.PeerC = "peer-evil"
	if err := tampered.VerifyForTarget("peer-a", "peer-evil", "egress:hk", trusted, now); !errors.Is(err, cluster.ErrTicketInvalid) {
		t.Fatalf("expected ErrTicketInvalid for tampered ticket, got %v", err)
	}
}

func TestSinglePortALPN_PureQUIC_PureTCP_AndDualStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("alpn-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	// Subtest A: Pure UDP (QUIC) cluster with auxProbe.
	t.Run("PureUDP_QUIC_WithAuxProbe", func(t *testing.T) {
		idSeed := issueNodeIdentity(t, ca, "seed-udp", identity.TierSeed, []string{identity.InfraSignal})
		idMem := issueNodeIdentity(t, ca, "mem-udp", identity.TierMember, nil)

		seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "alpn-mesh",
			NodeName:    "seed-udp",
			Tier:        model.ClusterTierSeed,

			Listen: []model.ListenEndpointConfig{
				{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
			},
			Capabilities: &model.ClusterCapabilitiesConfig{
				Signal: &model.ClusterSignalCapabilityConfig{
					Enable:   true,
					AuxProbe: []model.ListenEndpointConfig{{Addr: "udp://127.0.0.1:0"}},
				},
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

		if len(seed.ControlAddrs()) != 1 || !strings.HasPrefix(seed.ControlAddrs()[0], "udp://") {
			t.Fatalf("expected 1 udp ControlAddr, got %v", seed.ControlAddrs())
		}
		if len(seed.AuxProbeURLs()) != 1 || !strings.HasPrefix(seed.AuxProbeURLs()[0], "udp://") {
			t.Fatalf("expected 1 udp AuxProbeURL, got %v", seed.AuxProbeURLs())
		}

		mem, err := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "alpn-mesh",
			NodeName:    "mem-udp",
			Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
				Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
				LeaseTTLSeconds: 10,
				SyncIntervalSec: 1},
		}, nil)
		if err != nil {
			t.Fatalf("NewFederationDriver mem: %v", err)
		}
		mem.AttachIdentity(idMem)
		if err := mem.Start(ctx); err != nil {
			t.Fatalf("Start mem: %v", err)
		}
		defer mem.Close()

		pid, rtt, err := mem.PingPeer(ctx, seed.ControlAddrs()[0])
		if err != nil || pid != seed.LocalPeerID() || rtt <= 0 {
			t.Fatalf("QUIC PingPeer failed: pid=%q rtt=%d err=%v", pid, rtt, err)
		}

		// Dual-port UDP probe over shared local socket -> loopback maps same source port ("cone").
		obs, natType, err := mem.ProbeNATMapping(ctx, seed.ControlAddrs()[0], seed.AuxProbeURLs()[0], nil)
		if err != nil || obs == "" || natType != "cone" {
			t.Fatalf("UDP ProbeNATMapping: obs=%q natType=%q err=%v", obs, natType, err)
		}

		// ConnectRequest to public seed -> short-circuit "direct" with ONLY ["udp"]!
		plan, err := mem.RequestConnect(ctx, cluster.ConnectRequest{
			Target: "peer:" + seed.LocalPeerID(),
			Protos: []string{"udp", "tcp"},
		})
		if err != nil {
			t.Fatalf("RequestConnect: %v", err)
		}
		if plan.Mode != "direct" || len(plan.Protos) != 1 || plan.Protos[0] != "udp" {
			t.Fatalf("expected direct udp-only plan, got %+v", plan)
		}
	})

	// Subtest B: Pure TCP/TLS cluster with auxProbe (SO_REUSEPORT).
	t.Run("PureTCP_TLS_WithAuxProbe", func(t *testing.T) {
		idSeed := issueNodeIdentity(t, ca, "seed-tcp", identity.TierSeed, []string{identity.InfraSignal})
		idMem := issueNodeIdentity(t, ca, "mem-tcp", identity.TierMember, nil)

		seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "alpn-mesh",
			NodeName:    "seed-tcp",
			Tier:        model.ClusterTierSeed,

			Listen: []model.ListenEndpointConfig{
				{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			},
			Capabilities: &model.ClusterCapabilitiesConfig{
				Signal: &model.ClusterSignalCapabilityConfig{
					Enable:   true,
					AuxProbe: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
				},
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

		mem, err := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "alpn-mesh",
			NodeName:    "mem-tcp",
			Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
				Seeds:           []model.ClusterSeedSpec{{PeerID: seed.LocalPeerID(), Addrs: seed.ControlAddrs()}},
				LeaseTTLSeconds: 10,
				SyncIntervalSec: 1},
		}, nil)
		if err != nil {
			t.Fatalf("NewFederationDriver mem: %v", err)
		}
		mem.AttachIdentity(idMem)
		if err := mem.Start(ctx); err != nil {
			t.Fatalf("Start mem: %v", err)
		}
		defer mem.Close()

		obs, natType, err := mem.ProbeNATMapping(ctx, seed.ControlAddrs()[0], seed.AuxProbeURLs()[0], nil)
		if err != nil || obs == "" || natType != "cone" {
			t.Fatalf("TCP ProbeNATMapping: obs=%q natType=%q err=%v", obs, natType, err)
		}

		plan, err := mem.RequestConnect(ctx, cluster.ConnectRequest{
			Target: "peer:" + seed.LocalPeerID(),
			Protos: []string{"udp", "tcp"},
		})
		if err != nil {
			t.Fatalf("RequestConnect: %v", err)
		}
		if plan.Mode != "direct" || len(plan.Protos) != 1 || plan.Protos[0] != "tcp" {
			t.Fatalf("expected direct tcp-only plan, got %+v", plan)
		}
	})

	// Subtest C: Dual-stack TCP + UDP with positional advertise inheritance.
	t.Run("DualStack_PositionalInheritance", func(t *testing.T) {
		idSeed := issueNodeIdentity(t, ca, "seed-dual", identity.TierSeed, []string{identity.InfraSignal})
		seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "alpn-mesh",
			NodeName:    "seed-dual",
			Tier:        model.ClusterTierSeed,

			Listen: []model.ListenEndpointConfig{
				{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
				{Addr: "udp://127.0.0.1:0"}, // inherits 127.0.0.1
			},
			Capabilities: &model.ClusterCapabilitiesConfig{
				Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

				LeaseTTLSeconds: 10,
				SyncIntervalSec: 1},
		}, nil)
		if err != nil {
			t.Fatalf("NewFederationDriver dual seed: %v", err)
		}
		seed.AttachIdentity(idSeed)
		if err := seed.Start(ctx); err != nil {
			t.Fatalf("Start dual seed: %v", err)
		}
		defer seed.Close()

		addrs := seed.ControlAddrs()
		if len(addrs) != 2 || !strings.HasPrefix(addrs[0], "tcp://127.0.0.1:") || !strings.HasPrefix(addrs[1], "udp://127.0.0.1:") {
			t.Fatalf("expected dual-stack tcp+udp ControlAddrs, got %v", addrs)
		}
	})
}

func TestSignalOnlySeed_DelegatesToDedicatedRelayPeer_AndIsolatesControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("delegate-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	idSeedB := issueNodeIdentity(t, ca, "seed-signal-only", identity.TierSeed, []string{identity.InfraSignal})
	idRelayR := issueNodeIdentity(t, ca, "member-relay-only", identity.TierMember, []string{identity.InfraRelay})
	idPeerC := issueNodeIdentity(t, ca, "member-c-nat", identity.TierMember, nil)
	idPeerA := issueNodeIdentity(t, ca, "member-a-nat", identity.TierMember, nil)

	// Seed B: signal ONLY, relay DISABLED!
	seedB, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "delegate-mesh",
		NodeName:    "seed-signal-only",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0", Advertise: "127.0.0.1"},
			{Addr: "udp://127.0.0.1:0"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{
				Enable:   true,
				AuxProbe: []model.ListenEndpointConfig{{Addr: "udp://127.0.0.1:0"}},
			},
			Relay: &model.ClusterRelayCapabilityConfig{Enable: false},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seedB: %v", err)
	}
	seedB.AttachIdentity(idSeedB)
	if err := seedB.Start(ctx); err != nil {
		t.Fatalf("Start seedB: %v", err)
	}
	defer seedB.Close()

	// Dedicated Relay Peer R: relay ENABLED (maxSessions=1 for busy check), signal DISABLED!
	relayR, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "delegate-mesh",
		NodeName:    "member-relay-only",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{
			{Addr: "udp://127.0.0.1:0", Advertise: "127.0.0.1"},
		},

		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: false},
			Relay: &model.ClusterRelayCapabilityConfig{
				Enable: true,
			},
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds: []model.ClusterSeedSpec{{PeerID: seedB.LocalPeerID(), Addrs: seedB.ControlAddrs()}},

			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1, Relay: &model.ClusterRelayRuntimeConfig{MaxSessions: 1}},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver relayR: %v", err)
	}
	relayR.AttachIdentity(idRelayR)
	if err := relayR.Start(ctx); err != nil {
		t.Fatalf("Start relayR: %v", err)
	}
	defer relayR.Close()

	// NAT-behind Peer C attached to Seed B via ReverseRpc.
	peerC, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "delegate-mesh",
		NodeName:    "member-c-nat",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Exports: []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "hk"}},
			Reachability:    "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedB.LocalPeerID(), Addrs: seedB.ControlAddrs()}},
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

	// NAT-behind Peer A attached to Seed B.
	peerA, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "delegate-mesh",
		NodeName:    "member-a-nat",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{PeerID: seedB.LocalPeerID(), Addrs: seedB.ControlAddrs()}},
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

	// Wait for Peer C reverse connection and Relay R route propagation to converge on Seed B.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		relayR.SyncNow(ctx)
		peerC.SyncNow(ctx)
		peerA.SyncNow(ctx)
		seedB.SyncNow(ctx)
		st := seedB.Status()
		if st.ReversePeers >= 2 && st.OnlineNodes >= 4 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Register Peer C incoming session handler: auto-join assigned Relay R bridge when notified!
	peerCConnCh := make(chan io.ReadWriteCloser, 1)
	peerCErrCh := make(chan error, 1)
	peerC.SetIncomingSessionHandler(func(offer *cluster.SessionIncoming) {
		if len(offer.RelayURLs) == 0 || offer.Ticket == nil {
			peerCErrCh <- errors.New("missing relayUrls or ticket in incoming offer")
			return
		}
		conn, derr := peerC.DialRelayBridge(ctx, offer.RelayURLs[0], offer.Ticket)
		if derr != nil {
			peerCErrCh <- derr
			return
		}
		peerCConnCh <- conn
	})

	// 1. Peer A requests Seed B to connect to egress:hk on Peer C.
	plan, err := peerA.RequestConnect(ctx, cluster.ConnectRequest{
		Target: "egress:hk",
		Protos: []string{"udp"},
	})
	if err != nil {
		t.Fatalf("peerA.RequestConnect: %v", err)
	}
	if plan.TargetPeerID != peerC.LocalPeerID() {
		t.Fatalf("expected targetPeerID=%s, got %s", peerC.LocalPeerID(), plan.TargetPeerID)
	}
	if plan.RelayPeerID != relayR.LocalPeerID() {
		t.Fatalf("expected signal-only seedB to assign dedicated relayR (%s), got %q", relayR.LocalPeerID(), plan.RelayPeerID)
	}
	if len(plan.RelayURLs) == 0 || !strings.HasPrefix(plan.RelayURLs[0], "udp://") {
		t.Fatalf("expected udp relay URL on relayR, got %v", plan.RelayURLs)
	}

	// 2. Attempting to dial relay directly on signal-only Seed B MUST fail cleanly (relay disabled).
	if _, rerr := peerA.DialRelayBridge(ctx, seedB.ControlAddrs()[1], plan.Ticket); rerr == nil {
		t.Fatalf("expected signal-only seedB to reject ALPN nexxara-relay/1")
	}

	// 3. Peer A dials assigned Relay R over an INDEPENDENT connection; Peer C joins via offer!
	connA, err := peerA.DialRelayBridge(ctx, plan.RelayURLs[0], plan.Ticket)
	if err != nil {
		t.Fatalf("peerA.DialRelayBridge: %v", err)
	}
	defer connA.Close()

	var connC io.ReadWriteCloser
	select {
	case err := <-peerCErrCh:
		t.Fatalf("peerC DialRelayBridge failed: %v", err)
	case connC = <-peerCConnCh:
		defer connC.Close()
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for peerC to pair on relayR")
	}

	// 4. Bidirectional independent data transfer over Relay R while control plane Ping stays responsive!
	msgA := []byte("hello-over-independent-relay-from-A")
	msgC := []byte("reply-over-independent-relay-from-C")
	go func() {
		_, _ = connA.Write(msgA)
	}()
	bufC := make([]byte, len(msgA))
	if _, err := io.ReadFull(connC, bufC); err != nil {
		t.Fatalf("connC ReadFull: %v", err)
	}
	if !bytes.Equal(bufC, msgA) {
		t.Fatalf("connC got %q want %q", bufC, msgA)
	}
	go func() {
		_, _ = connC.Write(msgC)
	}()
	bufA := make([]byte, len(msgC))
	if _, err := io.ReadFull(connA, bufA); err != nil {
		t.Fatalf("connA ReadFull: %v", err)
	}
	if !bytes.Equal(bufA, msgC) {
		t.Fatalf("connA got %q want %q", bufA, msgC)
	}

	// Control plane on Seed B remains completely unaffected while independent relay data is open.
	if pid, _, perr := peerA.PingPeer(ctx, seedB.ControlAddrs()[0]); perr != nil || pid != seedB.LocalPeerID() {
		t.Fatalf("control plane PingPeer failed while relay active: pid=%q err=%v", pid, perr)
	}

	// 5. Replaying the already-consumed SessionTicket on Relay R MUST fail (one-time consumption).
	if _, replayErr := peerA.DialRelayBridge(ctx, plan.RelayURLs[0], plan.Ticket); replayErr == nil {
		t.Fatalf("expected replayed SessionTicket to be rejected by relayR")
	}

	// 6. Capacity check: relayR has maxSessions=1 (currently occupied by connA<->connC), so a
	// second fresh session MUST get ErrRelayBusy (NEVER redirected!).
	plan2, err := peerA.RequestConnect(ctx, cluster.ConnectRequest{
		Target: "egress:hk",
		Protos: []string{"udp"},
	})
	if err != nil {
		t.Fatalf("second RequestConnect: %v", err)
	}
	if _, busyErr := peerA.DialRelayBridge(ctx, plan2.RelayURLs[0], plan2.Ticket); !errors.Is(busyErr, cluster.ErrRelayBusy) {
		t.Fatalf("expected ErrRelayBusy on full relayR (no redirect), got %v", busyErr)
	}

	// 7. Single-retry exclusion: excluding busy relayR yields empty relay assignment (no redirect loop).
	plan3, err := peerA.RequestConnect(ctx, cluster.ConnectRequest{
		Target:        "egress:hk",
		Protos:        []string{"udp"},
		ExcludeRelays: []string{relayR.LocalPeerID()},
	})
	if err != nil {
		t.Fatalf("third RequestConnect with ExcludeRelays: %v", err)
	}
	if plan3.RelayPeerID != "" {
		t.Fatalf("expected no relay peer when sole relayR is excluded, got %q", plan3.RelayPeerID)
	}

	// 8. Double-symmetric NAT hint check (with auxProbe enabled on seedB):
	// once peerC and peerA both report udp=symmetric, seedB skips P2P and returns mode="relay" directly!
	if err := peerC.ReportNATHints(ctx, map[string]string{"udp": "symmetric"}); err != nil {
		t.Fatalf("peerC.ReportNATHints: %v", err)
	}
	planSym, err := peerA.RequestConnect(ctx, cluster.ConnectRequest{
		Target:   "egress:hk",
		Protos:   []string{"udp"},
		NATHints: map[string]string{"udp": "symmetric"},
	})
	if err != nil {
		t.Fatalf("RequestConnect double-symmetric: %v", err)
	}
	if planSym.Mode != "relay" {
		t.Fatalf("expected double-symmetric NAT to skip punch and return mode=relay, got %q", planSym.Mode)
	}
}
