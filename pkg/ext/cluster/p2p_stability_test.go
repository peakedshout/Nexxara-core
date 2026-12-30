package cluster

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

type stubDataMuxSession struct {
	pathType      string
	pathTransport string
	peerAddr      string
	relayPeerID   string
	openFn        func(ctx context.Context) (net.Conn, error)
	closed        atomic.Bool
	closeCalls    atomic.Int32
	streams       atomic.Int32
	maxStreams    int
}

func (s *stubDataMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	s.streams.Add(1)
	return s.openFn(ctx)
}

func (s *stubDataMuxSession) IsClosed() bool        { return s.closed.Load() }
func (s *stubDataMuxSession) NumStreams() int       { return int(s.streams.Load()) }
func (s *stubDataMuxSession) MaxStreams() int       { return s.maxStreams }
func (s *stubDataMuxSession) PathType() string      { return s.pathType }
func (s *stubDataMuxSession) PathTransport() string { return s.pathTransport }
func (s *stubDataMuxSession) PeerAddr() string      { return s.peerAddr }
func (s *stubDataMuxSession) RelayPeerID() string   { return s.relayPeerID }
func (s *stubDataMuxSession) Close() error {
	s.closed.Store(true)
	s.closeCalls.Add(1)
	return nil
}

func (s *stubDataMuxSession) LastActive() time.Time  { return time.Now() }
func (s *stubDataMuxSession) IdleTTL() time.Duration { return muxIdleTTLDirectP2P }

// TestP2PUDPPinholePacketClearsQUICFixedBit verifies UDP pinhole probes never set the QUIC
// long-header (0x80) or Fixed Bit (0x40) so quic-go never misclassifies probes as QUIC frames.
func TestP2PUDPPinholePacketClearsQUICFixedBit(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	stop := make(chan struct{})
	defer close(stop)
	go sendUDPPunchBursts(ctx, tx, []*net.UDPAddr{rx.LocalAddr().(*net.UDPAddr)}, stop)

	_ = rx.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 128)
	n, _, err := rx.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected UDP pinhole packet: %v", err)
	}
	if n < 16 {
		t.Fatalf("unexpected short pinhole packet len=%d", n)
	}
	if buf[0]&0xC0 != 0 {
		t.Fatalf("UDP pinhole first byte 0x%02x has QUIC header/fixed bits set (must clear 0xC0)", buf[0])
	}
}

// TestClusterDataBus_ZombiePooledMuxEvictedAndRecovered verifies that a silently blackholed
// pooled mux session (IsClosed() == false, handshake stalls/EOF) is immediately evicted and
// closed rather than trapping subsequent dials for the entire idle timeout window.
func TestClusterDataBus_ZombiePooledMuxEvictedAndRecovered(t *testing.T) {
	d := &FederationDriver{
		cfg:    &model.ClusterConfig{Tier: model.ClusterTierMember},
		routes: NewRouteTable("peer-self", nil, nil),
	}
	d.routes.ReplaceScopedView([]*model.ClusterRouteRecord{{
		PeerID:      "peer-target",
		NodeName:    "target",
		State:       model.ClusterNodeOnline,
		ControlAddr: "tcp://127.0.0.1:19999",
		Exports: []model.ClusterExport{
			{Kind: model.ClusterExportEgress, Name: "default", EndpointKey: "egress:default"},
		},
	}}, time.Now())
	bus := newClusterDataBus(d)

	// Zombie session: IsClosed() remains false, but the stream returns immediate EOF on handshake.
	zombie := &stubDataMuxSession{
		pathType:      "p2p",
		pathTransport: "quic",
		peerAddr:      "198.51.100.10:5203",
		maxStreams:    256,
		openFn: func(_ context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close() // Simulate blackholed / reset peer without flipping zombie.IsClosed().
			return c1, nil
		},
	}

	// Healthy backup session: responds OK to dataStreamOpenReq.
	healthy := &stubDataMuxSession{
		pathType:      "p2p",
		pathTransport: "quic",
		peerAddr:      "198.51.100.10:5204",
		maxStreams:    256,
		openFn: func(_ context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				var req dataStreamOpenReq
				if err := readFramedJSON(c2, &req); err != nil {
					_ = c2.Close()
					return
				}
				_ = writeFramedJSON(c2, &dataStreamOpenResp{OK: true})
				// Keep peer open until client closes.
				var b [1]byte
				_, _ = c2.Read(b[:])
				_ = c2.Close()
			}()
			return c1, nil
		},
	}
	// Pre-bump healthy stream count so pickPooledMux picks zombie (0 streams) FIRST!
	healthy.streams.Store(1)

	bus.storePooledMux("peer-target", zombie)
	bus.storePooledMux("peer-target", healthy)

	sc, ok, err := bus.tryDialPooledMux(context.Background(), "egress:default", "egress:default", "p2p", []string{"udp"}, nxtransport.DialOptions{
		Target: "egress:default",
		Mode:   nxtransport.ModeP2POnly,
	})
	if err != nil {
		t.Fatalf("tryDialPooledMux unexpected err: %v", err)
	}
	if !ok || sc == nil {
		t.Fatal("expected tryDialPooledMux to evict zombie and recover on healthy session")
	}
	_ = sc.Close()

	if !zombie.IsClosed() || zombie.closeCalls.Load() == 0 {
		t.Fatalf("expected zombie pooled session to be evicted and closed, closed=%v calls=%d", zombie.IsClosed(), zombie.closeCalls.Load())
	}
	if got := bus.pickPooledMux("peer-target", []poolStageMatch{{pathType: "p2p", allowMask: protoMaskAll}}); got != healthy {
		t.Fatalf("expected only healthy session to remain pooled, got %v", got)
	}
}

// TestClusterDataBus_ConcurrentColdDialCoalesced verifies that a burst of concurrent cold dials
// to the same target coalesces into a single leader flight so followers reuse the newly pooled
// mux session instead of triggering a P2P punch storm.
func TestClusterDataBus_ConcurrentColdDialCoalesced(t *testing.T) {
	d := &FederationDriver{
		cfg:    &model.ClusterConfig{Tier: model.ClusterTierMember},
		routes: NewRouteTable("peer-self", nil, nil),
	}
	d.routes.ReplaceScopedView([]*model.ClusterRouteRecord{{
		PeerID:      "peer-burst",
		NodeName:    "burst",
		State:       model.ClusterNodeOnline,
		ControlAddr: "tcp://127.0.0.1:19998",
		Exports: []model.ClusterExport{
			{Kind: model.ClusterExportEgress, Name: "default", EndpointKey: "egress:default"},
		},
	}}, time.Now())
	bus := newClusterDataBus(d)

	healthy := &stubDataMuxSession{
		pathType:      "p2p",
		pathTransport: "quic",
		peerAddr:      "198.51.100.20:5203",
		maxStreams:    256,
		openFn: func(_ context.Context) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				var req dataStreamOpenReq
				if err := readFramedJSON(c2, &req); err != nil {
					_ = c2.Close()
					return
				}
				_ = writeFramedJSON(c2, &dataStreamOpenResp{OK: true})
				var b [1]byte
				_, _ = c2.Read(b[:])
				_ = c2.Close()
			}()
			return c1, nil
		},
	}

	const workers = 16
	var (
		leaders   atomic.Int32
		followers atomic.Int32
		reused    atomic.Int32
		wg        sync.WaitGroup
	)
	start := make(chan struct{})
	flightKey := bus.dialFlightKey("egress:default", "auto", nxtransport.DialOptions{Target: "egress:default"})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			f, leader := bus.acquireDialFlight(flightKey)
			if leader {
				leaders.Add(1)
				// Simulate a single P2P/Direct cold handshake storing a pooled mux session.
				time.Sleep(40 * time.Millisecond)
				bus.storePooledMux("peer-burst", healthy)
				bus.releaseDialFlight(flightKey, f)
				return
			}
			followers.Add(1)
			<-f.done
			sc, ok, err := bus.tryDialPooledMux(context.Background(), "egress:default", "egress:default", "auto", []string{"udp"}, nxtransport.DialOptions{
				Target: "egress:default",
			})
			if err == nil && ok && sc != nil {
				reused.Add(1)
				_ = sc.Close()
			}
		}()
	}

	close(start)
	wg.Wait()

	if leaders.Load() != 1 {
		t.Fatalf("expected exactly 1 cold dial leader, got %d", leaders.Load())
	}
	if followers.Load() != workers-1 {
		t.Fatalf("expected %d coalesced followers, got %d", workers-1, followers.Load())
	}
	if reused.Load() != workers-1 {
		t.Fatalf("expected all %d followers to reuse newly pooled mux session, got %d", workers-1, reused.Load())
	}
}

// TestClusterSecurityAuditRegressions verifies fail-closed ticket/grant verification,
// export-level leaf ACL enforcement, and immutable CRDT route signatures across ABSENT/OFFLINE transitions.
func TestClusterSecurityAuditRegressions(t *testing.T) {
	seedID, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]ed25519.PublicKey{seedID.PeerID: seedID.PublicKey}
	now := time.Now().UTC()

	// 1. VerifySessionTicket fails closed when trustedIssuers is empty and when ExpiresAt is zero.
	tk := &SessionTicket{
		SessionID: "sess-1",
		PeerA:     "peer-a",
		PeerC:     "peer-c",
		Endpoint:  "egress:hk",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
	}
	if err := SignSessionTicket(seedID, tk); err != nil {
		t.Fatal(err)
	}
	if err := VerifySessionTicket(tk, nil, now); err == nil {
		t.Fatal("expected VerifySessionTicket to fail closed with empty trustedIssuers")
	}
	tkZeroExp := *tk
	tkZeroExp.ExpiresAt = time.Time{}
	if err := VerifySessionTicket(&tkZeroExp, trusted, now); err == nil {
		t.Fatal("expected VerifySessionTicket to reject zero ExpiresAt")
	}

	// 2. VerifyCapabilityGrant must NOT treat empty ae.EndpointKey as a wildcard across exports.
	g := &model.ClusterCapabilityGrant{
		SubPeerID: "leaf-1",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Minute),
		AllowExports: []model.ClusterGrantExport{
			{PeerID: "member-1", Kind: model.ClusterExportEgress, Name: "public"},
		},
	}
	if err := SignCapabilityGrant(seedID, g); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCapabilityGrant(g, "leaf-1", "member-1", "egress:public", trusted, now); err != nil {
		t.Fatalf("expected allowed export to pass grant check: %v", err)
	}
	if err := VerifyCapabilityGrant(g, "leaf-1", "member-1", "service:secret-db", trusted, now); err == nil {
		t.Fatal("expected unauthorized service:secret-db to be rejected even when ae.EndpointKey is empty")
	}

	// 3. CheckPairwiseDialEndpoint blocks unauthorized export on a multi-export peer.
	multiRec := &model.ClusterRouteRecord{
		PeerID:   "member-1",
		NodeName: "member-1",
		Tier:     model.ClusterTierMember,
		Infra:    []string{model.ClusterInfraSignal, model.ClusterInfraRelay},
		State:    model.ClusterNodeOnline,
		Exports: []model.ClusterExport{
			{Kind: model.ClusterExportEgress, Name: "public"},
			{Kind: model.ClusterExportService, Name: "secret-db"},
		},
	}
	acls := []model.ClusterACLRule{{
		ID:           "leaf-public-only",
		SubjectPeers: []string{"leaf-1"},
		AllowExports: []string{"egress:public"},
	}}
	if err := CheckPairwiseDialEndpoint("leaf-1", model.ClusterTierLeaf, "leaf-1", nil, multiRec, "egress:public", acls); err != nil {
		t.Fatalf("expected egress:public allowed: %v", err)
	}
	if err := CheckPairwiseDialEndpoint("leaf-1", model.ClusterTierLeaf, "leaf-1", nil, multiRec, "service:secret-db", acls); err == nil {
		t.Fatal("expected service:secret-db denied on multi-export signal/relay peer")
	}

	// 4. MarkSeedAbsent must NOT mutate the signed RouteRecord in place (gossiped record must still verify).
	rt := NewRouteTable("peer-self", nil, nil)
	seedRec := &model.ClusterRouteRecord{
		PeerID:      seedID.PeerID,
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		State:       model.ClusterNodeOnline,
		Epoch:       1,
		Seq:         1,
		LeaseTTLSec: 30,
	}
	if err := SignRouteRecord(seedID, seedRec); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Merge(seedRec, now); err != nil {
		t.Fatalf("Merge seedRec: %v", err)
	}
	if !rt.MarkSeedAbsent(seedID.PeerID) {
		t.Fatal("expected MarkSeedAbsent to transition seed to absent")
	}
	if got, ok := rt.Get(seedID.PeerID); !ok || got.State != model.ClusterNodeAbsent {
		t.Fatalf("expected effective state ABSENT, got ok=%v state=%v", ok, got)
	}
	gossiped := rt.RecordsNewerThan(nil)
	if len(gossiped) != 1 {
		t.Fatalf("expected 1 gossiped record, got %d", len(gossiped))
	}
	if err := VerifyRouteRecord(gossiped[0]); err != nil {
		t.Fatalf("gossiped record signature corrupted after MarkSeedAbsent: %v", err)
	}
}

// TestRouteTable_CACertAuthorizationEnforcement verifies that when a Cluster CA is configured,
// RouteTable.Merge rejects missing/forged certificates as well as tier or infra privilege
// escalation (e.g. a member claiming tier=seed or infra=signal not authorized by its CA cert).
func TestRouteTable_CACertAuthorizationEnforcement(t *testing.T) {
	ca, err := identity.GenerateCA("ca-enforce-test", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	seedID, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	seedCert, _, err := ca.SignNodeCert(seedID.PublicKey, "seed-1", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedID.AttachClusterCert(seedCert, ca.Cert, nil); err != nil {
		t.Fatal(err)
	}

	memID, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	memCert, _, err := ca.SignNodeCert(memID.PublicKey, "member-1", identity.TierMember, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := memID.AttachClusterCert(memCert, ca.Cert, nil); err != nil {
		t.Fatal(err)
	}

	rogueID, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}

	rt := NewRouteTable("self", ca.Cert, nil)

	// 1. Valid CA-signed seed record succeeds.
	validSeed := &model.ClusterRouteRecord{
		PeerID:   seedID.PeerID,
		NodeName: "seed-1",
		Tier:     model.ClusterTierSeed,
		Infra:    []string{model.ClusterInfraSignal, model.ClusterInfraRelay},
		State:    model.ClusterNodeOnline,
		Epoch:    1,
		Seq:      1,
	}
	if err := SignRouteRecord(seedID, validSeed); err != nil {
		t.Fatal(err)
	}
	if ok, err := rt.Merge(validSeed, now); err != nil || !ok {
		t.Fatalf("expected valid CA-signed seed record to merge, ok=%v err=%v", ok, err)
	}

	// 2. Member attempting to escalate to Tier=seed is rejected.
	escalatedTier := &model.ClusterRouteRecord{
		PeerID:   memID.PeerID,
		NodeName: "member-1",
		Tier:     model.ClusterTierSeed,
		State:    model.ClusterNodeOnline,
		Epoch:    1,
		Seq:      1,
	}
	if err := SignRouteRecord(memID, escalatedTier); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Merge(escalatedTier, now); err == nil {
		t.Fatal("expected member escalating to tier=seed to be rejected")
	}

	// 3. Member attempting to escalate to Infra=[signal] is rejected.
	escalatedInfra := &model.ClusterRouteRecord{
		PeerID:   memID.PeerID,
		NodeName: "member-1",
		Tier:     model.ClusterTierMember,
		Infra:    []string{model.ClusterInfraSignal},
		State:    model.ClusterNodeOnline,
		Epoch:    1,
		Seq:      1,
	}
	if err := SignRouteRecord(memID, escalatedInfra); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Merge(escalatedInfra, now); err == nil {
		t.Fatal("expected member escalating to infra=signal to be rejected")
	}

	// 4. Uncertified rogue peer (missing CertPEM or stolen seed CertPEM) is rejected.
	rogueNoCert := &model.ClusterRouteRecord{
		PeerID:   rogueID.PeerID,
		NodeName: "rogue",
		Tier:     model.ClusterTierSeed,
		State:    model.ClusterNodeOnline,
		Epoch:    1,
		Seq:      1,
	}
	if err := SignRouteRecord(rogueID, rogueNoCert); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Merge(rogueNoCert, now); err == nil {
		t.Fatal("expected uncertified rogue record without CertPEM to be rejected")
	}
	rogueStolenCert := *rogueNoCert
	rogueStolenCert.CertPEM = append([]byte(nil), seedCert...)
	if _, err := rt.Merge(&rogueStolenCert, now); err == nil {
		t.Fatal("expected rogue record with mismatched peer CertPEM to be rejected")
	}

	// 5. Valid member record (matching Tier=member, Infra=nil) succeeds.
	validMem := &model.ClusterRouteRecord{
		PeerID:   memID.PeerID,
		NodeName: "member-1",
		Tier:     model.ClusterTierMember,
		State:    model.ClusterNodeOnline,
		Epoch:    1,
		Seq:      1,
	}
	if err := SignRouteRecord(memID, validMem); err != nil {
		t.Fatal(err)
	}
	if ok, err := rt.Merge(validMem, now); err != nil || !ok {
		t.Fatalf("expected valid member record to merge, ok=%v err=%v", ok, err)
	}
}

// TestClusterDataBus_KickAndEvictPeerDoNotBrickGlobalMux verifies that kicking or evicting
// a single peer only closes that peer's mux sessions and never flips b.muxClosed globally.
func TestClusterDataBus_KickAndEvictPeerDoNotBrickGlobalMux(t *testing.T) {
	bus := newClusterDataBus(&FederationDriver{
		cfg:    &model.ClusterConfig{Tier: model.ClusterTierMember},
		routes: NewRouteTable("self", nil, nil),
	})
	bad := &stubDataMuxSession{pathType: "p2p", pathTransport: "quic", maxStreams: 64}
	good := &stubDataMuxSession{pathType: "p2p", pathTransport: "quic", maxStreams: 64}
	after := &stubDataMuxSession{pathType: "p2p", pathTransport: "quic", maxStreams: 64}

	bus.storePooledMux("peer-bad", bad)
	bus.storePooledMux("peer-good", good)

	if !bus.kickMuxPeer("peer-bad") {
		t.Fatal("expected kickMuxPeer(peer-bad) to return true")
	}
	if !bad.IsClosed() {
		t.Fatal("expected peer-bad session to be closed")
	}
	if good.IsClosed() {
		t.Fatal("kickMuxPeer(peer-bad) must not close peer-good session")
	}

	bus.evictAllPooledMuxForPeer("peer-bad")
	bus.storePooledMux("peer-after", after)
	if after.IsClosed() {
		t.Fatal("kickMuxPeer/evictAllPooledMuxForPeer must not set global muxClosed and brick future sessions")
	}
	if got := bus.pickPooledMux("peer-after", []poolStageMatch{{pathType: "p2p", allowMask: protoMaskAll}}); got != after {
		t.Fatalf("expected peer-after session to remain pooled, got %v", got)
	}

	// Verify CheckPairwiseDialEndpoint blocks default endpoint on a signal-only peer without export/hop grant.
	sigOnly := &model.ClusterRouteRecord{
		PeerID: "sig-1",
		Tier:   model.ClusterTierSeed,
		Infra:  []string{model.ClusterInfraSignal, model.ClusterInfraRelay},
		State:  model.ClusterNodeOnline,
	}
	if err := CheckPairwiseDialEndpoint("leaf-1", model.ClusterTierLeaf, "leaf-1", nil, sigOnly, "default", nil); err == nil {
		t.Fatal("expected default endpoint dial to signal-only peer without export/hop ACL to be denied")
	}
}

type stubProxyHost struct {
	kernel.HostContext
	dir          string
	expectedAuth string
	body         string
}

func (s *stubProxyHost) LocalDir() string                    { return s.dir }
func (s *stubProxyHost) ManagerConfig() *model.ManagerConfig { return nil }
func (s *stubProxyHost) TrustStore() *identity.TrustStore    { return nil }
func (s *stubProxyHost) PublishEvent(model.Event)            {}

func (s *stubProxyHost) AuthenticateRequest(r *http.Request) (kernel.AuthPrincipal, bool) {
	if r.Header.Get("Authorization") == s.expectedAuth {
		return kernel.AuthPrincipal{Method: "bearer", Username: "admin", Role: "admin"}, true
	}
	return kernel.AuthPrincipal{}, false
}

func (s *stubProxyHost) HandleLocalAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.body))
}

// TestProxyAndPing_MTLSIdentityAndMemberViaSeedToOutbound verifies:
//  1. A member can proxy Tier-2 Step-Up management requests through a Seed to an outbound_only
//     member even though forwardProxy sets Forwarded=true for anti-looping.
//  2. A non-seed member still cannot spoof CallerPeerID != verified (with Forwarded=true or false).
//  3. handleRPCPing binds FromPeerID to the verified mTLS peer identity so a peer cannot keep
//     another peer artificially online by spoofing FromPeerID.
func TestProxyAndPing_MTLSIdentityAndMemberViaSeedToOutbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("proxy-ping-regression", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	makeNodeID := func(name, tier string, infra []string) *identity.Identity {
		t.Helper()
		id, err := identity.Generate()
		if err != nil {
			t.Fatal(err)
		}
		certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := id.AttachClusterCert(certPEM, ca.Cert, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}

	seedID := makeNodeID("seed-1", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	memID := makeNodeID("member-1", identity.TierMember, nil)
	outID := makeNodeID("outbound-1", identity.TierMember, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "proxy-ping-regression",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Capabilities: &model.ClusterCapabilitiesConfig{Signal: &model.ClusterSignalCapabilityConfig{Enable: true}, Relay: &model.ClusterRelayCapabilityConfig{Enable: true}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	seed.AttachIdentity(seedID)
	if err := seed.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer seed.Close()

	mem, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "proxy-ping-regression",
		NodeName:    "member-1",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "nat",

			Seeds:           []model.ClusterSeedSpec{{Addrs: []string{seed.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem.AttachIdentity(memID)
	if err := mem.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mem.Close()

	outHost := &stubProxyHost{
		expectedAuth: "Bearer stepup-secret",
		body:         `{"ok":true,"node":"outbound-1"}`,
	}
	outNode, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "proxy-ping-regression",
		NodeName:    "outbound-1",
		Tier:        model.ClusterTierMember, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{Addrs: []string{seed.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, outHost)
	if err != nil {
		t.Fatal(err)
	}
	outNode.AttachIdentity(outID)
	if err := outNode.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer outNode.Close()

	// Wait for outbound-1 reverse control tunnel on seed and route sync to member-1.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mem.SyncNow(ctx)
		outNode.SyncNow(ctx)
		if seed.getReversePeer(outNode.LocalPeerID()) != nil {
			if _, ok := mem.routes.Get(outNode.LocalPeerID()); ok {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if seed.getReversePeer(outNode.LocalPeerID()) == nil {
		t.Fatal("outbound-1 did not establish reverse RPC tunnel to seed")
	}

	// 1. Regression check: member -> seed -> outbound_only Step-Up proxy MUST succeed.
	resp, err := mem.ProxyHTTP(ctx, outNode.LocalPeerID(), http.MethodGet, "/info", "", map[string]string{
		"X-Target-Authorization": "Bearer stepup-secret",
	}, nil)
	if err != nil {
		t.Fatalf("member -> seed -> outbound_only ProxyHTTP failed: %v", err)
	}
	if resp.Status != http.StatusOK || string(resp.Body) != `{"ok":true,"node":"outbound-1"}` {
		t.Fatalf("unexpected proxy response: status=%d body=%s", resp.Status, string(resp.Body))
	}

	// 2. Security check: non-seed member spoofing another CallerPeerID with Forwarded=true MUST fail.
	var spoofResp ProxyResponse
	err = mem.callPeerRPC(ctx, seed.ControlAddr(), rpcProxy, &proxyReq{
		TargetPeerID: outNode.LocalPeerID(),
		CallerPeerID: seed.LocalPeerID(),
		Forwarded:    true,
		Method:       http.MethodGet,
		Subpath:      "/info",
		Headers:      map[string]string{"X-Target-Authorization": "Bearer stepup-secret"},
	}, &spoofResp)
	if err == nil || !strings.Contains(err.Error(), "unauthorized proxy forwarder") {
		t.Fatalf("expected unauthorized proxy forwarder error for non-seed spoofing CallerPeerID with Forwarded=true, got err=%v", err)
	}

	// 3. Security check: non-seed member spoofing another CallerPeerID with Forwarded=false MUST fail.
	err = mem.callPeerRPC(ctx, seed.ControlAddr(), rpcProxy, &proxyReq{
		TargetPeerID: outNode.LocalPeerID(),
		CallerPeerID: seed.LocalPeerID(),
		Forwarded:    false,
		Method:       http.MethodGet,
		Subpath:      "/info",
		Headers:      map[string]string{"X-Target-Authorization": "Bearer stepup-secret"},
	}, &spoofResp)
	if err == nil || !strings.Contains(err.Error(), "caller peerId mismatch") {
		t.Fatalf("expected caller peerId mismatch error for spoofing CallerPeerID with Forwarded=false, got err=%v", err)
	}

	// 4. Security check: handleRPCPing MUST bind FromPeerID to mTLS VerifiedPeerID.
	// Stop outbound-1 and expire its liveness on seed so it transitions to OFFLINE.
	_ = outNode.Close()
	seed.routes.SweepLeases(time.Now().Add(time.Hour))
	if rec, ok := seed.routes.Get(outNode.LocalPeerID()); !ok || rec.State != model.ClusterNodeOffline {
		t.Fatalf("expected outbound-1 to be OFFLINE after sweep, ok=%v rec=%+v", ok, rec)
	}

	var pResp pingResp
	err = mem.callPeerRPC(ctx, seed.ControlAddr(), rpcPing, &pingReq{FromPeerID: outNode.LocalPeerID()}, &pResp)
	if err == nil || !strings.Contains(err.Error(), "caller peerId mismatch") {
		t.Fatalf("expected handleRPCPing to reject spoofed FromPeerID, got err=%v", err)
	}
	if rec, ok := seed.routes.Get(outNode.LocalPeerID()); !ok || rec.State != model.ClusterNodeOffline {
		t.Fatalf("spoofed ping revived offline peer: ok=%v state=%s", ok, rec.State)
	}

	// Legitimate ping from member-1 with its own PeerID succeeds and restores member-1 to ONLINE.
	if err := mem.callPeerRPC(ctx, seed.ControlAddr(), rpcPing, &pingReq{FromPeerID: mem.LocalPeerID()}, &pResp); err != nil {
		t.Fatalf("legitimate ping failed: %v", err)
	}
	if rec, ok := seed.routes.Get(mem.LocalPeerID()); !ok || rec.State != model.ClusterNodeOnline {
		t.Fatalf("expected legitimate ping to restore caller ONLINE: ok=%v rec=%+v", ok, rec)
	}

	// 5. Security check: handleRPCQuery rejects leaf peers.
	leafID := makeNodeID("leaf-q", identity.TierLeaf, nil)
	leaf, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "proxy-ping-regression",
		NodeName:    "leaf-q",
		Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Seeds:           []model.ClusterSeedSpec{{Addrs: []string{seed.ControlAddr()}}},
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf.AttachIdentity(leafID)
	if err := leaf.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer leaf.Close()

	var qSum model.ClusterNodeSummary
	err = leaf.callPeerRPC(ctx, seed.ControlAddr(), rpcQuery, &queryReq{TargetPeerID: seed.LocalPeerID()}, &qSum)
	if err == nil || !strings.Contains(err.Error(), "leaf peers are not permitted") {
		t.Fatalf("expected handleRPCQuery to reject leaf peer, got err=%v", err)
	}
}

// TestRouteTable_ResolveConcurrentWithRecordRTT exercises Resolve and RecordRTT concurrently
// under -race to guarantee zero unsynchronized field reads after releasing t.mu.RLock().
func TestRouteTable_ResolveConcurrentWithRecordRTT(t *testing.T) {
	rt := NewRouteTable("self", nil, nil)
	now := time.Now().UTC()
	for i := 0; i < 32; i++ {
		id, err := identity.Generate()
		if err != nil {
			t.Fatal(err)
		}
		rec := &model.ClusterRouteRecord{
			PeerID: id.PeerID,
			Tier:   model.ClusterTierMember,
			Exports: []model.ClusterExport{
				{Kind: model.ClusterExportEgress, Name: "default", EndpointKey: "egress:default"},
			},
			State: model.ClusterNodeOnline,
			Epoch: 1,
			Seq:   1,
		}
		if err := SignRouteRecord(id, rec); err != nil {
			t.Fatal(err)
		}
		if _, err := rt.Merge(rec, now); err != nil {
			t.Fatal(err)
		}
	}
	all := rt.AllActiveRecords()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			rt.RecordRTT(all[i%len(all)].PeerID, int64(10+(i%50)))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			rec, err := rt.Resolve("egress:default", "lowest_rtt")
			if err != nil || rec == nil {
				t.Errorf("Resolve failed: rec=%v err=%v", rec, err)
				return
			}
		}
	}()
	wg.Wait()
}

func TestClusterSecurity_OfferValidationAntiReplayAndEnrollNodeNamePinning(t *testing.T) {
	// 1. Enrollment invite pinned NodeName MUST NOT be overridden by untrusted joining client.
	mgr := newEnrollManager()
	inv, err := mgr.Create("test-cluster", "sha256:test", []string{"tcp://127.0.0.1:5203"}, model.ClusterInviteRequest{
		Tier:        model.ClusterTierLeaf,
		NodeName:    "pinned-leaf",
		Tags:        []string{"guest"},
		MaxUses:     2,
		TTLSeconds:  60,
		CertTTLDays: 7,
	})
	if err != nil {
		t.Fatalf("Create invite: %v", err)
	}
	parsed, err := DecodeJoinToken(inv.JoinToken)
	if err != nil {
		t.Fatalf("DecodeJoinToken: %v", err)
	}
	consumed, ok := mgr.Consume(parsed.TokenID, parsed.Secret, "spoofed-vip-admin", time.Now().UTC())
	if !ok {
		t.Fatalf("Consume invite failed")
	}
	if consumed.NodeName != "pinned-leaf" {
		t.Fatalf("pinned invite NodeName was overridden: got %q want %q", consumed.NodeName, "pinned-leaf")
	}

	// 2. validateAndSanitizeIncomingOffer binds caller, PeerC, anti-replay, and overwrites outer URLs.
	sigID, _ := identity.Generate()
	peerAID, _ := identity.Generate()
	peerCID, _ := identity.Generate()
	otherID, _ := identity.Generate()

	now := time.Now().UTC()
	rt := NewRouteTable(peerCID.PeerID, nil, nil)
	sigRec := &model.ClusterRouteRecord{
		PeerID:      sigID.PeerID,
		Tier:        model.ClusterTierSeed,
		Infra:       []string{model.ClusterInfraSignal},
		State:       model.ClusterNodeOnline,
		Epoch:       1,
		Seq:         1,
		LeaseTTLSec: 60,
		UpdatedAt:   now,
	}
	_ = SignRouteRecord(sigID, sigRec)
	_, _ = rt.Merge(sigRec, now)

	drv := &FederationDriver{
		id:            peerCID,
		cfg:           &model.ClusterConfig{Tier: model.ClusterTierMember},
		routes:        rt,
		seenOffers:    make(map[string]time.Time),
		seenAdminSigs: make(map[[32]byte]time.Time),
	}

	ticket := &SessionTicket{
		SessionID:    "sess-sec-1",
		IssuerPeerID: sigID.PeerID,
		PeerA:        peerAID.PeerID,
		PeerC:        peerCID.PeerID,
		Endpoint:     "egress:default",
		Protos:       []string{"udp"},
		ProbeURLs:    []string{"udp://10.0.0.1:5203"},
		RelayPeerID:  sigID.PeerID,
		RelayURLs:    []string{"tcp://10.0.0.1:5203"},
		IssuedAt:     now,
		ExpiresAt:    now.Add(time.Minute),
	}
	if err := SignSessionTicket(sigID, ticket); err != nil {
		t.Fatal(err)
	}

	// Untrusted sender must be rejected.
	if err := drv.validateAndSanitizeIncomingOffer(otherID.PeerID, &SessionIncoming{Ticket: ticket, Mode: "p2p"}); err == nil {
		t.Fatalf("expected untrusted sender to be rejected")
	}

	// Valid sender with tampered outer fields must succeed and overwrite outer fields from signed Ticket.
	offer := &SessionIncoming{
		SessionID: "spoofed-sid",
		PeerA:     "",
		Mode:      "p2p",
		ProbeURLs: []string{"udp://169.254.169.254:80"},
		RelayURLs: []string{"tcp://169.254.169.254:80"},
		Ticket:    ticket,
	}
	if err := drv.validateAndSanitizeIncomingOffer(sigID.PeerID, offer); err != nil {
		t.Fatalf("valid offer rejected: %v", err)
	}
	if offer.PeerA != peerAID.PeerID || len(offer.ProbeURLs) != 1 || offer.ProbeURLs[0] != "udp://10.0.0.1:5203" || offer.RelayURLs[0] != "tcp://10.0.0.1:5203" {
		t.Fatalf("outer offer fields were not bound to signed ticket: %+v", offer)
	}

	// Replaying the same SessionID must be rejected.
	if err := drv.validateAndSanitizeIncomingOffer(sigID.PeerID, &SessionIncoming{Ticket: ticket, Mode: "p2p"}); err == nil {
		t.Fatalf("expected duplicate/replayed session offer to be rejected")
	}
}

func TestClusterMuxNegotiation_DirectP2PvsRelayAndDisable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Verify 2-party Direct/P2P vs 3-party Relay ticket negotiation via FederationDriver helpers:
	//    Peer A (high) + Signal/Relay B (capabilities.relay.mux=low) + Peer C (high).
	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	idC, _ := identity.Generate()
	now := time.Now().UTC()

	highLim := model.ResolveClusterMuxConfig(&model.ClusterMuxConfig{Profile: "high"})
	lowLim := model.ResolveClusterMuxConfig(&model.ClusterMuxConfig{Profile: "low"})
	falseVal := false

	drvB := &FederationDriver{
		id: idB,
		cfg: &model.ClusterConfig{
			Tier: model.ClusterTierSeed,

			Capabilities: &model.ClusterCapabilitiesConfig{
				Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
				Relay: &model.ClusterRelayCapabilityConfig{
					Enable: true,
				},
			}, Runtime: &model.ClusterRuntimeConfig{Mux: &model.ClusterMuxConfig{Profile: "balanced"}, Relay: &model.ClusterRelayRuntimeConfig{Mux: &model.ClusterMuxConfig{Profile: "low"}}},
		},
		routes: NewRouteTable(idB.PeerID, nil, nil),
	}
	recC := &model.ClusterRouteRecord{
		PeerID:      idC.PeerID,
		Tier:        model.ClusterTierMember,
		Mux:         &highLim,
		State:       model.ClusterNodeOnline,
		Epoch:       1,
		Seq:         1,
		LeaseTTLSec: 60,
		UpdatedAt:   now,
	}
	_ = SignRouteRecord(idC, recC)
	_, _ = drvB.routes.Merge(recC, now)

	// On Direct/P2P between A(high) and C(high), Signal B does NOT cap them.
	directNeg := model.NegotiateClusterMux(&highLim, drvB.peerMuxLimits(idC.PeerID))
	if directNeg.SmuxMaxStreams != 32 || directNeg.StreamBufferKB != 4096 || directNeg.SessionBufferKB != 16384 {
		t.Fatalf("expected 2-party A(high)<->C(high) to stay high, got %+v", directNeg)
	}
	// On Relay through B(relay.mux=low), all 3 parties negotiate min(A, B_relay, C) = low.
	relayNeg := model.NegotiateClusterMux(&highLim, drvB.peerRelayMuxLimits(idB.PeerID), drvB.peerMuxLimits(idC.PeerID))
	if relayNeg != lowLim {
		t.Fatalf("expected 3-party Relay to cap at Relay B's low limit %+v, got %+v", lowLim, relayNeg)
	}

	// 2. End-to-end live TCP Direct dial when target Peer C disables mux (cluster.mux.enable: false):
	//    Peer A (profile: high) dials Peer C (mux disabled) -> succeeds over non-mux alpnData
	//    and leaves Peer A's muxPool empty (zero pooled mux sessions).
	srvC, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "mux-disable-test",
		NodeName:    "node-c-nomux",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},

		Identity: &model.IdentityConfig{}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Mux: &model.ClusterMuxConfig{Enable: &falseVal}},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver C: %v", err)
	}
	if err := srvC.Start(ctx); err != nil {
		t.Fatalf("Start C: %v", err)
	}
	defer srvC.Close()

	lnC, err := srvC.dataBus.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "egress:nomux"})
	if err != nil {
		t.Fatalf("ListenStream C: %v", err)
	}
	defer lnC.Close()
	go func() {
		for {
			c, aerr := lnC.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, rerr := conn.Read(buf)
				if rerr == nil && n > 0 {
					_, _ = conn.Write(append([]byte("ECHO:"), buf[:n]...))
				}
			}(c)
		}
	}()

	cliA, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "mux-disable-test",
		NodeName:    "node-a-high",
		Tier:        model.ClusterTierMember,

		Identity: &model.IdentityConfig{}, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",
			Mux:   &model.ClusterMuxConfig{Profile: "high"},
			Seeds: []model.ClusterSeedSpec{{Name: "c", Addrs: srvC.ControlAddrs()}}},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver A: %v", err)
	}
	if err := cliA.Start(ctx); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer cliA.Close()

	// Wait until A syncs C's route record (advertising Mux.Disabled=true & egress:nomux).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rec, ok := cliA.routes.Get(srvC.LocalPeerID()); ok && rec.Mux != nil && rec.Mux.Disabled && matchExportForTarget(rec, "egress:nomux") != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	sc, err := cliA.dataBus.DialStream(ctx, nxtransport.DialOptions{
		Target: "egress:nomux",
		Mode:   "direct",
	})
	if err != nil {
		t.Fatalf("DialStream A->C (mux disabled on C) failed: %v", err)
	}
	if _, err := sc.Write([]byte("hello-nomux")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	reply := make([]byte, 32)
	n, err := sc.Read(reply)
	_ = sc.Close()
	if err != nil || string(reply[:n]) != "ECHO:hello-nomux" {
		t.Fatalf("unexpected reply %q err=%v", string(reply[:n]), err)
	}

	// Verify neither A nor C pooled any mux session when C disabled mux.
	cliA.dataBus.p2pMu.RLock()
	poolLen := len(cliA.dataBus.muxPool)
	cliA.dataBus.p2pMu.RUnlock()
	if poolLen != 0 {
		t.Fatalf("expected empty muxPool when target disabled mux, got %d entries", poolLen)
	}
	_ = idA
}

func TestClusterMPTCP_ToggleAndFallback(t *testing.T) {
	// 1. Verify dialer toggle defaults to false and enables MPTCP when configured.
	drvDefault := &FederationDriver{cfg: &model.ClusterConfig{}}
	if drvDefault.mptcpEnabled() {
		t.Fatalf("expected MPTCP disabled by default")
	}
	if drvDefault.newTCPDialer(time.Second, drvDefault.mptcpEnabled()).MultipathTCP() {
		t.Fatalf("expected default TCP dialer to disable MPTCP")
	}
	drvMPTCP := &FederationDriver{cfg: &model.ClusterConfig{MPTCP: true}}
	if !drvMPTCP.mptcpEnabled() {
		t.Fatalf("expected MPTCP enabled when cfg.MPTCP=true")
	}
	if !drvMPTCP.newTCPDialer(time.Second, drvMPTCP.mptcpEnabled()).MultipathTCP() {
		t.Fatalf("expected TCP dialer to enable MPTCP when requested")
	}

	// 2. Verify live cluster TCP control + data-plane links succeed both when both sides enable
	// MPTCP and when one side enables MPTCP against a plain-TCP peer (transparent TCP fallback).
	for _, tc := range []struct {
		name        string
		serverMPTCP bool
		clientMPTCP bool
	}{
		{name: "client-mptcp_server-plain-fallback", serverMPTCP: false, clientMPTCP: true},
		{name: "both-mptcp", serverMPTCP: true, clientMPTCP: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			srv, err := NewFederationDriver(&model.ClusterConfig{
				Enable:      true,
				ClusterName: "mptcp-test",
				NodeName:    "srv",
				Tier:        model.ClusterTierSeed,

				Listen:   []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
				MPTCP:    tc.serverMPTCP,
				Identity: &model.IdentityConfig{}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public"},
			}, nil)
			if err != nil {
				t.Fatalf("NewFederationDriver srv: %v", err)
			}
			if err := srv.Start(ctx); err != nil {
				t.Fatalf("Start srv: %v", err)
			}
			defer srv.Close()

			ln, err := srv.dataBus.ListenStream(ctx, nxtransport.ListenOptions{EndpointKey: "egress:mptcp"})
			if err != nil {
				t.Fatalf("ListenStream: %v", err)
			}
			defer ln.Close()
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						buf := make([]byte, 64)
						n, rerr := conn.Read(buf)
						if rerr == nil && n > 0 {
							_, _ = conn.Write(append([]byte("OK:"), buf[:n]...))
						}
					}(c)
				}
			}()

			cli, err := NewFederationDriver(&model.ClusterConfig{
				Enable:      true,
				ClusterName: "mptcp-test",
				NodeName:    "cli",
				Tier:        model.ClusterTierMember,

				MPTCP: tc.clientMPTCP,

				Identity: &model.IdentityConfig{}, Runtime: &model.ClusterRuntimeConfig{Reachability: "outbound_only",

					Seeds: []model.ClusterSeedSpec{{Name: "srv", Addrs: srv.ControlAddrs()}}},
			}, nil)
			if err != nil {
				t.Fatalf("NewFederationDriver cli: %v", err)
			}
			if err := cli.Start(ctx); err != nil {
				t.Fatalf("Start cli: %v", err)
			}
			defer cli.Close()

			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if rec, ok := cli.routes.Get(srv.LocalPeerID()); ok && matchExportForTarget(rec, "egress:mptcp") != nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}

			sc, err := cli.dataBus.DialStream(ctx, nxtransport.DialOptions{
				Target: "egress:mptcp",
				Mode:   "direct",
			})
			if err != nil {
				t.Fatalf("DialStream failed: %v", err)
			}
			defer sc.Close()
			if _, err := sc.Write([]byte("ping-mptcp")); err != nil {
				t.Fatalf("write failed: %v", err)
			}
			buf := make([]byte, 32)
			n, err := sc.Read(buf)
			if err != nil || string(buf[:n]) != "OK:ping-mptcp" {
				t.Fatalf("unexpected reply %q err=%v", string(buf[:n]), err)
			}
		})
	}
}
