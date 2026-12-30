package cluster

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func TestJoinTokenEnrollment_TCPAndQUIC_AndAntiReplayAndMITM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := t.TempDir()
	ca, err := identity.GenerateCA("test-enroll", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	if err := ca.SaveCA(caCertPath, caKeyPath); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}

	seedKeyPath, seedCertPath := writeEnrollTestNodePKI(t, ca, dir, "seed-enroll", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "test-enroll",
		NodeName:    "seed-enroll",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{
			{Addr: "tcp://127.0.0.1:0"},
			{Addr: "udp://127.0.0.1:0"},
		},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Identity: &model.IdentityConfig{
			KeyPath:    seedKeyPath,
			CertPath:   seedCertPath,
			CACertPath: caCertPath,
			CAKeyPath:  caKeyPath,
		}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public"},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver seed: %v", err)
	}
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("seed.Start: %v", err)
	}
	defer seed.Close()

	// 1. Create a one-time member invite and verify ListInvites omits raw JoinToken.
	inv, err := seed.CreateInvite(model.ClusterInviteRequest{
		Tier:        model.ClusterTierMember,
		NodeName:    "member-auto",
		Infra:       []string{model.ClusterInfraHop},
		Tags:        []string{"edge", "hk"},
		TTLSeconds:  300,
		MaxUses:     1,
		CertTTLDays: 30,
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if !strings.HasPrefix(inv.JoinToken, JoinTokenPrefix) {
		t.Fatalf("unexpected join token prefix: %q", inv.JoinToken)
	}
	list, err := seed.ListInvites()
	if err != nil || len(list) != 1 || list[0].JoinToken != "" {
		t.Fatalf("ListInvites unexpected: err=%v list=%+v", err, list)
	}

	// 2. Enroll a new member via TCP/QUIC unified port and verify it joins the cluster over mTLS.
	joinDir := filepath.Join(dir, "joined-member")
	if err := os.MkdirAll(joinDir, 0o750); err != nil {
		t.Fatalf("mkdir joinDir: %v", err)
	}
	memberKeyPath := filepath.Join(joinDir, "node.key")
	memberID, err := identity.LoadOrCreate(memberKeyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate member: %v", err)
	}
	res, err := EnrollWithJoinToken(ctx, inv.JoinToken, memberID, "")
	if err != nil {
		t.Fatalf("EnrollWithJoinToken member: %v", err)
	}
	if res.Tier != model.ClusterTierMember || res.NodeName != "member-auto" || res.PeerID != memberID.PeerID {
		t.Fatalf("unexpected enroll result: %+v", res)
	}

	memberCertPath := filepath.Join(joinDir, "node.crt")
	memberCACertPath := filepath.Join(joinDir, "ca.crt")
	if err := os.WriteFile(memberCertPath, res.NodeCertPEM, 0o644); err != nil {
		t.Fatalf("write member cert: %v", err)
	}
	if err := os.WriteFile(memberCACertPath, res.CACertPEM, 0o644); err != nil {
		t.Fatalf("write member ca: %v", err)
	}

	member, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: res.ClusterName,
		NodeName:    res.NodeName,
		Tier:        res.Tier,

		Identity: &model.IdentityConfig{
			KeyPath:    memberKeyPath,
			CertPath:   memberCertPath,
			CACertPath: memberCACertPath,
		}, Runtime: &model.ClusterRuntimeConfig{Tags: res.Tags,
			Reachability: "outbound_only",
			Seeds:        []model.ClusterSeedSpec{{Name: "seed-1", Addrs: res.SeedAddrs}}},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver joined member: %v", err)
	}
	if err := member.Start(ctx); err != nil {
		t.Fatalf("member.Start: %v", err)
	}
	defer member.Close()

	waitUntilEnroll(t, 5*time.Second, "seed observes enrolled member online", func() bool {
		for _, n := range seed.Nodes() {
			if n.PeerID == member.LocalPeerID() && n.State == model.ClusterNodeOnline {
				return true
			}
		}
		return false
	})

	// 3. Replaying the exhausted one-time token MUST fail.
	secondID, _ := identity.Generate()
	if _, err := EnrollWithJoinToken(ctx, inv.JoinToken, secondID, "replay"); err == nil {
		t.Fatalf("expected replayed one-time join token to fail")
	}

	// 4. Test QUIC-only UDP enrollment and CA fingerprint MITM protection.
	leafInv, err := seed.CreateInvite(model.ClusterInviteRequest{
		Tier:    model.ClusterTierLeaf,
		MaxUses: 2,
	})
	if err != nil {
		t.Fatalf("CreateInvite leaf: %v", err)
	}
	payload, err := DecodeJoinToken(leafInv.JoinToken)
	if err != nil {
		t.Fatalf("DecodeJoinToken: %v", err)
	}
	var udpAddrs []string
	for _, a := range payload.SeedAddrs {
		if strings.HasPrefix(a, "udp://") {
			udpAddrs = append(udpAddrs, a)
		}
	}
	if len(udpAddrs) == 0 {
		t.Fatalf("expected udp:// seed addr in %v", payload.SeedAddrs)
	}

	// 4a. Tampered CA fingerprint must fail before transmitting secret (so token stays unburned!).
	badPayload := *payload
	badPayload.SeedAddrs = udpAddrs
	badPayload.CAFingerprint = strings.Repeat("0", 64)
	badTok, _ := EncodeJoinToken(&badPayload)
	if _, err := EnrollWithJoinToken(ctx, badTok, secondID, "mitm-test"); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("expected CA fingerprint mismatch error, got: %v", err)
	}

	// 4b. Valid QUIC UDP enrollment succeeds cleanly.
	udpPayload := *payload
	udpPayload.SeedAddrs = udpAddrs
	udpTok, _ := EncodeJoinToken(&udpPayload)
	leafRes, err := EnrollWithJoinToken(ctx, udpTok, secondID, "leaf-quic")
	if err != nil {
		t.Fatalf("QUIC EnrollWithJoinToken failed: %v", err)
	}
	if leafRes.Tier != model.ClusterTierLeaf || leafRes.NodeName != "leaf-quic" {
		t.Fatalf("unexpected QUIC leaf enroll result: %+v", leafRes)
	}

	// 5. Revoking remaining invite prevents further use.
	revoked, err := seed.RevokeInvite(leafInv.TokenID)
	if err != nil || !revoked {
		t.Fatalf("RevokeInvite failed: revoked=%v err=%v", revoked, err)
	}
	thirdID, _ := identity.Generate()
	if _, err := EnrollWithJoinToken(ctx, udpTok, thirdID, "after-revoke"); err == nil {
		t.Fatalf("expected revoked invite to fail enrollment")
	}
}

func TestOfflineSeedRejectsOnlineEnrollment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dir := t.TempDir()
	ca, err := identity.GenerateCA("test-offline", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caCertPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caCertPath, ca.CertPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	seedKeyPath, seedCertPath := writeEnrollTestNodePKI(t, ca, dir, "seed-offline", identity.TierSeed, nil)

	seed, err := NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "test-offline",
		NodeName:    "seed-offline",
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
		Identity: &model.IdentityConfig{
			KeyPath:    seedKeyPath,
			CertPath:   seedCertPath,
			CACertPath: caCertPath,
		}, Runtime:
		// CAKeyPath intentionally omitted (offline CA mode)
		&model.ClusterRuntimeConfig{Reachability: "public"},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver: %v", err)
	}
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("seed.Start: %v", err)
	}
	defer seed.Close()

	if _, err := seed.CreateInvite(model.ClusterInviteRequest{Tier: model.ClusterTierLeaf}); err == nil {
		t.Fatalf("expected CreateInvite to fail when caKeyPath is not configured")
	}
}

func writeEnrollTestNodePKI(t *testing.T, ca *identity.ClusterCA, dir, name, tier string, infra []string) (string, string) {
	t.Helper()
	keyPath := filepath.Join(dir, name+".key")
	certPath := filepath.Join(dir, name+".crt")
	id, err := identity.LoadOrCreate(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate %s: %v", name, err)
	}
	certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert %s: %v", name, err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert %s: %v", name, err)
	}
	return keyPath, certPath
}

func waitUntilEnroll(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}
