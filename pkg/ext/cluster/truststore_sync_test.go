package cluster_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcmd"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// TestSharedIdentityTrustStore_PropagatesAndPersistsClusterCRL verifies that configuring a
// single top-level ManagerConfig.Identity shares one Ed25519 identity & live TrustStore with
// the cluster driver, persists CRL updates to disk, and immediately blocks revoked peers.
func TestSharedIdentityTrustStore_PropagatesAndPersistsClusterCRL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	ca, err := identity.GenerateCA("shared-ts-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	seedID, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate seedID: %v", err)
	}
	seedCert, _, err := ca.SignNodeCert(seedID.PublicKey, "seed-shared", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay}, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert seed: %v", err)
	}
	if err := seedID.Save(filepath.Join(dir, "node.key")); err != nil {
		t.Fatalf("Save node.key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node.crt"), seedCert, 0o644); err != nil {
		t.Fatalf("Write node.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca.CertPEM, 0o644); err != nil {
		t.Fatalf("Write ca.crt: %v", err)
	}

	leafID := issueNodeIdentity(t, ca, "leaf-victim", identity.TierLeaf, nil)

	mc := &model.ManagerConfig{
		LocalDir: dir,
		Identity: &model.IdentityConfig{
			KeyPath:    "node.key",
			CertPath:   "node.crt",
			CACertPath: "ca.crt",
			CRLPath:    "ca.crl",
		},
		API: &model.APIConfig{
			ListenAddr:          "127.0.0.1:0",
			AllowInsecureNoAuth: true,
		},
		Cluster: &model.ClusterConfig{
			Enable:      true,
			ClusterName: "shared-ts-mesh",
			NodeName:    "seed-shared",
			Tier:        model.ClusterTierSeed,

			Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

				LeaseTTLSeconds: 10,
				SyncIntervalSec: 10},
		},
	}

	host, err := command.InitWithManagerConfig(ctx, mc, &nxcmd.Config{
		Network: "tcp",
		Address: "127.0.0.1:0",
		TlsType: nxcmd.TlsTypeDisable,
	})
	if err != nil {
		t.Fatalf("InitWithManagerConfig: %v", err)
	}
	defer host.Close()

	if err := host.StartEmbeddedHooks(); err != nil {
		t.Fatalf("StartEmbeddedHooks: %v", err)
	}

	hctx := host.HostContext()
	if hctx.TrustStore() == nil || hctx.TrustStore().PeerID() != seedID.PeerID {
		t.Fatalf("expected shared TrustStore with seed PeerID %s, got %+v", seedID.PeerID, hctx.TrustStore())
	}
	drv := cluster.ActiveDriver(hctx)
	if drv == nil || drv.LocalPeerID() != seedID.PeerID {
		t.Fatalf("expected cluster driver to reuse shared PeerID %s, got %+v", seedID.PeerID, drv)
	}

	// Apply Signed CRL revoking leaf via cluster driver -> TrustStore must update & persist ca.crl.
	crlV1, err := ca.SignCRL(1, []string{leafID.PeerID})
	if err != nil {
		t.Fatalf("SignCRL: %v", err)
	}
	if err := drv.ApplyCRL(crlV1); err != nil {
		t.Fatalf("drv.ApplyCRL: %v", err)
	}

	if !hctx.TrustStore().IsRevoked(leafID.PeerID) {
		t.Fatalf("expected shared TrustStore to record revoked leaf %s", leafID.PeerID)
	}
	if _, err := identity.LoadSignedCRL(filepath.Join(dir, "ca.crl"), ca.Cert); err != nil {
		t.Fatalf("expected TrustStore to persist updated CRL to ca.crl: %v", err)
	}
}
