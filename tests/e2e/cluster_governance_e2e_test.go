package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/sdk"
)

// TestE2E_ClusterGovernance_ScopedView_Grants_PairwiseACL_And_Graph verifies the complete
// 3-tier (seed / member / leaf) governance architecture across live sdk.Node instances,
// dynamic PUT /api/v1/cluster/policy updates,
// and Graph topology rendering.
func TestE2E_ClusterGovernance_ScopedView_Grants_PairwiseACL_And_Graph(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("gov-e2e", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	seedCtrlPort := freePort(t)
	seedCtrlAddr := fmt.Sprintf("tcp://127.0.0.1:%d", seedCtrlPort)

	// 1. Start Core Seed (tier=seed, infra=[signal,relay], exports=[]).
	seedDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(seedDir, "service"), 0o755)
	_, sKey, sCert, sCA := savePKIMaterial(t, seedDir, ca, "core-seed", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay})
	seedNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: seedDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "seed-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    sKey,
				CertPath:   sCert,
				CACertPath: sCA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "gov-e2e",
				NodeName:    "core-seed",
				Tier:        model.ClusterTierSeed,

				Listen: []model.ListenEndpointConfig{{Addr: seedCtrlAddr}},
				Capabilities: &model.ClusterCapabilitiesConfig{
					Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
					Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
				}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

					SyncIntervalSec: 1,
					GrantTTLSeconds: 300,
					ACLs: []model.ClusterACLRule{
						{
							ID:           "dev-hk-only",
							SubjectTags:  []string{"dev"},
							AllowExports: []string{"egress:hk"},
							Quota:        "std-50m",
						},
					}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("seed NewNode: %v", err)
	}
	if err := seedNode.Start(ctx); err != nil {
		t.Fatalf("seed Start: %v", err)
	}
	defer seedNode.Stop()

	// 2. Start two member peers: hk-egress (permitted for leaf-c1) and corp-vault (forbidden for leaf-c1).
	startMember := func(name string, exports []model.ClusterExport, tags []string) (*sdk.Node, *identity.Identity, string) {
		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)
		id, kFile, cFile, caFile := savePKIMaterial(t, dir, ca, name, identity.TierMember, nil)
		certPEM, _ := os.ReadFile(filepath.Join(dir, cFile))
		_ = id.AttachClusterCert(certPEM, ca.Cert, nil)
		node, err := sdk.NewNode(sdk.NodeOptions{
			Config: &model.ManagerConfig{
				LocalDir: dir,
				Addr:     "127.0.0.1:0",
				Key:      "0123456789abcdef0123456789abcdef",
				LinkMode: 0,
				API:      &model.APIConfig{BearerToken: name + "-tok"},
				Identity: &model.IdentityConfig{
					KeyPath:    kFile,
					CertPath:   cFile,
					CACertPath: caFile,
				},
				Cluster: &model.ClusterConfig{
					Enable:      true,
					ClusterName: "gov-e2e",
					NodeName:    name,
					Tier:        model.ClusterTierMember,

					Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Exports: exports,
						Tags:         tags,
						Reachability: "public",

						SyncIntervalSec: 1,
						Seeds:           []model.ClusterSeedSpec{{Addrs: []string{seedCtrlAddr}}}},
				},
			},
			ListenAddr:   "127.0.0.1:0",
			ForceBuiltin: true,
		})
		if err != nil {
			t.Fatalf("%s NewNode: %v", name, err)
		}
		if err := node.Start(ctx); err != nil {
			t.Fatalf("%s Start: %v", name, err)
		}
		t.Cleanup(func() { _ = node.Stop() })
		return node, id, dir
	}

	_, hkID, _ := startMember("hk-egress", []model.ClusterExport{
		{Kind: model.ClusterExportEgress, Name: "hk", EndpointKey: "out-hk", Tags: []string{"hk"}},
	}, []string{"hk"})
	_, vaultID, _ := startMember("corp-vault", []model.ClusterExport{
		{Kind: model.ClusterExportService, Name: "vault", EndpointKey: "svc-vault"},
	}, []string{"secret"})

	// Wait until seed's CRDT directory has converged both member peers.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		code, bs := httpJSON(t, http.MethodGet, "http://"+seedNode.Addr()+"/api/v1/cluster/nodes", "Bearer seed-tok", "", nil)
		if code == http.StatusOK && strings.Contains(string(bs), hkID.PeerID) && strings.Contains(string(bs), vaultID.PeerID) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 3. Start untrusted leaf client c1 (tier=leaf, tag=dev).
	leafDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(leafDir, "service"), 0o755)
	leafID, lKey, lCert, lCA := savePKIMaterial(t, leafDir, ca, "leaf-c1", identity.TierLeaf, nil)
	leafCertPEM, _ := os.ReadFile(filepath.Join(leafDir, lCert))
	_ = leafID.AttachClusterCert(leafCertPEM, ca.Cert, nil)

	leafNode, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir: leafDir,
			Addr:     "127.0.0.1:0",
			Key:      "0123456789abcdef0123456789abcdef",
			LinkMode: 0,
			API:      &model.APIConfig{BearerToken: "leaf-tok"},
			Identity: &model.IdentityConfig{
				KeyPath:    lKey,
				CertPath:   lCert,
				CACertPath: lCA,
			},
			Cluster: &model.ClusterConfig{
				Enable:      true,
				ClusterName: "gov-e2e",
				NodeName:    "leaf-c1",
				Tier:        model.ClusterTierLeaf, Runtime: &model.ClusterRuntimeConfig{Tags: []string{"dev"},
					SyncIntervalSec: 1,
					Seeds:           []model.ClusterSeedSpec{{Addrs: []string{seedCtrlAddr}}}},
			},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: true,
	})
	if err != nil {
		t.Fatalf("leaf NewNode: %v", err)
	}
	if err := leafNode.Start(ctx); err != nil {
		t.Fatalf("leaf Start: %v", err)
	}
	defer leafNode.Stop()

	// Wait for leaf-c1 to receive its scoped route view and seed-signed capability grant.
	var grant model.ClusterCapabilityGrant
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		code, bs := httpJSON(t, http.MethodGet, "http://"+leafNode.Addr()+"/api/v1/cluster/grant", "Bearer leaf-tok", "", nil)
		if code == http.StatusOK {
			if err := json.Unmarshal(bs, &grant); err == nil && len(grant.AllowExports) > 0 {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if grant.SubPeerID != leafID.PeerID || len(grant.AllowExports) != 1 || grant.AllowExports[0].Name != "hk" {
		t.Fatalf("unexpected leaf capability grant: %+v", grant)
	}

	// Verify scoped view on leaf-c1 hides corp-vault, and seed global CRDT never includes leaf-c1!
	code, leafNodesRaw := httpJSON(t, http.MethodGet, "http://"+leafNode.Addr()+"/api/v1/cluster/nodes", "Bearer leaf-tok", "", nil)
	if code != http.StatusOK || !strings.Contains(string(leafNodesRaw), hkID.PeerID) || strings.Contains(string(leafNodesRaw), vaultID.PeerID) {
		t.Fatalf("leaf scoped view violated: code=%d body=%s", code, string(leafNodesRaw))
	}
	code, seedNodesRaw := httpJSON(t, http.MethodGet, "http://"+seedNode.Addr()+"/api/v1/cluster/nodes", "Bearer seed-tok", "", nil)
	if code != http.StatusOK || strings.Contains(string(seedNodesRaw), leafID.PeerID) {
		t.Fatalf("leaf leaked into seed global CRDT directory: code=%d body=%s", code, string(seedNodesRaw))
	}

	// 5. Verify dynamic policy update via PUT /api/v1/cluster/policy on seed -> leaf-c1 receives updated grant!
	code, polBody := httpJSON(t, http.MethodPut, "http://"+seedNode.Addr()+"/api/v1/cluster/policy", "Bearer seed-tok", "", map[string]any{
		"acls": []model.ClusterACLRule{
			{
				ID:           "dev-hk-and-vault",
				SubjectTags:  []string{"dev"},
				AllowExports: []string{"egress:hk", "service:vault"},
				Quota:        "vip-200m",
			},
		},
	})
	if code != http.StatusOK || !strings.Contains(string(polBody), `"policyVersion":2`) {
		t.Fatalf("PUT /api/v1/cluster/policy failed: %d %s", code, string(polBody))
	}

	deadline = time.Now().Add(8 * time.Second)
	sawVault := false
	for time.Now().Before(deadline) {
		c, b := httpJSON(t, http.MethodGet, "http://"+leafNode.Addr()+"/api/v1/cluster/resolve?target=service:vault", "Bearer leaf-tok", "", nil)
		if c == http.StatusOK && strings.Contains(string(b), vaultID.PeerID) {
			sawVault = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !sawVault {
		t.Fatalf("expected leaf-c1 to resolve service:vault after seed updated ACL policy v2")
	}

	// 6. Verify Graph topology on Seed renders cluster_seed / cluster_member / cluster_leaf cleanly!
	gCode, gBody := httpJSON(t, http.MethodGet, "http://"+seedNode.Addr()+"/api/v1/graph/topology", "Bearer seed-tok", "", nil)
	if gCode != http.StatusOK || !strings.Contains(string(gBody), `"cluster_seed"`) || !strings.Contains(string(gBody), `"cluster_member"`) {
		t.Fatalf("expected cluster_seed and cluster_member in /api/v1/graph/topology, got %d: %s", gCode, string(gBody))
	}
	cgCode, cgBody := httpJSON(t, http.MethodGet, "http://"+seedNode.Addr()+"/api/v1/graph/cluster?includeLeaves=true", "Bearer seed-tok", "", nil)
	if cgCode != http.StatusOK || !strings.Contains(string(cgBody), `"cluster_leaf"`) || !strings.Contains(string(cgBody), `"cluster_member"`) {
		t.Fatalf("expected cluster_leaf and cluster_member in /api/v1/graph/cluster?includeLeaves=true, got %d: %s", cgCode, string(cgBody))
	}
}
