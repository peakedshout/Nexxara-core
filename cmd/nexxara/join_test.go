//go:build !no_cluster

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/i18n"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func TestCLI_JoinCommand_EndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	seedDir := t.TempDir()
	ca, err := identity.GenerateCA("cli-join-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caCertPath := filepath.Join(seedDir, "ca.crt")
	caKeyPath := filepath.Join(seedDir, "ca.key")
	if err := ca.SaveCA(caCertPath, caKeyPath); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	seedKeyPath := filepath.Join(seedDir, "node.key")
	seedID, err := identity.LoadOrCreate(seedKeyPath)
	if err != nil {
		t.Fatalf("LoadOrCreate seed: %v", err)
	}
	seedCertPEM, _, err := ca.SignNodeCert(seedID.PublicKey, "seed-1", identity.TierSeed, []string{identity.InfraSignal, identity.InfraRelay}, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert seed: %v", err)
	}
	seedCertPath := filepath.Join(seedDir, "node.crt")
	if err := os.WriteFile(seedCertPath, seedCertPEM, 0o644); err != nil {
		t.Fatalf("write seed cert: %v", err)
	}

	seed, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "cli-join-mesh",
		NodeName:    "seed-1",
		Tier:        model.ClusterTierSeed,
		Listen:      []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}},
		Capabilities: &model.ClusterCapabilitiesConfig{
			Signal: &model.ClusterSignalCapabilityConfig{Enable: true},
			Relay:  &model.ClusterRelayCapabilityConfig{Enable: true},
		},
		Runtime: &model.ClusterRuntimeConfig{
			Reachability: "public",
		},
		Identity: &model.IdentityConfig{
			KeyPath:    seedKeyPath,
			CertPath:   seedCertPath,
			CACertPath: caCertPath,
			CAKeyPath:  caKeyPath,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver: %v", err)
	}
	if err := seed.Start(ctx); err != nil {
		t.Fatalf("seed.Start: %v", err)
	}
	defer seed.Close()

	inv, err := seed.CreateInvite(model.ClusterInviteRequest{
		Tier:    model.ClusterTierLeaf,
		Tags:    []string{"laptop"},
		MaxUses: 1,
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	joinDir := t.TempDir()
	out, err := runCLI(t, i18n.LangEN, "-o", "json", "join", inv.JoinToken, joinDir, "--name", "dev-laptop", "--preset", "forward")
	if err != nil {
		t.Fatalf("nexxara join failed: %v\n%s", err, out)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal join JSON: %v\n%s", err, out)
	}
	if res["clusterName"] != "cli-join-mesh" || res["tier"] != "leaf" || res["nodeName"] != "dev-laptop" {
		t.Fatalf("unexpected join output: %+v", res)
	}

	// Verify generated files exist and manager.yaml + runtime/cluster.yaml pass strict config check cleanly.
	for _, fn := range []string{"node.key", "node.crt", "ca.crt", "manager.yaml", filepath.Join("runtime", "cluster.yaml"), filepath.Join("service", "forward.yaml")} {
		if _, statErr := os.Stat(filepath.Join(joinDir, fn)); statErr != nil {
			t.Fatalf("expected %s to exist after join: %v", fn, statErr)
		}
	}
	checkOut, err := runCLI(t, i18n.LangEN, "config", "check", joinDir)
	if err != nil {
		t.Fatalf("config check after join failed: %v\n%s", err, checkOut)
	}
	if !strings.Contains(checkOut, "cluster:leaf") {
		t.Fatalf("expected cluster:leaf in check preview, got:\n%s", checkOut)
	}
}
