package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/sdk"
)

// TestE2E_SplitBrain_TwoSubClustersAutonomousRouting_And_AutoHeal verifies that when 3 Permanent
// Seeds partition into {S1, S2} and {S3}, BOTH partitions continue resolving their local exits
// autonomously while marking unreachable Seeds ABSENT, and converge completely upon heal.
func TestE2E_SplitBrain_TwoSubClustersAutonomousRouting_And_AutoHeal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("split-e2e", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	makeID := func(name, tier string, infra []string) *identity.Identity {
		id, _ := identity.Generate()
		certPEM, _, _ := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
		_ = id.AttachClusterCert(certPEM, ca.Cert, nil)
		return id
	}
	startFed := func(name string, tier model.ClusterTier, infra []string, exports []model.ClusterExport, seeds []model.ClusterSeedSpec) *cluster.FederationDriver {
		drv, err := cluster.NewFederationDriver(&model.ClusterConfig{
			Enable:      true,
			ClusterName: "split-e2e",
			NodeName:    name,
			Tier:        tier,

			Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Exports: exports,
				Reachability: "public",

				Seeds:           seeds,
				SyncIntervalSec: 1},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		drv.AttachIdentity(makeID(name, string(tier), infra))
		if err := drv.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = drv.Close() })
		return drv
	}

	s1 := startFed("seed-1", model.ClusterTierSeed, []string{model.ClusterInfraSignal}, nil, nil)
	s2 := startFed("seed-2", model.ClusterTierSeed, []string{model.ClusterInfraSignal}, nil, []model.ClusterSeedSpec{{Addrs: []string{s1.ControlAddr()}}})
	s3 := startFed("seed-3", model.ClusterTierSeed, []string{model.ClusterInfraSignal}, nil, []model.ClusterSeedSpec{{Addrs: []string{s1.ControlAddr()}}, {Addrs: []string{s2.ControlAddr()}}})

	for i := 0; i < 3; i++ {
		s1.SyncNow(ctx)
		s2.SyncNow(ctx)
		s3.SyncNow(ctx)
	}

	// Partition {S1, S2} <-> {S3}.
	var part atomic.Bool
	part.Store(true)
	s1Addr, s2Addr, s3Addr := s1.ControlAddr(), s2.ControlAddr(), s3.ControlAddr()
	s1.SetDialFilter(func(a string) error {
		if part.Load() && a == s3Addr {
			return errors.New("partitioned")
		}
		return nil
	})
	s2.SetDialFilter(func(a string) error {
		if part.Load() && a == s3Addr {
			return errors.New("partitioned")
		}
		return nil
	})
	s3.SetDialFilter(func(a string) error {
		if part.Load() && (a == s1Addr || a == s2Addr) {
			return errors.New("partitioned")
		}
		return nil
	})

	// Left egress joins S1; Right egress joins S3 while partitioned.
	exitLeft := startFed("egress-left", model.ClusterTierMember, nil, []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "left"}}, []model.ClusterSeedSpec{{Addrs: []string{s1Addr}}})
	exitRight := startFed("egress-right", model.ClusterTierMember, nil, []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "right"}}, []model.ClusterSeedSpec{{Addrs: []string{s3Addr}}})
	exitLeft.SetDialFilter(func(a string) error {
		if part.Load() && (a == s3Addr || a == exitRight.ControlAddr()) {
			return errors.New("partitioned")
		}
		return nil
	})
	exitRight.SetDialFilter(func(a string) error {
		if part.Load() && (a == s1Addr || a == s2Addr || a == exitLeft.ControlAddr()) {
			return errors.New("partitioned")
		}
		return nil
	})

	for i := 0; i < 2; i++ {
		exitLeft.SyncNow(ctx)
		exitRight.SyncNow(ctx)
		s1.SyncNow(ctx)
		s2.SyncNow(ctx)
		s3.SyncNow(ctx)
	}

	// Both partitions operate autonomously!
	if rec, err := s2.ResolveTarget("egress:*", "lowest_rtt"); err != nil || rec.PeerID != exitLeft.LocalPeerID() {
		t.Fatalf("left partition expected egress-left, got rec=%+v err=%v", rec, err)
	}
	if rec, err := s3.ResolveTarget("egress:*", "lowest_rtt"); err != nil || rec.PeerID != exitRight.LocalPeerID() {
		t.Fatalf("right partition expected egress-right, got rec=%+v err=%v", rec, err)
	}
	if !s1.Status().Partitioned || !s3.Status().Partitioned {
		t.Fatalf("expected both sides to report Partitioned=true during split-brain")
	}

	// Heal partition -> full 5-node convergence!
	part.Store(false)
	for i := 0; i < 4; i++ {
		s1.SyncNow(ctx)
		s2.SyncNow(ctx)
		s3.SyncNow(ctx)
	}
	if s1.Status().Partitioned || s3.Status().Partitioned {
		t.Fatalf("expected Partitioned=false after heal")
	}
	if s1.Status().OnlineNodes != 5 || s3.Status().OnlineNodes != 5 {
		t.Fatalf("expected 5 online nodes on both sides after heal, s1=%+v s3=%+v", s1.Status(), s3.Status())
	}
}

// TestE2E_SubprocessServant_VisualGraphAuthoring_HotReload_And_LiveTraffic tests the full
// LinkMode=1 (Subprocess Servant `nexxara __servant`) + visual Graph PUT authoring + hot reload + real SOCKS5 traffic!
func TestE2E_SubprocessServant_VisualGraphAuthoring_HotReload_And_LiveTraffic(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess servant binary build in -short mode")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(t.TempDir(), "nexxara")
	bcmd := exec.Command("go", "build", "-o", binPath, "./cmd/nexxara")
	bcmd.Dir = repoRoot
	if out, err := bcmd.CombinedOutput(); err != nil {
		t.Fatalf("build nexxara for subprocess servant failed: %v\n%s", err, string(out))
	}

	echoPort := startTaggedEcho(t, "SUBPROC:")
	socksPort := freePort(t)
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "service"), 0o755)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	node, err := sdk.NewNode(sdk.NodeOptions{
		Config: &model.ManagerConfig{
			LocalDir:   dir,
			Addr:       "127.0.0.1:0",
			Key:        "0123456789abcdef0123456789abcdef",
			LinkMode:   1, // Subprocess Servant mode!
			ServantBin: binPath,
			API:        &model.APIConfig{BearerToken: "subproc-tok"},
		},
		ListenAddr:   "127.0.0.1:0",
		ForceBuiltin: false,
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if err := node.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer node.Stop()

	// Author the Xray service purely through the visual Graph API (PUT /api/v1/graph/instances/...?reload=true)!
	enableTrue := true
	doc := model.GraphDocument{
		Version:    "1",
		Scope:      "instance",
		InstanceID: "visual-subproc",
		Enable:     &enableTrue,
		Nodes: []model.GraphNode{
			{
				ID:       "in-socks",
				Kind:     "inbound",
				Label:    "socks-in",
				Position: &model.GraphPosition{X: 100, Y: 100},
				Spec: map[string]any{
					"tag":      "socks-in",
					"protocol": "socks",
					"listen":   "127.0.0.1",
					"port":     socksPort,
					"settings": map[string]any{"udp": false},
				},
			},
			{
				ID:       "out-direct",
				Kind:     "outbound",
				Label:    "direct",
				Position: &model.GraphPosition{X: 400, Y: 100},
				Spec: map[string]any{
					"tag":      "direct",
					"protocol": "freedom",
				},
			},
		},
		Edges: []model.GraphEdge{
			{
				ID:     "e1",
				Source: "in-socks",
				Target: "out-direct",
				Kind:   "route",
				Spec:   map[string]any{"type": "field", "inboundTag": []any{"socks-in"}},
			},
		},
	}

	code, bs := httpJSON(t, http.MethodPut, "http://"+node.Addr()+"/api/v1/graph/instances/service/visual.yaml?reload=true", "Bearer subproc-tok", "", doc)
	if code != http.StatusOK {
		t.Fatalf("PUT visual graph failed: %d %s", code, string(bs))
	}

	// Wait for subprocess servant to become ready and serve real SOCKS5 traffic!
	dl := time.Now().Add(10 * time.Second)
	for time.Now().Before(dl) {
		c, b := httpJSON(t, http.MethodGet, "http://"+node.Addr()+"/api/v1/instances", "Bearer subproc-tok", "", nil)
		if c == http.StatusOK {
			var units []model.ViewManagerLinkUnit
			_ = json.Unmarshal(b, &units)
			if len(units) == 1 && units[0].State == "ready" && units[0].LastEvent == "ready" {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("socks5: %v", err)
	}
	conn, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
	if err != nil {
		t.Fatalf("dial through subprocess servant xray: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = conn.Write([]byte("visual-graph-subproc"))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "SUBPROC:visual-graph-subproc" {
		t.Fatalf("expected SUBPROC:visual-graph-subproc, got %q err=%v", string(buf[:n]), err)
	}
}
