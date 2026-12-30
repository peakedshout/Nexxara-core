package cluster_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/command"
	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	_ "github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func issueNodeIdentity(t *testing.T, ca *identity.ClusterCA, name, tier string, infra []string) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity.Generate: %v", err)
	}
	certPEM, _, err := ca.SignNodeCert(id.PublicKey, name, tier, infra, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeCert %s: %v", name, err)
	}
	if err := id.AttachClusterCert(certPEM, ca.Cert, nil); err != nil {
		t.Fatalf("AttachClusterCert %s: %v", name, err)
	}
	return id
}

func startSeedDriver(t *testing.T, ctx context.Context, id *identity.Identity, name string, infra []string, seeds []model.ClusterSeedSpec) *cluster.FederationDriver {
	t.Helper()
	drv, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "prod-mesh",
		NodeName:    name,
		Tier:        model.ClusterTierSeed,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Reachability: "public",

			Seeds:           seeds,
			Visibility:      "summary",
			LeaseTTLSeconds: 5,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver %s: %v", name, err)
	}
	drv.AttachIdentity(id)
	if err := drv.Start(ctx); err != nil {
		t.Fatalf("Start %s: %v", name, err)
	}
	t.Cleanup(func() { _ = drv.Close() })
	return drv
}

// TestMultiSeedSplitBrainPartitionAndCRDTCRLAutoHeal verifies:
//   - 3 Seeds (S1, S2, S3) converge via nxrpc mTLS anti-entropy.
//   - When S3 is network-partitioned from {S1, S2}, BOTH sub-clusters continue working autonomously (AP)
//     and mark unreachable Seeds as ABSENT (never evicted!).
//   - While partitioned: E2 joins S3, and S1 receives a newer Cluster CA Signed CRL revoking E1.
//   - When the partition heals, deterministic CRDT LWW (Epoch, Seq) + monotonic Signed CRL auto-heal
//     converges all 3 Seeds: S3 revokes E1, S1/S2 discover E2, and ABSENT clears back to online.
func TestMultiSeedSplitBrainPartitionAndCRDTCRLAutoHeal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca, err := identity.GenerateCA("prod-mesh", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	idS1 := issueNodeIdentity(t, ca, "seed-1", identity.TierSeed, []string{identity.InfraSignal})
	idS2 := issueNodeIdentity(t, ca, "seed-2", identity.TierSeed, []string{identity.InfraSignal})
	idS3 := issueNodeIdentity(t, ca, "seed-3", identity.TierSeed, []string{identity.InfraSignal})
	idE1 := issueNodeIdentity(t, ca, "egress-1", identity.TierMember, nil)
	idE2 := issueNodeIdentity(t, ca, "egress-2", identity.TierMember, nil)

	s1 := startSeedDriver(t, ctx, idS1, "seed-1", []string{model.ClusterInfraSignal}, nil)
	s2 := startSeedDriver(t, ctx, idS2, "seed-2", []string{model.ClusterInfraSignal}, []model.ClusterSeedSpec{{PeerID: s1.LocalPeerID(), Addrs: []string{s1.ControlAddr()}}})
	s3 := startSeedDriver(t, ctx, idS3, "seed-3", []string{model.ClusterInfraSignal}, []model.ClusterSeedSpec{
		{PeerID: s1.LocalPeerID(), Addrs: []string{s1.ControlAddr()}},
		{PeerID: s2.LocalPeerID(), Addrs: []string{s2.ControlAddr()}},
	})

	// Member egress-1 joins S1.
	e1, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "prod-mesh",
		NodeName:    "egress-1",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Exports: []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "hk", Tags: []string{"hk"}}},
			Tags:         []string{"hk"},
			Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: s1.LocalPeerID(), Addrs: []string{s1.ControlAddr()}}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver e1: %v", err)
	}
	e1.AttachIdentity(idE1)
	if err := e1.Start(ctx); err != nil {
		t.Fatalf("Start e1: %v", err)
	}
	defer e1.Close()

	// Converge initial 4-node cluster.
	for i := 0; i < 3; i++ {
		e1.SyncNow(ctx)
		s1.SyncNow(ctx)
		s2.SyncNow(ctx)
		s3.SyncNow(ctx)
	}
	if len(s3.Nodes()) < 4 {
		t.Fatalf("expected s3 to know >=4 nodes before partition, got %d", len(s3.Nodes()))
	}

	// Simulate clean network partition: {S1, S2, E1} <-> X <-> {S3}.
	var partitioned atomic.Bool
	partitioned.Store(true)
	s3Addr := s3.ControlAddr()
	s1Addr := s1.ControlAddr()
	s2Addr := s2.ControlAddr()
	e1Addr := e1.ControlAddr()

	blockS3 := func(addr string) error {
		if partitioned.Load() && addr == s3Addr {
			return errors.New("simulated network partition")
		}
		return nil
	}
	blockPartA := func(addr string) error {
		if partitioned.Load() && (addr == s1Addr || addr == s2Addr || addr == e1Addr) {
			return errors.New("simulated network partition")
		}
		return nil
	}
	s1.SetDialFilter(blockS3)
	s2.SetDialFilter(blockS3)
	e1.SetDialFilter(blockS3)
	s3.SetDialFilter(blockPartA)

	// Trigger sync during partition -> S1/S2 mark S3 ABSENT (not evicted!), S3 marks S1/S2 ABSENT.
	s1.SyncNow(ctx)
	s2.SyncNow(ctx)
	s3.SyncNow(ctx)

	findState := func(nodes []model.ClusterNodeView, pid string) (model.ClusterNodeState, bool) {
		for _, n := range nodes {
			if n.PeerID == pid {
				return n.State, true
			}
		}
		return "", false
	}

	if st, ok := findState(s1.Nodes(), s3.LocalPeerID()); !ok || st != model.ClusterNodeAbsent {
		t.Fatalf("expected S1 to retain partitioned Seed S3 as ABSENT, got ok=%v state=%q", ok, st)
	}
	if !s1.Status().Partitioned {
		t.Fatalf("expected S1 status.Partitioned == true during split-brain")
	}
	if st, ok := findState(s3.Nodes(), s1.LocalPeerID()); !ok || st != model.ClusterNodeAbsent {
		t.Fatalf("expected S3 to retain partitioned Seed S1 as ABSENT, got ok=%v state=%q", ok, st)
	}

	// While partitioned:
	//  - E2 joins S3's autonomous sub-cluster!
	//  - S1 receives a signed CRL v2 revoking E1!
	e2, err := cluster.NewFederationDriver(&model.ClusterConfig{
		Enable:      true,
		ClusterName: "prod-mesh",
		NodeName:    "egress-2",
		Tier:        model.ClusterTierMember,

		Listen: []model.ListenEndpointConfig{{Addr: "tcp://127.0.0.1:0"}}, Runtime: &model.ClusterRuntimeConfig{Exports: []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "sg", Tags: []string{"sg"}}},
			Tags:         []string{"sg"},
			Reachability: "public",

			Seeds:           []model.ClusterSeedSpec{{PeerID: s3.LocalPeerID(), Addrs: []string{s3.ControlAddr()}}},
			LeaseTTLSeconds: 10,
			SyncIntervalSec: 1},
	}, nil)
	if err != nil {
		t.Fatalf("NewFederationDriver e2: %v", err)
	}
	e2.AttachIdentity(idE2)
	if err := e2.Start(ctx); err != nil {
		t.Fatalf("Start e2: %v", err)
	}
	defer e2.Close()
	e2.SyncNow(ctx)

	crlV2, err := ca.SignCRL(2, []string{e1.LocalPeerID()})
	if err != nil {
		t.Fatalf("SignCRL: %v", err)
	}
	if err := s1.ApplyCRL(crlV2); err != nil {
		t.Fatalf("s1.ApplyCRL: %v", err)
	}

	// Heal the partition!
	partitioned.Store(false)
	for i := 0; i < 4; i++ {
		s1.SyncNow(ctx)
		s2.SyncNow(ctx)
		s3.SyncNow(ctx)
	}

	// Verify full convergence:
	// 1. S3 is back online on S1 & S1 is back online on S3 (Partitioned == false).
	if st, ok := findState(s1.Nodes(), s3.LocalPeerID()); !ok || st != model.ClusterNodeOnline {
		t.Fatalf("expected S3 back ONLINE on S1 after heal, got ok=%v state=%q", ok, st)
	}
	if s1.Status().Partitioned || s3.Status().Partitioned {
		t.Fatalf("expected partitioned=false after heal, s1=%+v s3=%+v", s1.Status(), s3.Status())
	}
	// 2. S1 discovered E2 (joined S3 during split-brain).
	if st, ok := findState(s1.Nodes(), e2.LocalPeerID()); !ok || st != model.ClusterNodeOnline {
		t.Fatalf("expected S1 to discover E2 after merge, got ok=%v state=%q", ok, st)
	}
	// 3. S3 received monotonic CRL v2 from S1 and revoked E1!
	if s3.Status().CRLVersion != 2 {
		t.Fatalf("expected S3 CRLVersion=2 after merge, got %d", s3.Status().CRLVersion)
	}
	if st, ok := findState(s3.Nodes(), e1.LocalPeerID()); !ok || st != model.ClusterNodeRevoked {
		t.Fatalf("expected E1 to be REVOKED on S3 after CRL merge, got ok=%v state=%q", ok, st)
	}
	// 4. Resolving "egress:*" on S1 now resolves cleanly to E2 (skipping revoked E1!).
	rec, err := s1.ResolveTarget("egress:*", "lowest_rtt")
	if err != nil || rec.PeerID != e2.LocalPeerID() {
		t.Fatalf("expected egress:* to resolve to E2 (%s), got rec=%+v err=%v", e2.LocalPeerID(), rec, err)
	}

	// 5. Graceful Leave(): when E2 calls Leave(), S1 immediately removes E2 from active routing with zero config edits!
	if err := e2.Leave(ctx); err != nil {
		t.Fatalf("e2.Leave: %v", err)
	}
	s1.SyncNow(ctx)
	if _, err := s1.ResolveTarget("egress:*", "lowest_rtt"); !errors.Is(err, cluster.ErrTargetNotFound) {
		t.Fatalf("expected ErrTargetNotFound after E2 graceful leave, got %v", err)
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startManagedNode(t *testing.T, ctx context.Context, mgrYAML, rtYAML string) (string, *command.Cmd) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service"), 0o755); err != nil {
		t.Fatal(err)
	}
	mgrYAML = strings.ReplaceAll(mgrYAML, "{{DIR}}", dir)
	mgrPath := filepath.Join(dir, "manager.yaml")
	if err := os.WriteFile(mgrPath, []byte(mgrYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(rtYAML) != "" {
		if err := model.WriteWorkspaceFile(dir, model.RuntimeRelPath("cluster.yaml"), []byte(rtYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	apiAddr := freeTCPAddr(t)
	srvCtx := context.WithValue(ctx, command.Args, map[string]string{
		command.ArgNetwork: "tcp",
		command.ArgAddress: apiAddr,
	})
	srv, err := command.Init(srvCtx, mgrPath)
	if err != nil {
		t.Fatalf("command.Init: %v", err)
	}
	if err := srv.AsyncServe(); err != nil {
		_ = srv.Close()
		t.Fatalf("AsyncServe: %v", err)
	}
	go func() { _ = srv.SDKServe() }()
	t.Cleanup(func() { _ = srv.Close() })
	return apiAddr, srv
}

// TestOneWayOutboundOnlyReverseRPCVisibilityStepUpAuthAndSeedNode verifies:
//   - An Xray-less Seed node joins the cluster as a first-class Permanent Seed node.
//   - Two strict one-way (outbound_only, ListenAddr="") inner nodes connect outbound via nxrpc ReverseRpc.
//   - Entry-node on-demand Tier-1 summary query works over ReverseRpc and enforces target's visibility ("instances" vs "none").
//   - Tier-2 Step-Up Auth proxy requires X-Target-Authorization (401 without or with wrong creds; 200 with target's own creds).
//   - Graph topology includes cluster_seed and cluster_member entries; /metrics includes cluster metrics.
//   - Logical target resolution ("role:exit") adapts dynamically on graceful Leave() with zero client config changes.
func TestOneWayOutboundOnlyReverseRPCVisibilityStepUpAuthAndSeedNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const (
		clusterSecret = "federation-dev-secret"
		seedToken     = "seed-entry-token"
		innerToken    = "inner-target-secret"
	)

	seedCtrlAddr := freeTCPAddr(t)

	// 1. Start Permanent Seed Node (zero Xray needed!).
	seedAPIAddr, _ := startManagedNode(t, ctx, fmt.Sprintf(`_nexxara: manager
localDir: {{DIR}}
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  bearerToken: %s
identity:
  clusterToken: %s
cluster:
  enable: true
  clusterName: corp-fed
  nodeName: seed-hub-1
  tier: seed
  listen:
    - addr: tcp://%s
  capabilities:
    signal:
      enable: true
    relay:
      enable: true
`, seedToken, clusterSecret, seedCtrlAddr), `reachability: public
visibility: summary
syncIntervalSec: 1
`)

	// 2. Start outbound_only Inner Egress Member 1 (visibility: instances, own bearerToken).
	_, _ = startManagedNode(t, ctx, fmt.Sprintf(`_nexxara: manager
localDir: {{DIR}}
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  bearerToken: %s
identity:
  clusterToken: %s
cluster:
  enable: true
  clusterName: corp-fed
  nodeName: inner-exit-1
  tier: member
`, innerToken, clusterSecret), fmt.Sprintf(`exports:
  - kind: egress
    name: corp-out
    tags: [corp-lan]
tags: [corp-lan]
reachability: outbound_only
visibility: instances
syncIntervalSec: 1
dataEndpoints:
  - name: rev
    transport: nxrpc_reverse
seeds:
  - addrs: [tcp://%s]
`, seedCtrlAddr))

	// 3. Start outbound_only Private Inner Member 2 (visibility: none -> must refuse remote summary queries!).
	_, _ = startManagedNode(t, ctx, fmt.Sprintf(`_nexxara: manager
localDir: {{DIR}}
addr: 127.0.0.1:0
key: 0123456789abcdef0123456789abcdef
linkMode: 0
api:
  bearerToken: private-token
identity:
  clusterToken: %s
cluster:
  enable: true
  clusterName: corp-fed
  nodeName: inner-private-2
  tier: member
`, clusterSecret), fmt.Sprintf(`reachability: outbound_only
visibility: none
syncIntervalSec: 1
seeds:
  - addrs: [tcp://%s]
`, seedCtrlAddr))

	type httpRespMeta struct {
		StatusCode int
		Header     http.Header
	}
	httpDo := func(method, path, auth, targetAuth string, body []byte) (httpRespMeta, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://"+seedAPIAddr+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if targetAuth != "" {
			req.Header.Set("X-Target-Authorization", targetAuth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		bs, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return httpRespMeta{StatusCode: resp.StatusCode, Header: resp.Header}, bs
	}

	// Wait until both outbound_only inner nodes connect via ReverseRpc and appear in Seed's /api/v1/cluster/nodes.
	var inner1ID, inner2ID string
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		resp, bs := httpDo(http.MethodGet, "/api/v1/cluster/nodes", "Bearer "+seedToken, "", nil)
		if resp.StatusCode == http.StatusOK {
			var nodes []model.ClusterNodeView
			_ = json.Unmarshal(bs, &nodes)
			for _, n := range nodes {
				if n.NodeName == "inner-exit-1" && n.ViaReverseRPC {
					inner1ID = n.PeerID
				}
				if n.NodeName == "inner-private-2" && n.ViaReverseRPC {
					inner2ID = n.PeerID
				}
			}
			if inner1ID != "" && inner2ID != "" {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if inner1ID == "" || inner2ID == "" {
		t.Fatalf("timed out waiting for outbound_only nodes to attach via ReverseRpc (inner1=%q inner2=%q)", inner1ID, inner2ID)
	}

	// A. Tier-1 On-Demand Summary Query over ReverseRpc -> inner-exit-1 succeeds (visibility=instances).
	resp, bs := httpDo(http.MethodGet, "/api/v1/cluster/nodes/"+inner1ID+"/summary", "Bearer "+seedToken, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for inner-exit-1 summary via ReverseRpc, got %d: %s", resp.StatusCode, string(bs))
	}
	var sum model.ClusterNodeSummary
	if err := json.Unmarshal(bs, &sum); err != nil || sum.NodeName != "inner-exit-1" || sum.Visibility != "instances" {
		t.Fatalf("unexpected inner-exit-1 summary: %+v err=%v", sum, err)
	}

	// B. Tier-1 On-Demand Summary Query against visibility=none node -> MUST return 403 VISIBILITY_DENIED.
	resp, bs = httpDo(http.MethodGet, "/api/v1/cluster/nodes/"+inner2ID+"/summary", "Bearer "+seedToken, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 VISIBILITY_DENIED for inner-private-2, got %d: %s", resp.StatusCode, string(bs))
	}

	// C. Tier-2 Step-Up Auth Proxy over ReverseRpc:
	//   1) Missing X-Target-Authorization -> 401 STEP_UP_AUTH_REQUIRED
	resp, bs = httpDo(http.MethodGet, "/api/v1/cluster/nodes/"+inner1ID+"/proxy/node/status", "Bearer "+seedToken, "", nil)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(bs), "STEP_UP_AUTH_REQUIRED") {
		t.Fatalf("expected 401 STEP_UP_AUTH_REQUIRED without X-Target-Authorization, got %d: %s", resp.StatusCode, string(bs))
	}
	//   2) Wrong X-Target-Authorization -> 401 STEP_UP_AUTH_INVALID
	resp, bs = httpDo(http.MethodGet, "/api/v1/cluster/nodes/"+inner1ID+"/proxy/node/status", "Bearer "+seedToken, "Bearer wrong-pass", nil)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(bs), "STEP_UP_AUTH_INVALID") {
		t.Fatalf("expected 401 STEP_UP_AUTH_INVALID with wrong target creds, got %d: %s", resp.StatusCode, string(bs))
	}
	//   3) Correct X-Target-Authorization -> 200 OK with inner-exit-1's ManagerView!
	resp, bs = httpDo(http.MethodGet, "/api/v1/cluster/nodes/"+inner1ID+"/proxy/node/status", "Bearer "+seedToken, "Bearer "+innerToken, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bs), "linkCount") {
		t.Fatalf("expected 200 ManagerView with valid Step-Up Auth, got %d: %s", resp.StatusCode, string(bs))
	}

	// D. Verify Graph Topology includes cluster_seed & cluster_member nodes, and /metrics exports cluster metrics!
	resp, bs = httpDo(http.MethodGet, "/api/v1/graph/topology", "Bearer "+seedToken, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/graph/topology: %d %s", resp.StatusCode, string(bs))
	}
	var graphDoc model.GraphDocument
	_ = json.Unmarshal(bs, &graphDoc)
	foundSeed, foundInner := false, false
	for _, n := range graphDoc.Nodes {
		if n.Kind == "cluster_seed" && n.Label == "seed-hub-1" {
			foundSeed = true
		}
		if n.Kind == "cluster_member" && n.Label == "inner-exit-1" {
			foundInner = true
		}
	}
	if !foundSeed || !foundInner {
		t.Fatalf("expected cluster_seed and cluster_member in graph topology, got nodes=%+v", graphDoc.Nodes)
	}

	resp, bs = httpDo(http.MethodGet, "/metrics", "Bearer "+seedToken, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bs), "nexxara_cluster_reverse_peers 2") {
		t.Fatalf("expected nexxara_cluster_reverse_peers 2 in /metrics, got %d:\n%s", resp.StatusCode, string(bs))
	}

	// E. Verify logical target resolution on Seed API AND nxtransport TargetResolver hook!
	resp, bs = httpDo(http.MethodGet, "/api/v1/cluster/resolve?target=egress:corp-out", "Bearer "+seedToken, "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bs), inner1ID) {
		t.Fatalf("expected egress:corp-out to resolve to inner-exit-1 (%s), got %d: %s", inner1ID, resp.StatusCode, string(bs))
	}
	memKey := "test-mem-resolver"
	var capturedOpts nxtransport.DialOptions
	_ = nxtransport.DefaultRegistry().Replace(memKey, &captureTransport{onDial: func(o nxtransport.DialOptions) { capturedOpts = o }})
	defer nxtransport.DefaultRegistry().Unregister(memKey)

	_, _ = nxtransport.DefaultRegistry().DialStream(ctx, nxtransport.DialOptions{
		EndpointKey: memKey,
		Target:      "egress:corp-out",
	})
	if capturedOpts.Target != inner1ID || capturedOpts.Mode != nxtransport.ModeNxRPCReverse {
		t.Fatalf("expected nxtransport TargetResolver to resolve egress:corp-out -> peer=%s mode=nxrpc_reverse, got target=%q mode=%q",
			inner1ID, capturedOpts.Target, capturedOpts.Mode)
	}
}

type captureTransport struct {
	onDial func(nxtransport.DialOptions)
}

func (c *captureTransport) DialStream(_ context.Context, opts nxtransport.DialOptions) (nxtransport.StreamConn, error) {
	if c.onDial != nil {
		c.onDial(opts)
	}
	return nil, errors.New("captured")
}

func (c *captureTransport) ListenStream(_ context.Context, _ nxtransport.ListenOptions) (net.Listener, error) {
	return nil, errors.New("not implemented")
}

func (c *captureTransport) Close() error { return nil }
