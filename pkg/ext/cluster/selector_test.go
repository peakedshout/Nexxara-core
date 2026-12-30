package cluster

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func seedSelectorTestTable(t *testing.T) (*RouteTable, string, string, string) {
	t.Helper()
	idA, _ := identity.Generate()
	idB, _ := identity.Generate()
	idC, _ := identity.Generate()

	rt := NewRouteTable("self", nil, nil)
	now := time.Now().UTC()

	addPeer := func(id *identity.Identity, name string, infra []string, tags []string, reach string, eps []model.ClusterEndpoint, rttMs int64) {
		rec := &model.ClusterRouteRecord{
			PeerID:        id.PeerID,
			NodeName:      name,
			Tier:          model.ClusterTierMember,
			Infra:         infra,
			Exports:       []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "internet", Tags: tags}},
			Tags:          tags,
			Reachability:  reach,
			DataEndpoints: eps,
			State:         model.ClusterNodeOnline,
			Epoch:         1,
			Seq:           1,
			LeaseTTLSec:   60,
			UpdatedAt:     now,
		}
		if err := SignRouteRecord(id, rec); err != nil {
			t.Fatal(err)
		}
		if _, err := rt.Merge(rec, now); err != nil {
			t.Fatal(err)
		}
		rt.RecordRTT(id.PeerID, rttMs)
	}

	// Peer A: lowest RTT (20ms), tag "us", hop capable, outbound_only, nxrpc only
	addPeer(idA, "egress-us", []string{model.ClusterInfraHop}, []string{"us"}, "outbound_only", []model.ClusterEndpoint{{Name: "nx", Transport: "nxrpc"}}, 20)
	// Peer B: medium RTT (60ms), tag "hk", hop capable, public, cluster P2P capable
	addPeer(idB, "egress-hk", []string{model.ClusterInfraHop}, []string{"hk"}, "public", []model.ClusterEndpoint{{Name: "mesh", Transport: "cluster"}}, 60)
	// Peer C: high RTT (250ms), tag "jp", NO hop infra, public, cluster capable
	addPeer(idC, "egress-jp", nil, []string{"jp"}, "public", []model.ClusterEndpoint{{Name: "mesh", Transport: "cluster"}}, 250)

	return rt, idA.PeerID, idB.PeerID, idC.PeerID
}

func TestRouteSelectors_BuiltInAndTunableParams(t *testing.T) {
	rt, peerA, peerB, peerC := seedSelectorTestTable(t)

	// 1. Default lowest_rtt chooses Peer A (20ms).
	rec, err := rt.Resolve("egress:*", "lowest_rtt")
	if err != nil || rec.PeerID != peerA {
		t.Fatalf("lowest_rtt want %s (20ms), got %+v err=%v", peerA, rec, err)
	}

	// 2. Weighted with prefer_tag=hk + prefer_p2p=true + prefer_public=true chooses Peer B (60ms HK P2P).
	rec, err = rt.Resolve("egress:*", "weighted?rtt_weight=0.4&tag_weight=0.6&prefer_tag=hk&prefer_p2p=true&prefer_public=true")
	if err != nil || rec.PeerID != peerB {
		t.Fatalf("weighted(hk+p2p) want %s, got %+v err=%v", peerB, rec, err)
	}

	// 3. Tag affinity chooses matching tag, and falls back to lowest_rtt when requested tag is absent.
	rec, err = rt.Resolve("egress:*", "tag_affinity?prefer_tag=jp&fallback=lowest_rtt")
	if err != nil || rec.PeerID != peerC {
		t.Fatalf("tag_affinity(jp) want %s, got %+v err=%v", peerC, rec, err)
	}
	rec, err = rt.Resolve("egress:*", "tag_affinity?prefer_tag=eu&fallback=lowest_rtt")
	if err != nil || rec.PeerID != peerA {
		t.Fatalf("tag_affinity(eu->fallback) want %s, got %+v err=%v", peerA, rec, err)
	}
	if _, err := rt.Resolve("egress:*", "tag_affinity?prefer_tag=eu&strict=true"); err == nil {
		t.Fatal("expected strict tag_affinity to fail when no matching tag exists")
	}

	// 4. max_rtt_ms strict cap rejects when no candidate fits, and filters out slow Peer C (250ms).
	if _, err := rt.Resolve("egress:*", "lowest_rtt?max_rtt_ms=10&strict=true"); err == nil {
		t.Fatal("expected strict max_rtt_ms=10 to reject")
	}
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		r, err := rt.Resolve("egress:*", "round_robin?max_rtt_ms=100")
		if err != nil {
			t.Fatal(err)
		}
		seen[r.PeerID] = true
	}
	if seen[peerC] || !seen[peerA] || !seen[peerB] {
		t.Fatalf("round_robin?max_rtt_ms=100 should only visit A & B, visited %v", seen)
	}

	// 5. Random selector with deterministic seed returns reproducible choice.
	r1, err := rt.Resolve("egress:*", "random?seed=42")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := rt.Resolve("egress:*", "random?seed=42")
	if err != nil {
		t.Fatal(err)
	}
	if r1.PeerID != r2.PeerID {
		t.Fatalf("random?seed=42 not deterministic: %s vs %s", r1.PeerID, r2.PeerID)
	}

	// 6. Custom third-party pluggable selector via RegisterRouteSelector.
	RegisterRouteSelector("always_highest_rtt_test", func(cands []RouteCandidate, _ SelectorContext) (RouteCandidate, error) {
		best := cands[0]
		for _, c := range cands[1:] {
			if c.RTTMs > best.RTTMs {
				best = c
			}
		}
		return best, nil
	})
	rec, err = rt.Resolve("egress:*", "always_highest_rtt_test")
	if err != nil || rec.PeerID != peerC {
		t.Fatalf("custom selector want %s (250ms), got %+v err=%v", peerC, rec, err)
	}

	names := strings.Join(ListRouteSelectors(), ",")
	for _, want := range []string{"lowest_rtt", "weighted", "tag_affinity", "round_robin", "random", "failover", "always_highest_rtt_test"} {
		if !strings.Contains(names, want) {
			t.Fatalf("ListRouteSelectors missing %q: %s", want, names)
		}
	}
}

func TestResolveClusterTarget_InlinePerHopSelectorAndHopGating(t *testing.T) {
	rt, peerA, peerB, peerC := seedSelectorTestTable(t)

	drv := &routeTableTestDriver{rt: rt}
	SetPrimaryDriver(drv)
	defer SetPrimaryDriver(nil)

	// Valid multi-hop chain: intermediate hops (A and B) both advertise infra=hop; final egress is C (no hop needed).
	resolved, err := resolveClusterTarget(context.Background(), nxtransport.DialOptions{
		Target: "chain:hop:*?selector=lowest_rtt->hop:hk->egress:jp",
	})
	if err != nil {
		t.Fatalf("resolveClusterTarget chain with per-hop selectors failed: %v", err)
	}
	want := "chain:" + peerA + "," + peerB + "," + peerC
	if resolved.Target != want {
		t.Fatalf("resolved chain mismatch:\n got: %s\nwant: %s", resolved.Target, want)
	}

	// Invalid multi-hop chain: using Peer C (no infra=hop) as an intermediate hop MUST be rejected!
	if _, err := resolveClusterTarget(context.Background(), nxtransport.DialOptions{
		Target: "chain:tag:jp->egress:hk",
	}); !errors.Is(err, ErrHopCapabilityMissing) {
		t.Fatalf("expected ErrHopCapabilityMissing when non-hop peer is used as intermediate chain hop, got %v", err)
	}
}

func TestRouteTable_ResolveTargetSummaryAndCachedRoundRobin(t *testing.T) {
	rt, peerA, peerB, peerC := seedSelectorTestTable(t)

	// 1. ResolveTargetSummary lowest_rtt returns lowest RTT peer (peerA) + concrete export endpoint.
	pid, ep, err := rt.ResolveTargetSummary("egress:*", "lowest_rtt", "")
	if err != nil {
		t.Fatalf("ResolveTargetSummary lowest_rtt failed: %v", err)
	}
	if pid != peerA || ep != "egress:internet" {
		t.Fatalf("ResolveTargetSummary lowest_rtt got (%s, %s), want (%s, egress:internet)", pid, ep, peerA)
	}

	// 2. Cached round_robin fast path visits all 3 peers in deterministic ascending PeerID order.
	gotOrder := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		p, _, err := rt.ResolveTargetSummary("egress:*", "round_robin", "")
		if err != nil {
			t.Fatalf("ResolveTargetSummary round_robin[%d] failed: %v", i, err)
		}
		gotOrder = append(gotOrder, p)
	}
	seen := map[string]int{}
	for _, p := range gotOrder {
		seen[p]++
	}
	if seen[peerA] != 2 || seen[peerB] != 2 || seen[peerC] != 2 {
		t.Fatalf("round_robin distribution uneven: %v (order=%v)", seen, gotOrder)
	}
	if gotOrder[0] != gotOrder[3] || gotOrder[1] != gotOrder[4] || gotOrder[2] != gotOrder[5] {
		t.Fatalf("round_robin order not periodic: %v", gotOrder)
	}
	if gotOrder[0] >= gotOrder[1] || gotOrder[1] >= gotOrder[2] {
		t.Fatalf("round_robin order not sorted by PeerID: %v", gotOrder[:3])
	}

	// 3. Cache invalidates immediately when leases expire (SweepLeases).
	rt.SweepLeases(time.Now().UTC().Add(5 * time.Minute))
	if _, _, err := rt.ResolveTargetSummary("egress:*", "round_robin", ""); err == nil {
		t.Fatal("expected ErrTargetNotFound after SweepLeases invalidated cached sortedOnline slice")
	}
}

type routeTableTestDriver struct {
	rt *RouteTable
}

func (d *routeTableTestDriver) Name() string                               { return "test" }
func (d *routeTableTestDriver) Start(context.Context) error                { return nil }
func (d *routeTableTestDriver) Close() error                               { return nil }
func (d *routeTableTestDriver) LocalPeerID() string                        { return "self" }
func (d *routeTableTestDriver) Tier() model.ClusterTier                    { return model.ClusterTierMember }
func (d *routeTableTestDriver) ControlAddr() string                        { return "" }
func (d *routeTableTestDriver) IsDegraded() bool                           { return false }
func (d *routeTableTestDriver) ActiveGrant() *model.ClusterCapabilityGrant { return nil }
func (d *routeTableTestDriver) Status() model.ClusterStatusView {
	return model.ClusterStatusView{Enabled: true, Tier: model.ClusterTierMember}
}
func (d *routeTableTestDriver) Nodes() []model.ClusterNodeView     { return nil }
func (d *routeTableTestDriver) ApplyCRL(*identity.SignedCRL) error { return nil }
func (d *routeTableTestDriver) VerifyLeafGrant(*model.ClusterCapabilityGrant, string, string) error {
	return nil
}
func (d *routeTableTestDriver) CheckPairwiseDial(string, string) error { return nil }
func (d *routeTableTestDriver) RegisterTempExport(context.Context, model.ClusterExport) error {
	return nil
}
func (d *routeTableTestDriver) Policy() (*model.ClusterPolicyView, error) {
	return &model.ClusterPolicyView{ACLs: []model.ClusterACLRule{}}, nil
}
func (d *routeTableTestDriver) SetACLs([]model.ClusterACLRule) error            { return nil }
func (d *routeTableTestDriver) Leaves() ([]model.ClusterLeafSessionView, error) { return nil, nil }
func (d *routeTableTestDriver) KickLeaf(string) (bool, error)                   { return false, nil }
func (d *routeTableTestDriver) DisconnectPeerLocal(string, string) bool         { return false }
func (d *routeTableTestDriver) ResolveTarget(target, selector string) (*model.ClusterRouteRecord, error) {
	return d.rt.Resolve(target, selector)
}
func (d *routeTableTestDriver) ResolveDetail(target, selector string) (*model.ClusterResolveDetail, error) {
	rec, cands, err := d.rt.ResolveWithCandidates(target, selector)
	if err != nil {
		return nil, err
	}
	return buildResolveDetail(target, selector, rec, cands), nil
}
func (d *routeTableTestDriver) Leave(context.Context) error { return nil }
func (d *routeTableTestDriver) QueryNodeSummary(context.Context, string) (*model.ClusterNodeSummary, error) {
	return nil, ErrTargetNotFound
}
func (d *routeTableTestDriver) ProxyHTTP(context.Context, string, string, string, string, map[string]string, []byte) (*ProxyResponse, error) {
	return nil, ErrTargetNotFound
}
func (d *routeTableTestDriver) CreateInvite(model.ClusterInviteRequest) (*model.ClusterInviteView, error) {
	return nil, ErrEnrollDisabled
}
func (d *routeTableTestDriver) ListInvites() ([]model.ClusterInviteView, error) {
	return nil, ErrEnrollDisabled
}
func (d *routeTableTestDriver) RevokeInvite(string) (bool, error) {
	return false, ErrEnrollDisabled
}
func (d *routeTableTestDriver) ConfigView() model.ClusterConfigView { return model.ClusterConfigView{} }
func (d *routeTableTestDriver) UpdateRuntimeConfig(model.ClusterRuntimeConfig) (model.ClusterConfigView, error) {
	return model.ClusterConfigView{}, nil
}
func (d *routeTableTestDriver) PatchRuntimeConfig([]byte) (model.ClusterConfigView, error) {
	return model.ClusterConfigView{}, nil
}
func (d *routeTableTestDriver) ReloadRuntimeConfig() (model.ClusterConfigView, error) {
	return model.ClusterConfigView{}, nil
}
func (d *routeTableTestDriver) ProbeNAT(context.Context) (*model.ClusterNATProbeResult, error) {
	return nil, ErrSignalDisabled
}
