package cluster_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/ext/cluster"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

func buildPopulatedRouteTable(b *testing.B, nodeCount int) (*cluster.RouteTable, []*model.ClusterRouteRecord) {
	b.Helper()
	rt := cluster.NewRouteTable("self-bench", nil, nil)
	now := time.Now().UTC()
	recs := make([]*model.ClusterRouteRecord, 0, nodeCount)
	for i := 0; i < nodeCount; i++ {
		id, err := identity.Generate()
		if err != nil {
			b.Fatal(err)
		}
		var exports []model.ClusterExport
		if i%5 == 0 {
			exports = []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "default", Tags: []string{fmt.Sprintf("region-%d", i%4)}}}
		}
		rec := &model.ClusterRouteRecord{
			NodeName:     fmt.Sprintf("peer-%03d", i),
			Tier:         model.ClusterTierMember,
			Exports:      exports,
			Tags:         []string{fmt.Sprintf("region-%d", i%4)},
			Reachability: "public",
			ControlAddr:  fmt.Sprintf("10.0.%d.%d:18444", i/250, i%250+1),
			Visibility:   "summary",
			Epoch:        now.UnixNano(),
			Seq:          uint64(i + 1),
			LeaseTTLSec:  60,
			State:        model.ClusterNodeOnline,
			UpdatedAt:    now,
		}
		if err := cluster.SignRouteRecord(id, rec); err != nil {
			b.Fatal(err)
		}
		if _, err := rt.Merge(rec, now); err != nil {
			b.Fatal(err)
		}
		rt.RecordRTT(rec.PeerID, int64(5+i%50))
		recs = append(recs, rec)
	}
	return rt, recs
}

func BenchmarkRouteRecordSignAndVerify(b *testing.B) {
	id, err := identity.Generate()
	if err != nil {
		b.Fatal(err)
	}
	rec := &model.ClusterRouteRecord{
		NodeName:     "egress-hk-01",
		Tier:         model.ClusterTierMember,
		Exports:      []model.ClusterExport{{Kind: model.ClusterExportEgress, Name: "hk"}},
		Tags:         []string{"hk"},
		Reachability: "public",
		Epoch:        time.Now().UnixNano(),
		Seq:          1,
		LeaseTTLSec:  30,
		State:        model.ClusterNodeOnline,
		UpdatedAt:    time.Now().UTC(),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec.Seq = uint64(i + 1)
		if err := cluster.SignRouteRecord(id, rec); err != nil {
			b.Fatal(err)
		}
		if err := cluster.VerifyRouteRecord(rec); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRouteTableResolve_100Nodes(b *testing.B) {
	rt, _ := buildPopulatedRouteTable(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := rt.Resolve("egress:*", "lowest_rtt"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRouteTableResolve_500Nodes(b *testing.B) {
	rt, _ := buildPopulatedRouteTable(b, 500)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := rt.Resolve("egress:*", "round_robin"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRouteTableDigestAndDiff_500Nodes(b *testing.B) {
	rt, _ := buildPopulatedRouteTable(b, 500)
	digest := rt.Digest()
	// Simulate 10 stale entries on remote peer.
	remoteDigest := append([]cluster.RecordDigest(nil), digest[:len(digest)-10]...)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rt.Digest()
		delta := rt.RecordsNewerThan(remoteDigest)
		if len(delta) != 10 {
			b.Fatalf("expected 10 delta records, got %d", len(delta))
		}
	}
}

func BenchmarkRouteTableMergeVerified(b *testing.B) {
	rt, recs := buildPopulatedRouteTable(b, 100)
	now := time.Now().UTC()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rt.Merge(recs[i%len(recs)], now); err != nil {
			b.Fatal(err)
		}
	}
}
