package graph_test

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/pkg/ext/graph"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func TestCompileMeshGraph_ManagerClusterYAML(t *testing.T) {
	spec := model.MeshGraphSpec{
		DefaultMode: "hybrid",
		Nodes: []model.MeshNodeSpec{
			{
				ID:     "seed-core",
				Name:   "seed-core",
				PeerID: "peer-seed-1",
				Role:   "gateway",
				Tier:   model.ClusterTierSeed,
				Infra:  []string{model.ClusterInfraSignal},
				Tags:   []string{"core"},
			},
			{
				ID:     "edge-hk",
				Name:   "edge-hk",
				PeerID: "peer-hk-1",
				Role:   "egress",
				Tier:   model.ClusterTierMember,
				Infra:  []string{model.ClusterInfraHop},
				Exports: []model.ClusterExport{
					{Kind: model.ClusterExportEgress, Name: "hk", EndpointKey: "mesh"},
				},
				Tags: []string{"hk"},
			},
			{
				ID:     "client-leaf",
				Name:   "client-leaf",
				PeerID: "peer-leaf-1",
				Role:   "entry",
				Tier:   model.ClusterTierLeaf,
				Infra:  []string{model.ClusterInfraSignal}, // must be stripped on leaf skeleton
				Tags:   []string{"vip"},
			},
		},
		Links: []model.MeshLinkSpec{
			{FromNode: "client-leaf", ToNode: "edge-hk"},
		},
	}

	res := graph.CompileMeshGraph(spec)
	if !res.Valid {
		t.Fatalf("CompileMeshGraph failed: %+v", res.Issues)
	}

	for id, compiled := range res.Nodes {
		if compiled.ManagerPath != "manager.yaml" {
			t.Fatalf("node %s: expected ManagerPath=manager.yaml, got %q", id, compiled.ManagerPath)
		}
		if strings.TrimSpace(compiled.ManagerClusterYAML) == "" {
			t.Fatalf("node %s: expected non-empty ManagerClusterYAML", id)
		}
	}

	// Verify seed-core skeleton parses as valid ManagerConfig with signal/relay capabilities enabled.
	var seedMgr model.ManagerConfig
	if err := model.LoadConfigOnly([]byte(res.Nodes["seed-core"].ManagerClusterYAML), &seedMgr); err != nil {
		t.Fatalf("parse seed managerClusterYaml: %v", err)
	}
	if seedMgr.ConfigTag != model.ConfigTagManager || seedMgr.Cluster == nil || seedMgr.Identity == nil {
		t.Fatalf("unexpected seed ManagerConfig: %+v", seedMgr)
	}
	if seedMgr.Cluster.Tier != model.ClusterTierSeed || len(seedMgr.Cluster.Listen) == 0 {
		t.Fatalf("unexpected seed cluster block: %+v", seedMgr.Cluster)
	}
	if seedMgr.Cluster.Capabilities == nil || seedMgr.Cluster.Capabilities.Signal == nil || !seedMgr.Cluster.Capabilities.Signal.Enable {
		t.Fatalf("expected signal capability enabled for seed-core, got %+v", seedMgr.Cluster.Capabilities)
	}

	// Verify edge-hk member skeleton keeps immutable boot fields in manager.yaml and mutable
	// seeds/exports in runtime/cluster.yaml.
	var hkMgr model.ManagerConfig
	if err := model.LoadConfigOnly([]byte(res.Nodes["edge-hk"].ManagerClusterYAML), &hkMgr); err != nil {
		t.Fatalf("parse edge-hk managerClusterYaml: %v", err)
	}
	if hkMgr.Cluster.Capabilities != nil {
		t.Fatalf("did not expect signal/relay capabilities on non-infra member")
	}
	var hkRT model.ClusterRuntimeConfig
	if err := yaml.Unmarshal([]byte(res.Nodes["edge-hk"].ClusterRuntimeYAML), &hkRT); err != nil {
		t.Fatalf("parse edge-hk clusterRuntimeYaml: %v", err)
	}
	if len(hkRT.Seeds) != 1 || hkRT.Seeds[0].PeerID != "peer-seed-1" {
		t.Fatalf("expected auto-populated seed peer-seed-1 on edge-hk runtime, got %+v", hkRT.Seeds)
	}
	if len(hkRT.Exports) != 1 || hkRT.Exports[0].Name != "hk" {
		t.Fatalf("expected hk export on edge-hk runtime, got %+v", hkRT.Exports)
	}

	// Verify client-leaf skeleton enforces outbound_only, no capabilities, no listen, and points to seed-core.
	var leafMgr model.ManagerConfig
	if err := model.LoadConfigOnly([]byte(res.Nodes["client-leaf"].ManagerClusterYAML), &leafMgr); err != nil {
		t.Fatalf("parse client-leaf managerClusterYaml: %v", err)
	}
	if leafMgr.Cluster.Tier != model.ClusterTierLeaf || len(leafMgr.Cluster.Listen) != 0 || leafMgr.Cluster.Capabilities != nil {
		t.Fatalf("leaf boot block must not have listen/capabilities: %+v", leafMgr.Cluster)
	}
	var leafRT model.ClusterRuntimeConfig
	if err := yaml.Unmarshal([]byte(res.Nodes["client-leaf"].ClusterRuntimeYAML), &leafRT); err != nil {
		t.Fatalf("parse client-leaf clusterRuntimeYaml: %v", err)
	}
	if leafRT.Reachability != "outbound_only" || leafRT.Hop != nil {
		t.Fatalf("unexpected leaf runtime block: %+v", leafRT)
	}
	if len(leafRT.Seeds) != 1 || leafRT.Seeds[0].PeerID != "peer-seed-1" {
		t.Fatalf("expected seed-core in leaf seeds: %+v", leafRT.Seeds)
	}
}
