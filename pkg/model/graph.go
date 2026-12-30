package model

import "time"

// GraphPosition stores UI canvas coordinates for a graph node (persisted separately from business YAML).
type GraphPosition struct {
	X float64 `json:"x" yaml:"x"`
	Y float64 `json:"y" yaml:"y"`
}

// GraphNode represents a node in either a read-only runtime topology or an editable authoring graph.
// Kinds: node | external_client | instance | inbound | router | outbound | transport | peer | cluster_seed | cluster_member | cluster_leaf
type GraphNode struct {
	ID       string         `json:"id" yaml:"id"`
	Kind     string         `json:"kind" yaml:"kind"`
	ParentID string         `json:"parentId,omitempty" yaml:"parentId,omitempty"`
	Label    string         `json:"label" yaml:"label"`
	Status   string         `json:"status,omitempty" yaml:"status,omitempty"`
	Position *GraphPosition `json:"position,omitempty" yaml:"position,omitempty"`
	Spec     map[string]any `json:"spec,omitempty" yaml:"spec,omitempty"`
	Metrics  map[string]any `json:"metrics,omitempty" yaml:"metrics,omitempty"`
}

// GraphEdge represents a directed relationship between two GraphNodes.
// Kinds: ingress | route | bind | tunnel | signal
type GraphEdge struct {
	ID      string         `json:"id" yaml:"id"`
	Source  string         `json:"source" yaml:"source"`
	Target  string         `json:"target" yaml:"target"`
	Kind    string         `json:"kind" yaml:"kind"`
	Label   string         `json:"label,omitempty" yaml:"label,omitempty"`
	State   string         `json:"state,omitempty" yaml:"state,omitempty"`
	Spec    map[string]any `json:"spec,omitempty" yaml:"spec,omitempty"`
	Metrics map[string]any `json:"metrics,omitempty" yaml:"metrics,omitempty"`
}

// GraphDocument is the standard node-edge graph envelope compatible with React Flow / Vue Flow / G6 / Cytoscape.
type GraphDocument struct {
	Version       string      `json:"version" yaml:"version"`
	Scope         string      `json:"scope" yaml:"scope"` // node | instance | cluster
	InstancePath  string      `json:"instancePath,omitempty" yaml:"instancePath,omitempty"`
	InstanceID    string      `json:"instanceId,omitempty" yaml:"instanceId,omitempty"`
	Enable        *bool       `json:"enable,omitempty" yaml:"enable,omitempty"`
	UpdatedAt     time.Time   `json:"updatedAt" yaml:"updatedAt"`
	Nodes         []GraphNode `json:"nodes" yaml:"nodes"`
	Edges         []GraphEdge `json:"edges" yaml:"edges"`
	IncludeLeaves bool        `json:"-" yaml:"-"` // in-memory directive for ?includeLeaves=true on /graph/cluster
}

// GraphLayout persists UI canvas coordinates and visual annotations separately from Xray configs.
// Scopes stores isolated coordinate maps keyed by logical view scope (e.g. "cluster", "instances", "instance:service/a.yaml").
type GraphLayout struct {
	Positions map[string]GraphPosition `json:"positions" yaml:"positions"`
	Notes     map[string]string        `json:"notes,omitempty" yaml:"notes,omitempty"`
	Scopes    map[string]GraphLayout   `json:"scopes,omitempty" yaml:"scopes,omitempty"`
}

// GraphCompileResult is returned by POST /api/v1/graph/compile.
type GraphCompileResult struct {
	Valid         bool            `json:"valid" yaml:"valid"`
	ServiceYAML   string          `json:"serviceYaml,omitempty" yaml:"serviceYaml,omitempty"`
	ServiceConfig *ServiceConfig  `json:"serviceConfig,omitempty" yaml:"serviceConfig,omitempty"`
	Issues        []ValidateIssue `json:"issues,omitempty" yaml:"issues,omitempty"`
}

// MeshOutletSpec declares one named 0x06 outlet endpoint hosted on a single mesh node
// (enabling single-node multi-outlet routing via "<peerID>#<outletName>").
type MeshOutletSpec struct {
	Name        string   `json:"name" yaml:"name"`
	AllowIPs    []string `json:"allowIps,omitempty" yaml:"allowIps,omitempty"`
	AllowPorts  string   `json:"allowPorts,omitempty" yaml:"allowPorts,omitempty"`
	DefaultDeny bool     `json:"defaultDeny,omitempty" yaml:"defaultDeny,omitempty"`
}

// MeshNodeSpec declares one logical node in a multi-node visual mesh authoring graph.
// Supported roles:
//   - "entry":   traffic entry point (adds a default local SOCKS5 inbound if externalInbounds is empty)
//   - "transit": zero-Xray 0x05 L4 multi-hop forwarder (sets allowChainForward: true)
//   - "egress":  outbound termination node (forwards mesh streams via freedom; supports allowIps/allowPorts/defaultDeny)
//   - "gateway": hybrid ingress/egress node accepting external clients and/or bidirectional mesh links
type MeshNodeSpec struct {
	ID                string           `json:"id" yaml:"id"`
	Name              string           `json:"name,omitempty" yaml:"name,omitempty"`
	PeerID            string           `json:"peerId" yaml:"peerId"`
	Role              string           `json:"role" yaml:"role"` // entry | transit | egress | gateway (mesh compiler topology hint)
	Tier              ClusterTier      `json:"tier,omitempty" yaml:"tier,omitempty"`
	Infra             []string         `json:"infra,omitempty" yaml:"infra,omitempty"`
	Exports           []ClusterExport  `json:"exports,omitempty" yaml:"exports,omitempty"`
	Tags              []string         `json:"tags,omitempty" yaml:"tags,omitempty"`
	KeyPath           string           `json:"keyPath,omitempty" yaml:"keyPath,omitempty"`
	CertPath          string           `json:"certPath,omitempty" yaml:"certPath,omitempty"`
	CACertPath        string           `json:"caCertPath,omitempty" yaml:"caCertPath,omitempty"`
	AllowChainForward bool             `json:"allowChainForward,omitempty" yaml:"allowChainForward,omitempty"`
	Outlets           []MeshOutletSpec `json:"outlets,omitempty" yaml:"outlets,omitempty"`
	ExternalInbounds  []map[string]any `json:"externalInbounds,omitempty" yaml:"externalInbounds,omitempty"` // standard Xray client inbounds (vless/trojan/socks/http)
	AllowIPs          []string         `json:"allowIps,omitempty" yaml:"allowIps,omitempty"`
	AllowPorts        string           `json:"allowPorts,omitempty" yaml:"allowPorts,omitempty"`
	DefaultDeny       bool             `json:"defaultDeny,omitempty" yaml:"defaultDeny,omitempty"`
}

// MeshLinkSpec declares a directed mesh link between two nodes in a multi-node authoring graph.
type MeshLinkSpec struct {
	ID             string   `json:"id,omitempty" yaml:"id,omitempty"`
	FromNode       string   `json:"fromNode" yaml:"fromNode"`
	ToNode         string   `json:"toNode" yaml:"toNode"`
	ViaNodes       []string `json:"viaNodes,omitempty" yaml:"viaNodes,omitempty"`             // optional ordered transit node IDs for 0x05 multi-hop chain:
	TargetEndpoint string   `json:"targetEndpoint,omitempty" yaml:"targetEndpoint,omitempty"` // optional named 0x06 outlet on ToNode (<target>#<endpoint>)
	Mode           string   `json:"mode,omitempty" yaml:"mode,omitempty"`                     // hybrid | p2p_only | relay_only
	UUID           string   `json:"uuid,omitempty" yaml:"uuid,omitempty"`                     // auto-generated RFC 9562 v4 if empty
}

// MeshGraphSpec is the input to POST /api/v1/graph/mesh/compile.
type MeshGraphSpec struct {
	DefaultMode string         `json:"defaultMode,omitempty" yaml:"defaultMode,omitempty"`
	Nodes       []MeshNodeSpec `json:"nodes" yaml:"nodes"`
	Links       []MeshLinkSpec `json:"links" yaml:"links"`
}

// MeshCompiledNode contains the compiled, validated native Xray service config and secret-free
// manager.yaml cluster skeleton for one peer.
type MeshCompiledNode struct {
	NodeID             string          `json:"nodeId" yaml:"nodeId"`
	PeerID             string          `json:"peerId" yaml:"peerId"`
	Role               string          `json:"role,omitempty" yaml:"role,omitempty"`
	Tier               ClusterTier     `json:"tier,omitempty" yaml:"tier,omitempty"`
	Infra              []string        `json:"infra,omitempty" yaml:"infra,omitempty"`
	Exports            []ClusterExport `json:"exports,omitempty" yaml:"exports,omitempty"`
	Tags               []string        `json:"tags,omitempty" yaml:"tags,omitempty"`
	ServicePath        string          `json:"servicePath,omitempty" yaml:"servicePath,omitempty"`
	ServiceYAML        string          `json:"serviceYaml,omitempty" yaml:"serviceYaml,omitempty"`
	ServiceConfig      *ServiceConfig  `json:"serviceConfig,omitempty" yaml:"serviceConfig,omitempty"`
	ManagerPath        string          `json:"managerPath,omitempty" yaml:"managerPath,omitempty"`
	ManagerClusterYAML string          `json:"managerClusterYaml,omitempty" yaml:"managerClusterYaml,omitempty"`
	ClusterRuntimePath string          `json:"clusterRuntimePath,omitempty" yaml:"clusterRuntimePath,omitempty"`
	ClusterRuntimeYAML string          `json:"clusterRuntimeYaml,omitempty" yaml:"clusterRuntimeYaml,omitempty"`
}

// MeshCompileResult is returned by POST /api/v1/graph/mesh/compile (zero privilege escalation:
// caller exports or pushes only to nodes explicitly authorizing its Admin identity).
type MeshCompileResult struct {
	Valid  bool                        `json:"valid" yaml:"valid"`
	Nodes  map[string]MeshCompiledNode `json:"nodes" yaml:"nodes"`
	Issues []ValidateIssue             `json:"issues,omitempty" yaml:"issues,omitempty"`
}

// InstanceLinkRequest is the input to POST /api/v1/graph/instances/link for pairing two local
// service instances with synchronized credentials, ports, and transport bindings.
type InstanceLinkRequest struct {
	FromPath   string `json:"fromPath" yaml:"fromPath"`
	ToPath     string `json:"toPath" yaml:"toPath"`
	LinkType   string `json:"linkType" yaml:"linkType"` // nxrpc_reverse | nxrpc_forward | local_port
	Network    string `json:"network,omitempty" yaml:"network,omitempty"`
	ListenAddr string `json:"listenAddr,omitempty" yaml:"listenAddr,omitempty"`
	NodeName   string `json:"nodeName,omitempty" yaml:"nodeName,omitempty"`
	DryRun     *bool  `json:"dryRun,omitempty" yaml:"dryRun,omitempty"` // defaults to true for safe preview
}

// InstanceLinkNodePatch contains the compiled service YAML for one side of a paired instance link.
type InstanceLinkNodePatch struct {
	Path        string `json:"path" yaml:"path"`
	ServiceYAML string `json:"serviceYaml" yaml:"serviceYaml"`
}

// InstanceLinkResult is returned by POST /api/v1/graph/instances/link.
type InstanceLinkResult struct {
	Valid    bool                  `json:"valid" yaml:"valid"`
	Applied  bool                  `json:"applied" yaml:"applied"`
	Reloaded bool                  `json:"reloaded,omitempty" yaml:"reloaded,omitempty"`
	LinkType string                `json:"linkType" yaml:"linkType"`
	UUID     string                `json:"uuid,omitempty" yaml:"uuid,omitempty"`
	From     InstanceLinkNodePatch `json:"from" yaml:"from"`
	To       InstanceLinkNodePatch `json:"to" yaml:"to"`
	Issues   []ValidateIssue       `json:"issues,omitempty" yaml:"issues,omitempty"`
}
