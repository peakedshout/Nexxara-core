package cluster

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// ProxyResponse captures the HTTP response returned by a Tier-2 Step-Up Auth
// cross-node proxy invocation.
type ProxyResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    []byte            `json:"body,omitempty"`
}

// Driver abstracts the underlying cluster coordination backend.
type Driver interface {
	Name() string
	Start(ctx context.Context) error
	Close() error
	LocalPeerID() string
	Tier() model.ClusterTier
	ControlAddr() string
	IsDegraded() bool
	Status() model.ClusterStatusView
	Nodes() []model.ClusterNodeView
	ActiveGrant() *model.ClusterCapabilityGrant
	ResolveTarget(target, selector string) (*model.ClusterRouteRecord, error)
	ResolveDetail(target, selector string) (*model.ClusterResolveDetail, error)
	VerifyLeafGrant(grant *model.ClusterCapabilityGrant, leafPeerID, endpointKey string) error
	CheckPairwiseDial(fromPeerID, toPeerID string) error
	RegisterTempExport(ctx context.Context, exp model.ClusterExport) error
	Policy() (*model.ClusterPolicyView, error)
	SetACLs(acls []model.ClusterACLRule) error
	Leaves() ([]model.ClusterLeafSessionView, error)
	KickLeaf(peerID string) (disconnected bool, err error)
	DisconnectPeerLocal(peerID, reason string) bool
	QueryNodeSummary(ctx context.Context, peerID string) (*model.ClusterNodeSummary, error)
	ProxyHTTP(ctx context.Context, peerID, method, subpath, rawQuery string, headers map[string]string, body []byte) (*ProxyResponse, error)
	Leave(ctx context.Context) error
	ApplyCRL(crl *identity.SignedCRL) error
	CreateInvite(req model.ClusterInviteRequest) (*model.ClusterInviteView, error)
	ListInvites() ([]model.ClusterInviteView, error)
	RevokeInvite(tokenID string) (bool, error)
	ConfigView() model.ClusterConfigView
	UpdateRuntimeConfig(next model.ClusterRuntimeConfig) (model.ClusterConfigView, error)
	PatchRuntimeConfig(rawPatch []byte) (model.ClusterConfigView, error)
	ReloadRuntimeConfig() (model.ClusterConfigView, error)
	ProbeNAT(ctx context.Context) (*model.ClusterNATProbeResult, error)
}

// DriverFactory constructs a Cluster Driver from node configuration and host context.
type DriverFactory func(cfg *model.ClusterConfig, host kernel.HostContext) (Driver, error)

var (
	driverMu        sync.RWMutex
	driverFactories = map[string]DriverFactory{}
)

// RegisterDriver registers a named ClusterDriver factory (e.g. "federation", "central").
func RegisterDriver(name string, f DriverFactory) {
	if name == "" || f == nil {
		return
	}
	driverMu.Lock()
	driverFactories[strings.ToLower(strings.TrimSpace(name))] = f
	driverMu.Unlock()
}

// NewDriver instantiates the driver requested by cfg.Driver (defaults to "federation").
func NewDriver(cfg *model.ClusterConfig, host kernel.HostContext) (Driver, error) {
	if cfg == nil {
		return nil, fmt.Errorf("ext/cluster: cluster config is nil")
	}
	name := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if name == "" {
		name = "federation"
	}
	driverMu.RLock()
	f, ok := driverFactories[name]
	driverMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("ext/cluster: unsupported cluster driver %q", name)
	}
	return f(cfg, host)
}
