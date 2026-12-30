package kernel

import (
	"context"
	"fmt"
	"strings"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

// Engine is the runtime contract for a managed proxy/service instance (e.g., Xray).
// Layer 1+2 (control.Manager & control.Servant) depend solely on this interface.
type Engine interface {
	Serve() error
	Close() error
	Monitor() (in, out nxcore.MonitorInfo)
	SessionStatusCount() map[uint64]string
	SessionView(id uint64) *model.SessionView
	TransportStatus() []model.TransportStatusView
}

// EngineFactory instantiates a service Engine for a given instance configuration.
type EngineFactory func(ctx context.Context, instanceID string, cfg *model.ServiceConfig) (Engine, error)

// ManagedTransport represents an instance-scoped nexxara transport backend built by a plugin.
type ManagedTransport struct {
	Name      string
	RegKey    string
	Kind      string
	Mode      string
	Transport nxtransport.Transport
	Status    func(ctx context.Context) model.TransportStatusView
}

// TransportFactory builds a named transport backend (e.g. "nxrpc_forward", "nxrpc_reverse_client").
type TransportFactory func(ctx context.Context, instanceID, baseDir string, cfg model.XrayTransportBackendConfig) (*ManagedTransport, error)

// RegisterEngine binds a named service engine factory (e.g. "xray").
func (r *Registry) RegisterEngine(name string, f EngineFactory) {
	if name == "" || f == nil {
		return
	}
	r.mu.Lock()
	r.engines[strings.ToLower(strings.TrimSpace(name))] = f
	r.mu.Unlock()
}

// NewEngine creates a service Engine using the registered factory matching cfg.EffectiveEngine().
func (r *Registry) NewEngine(ctx context.Context, instanceID string, cfg *model.ServiceConfig) (Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("kernel: service config is nil")
	}
	eng := strings.ToLower(strings.TrimSpace(cfg.EffectiveEngine()))
	if eng == "" {
		eng = "xray"
	}
	r.mu.RLock()
	f, ok := r.engines[eng]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("kernel: service engine %q is not compiled into this binary (enable extension or remove -tags no_%s)", eng, eng)
	}
	return f(ctx, instanceID, cfg)
}

// RegisterTransport binds a transport backend factory for one or more backend kinds.
func (r *Registry) RegisterTransport(kind string, f TransportFactory) {
	if kind == "" || f == nil {
		return
	}
	r.mu.Lock()
	r.transports[strings.ToLower(strings.TrimSpace(kind))] = f
	r.mu.Unlock()
}

// BuildTransport constructs a ManagedTransport for cfg.Type using the registered plugin.
func (r *Registry) BuildTransport(ctx context.Context, instanceID, baseDir string, cfg model.XrayTransportBackendConfig) (*ManagedTransport, error) {
	kind := strings.ToLower(strings.TrimSpace(cfg.Type))
	r.mu.RLock()
	f, ok := r.transports[kind]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("kernel: transport backend %q is not registered (check build tags)", cfg.Type)
	}
	return f(ctx, instanceID, baseDir, cfg)
}

// RegisterNetworkChangeHook registers a callback invoked when the host signals an OS/interface
// network transition (e.g. Wi-Fi <-> 4G/5G roaming), returning an unregister function.
func (r *Registry) RegisterNetworkChangeHook(name string, fn func()) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.networkChangeHooks[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.networkChangeHooks, name)
		r.mu.Unlock()
	}
}

// NotifyNetworkChange invokes all registered network-change hooks (e.g. clearing P2P backoff
// across all active tunnel managers after a mobile/desktop interface change).
func (r *Registry) NotifyNetworkChange() int {
	r.mu.RLock()
	fns := make([]func(), 0, len(r.networkChangeHooks))
	for _, fn := range r.networkChangeHooks {
		fns = append(fns, fn)
	}
	r.mu.RUnlock()
	for _, fn := range fns {
		fn()
	}
	return len(fns)
}
