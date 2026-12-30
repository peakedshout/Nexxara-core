package nxtransport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
)

const DefaultKey = "default"

var (
	ErrTransportNotFound      = errors.New("nxtransport: transport not found")
	ErrTransportAlreadyExists = errors.New("nxtransport: transport key already registered")
	ErrInvalidTransportKey    = errors.New("nxtransport: transport key is empty")
	ErrNilTransport           = errors.New("nxtransport: transport is nil")
)

// TargetResolver dynamically rewrites logical DialOptions.Target values
// (e.g. "role:exit", "tag:hk", "service:nas") into concrete transport targets
// using an optional cluster route directory without coupling nxtransport to cluster code.
type TargetResolver func(ctx context.Context, opts DialOptions) (DialOptions, error)

// StreamInterceptorInfo describes the context of a dialed or accepted logical stream.
type StreamInterceptorInfo struct {
	Direction   string // "dial" | "accept"
	InstanceID  string
	EndpointKey string
	Target      string
	Mode        Mode
	Metadata    map[string]string
}

// StreamInterceptor wraps, meters, rate-limits, or rejects a logical StreamConn on dial or accept.
// Returning an error closes the underlying connection and fails the stream operation.
type StreamInterceptor func(ctx context.Context, conn StreamConn, info StreamInterceptorInfo) (StreamConn, error)

// Registry routes DialStream and ListenStream calls from process-global Xray
// transport hooks to isolated per-instance or per-endpoint Transport backends.
type Registry struct {
	mu           sync.RWMutex
	transports   map[string]Transport
	resolver     TargetResolver
	interceptors map[string]StreamInterceptor
}

// NewRegistry creates an empty transport registry.
func NewRegistry() *Registry {
	return &Registry{
		transports:   make(map[string]Transport),
		interceptors: make(map[string]StreamInterceptor),
	}
}

var defaultRegistry = NewRegistry()

// DefaultRegistry returns the process-wide registry used by the Xray adapter.
func DefaultRegistry() *Registry {
	return defaultRegistry
}

// Register binds a Transport to key. Key must be unique until unregistered.
func (r *Registry) Register(key string, tr Transport) error {
	if key == "" {
		return ErrInvalidTransportKey
	}
	if tr == nil {
		return ErrNilTransport
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.transports[key]; exists {
		return fmt.Errorf("%w: %s", ErrTransportAlreadyExists, key)
	}
	r.transports[key] = tr
	return nil
}

// Replace binds or overwrites a Transport under key.
func (r *Registry) Replace(key string, tr Transport) error {
	if key == "" {
		return ErrInvalidTransportKey
	}
	if tr == nil {
		return ErrNilTransport
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.transports[key] = tr
	return nil
}

// Unregister removes the Transport registered under key.
func (r *Registry) Unregister(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.transports, key)
}

// Get looks up a Transport by exact key.
func (r *Registry) Get(key string) (Transport, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	tr, ok := r.transports[key]
	return tr, ok
}

// resolve looks up the best matching Transport using precedence:
// backend -> endpointKey -> instanceID -> DefaultKey.
func (r *Registry) resolve(backend, endpointKey, instanceID string) (Transport, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range []string{backend, endpointKey, instanceID, DefaultKey} {
		if k == "" {
			continue
		}
		if tr, ok := r.transports[k]; ok {
			return tr, nil
		}
	}
	return nil, fmt.Errorf("%w (backend=%q endpoint=%q instance=%q)", ErrTransportNotFound, backend, endpointKey, instanceID)
}

// SetTargetResolver installs (or clears when nil) a logical target resolver hook.
func (r *Registry) SetTargetResolver(fn TargetResolver) {
	r.mu.Lock()
	r.resolver = fn
	r.mu.Unlock()
}

// RegisterInterceptor registers a named data-plane StreamInterceptor (rate-limiting, billing
// metering, circuit breaking, VIP QoS, tracing) and returns an unregister function.
func (r *Registry) RegisterInterceptor(name string, fn StreamInterceptor) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.interceptors[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.interceptors, name)
		r.mu.Unlock()
	}
}

func (r *Registry) snapshotInterceptors() []StreamInterceptor {
	r.mu.RLock()
	if len(r.interceptors) == 0 {
		r.mu.RUnlock()
		return nil
	}
	names := make([]string, 0, len(r.interceptors))
	for k := range r.interceptors {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]StreamInterceptor, 0, len(names))
	for _, k := range names {
		out = append(out, r.interceptors[k])
	}
	r.mu.RUnlock()
	return out
}

func (r *Registry) applyInterceptors(ctx context.Context, conn StreamConn, info StreamInterceptorInfo) (StreamConn, error) {
	chain := r.snapshotInterceptors()
	cur := conn
	for _, fn := range chain {
		next, err := fn(ctx, cur, info)
		if err != nil {
			slog.Warn("stream rejected by interceptor",
				"component", "nxtransport",
				"direction", info.Direction,
				"endpointKey", info.EndpointKey,
				"target", info.Target,
				"err", err,
			)
			_ = cur.Close()
			return nil, err
		}
		if next != nil {
			cur = next
		}
	}
	return cur, nil
}

// LogicalTargetTransport is an optional interface implemented by transports (such as the
// node-shared cluster data bus) that natively resolve logical targets ("egress:*", "service:*",
// "peer:*") using their own cluster driver without relying on a process-global TargetResolver.
type LogicalTargetTransport interface {
	HandlesLogicalTargets() bool
}

// DialStream resolves the target Transport, opens a logical stream, and runs registered interceptors.
func (r *Registry) DialStream(ctx context.Context, opts DialOptions) (StreamConn, error) {
	tr, resolveErr := r.resolve(opts.Backend, opts.EndpointKey, opts.InstanceID)
	skipGlobalResolver := false
	if resolveErr == nil {
		if lt, ok := tr.(LogicalTargetTransport); ok && lt.HandlesLogicalTargets() {
			skipGlobalResolver = true
		}
	}
	if !skipGlobalResolver {
		r.mu.RLock()
		res := r.resolver
		r.mu.RUnlock()
		if res != nil {
			var err error
			opts, err = res(ctx, opts)
			if err != nil {
				return nil, err
			}
			tr, resolveErr = r.resolve(opts.Backend, opts.EndpointKey, opts.InstanceID)
		}
	}
	if resolveErr != nil {
		return nil, resolveErr
	}
	conn, err := tr.DialStream(ctx, opts)
	if err != nil {
		return nil, err
	}
	return r.applyInterceptors(ctx, conn, StreamInterceptorInfo{
		Direction:   "dial",
		InstanceID:  opts.InstanceID,
		EndpointKey: opts.EndpointKey,
		Target:      opts.Target,
		Mode:        opts.Mode,
		Metadata:    opts.Metadata,
	})
}

// ListenStream resolves the target Transport and returns a net.Listener wired through interceptors.
func (r *Registry) ListenStream(ctx context.Context, opts ListenOptions) (net.Listener, error) {
	tr, err := r.resolve(opts.Backend, opts.EndpointKey, opts.InstanceID)
	if err != nil {
		return nil, err
	}
	ln, err := tr.ListenStream(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &interceptedListener{
		Listener: ln,
		reg:      r,
		opts:     opts,
	}, nil
}

type interceptedListener struct {
	net.Listener
	reg  *Registry
	opts ListenOptions
}

func (l *interceptedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		sc := WrapConn(c, "accept")
		wrapped, ierr := l.reg.applyInterceptors(context.Background(), sc, StreamInterceptorInfo{
			Direction:   "accept",
			InstanceID:  l.opts.InstanceID,
			EndpointKey: l.opts.EndpointKey,
			Metadata:    l.opts.Metadata,
		})
		if ierr != nil {
			continue
		}
		return wrapped, nil
	}
}
