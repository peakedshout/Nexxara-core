package kernel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/identity"
)

// ExtensionMeta describes a compile-time or dynamically registered Nexxara capability plugin.
type ExtensionMeta struct {
	Name         string   `json:"name"`
	Layer        string   `json:"layer"` // core | layer3 | layer4 | ext
	Version      string   `json:"version,omitempty"`
	Description  string   `json:"description,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// ServiceConfigEntry is a lightweight view of one service config file in the workspace.
type ServiceConfigEntry struct {
	Path   string
	Config *model.ServiceConfig
}

// HostContext exposes pure Layer 1+2 management host capabilities to mounted API, Metrics,
// Graph, and Lifecycle extensions without leaking any extension-specific concepts into core.
type HostContext interface {
	LocalDir() string
	ManagerConfig() *model.ManagerConfig
	TrustStore() *identity.TrustStore
	ManageView() (*model.ManagerView, error)
	LinkView() []*model.ViewManagerLinkUnit
	EditViewService() []ServiceConfigEntry
	EditReadRaw(path string) ([]byte, error)
	EditSave(path string, content []byte) error
	Reload() error
	ReloadInstance(path string) error
	SubscribeEvents(ctx context.Context, topics []model.EventType) (<-chan model.Event, error)
	PublishEvent(ev model.Event)
	ServeAdminListener(ln net.Listener) error
	AuthenticateRequest(r *http.Request) (AuthPrincipal, bool)
	HandleLocalAPI(w http.ResponseWriter, r *http.Request)
	CollectSubprocessSessions(ctx context.Context, instanceID string) []model.LocalSessionRecord
}

// APIRouteHandler handles an HTTP request mounted under /api/v1.
type APIRouteHandler func(h HostContext, w http.ResponseWriter, r *http.Request, tail string)

// APIMount describes an HTTP route prefix or exact path registered by an extension.
type APIMount struct {
	Extension   string
	Prefix      string // e.g. "/graph", "/sessions", "/cluster", "/admission", "/tunnel"
	Exact       bool   // if true, matches sub == Prefix; else matches sub == Prefix || strings.HasPrefix(sub, Prefix+"/")
	RequireAuth bool   // default true for all management routes
	Handler     APIRouteHandler
}

// MetricsProvider appends Prometheus exposition lines for an extension.
type MetricsProvider func(h HostContext) string

// GraphContributor enriches a node/cluster GraphDocument with extension-owned nodes & edges.
type GraphContributor func(h HostContext, doc *model.GraphDocument)

// HostLifecycleHook is started when the management host starts, optionally reloaded on SIGHUP
// or /api/v1/node/reload, and stopped on Close().
type HostLifecycleHook struct {
	Name     string
	OnStart  func(ctx context.Context, h HostContext) error
	OnReload func(h HostContext) error
	OnStop   func(h HostContext) error
}

// TemplateProvider contributes named configuration preset templates for GET /api/v1/templates.
type TemplateProvider func() map[string]any

// KeygenHandler generates a protocol/extension-specific keypair for POST /api/v1/tools/keygen.
type KeygenHandler func(req model.KeygenRequest) (*model.KeygenResult, error)

// PeerIDProvider returns an active extension-owned local PeerID for host h (e.g. cluster).
type PeerIDProvider func(h HostContext) string

// PeerStatusProvider returns live transport peer diagnostics for host h when a transport extension is active.
type PeerStatusProvider func(h HostContext) []model.DiagPeerStatus

// LocalSessionsProvider returns bounded local session records observed inside the current process.
type LocalSessionsProvider func(instanceID string) []model.LocalSessionRecord

// ServiceLaunchGuard validates extension-specific runtime constraints before a service unit launches.
type ServiceLaunchGuard func(linkMode uint8, cfg *model.ServiceConfig) error

// Registry is the thread-safe microkernel plugin registry connecting Layer 1+2 to Layer 3/4/Ext.
type Registry struct {
	mu                     sync.RWMutex
	extensions             map[string]ExtensionMeta
	engines                map[string]EngineFactory
	transports             map[string]TransportFactory
	apiMounts              []APIMount
	metricsProviders       map[string]MetricsProvider
	graphContributors      map[string]GraphContributor
	lifecycleHooks         map[string]HostLifecycleHook
	templateProviders      map[string]TemplateProvider
	keygenHandlers         map[string]KeygenHandler
	peerIDProviders        map[string]PeerIDProvider
	peerStatusProviders    map[string]PeerStatusProvider
	localSessionsProviders map[string]LocalSessionsProvider
	serviceLaunchGuards    map[string]ServiceLaunchGuard
	networkChangeHooks     map[string]func()
	geoAssetReloadHooks    map[string]func(baseDir string) error
	authenticators         map[string]Authenticator
	authorizer             Authorizer
	auditSinks             map[string]AuditSink
	peerAdmissions         map[string]PeerAdmissionHook
	dialPolicies           map[string]DialPolicyHook
	peerKickHooks          map[string]PeerKickHook
}

// NewRegistry creates an empty microkernel registry.
func NewRegistry() *Registry {
	return &Registry{
		extensions:             make(map[string]ExtensionMeta),
		engines:                make(map[string]EngineFactory),
		transports:             make(map[string]TransportFactory),
		metricsProviders:       make(map[string]MetricsProvider),
		graphContributors:      make(map[string]GraphContributor),
		lifecycleHooks:         make(map[string]HostLifecycleHook),
		templateProviders:      make(map[string]TemplateProvider),
		keygenHandlers:         make(map[string]KeygenHandler),
		peerIDProviders:        make(map[string]PeerIDProvider),
		peerStatusProviders:    make(map[string]PeerStatusProvider),
		localSessionsProviders: make(map[string]LocalSessionsProvider),
		serviceLaunchGuards:    make(map[string]ServiceLaunchGuard),
		networkChangeHooks:     make(map[string]func()),
		geoAssetReloadHooks:    make(map[string]func(baseDir string) error),
		authenticators:         make(map[string]Authenticator),
		auditSinks:             make(map[string]AuditSink),
		peerAdmissions:         make(map[string]PeerAdmissionHook),
		dialPolicies:           make(map[string]DialPolicyHook),
		peerKickHooks:          make(map[string]PeerKickHook),
	}
}

var defaultRegistry = NewRegistry()

// DefaultRegistry returns the process-wide microkernel registry populated at init() by compiled plugins.
func DefaultRegistry() *Registry {
	return defaultRegistry
}

// RegisterExtension records metadata for a compiled extension.
func (r *Registry) RegisterExtension(meta ExtensionMeta) {
	if strings.TrimSpace(meta.Name) == "" {
		return
	}
	r.mu.Lock()
	r.extensions[meta.Name] = meta
	r.mu.Unlock()
}

// Extensions returns sorted metadata for all compiled extensions.
func (r *Registry) Extensions() []ExtensionMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ExtensionMeta, 0, len(r.extensions))
	for _, m := range r.extensions {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// HasExtension reports whether a named extension is registered.
func (r *Registry) HasExtension(name string) bool {
	r.mu.RLock()
	_, ok := r.extensions[name]
	r.mu.RUnlock()
	return ok
}

// Features returns the sorted union of core microkernel features and all extension capabilities.
func (r *Registry) Features() []string {
	set := map[string]struct{}{
		"rest-v1":            {},
		"sse-events":         {},
		"auth-login":         {},
		"prometheus-metrics": {},
	}
	r.mu.RLock()
	for _, ext := range r.extensions {
		for _, capName := range ext.Capabilities {
			if capName != "" {
				set[capName] = struct{}{}
			}
		}
	}
	r.mu.RUnlock()
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RegisterAPIMount mounts an extension route prefix under /api/v1.
// Longer prefixes take precedence automatically.
func (r *Registry) RegisterAPIMount(m APIMount) {
	if m.Prefix == "" || m.Handler == nil {
		return
	}
	if !strings.HasPrefix(m.Prefix, "/") {
		m.Prefix = "/" + m.Prefix
	}
	m.Prefix = strings.TrimSuffix(m.Prefix, "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.apiMounts {
		if r.apiMounts[i].Prefix == m.Prefix && r.apiMounts[i].Exact == m.Exact {
			r.apiMounts[i] = m
			return
		}
	}
	r.apiMounts = append(r.apiMounts, m)
	sort.SliceStable(r.apiMounts, func(i, j int) bool {
		if len(r.apiMounts[i].Prefix) != len(r.apiMounts[j].Prefix) {
			return len(r.apiMounts[i].Prefix) > len(r.apiMounts[j].Prefix)
		}
		return r.apiMounts[i].Exact && !r.apiMounts[j].Exact
	})
}

// MatchAPIMount resolves the registered APIMount matching sub (the path after /api/v1).
func (r *Registry) MatchAPIMount(sub string) (*APIMount, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range r.apiMounts {
		m := r.apiMounts[i]
		if m.Exact {
			if sub == m.Prefix {
				return &m, ""
			}
			continue
		}
		if sub == m.Prefix {
			return &m, ""
		}
		if strings.HasPrefix(sub, m.Prefix+"/") {
			return &m, strings.TrimPrefix(sub, m.Prefix)
		}
	}
	return nil, ""
}

// RegisterMetricsProvider registers a Prometheus metrics fragment generator.
func (r *Registry) RegisterMetricsProvider(name string, p MetricsProvider) {
	if name == "" || p == nil {
		return
	}
	r.mu.Lock()
	r.metricsProviders[name] = p
	r.mu.Unlock()
}

// RenderExtensionMetrics concatenates metrics from all registered extensions in deterministic order.
func (r *Registry) RenderExtensionMetrics(h HostContext) string {
	r.mu.RLock()
	names := make([]string, 0, len(r.metricsProviders))
	for k := range r.metricsProviders {
		names = append(names, k)
	}
	sort.Strings(names)
	providers := make([]MetricsProvider, 0, len(names))
	for _, k := range names {
		providers = append(providers, r.metricsProviders[k])
	}
	r.mu.RUnlock()

	var b strings.Builder
	for _, p := range providers {
		if s := p(h); s != "" {
			b.WriteString(s)
			if !strings.HasSuffix(s, "\n") {
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// RegisterGraphContributor registers an enrichment callback for topology graphs.
func (r *Registry) RegisterGraphContributor(name string, c GraphContributor) {
	if name == "" || c == nil {
		return
	}
	r.mu.Lock()
	r.graphContributors[name] = c
	r.mu.Unlock()
}

// ApplyGraphContributors executes all registered GraphContributors deterministically.
func (r *Registry) ApplyGraphContributors(h HostContext, doc *model.GraphDocument) {
	if doc == nil {
		return
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.graphContributors))
	for k := range r.graphContributors {
		names = append(names, k)
	}
	sort.Strings(names)
	contribs := make([]GraphContributor, 0, len(names))
	for _, k := range names {
		contribs = append(contribs, r.graphContributors[k])
	}
	r.mu.RUnlock()

	for _, c := range contribs {
		c(h, doc)
	}
}

// RegisterTemplateProvider registers an extension-owned preset template provider.
func (r *Registry) RegisterTemplateProvider(name string, p TemplateProvider) {
	if name == "" || p == nil {
		return
	}
	r.mu.Lock()
	r.templateProviders[name] = p
	r.mu.Unlock()
}

// Templates merges preset templates contributed by all compiled extensions in deterministic order.
func (r *Registry) Templates() map[string]any {
	r.mu.RLock()
	names := make([]string, 0, len(r.templateProviders))
	for k := range r.templateProviders {
		names = append(names, k)
	}
	sort.Strings(names)
	providers := make([]TemplateProvider, 0, len(names))
	for _, k := range names {
		providers = append(providers, r.templateProviders[k])
	}
	r.mu.RUnlock()

	out := make(map[string]any)
	for _, p := range providers {
		for k, v := range p() {
			out[k] = v
		}
	}
	return out
}

// RegisterKeygenHandler registers a protocol-specific key generator for POST /api/v1/tools/keygen.
func (r *Registry) RegisterKeygenHandler(kind string, fn KeygenHandler) {
	key := strings.ToLower(strings.TrimSpace(kind))
	if key == "" || fn == nil {
		return
	}
	r.mu.Lock()
	r.keygenHandlers[key] = fn
	r.mu.Unlock()
}

// GenerateKey invokes a registered extension KeygenHandler if one matches kind.
func (r *Registry) GenerateKey(kind string, req model.KeygenRequest) (*model.KeygenResult, bool, error) {
	key := strings.ToLower(strings.TrimSpace(kind))
	r.mu.RLock()
	fn, ok := r.keygenHandlers[key]
	r.mu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	res, err := fn(req)
	return res, true, err
}

// KeygenTypes returns the sorted list of extension-registered keygen types.
func (r *Registry) KeygenTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.keygenHandlers))
	for k := range r.keygenHandlers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RegisterPeerIDProvider registers a provider returning an extension-owned PeerID for host h.
func (r *Registry) RegisterPeerIDProvider(name string, p PeerIDProvider) {
	if name == "" || p == nil {
		return
	}
	r.mu.Lock()
	r.peerIDProviders[name] = p
	r.mu.Unlock()
}

// LocalPeerID returns the first non-empty PeerID reported by registered extensions for host h.
func (r *Registry) LocalPeerID(h HostContext) string {
	r.mu.RLock()
	names := make([]string, 0, len(r.peerIDProviders))
	for k := range r.peerIDProviders {
		names = append(names, k)
	}
	sort.Strings(names)
	providers := make([]PeerIDProvider, 0, len(names))
	for _, k := range names {
		providers = append(providers, r.peerIDProviders[k])
	}
	r.mu.RUnlock()

	for _, p := range providers {
		if id := strings.TrimSpace(p(h)); id != "" {
			return id
		}
	}
	return ""
}

// RegisterPeerStatusProvider registers a provider returning live peer statuses for host h.
func (r *Registry) RegisterPeerStatusProvider(name string, p PeerStatusProvider) {
	if name == "" || p == nil {
		return
	}
	r.mu.Lock()
	r.peerStatusProviders[name] = p
	r.mu.Unlock()
}

// PeerStatuses aggregates live peer statuses reported by compiled transport extensions for host h.
func (r *Registry) PeerStatuses(h HostContext) []model.DiagPeerStatus {
	r.mu.RLock()
	names := make([]string, 0, len(r.peerStatusProviders))
	for k := range r.peerStatusProviders {
		names = append(names, k)
	}
	sort.Strings(names)
	providers := make([]PeerStatusProvider, 0, len(names))
	for _, k := range names {
		providers = append(providers, r.peerStatusProviders[k])
	}
	r.mu.RUnlock()

	var out []model.DiagPeerStatus
	for _, p := range providers {
		out = append(out, p(h)...)
	}
	return out
}

// RegisterLifecycleHook registers an extension lifecycle hook tied to the management host.
func (r *Registry) RegisterLifecycleHook(hook HostLifecycleHook) {
	if hook.Name == "" {
		return
	}
	r.mu.Lock()
	r.lifecycleHooks[hook.Name] = hook
	r.mu.Unlock()
}

// StartLifecycleHooks invokes OnStart for all registered hooks in deterministic order.
// If any hook fails, already-started hooks are stopped in reverse order.
func (r *Registry) StartLifecycleHooks(ctx context.Context, h HostContext) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.lifecycleHooks))
	for k := range r.lifecycleHooks {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]HostLifecycleHook, 0, len(names))
	for _, k := range names {
		hooks = append(hooks, r.lifecycleHooks[k])
	}
	r.mu.RUnlock()

	var started []HostLifecycleHook
	for _, hook := range hooks {
		if hook.OnStart == nil {
			continue
		}
		if err := hook.OnStart(ctx, h); err != nil {
			for i := len(started) - 1; i >= 0; i-- {
				if started[i].OnStop != nil {
					_ = started[i].OnStop(h)
				}
			}
			return fmt.Errorf("kernel: extension %q start failed: %w", hook.Name, err)
		}
		started = append(started, hook)
	}
	return nil
}

// StopLifecycleHooks invokes OnStop for all registered hooks in reverse deterministic order.
func (r *Registry) StopLifecycleHooks(h HostContext) {
	r.mu.RLock()
	names := make([]string, 0, len(r.lifecycleHooks))
	for k := range r.lifecycleHooks {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]HostLifecycleHook, 0, len(names))
	for i := len(names) - 1; i >= 0; i-- {
		hooks = append(hooks, r.lifecycleHooks[names[i]])
	}
	r.mu.RUnlock()

	for _, hook := range hooks {
		if hook.OnStop != nil {
			_ = hook.OnStop(h)
		}
	}
}

// ReloadLifecycleHooks invokes OnReload for all registered hooks in deterministic order.
func (r *Registry) ReloadLifecycleHooks(h HostContext) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.lifecycleHooks))
	for k := range r.lifecycleHooks {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]HostLifecycleHook, 0, len(names))
	for _, k := range names {
		hooks = append(hooks, r.lifecycleHooks[k])
	}
	r.mu.RUnlock()

	for _, hook := range hooks {
		if hook.OnReload == nil {
			continue
		}
		if err := hook.OnReload(h); err != nil {
			return fmt.Errorf("kernel: extension %q reload failed: %w", hook.Name, err)
		}
	}
	return nil
}

// RegisterLocalSessionsProvider registers an extension callback that reports local active/recent sessions.
func (r *Registry) RegisterLocalSessionsProvider(name string, p LocalSessionsProvider) {
	if strings.TrimSpace(name) == "" || p == nil {
		return
	}
	r.mu.Lock()
	r.localSessionsProviders[name] = p
	r.mu.Unlock()
}

// LocalSessions aggregates local session snapshots from all registered providers in this process.
func (r *Registry) LocalSessions(instanceID string) []model.LocalSessionRecord {
	r.mu.RLock()
	providers := make([]LocalSessionsProvider, 0, len(r.localSessionsProviders))
	for _, p := range r.localSessionsProviders {
		providers = append(providers, p)
	}
	r.mu.RUnlock()
	var out []model.LocalSessionRecord
	for _, p := range providers {
		out = append(out, p(instanceID)...)
	}
	return out
}

// ServeAggregatedSessions writes the merged local + linkMode=1 subprocess session snapshot
// across all registered engine providers (e.g. xray, forward).
func ServeAggregatedSessions(h HostContext, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(&model.APIError{Code: "METHOD_NOT_ALLOWED", Message: "expected GET"})
		return
	}
	instID := strings.TrimSpace(r.URL.Query().Get("instanceId"))
	out := DefaultRegistry().LocalSessions(instID)
	if h != nil {
		if sub := h.CollectSubprocessSessions(r.Context(), instID); len(sub) > 0 {
			out = append(out, sub...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Active != out[j].Active {
			return out[i].Active
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	if out == nil {
		out = []model.LocalSessionRecord{}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

// RegisterServiceLaunchGuard registers a pre-launch validation guard checked by Manager before
// starting a service unit in linkMode 0 or 1.
func (r *Registry) RegisterServiceLaunchGuard(name string, g ServiceLaunchGuard) {
	if strings.TrimSpace(name) == "" || g == nil {
		return
	}
	r.mu.Lock()
	r.serviceLaunchGuards[name] = g
	r.mu.Unlock()
}

// CheckServiceLaunch executes all registered pre-launch guards in deterministic name order.
func (r *Registry) CheckServiceLaunch(linkMode uint8, cfg *model.ServiceConfig) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.serviceLaunchGuards))
	for k := range r.serviceLaunchGuards {
		names = append(names, k)
	}
	sort.Strings(names)
	guards := make([]ServiceLaunchGuard, 0, len(names))
	for _, n := range names {
		guards = append(guards, r.serviceLaunchGuards[n])
	}
	r.mu.RUnlock()
	for _, g := range guards {
		if err := g(linkMode, cfg); err != nil {
			return err
		}
	}
	return nil
}

// RegisterGeoAssetReloadHook registers a callback invoked after workspace geodata/ assets change
// (for example, allowing embedded engines to reload in-memory geo caches without coupling Layer 2).
func (r *Registry) RegisterGeoAssetReloadHook(name string, fn func(baseDir string) error) {
	if strings.TrimSpace(name) == "" || fn == nil {
		return
	}
	r.mu.Lock()
	r.geoAssetReloadHooks[name] = fn
	r.mu.Unlock()
}

// NotifyGeoAssetChanged invokes all registered geo-asset reload hooks for baseDir.
func (r *Registry) NotifyGeoAssetChanged(baseDir string) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.geoAssetReloadHooks))
	for k := range r.geoAssetReloadHooks {
		names = append(names, k)
	}
	sort.Strings(names)
	hooks := make([]func(string) error, 0, len(names))
	for _, n := range names {
		hooks = append(hooks, r.geoAssetReloadHooks[n])
	}
	r.mu.RUnlock()
	var firstErr error
	for _, fn := range hooks {
		if err := fn(baseDir); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
