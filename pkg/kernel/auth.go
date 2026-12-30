package kernel

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"
)

// AuthPrincipal represents an authenticated management principal passed to handlers,
// pluggable authorizers, and audit sinks. Supports multi-tenant, multi-role, and multi-group models.
type AuthPrincipal struct {
	Username           string            `json:"username"`
	Role               string            `json:"role"`
	Method             string            `json:"method"`
	JTI                string            `json:"jti,omitempty"`
	ExpiresAt          string            `json:"expiresAt,omitempty"`
	IdleTimeoutSeconds int64             `json:"idleTimeoutSeconds,omitempty"`
	IdleExpiresAt      string            `json:"idleExpiresAt,omitempty"`
	TenantID           string            `json:"tenantId,omitempty"`
	Roles              []string          `json:"roles,omitempty"`
	Groups             []string          `json:"groups,omitempty"`
	Attrs              map[string]string `json:"attrs,omitempty"`
}

// HasRole reports whether the principal carries role (matching either primary Role or Roles[]).
func (p AuthPrincipal) HasRole(role string) bool {
	if strings.EqualFold(p.Role, role) {
		return true
	}
	for _, r := range p.Roles {
		if strings.EqualFold(r, role) {
			return true
		}
	}
	return false
}

// InGroup reports whether the principal belongs to group.
func (p AuthPrincipal) InGroup(group string) bool {
	for _, g := range p.Groups {
		if strings.EqualFold(g, group) {
			return true
		}
	}
	return false
}

// Authenticator is a pluggable management API authentication provider (e.g. external JWT/OIDC,
// LDAP, API-Key, multi-tenant token verifier). Return (principal, true, nil) when handled,
// or (_, false, nil) to defer to the next authenticator or built-in auth.
type Authenticator func(r *http.Request) (AuthPrincipal, bool, error)

// Authorizer is a pluggable management API RBAC/ABAC/multi-tenant policy evaluator invoked after
// authentication. Return (true, "") to allow, or (false, reason) to deny with HTTP 403 Forbidden.
type Authorizer func(p AuthPrincipal, action, resource string, r *http.Request) (allowed bool, reason string)

// AuditEvent captures one management API access decision for external compliance/audit sinks.
type AuditEvent struct {
	Subject    string   `json:"subject"`
	TenantID   string   `json:"tenantId,omitempty"`
	Roles      []string `json:"roles,omitempty"`
	Groups     []string `json:"groups,omitempty"`
	Method     string   `json:"method"`
	Path       string   `json:"path"`
	Action     string   `json:"action"`
	Resource   string   `json:"resource"`
	Allowed    bool     `json:"allowed"`
	Reason     string   `json:"reason,omitempty"`
	RemoteAddr string   `json:"remoteAddr,omitempty"`
}

// AuditSink receives structured management API audit events.
type AuditSink func(ev AuditEvent)

type trustedAdminCertCtxKey struct{}

// WithTrustedAdminCert marks an in-process synthetic request as authorized by a verified
// Cluster CA Admin certificate (Tier 3 consensus, only when target explicitly enables trustAdminCert).
func WithTrustedAdminCert(ctx context.Context, peerID string) context.Context {
	return context.WithValue(ctx, trustedAdminCertCtxKey{}, peerID)
}

// TrustedAdminCertPeer returns the verified Admin CA PeerID if set on ctx.
func TrustedAdminCertPeer(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(trustedAdminCertCtxKey{}).(string)
	return v, ok && v != ""
}

// SessionLimits carries optional upper bounds on issued management session lifetime
// and server-enforced sliding idle timeout (e.g. tightened for cross-node proxy logins).
type SessionLimits struct {
	MaxTTL         time.Duration
	MaxIdleTimeout time.Duration
}

type sessionLimitsCtxKey struct{}

// WithSessionLimits attaches upper bounds on session TTL and idle timeout to ctx.
func WithSessionLimits(ctx context.Context, limits SessionLimits) context.Context {
	return context.WithValue(ctx, sessionLimitsCtxKey{}, limits)
}

// SessionLimitsFromContext retrieves any SessionLimits attached to ctx.
func SessionLimitsFromContext(ctx context.Context) (SessionLimits, bool) {
	v, ok := ctx.Value(sessionLimitsCtxKey{}).(SessionLimits)
	return v, ok
}

// HasAuthenticators reports whether at least one pluggable Authenticator is registered.
func (r *Registry) HasAuthenticators() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.authenticators) > 0
}

// RegisterAuthenticator registers a pluggable management API authenticator and returns an unregister function.
func (r *Registry) RegisterAuthenticator(name string, fn Authenticator) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.authenticators[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.authenticators, name)
		r.mu.Unlock()
	}
}

// Authenticate runs registered pluggable authenticators in deterministic name order.
func (r *Registry) Authenticate(req *http.Request) (AuthPrincipal, bool, error) {
	r.mu.RLock()
	if len(r.authenticators) == 0 {
		r.mu.RUnlock()
		return AuthPrincipal{}, false, nil
	}
	names := make([]string, 0, len(r.authenticators))
	for k := range r.authenticators {
		names = append(names, k)
	}
	sort.Strings(names)
	auths := make([]Authenticator, 0, len(names))
	for _, k := range names {
		auths = append(auths, r.authenticators[k])
	}
	r.mu.RUnlock()

	for _, fn := range auths {
		p, handled, err := fn(req)
		if err != nil {
			return AuthPrincipal{}, true, err
		}
		if handled {
			return p, true, nil
		}
	}
	return AuthPrincipal{}, false, nil
}

// SetAuthorizer installs a pluggable RBAC/ABAC/multi-tenant authorizer (nil clears it).
// Returns a restore function that reverts to the previous authorizer.
func (r *Registry) SetAuthorizer(fn Authorizer) func() {
	r.mu.Lock()
	prev := r.authorizer
	r.authorizer = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		r.authorizer = prev
		r.mu.Unlock()
	}
}

// Authorize evaluates the installed Authorizer, defaulting to allow-all when unset.
func (r *Registry) Authorize(p AuthPrincipal, action, resource string, req *http.Request) (bool, string) {
	r.mu.RLock()
	fn := r.authorizer
	r.mu.RUnlock()
	if fn == nil {
		return true, ""
	}
	return fn(p, action, resource, req)
}

// RegisterAuditSink subscribes an external audit/compliance sink and returns an unregister function.
func (r *Registry) RegisterAuditSink(name string, fn AuditSink) func() {
	if name == "" || fn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.auditSinks[name] = fn
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		delete(r.auditSinks, name)
		r.mu.Unlock()
	}
}

// EmitAudit fans out an AuditEvent to all registered audit sinks.
func (r *Registry) EmitAudit(ev AuditEvent) {
	r.mu.RLock()
	if len(r.auditSinks) == 0 {
		r.mu.RUnlock()
		return
	}
	sinks := make([]AuditSink, 0, len(r.auditSinks))
	for _, fn := range r.auditSinks {
		sinks = append(sinks, fn)
	}
	r.mu.RUnlock()
	for _, fn := range sinks {
		fn(ev)
	}
}
