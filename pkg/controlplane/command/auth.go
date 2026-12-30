package command

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

type sessionClaims struct {
	Sub  string `json:"sub"`
	Role string `json:"role"`
	JTI  string `json:"jti"`
	IAT  int64  `json:"iat"`
	EXP  int64  `json:"exp"`
	IDLE int64  `json:"idle,omitempty"`
}

type sessionActivity struct {
	lastSeen time.Time
	exp      time.Time
}

type authPrincipal = kernel.AuthPrincipal

type apiAuthManager struct {
	secret      []byte
	ttl         time.Duration
	idleTimeout time.Duration
	nowFn       func() time.Time

	mu         sync.Mutex
	revoked    map[string]time.Time       // jti -> expiry
	lastActive map[string]sessionActivity // jti -> sliding idle tracking

	rlMu         sync.Mutex
	limiters     map[string]*ipLimiter
	basicCacheMu sync.Mutex
	basicCache   map[[32]byte]time.Time // HMAC(secret, user|pass|spec) -> expiry
}

type ipLimiter struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

func newAPIAuthManager(cfg *model.APIConfig) *apiAuthManager {
	var secret []byte
	ttl := 12 * time.Hour
	var idle time.Duration
	if cfg != nil {
		if strings.TrimSpace(cfg.SessionSecret) != "" {
			secret = []byte(strings.TrimSpace(cfg.SessionSecret))
		}
		if cfg.SessionTTLMinutes > 0 {
			ttl = time.Duration(cfg.SessionTTLMinutes) * time.Minute
		}
		if cfg.SessionIdleMinutes > 0 {
			idle = time.Duration(cfg.SessionIdleMinutes) * time.Minute
		}
	}
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	return &apiAuthManager{
		secret:      secret,
		ttl:         ttl,
		idleTimeout: idle,
		nowFn:       time.Now,
		revoked:     make(map[string]time.Time),
		lastActive:  make(map[string]sessionActivity),
		limiters:    make(map[string]*ipLimiter),
		basicCache:  make(map[[32]byte]time.Time),
	}
}

func (a *apiAuthManager) basicAuthDigest(user, pass, spec string) [32]byte {
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(user))
	mac.Write([]byte{0})
	mac.Write([]byte(pass))
	mac.Write([]byte{0})
	mac.Write([]byte(spec))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (a *apiAuthManager) verifyBasicSecret(remoteAddr, user, pass, expectedUser, expectedPassSpec string) bool {
	if expectedUser == "" || subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) != 1 {
		return false
	}
	digest := a.basicAuthDigest(user, pass, expectedPassSpec)
	now := a.nowUTC()
	a.basicCacheMu.Lock()
	if exp, ok := a.basicCache[digest]; ok && now.Before(exp) {
		a.basicCacheMu.Unlock()
		return true
	}
	a.basicCacheMu.Unlock()

	if !a.allowLoginAttempt(remoteAddr) {
		return false
	}
	if !pcrypto.VerifySecret(expectedPassSpec, pass) {
		return false
	}
	a.basicCacheMu.Lock()
	if len(a.basicCache) > 64 {
		for k, exp := range a.basicCache {
			if !now.Before(exp) {
				delete(a.basicCache, k)
			}
		}
		if len(a.basicCache) > 64 {
			clear(a.basicCache)
		}
	}
	a.basicCache[digest] = now.Add(5 * time.Minute)
	a.basicCacheMu.Unlock()
	return true
}

func (a *apiAuthManager) nowUTC() time.Time {
	if a.nowFn != nil {
		return a.nowFn().UTC()
	}
	return time.Now().UTC()
}

func minPositiveDuration(vals ...time.Duration) time.Duration {
	var best time.Duration
	for _, d := range vals {
		if d <= 0 {
			continue
		}
		if best == 0 || d < best {
			best = d
		}
	}
	return best
}

func (a *apiAuthManager) allowLoginAttempt(remoteAddr string) bool {
	var host string
	if strings.HasPrefix(remoteAddr, "peer:") {
		// Preserve full peer identity key so distinct cluster peers do not collapse into one "peer" bucket.
		host = remoteAddr
	} else {
		var err error
		host, _, err = net.SplitHostPort(remoteAddr)
		if err != nil {
			host = remoteAddr
		}
	}
	if host == "" {
		host = "unknown"
	}
	a.rlMu.Lock()
	defer a.rlMu.Unlock()
	now := time.Now()
	if len(a.limiters) > 1024 {
		for k, v := range a.limiters {
			if now.Sub(v.lastSeen) > 10*time.Minute {
				delete(a.limiters, k)
			}
		}
		// Enforce a hard upper bound against rotating-IP memory exhaustion.
		for len(a.limiters) >= 4096 {
			for k := range a.limiters {
				delete(a.limiters, k)
				break
			}
		}
	}
	entry, ok := a.limiters[host]
	if !ok {
		// 5 logins per minute, burst 10 per IP.
		entry = &ipLimiter{lim: rate.NewLimiter(rate.Every(12*time.Second), 10)}
		a.limiters[host] = entry
	}
	entry.lastSeen = now
	return entry.lim.Allow()
}

func (a *apiAuthManager) issueSessionWithLimits(username string, reqTTL, reqIdle time.Duration, limits kernel.SessionLimits) (string, time.Time, time.Duration, error) {
	now := a.nowUTC()
	effTTL := minPositiveDuration(a.ttl, limits.MaxTTL, reqTTL)
	if effTTL <= 0 {
		effTTL = 12 * time.Hour
	}
	effIdle := minPositiveDuration(a.idleTimeout, limits.MaxIdleTimeout, reqIdle)
	if effIdle > effTTL {
		effIdle = effTTL
	}
	exp := now.Add(effTTL)
	jti := idgen.NewId(1)
	claims := sessionClaims{
		Sub:  username,
		Role: "admin",
		JTI:  jti,
		IAT:  now.Unix(),
		EXP:  exp.Unix(),
		IDLE: int64(effIdle / time.Second),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	sig := a.sign(enc)
	if effIdle > 0 {
		a.mu.Lock()
		a.pruneExpiredLocked(now)
		a.lastActive[jti] = sessionActivity{lastSeen: now, exp: exp}
		a.mu.Unlock()
	}
	return "nxs1." + enc + "." + sig, exp, effIdle, nil
}

func (a *apiAuthManager) pruneExpiredLocked(now time.Time) {
	if len(a.revoked) > 256 {
		for k, t := range a.revoked {
			if now.After(t) {
				delete(a.revoked, k)
			}
		}
	}
	if len(a.lastActive) > 256 {
		for k, act := range a.lastActive {
			if now.After(act.exp) {
				delete(a.lastActive, k)
			}
		}
	}
}

func (a *apiAuthManager) verifySession(token string, touchIdle bool) (*sessionClaims, time.Duration, time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "nxs1" {
		return nil, 0, time.Time{}, errors.New("malformed session token")
	}
	expected := a.sign(parts[1])
	if subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) != 1 {
		return nil, 0, time.Time{}, errors.New("invalid token signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, 0, time.Time{}, err
	}
	var claims sessionClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, 0, time.Time{}, err
	}
	now := a.nowUTC()
	expTime := time.Unix(claims.EXP, 0).UTC()
	if !now.Before(expTime) {
		return nil, 0, time.Time{}, errors.New("session token expired")
	}
	effIdle := minPositiveDuration(a.idleTimeout, time.Duration(claims.IDLE)*time.Second)

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, isRevoked := a.revoked[claims.JTI]; isRevoked {
		return nil, 0, time.Time{}, errors.New("session token revoked")
	}
	var idleExp time.Time
	if effIdle > 0 {
		act, ok := a.lastActive[claims.JTI]
		last := act.lastSeen
		if !ok {
			last = time.Unix(claims.IAT, 0).UTC()
		}
		if now.Sub(last) >= effIdle {
			// Permanently revoke idle-expired jti so it cannot be replayed later.
			delete(a.lastActive, claims.JTI)
			a.revoked[claims.JTI] = expTime
			return nil, 0, time.Time{}, errors.New("session token expired due to inactivity")
		}
		if touchIdle {
			last = now
			a.lastActive[claims.JTI] = sessionActivity{lastSeen: now, exp: expTime}
		}
		idleExp = last.Add(effIdle)
		if idleExp.After(expTime) {
			idleExp = expTime
		}
	}
	return &claims, effIdle, idleExp, nil
}

func (a *apiAuthManager) revoke(jti string, exp time.Time) {
	if jti == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.nowUTC()
	delete(a.lastActive, jti)
	for k, t := range a.revoked {
		if now.After(t) {
			delete(a.revoked, k)
		}
	}
	a.revoked[jti] = exp
}

func (a *apiAuthManager) sign(payload string) string {
	mac := hmac.New(sha256.New, a.secret)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (c *Cmd) hasAnyAuthConfigured() bool {
	if kernel.DefaultRegistry().HasAuthenticators() {
		return true
	}
	if c.basicAuth != nil && c.basicAuth.UserName != "" {
		return true
	}
	if c._sdk != nil && c._sdk.Config() != nil && c._sdk.Config().API != nil {
		apiCfg := c._sdk.Config().API
		if strings.TrimSpace(apiCfg.BearerToken) != "" {
			return true
		}
		if strings.TrimSpace(apiCfg.Username) != "" && strings.TrimSpace(apiCfg.Password) != "" {
			return true
		}
	}
	return false
}

func (c *Cmd) allowInsecureNoAuth() bool {
	return c._sdk != nil && c._sdk.Config() != nil && c._sdk.Config().API != nil && c._sdk.Config().API.AllowInsecureNoAuth
}

func (c *Cmd) checkNonLoopbackAuthPolicy() error {
	if c.hasAnyAuthConfigured() || c.allowInsecureNoAuth() {
		return nil
	}
	if isLoopbackListenAddr(c.address) {
		return nil
	}
	return fmt.Errorf("security policy: refusing to serve unauthenticated management API on non-loopback address %q (configure api.username/password, api.bearerToken, or explicitly set api.allowInsecureNoAuth: true)", c.address)
}

func isLoopbackListenAddr(addr string) bool {
	if addr == "" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(host)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func isPassiveAuthProbe(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	p := strings.TrimSuffix(r.URL.Path, "/")
	return p == "/api/v1/auth/me"
}

func (c *Cmd) authenticateRequest(r *http.Request) (*authPrincipal, bool) {
	if peerID, ok := kernel.TrustedAdminCertPeer(r.Context()); ok {
		return &authPrincipal{Username: "admin-cert:" + peerID, Role: "admin", Roles: []string{"admin"}, Method: "admin-cert"}, true
	}
	// Try pluggable external authenticators (OIDC/JWT/multi-tenant/API-key) first.
	if p, handled, err := kernel.DefaultRegistry().Authenticate(r); handled {
		if err != nil {
			return nil, false
		}
		return &p, true
	}
	var apiCfg *model.APIConfig
	if c._sdk != nil && c._sdk.Config() != nil {
		apiCfg = c._sdk.Config().API
	}
	hasAuth := c.hasAnyAuthConfigured()
	if !hasAuth {
		return &authPrincipal{Username: "anonymous", Role: "admin", Method: "none"}, true
	}

	// 1. Check Authorization: Bearer <token> (or ?token= for browser EventSource SSE).
	var bearer string
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		bearer = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	} else if strings.HasSuffix(r.URL.Path, "/events") {
		bearer = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if bearer != "" {
		if apiCfg != nil && strings.TrimSpace(apiCfg.BearerToken) != "" {
			if pcrypto.VerifySecret(strings.TrimSpace(apiCfg.BearerToken), bearer) {
				return &authPrincipal{Username: "api-token", Role: "admin", Method: "bearer"}, true
			}
		}
		if c.authMgr != nil {
			touchIdle := !isPassiveAuthProbe(r)
			if claims, effIdle, idleExp, err := c.authMgr.verifySession(bearer, touchIdle); err == nil {
				p := &authPrincipal{
					Username:  claims.Sub,
					Role:      claims.Role,
					Method:    "session",
					JTI:       claims.JTI,
					ExpiresAt: time.Unix(claims.EXP, 0).UTC().Format(time.RFC3339),
				}
				if effIdle > 0 {
					p.IdleTimeoutSeconds = int64(effIdle / time.Second)
					if !idleExp.IsZero() {
						p.IdleExpiresAt = idleExp.UTC().Format(time.RFC3339)
					}
				}
				return p, true
			}
		}
	}

	// 2. Check BasicAuth against nxcmd basicAuth or APIConfig username/password
	// with rate limiting and a short-lived HMAC cache to prevent Argon2id DoS and brute force.
	if u, p, ok := r.BasicAuth(); ok {
		if c.basicAuth != nil && c.basicAuth.UserName != "" {
			if c.authMgr != nil {
				if c.authMgr.verifyBasicSecret(r.RemoteAddr, u, p, c.basicAuth.UserName, c.basicAuth.Password) {
					return &authPrincipal{Username: u, Role: "admin", Method: "basic"}, true
				}
			} else if subtle.ConstantTimeCompare([]byte(u), []byte(c.basicAuth.UserName)) == 1 &&
				pcrypto.VerifySecret(c.basicAuth.Password, p) {
				return &authPrincipal{Username: u, Role: "admin", Method: "basic"}, true
			}
		}
		if apiCfg != nil && strings.TrimSpace(apiCfg.Username) != "" {
			expUser := strings.TrimSpace(apiCfg.Username)
			if c.authMgr != nil {
				if c.authMgr.verifyBasicSecret(r.RemoteAddr, u, p, expUser, apiCfg.Password) {
					return &authPrincipal{Username: u, Role: "admin", Method: "basic"}, true
				}
			} else if subtle.ConstantTimeCompare([]byte(u), []byte(expUser)) == 1 &&
				pcrypto.VerifySecret(apiCfg.Password, p) {
				return &authPrincipal{Username: u, Role: "admin", Method: "basic"}, true
			}
		}
	}
	return nil, false
}

func (c *Cmd) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
		return
	}
	if c.authMgr != nil && !c.authMgr.allowLoginAttempt(r.RemoteAddr) {
		slog.Warn("api login rate limited", "component", "api", "remoteAddr", r.RemoteAddr)
		writeAPIError(w, http.StatusTooManyRequests, "TOO_MANY_REQUESTS", "too many login attempts, please retry later", nil)
		return
	}
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		BearerToken string `json:"bearerToken"`
		TTLMinutes  int    `json:"ttlMinutes"`
		IdleMinutes int    `json:"idleMinutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}

	var apiCfg *model.APIConfig
	if c._sdk != nil && c._sdk.Config() != nil {
		apiCfg = c._sdk.Config().API
	}

	var subject string
	if strings.TrimSpace(req.BearerToken) != "" {
		expectedBearer := ""
		if apiCfg != nil {
			expectedBearer = strings.TrimSpace(apiCfg.BearerToken)
		}
		if expectedBearer == "" {
			writeAPIError(w, http.StatusBadRequest, "BEARER_LOGIN_DISABLED", "bearer token login is not configured", nil)
			return
		}
		if !pcrypto.VerifySecret(expectedBearer, strings.TrimSpace(req.BearerToken)) {
			slog.Warn("api bearer login failed", "component", "api", "remoteAddr", r.RemoteAddr)
			writeAPIError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid bearer token", nil)
			return
		}
		subject = "api-token"
	} else {
		var expectedUser, expectedPass string
		if apiCfg != nil {
			expectedUser = strings.TrimSpace(apiCfg.Username)
			expectedPass = apiCfg.Password
		}
		if expectedUser == "" && c.basicAuth != nil {
			expectedUser = c.basicAuth.UserName
			expectedPass = c.basicAuth.Password
		}
		if expectedUser == "" || expectedPass == "" {
			writeAPIError(w, http.StatusBadRequest, "PASSWORD_LOGIN_DISABLED", "username/password authentication is not configured", nil)
			return
		}
		if subtle.ConstantTimeCompare([]byte(req.Username), []byte(expectedUser)) != 1 ||
			!pcrypto.VerifySecret(expectedPass, req.Password) {
			slog.Warn("api login failed", "component", "api", "username", req.Username, "remoteAddr", r.RemoteAddr)
			writeAPIError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password", nil)
			return
		}
		subject = expectedUser
	}

	var reqTTL, reqIdle time.Duration
	if req.TTLMinutes > 0 {
		reqTTL = time.Duration(req.TTLMinutes) * time.Minute
	}
	if req.IdleMinutes > 0 {
		reqIdle = time.Duration(req.IdleMinutes) * time.Minute
	}
	limits, _ := kernel.SessionLimitsFromContext(r.Context())
	tok, exp, effIdle, err := c.authMgr.issueSessionWithLimits(subject, reqTTL, reqIdle, limits)
	if err != nil {
		slog.Error("api session token issue failed", "component", "api", "username", subject, "err", err)
		writeAPIError(w, http.StatusInternalServerError, "TOKEN_ISSUE_FAILED", err.Error(), nil)
		return
	}
	slog.Info("api login succeeded", "component", "api", "username", subject, "remoteAddr", r.RemoteAddr)
	resp := map[string]any{
		"token":     tok,
		"expiresAt": exp.Format(time.RFC3339),
		"username":  subject,
		"role":      "admin",
	}
	if effIdle > 0 {
		idleExp := c.authMgr.nowUTC().Add(effIdle)
		if idleExp.After(exp) {
			idleExp = exp
		}
		resp["idleTimeoutSeconds"] = int64(effIdle / time.Second)
		resp["idleExpiresAt"] = idleExp.Format(time.RFC3339)
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (c *Cmd) handleAuthLogout(w http.ResponseWriter, r *http.Request, principal *authPrincipal) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
		return
	}
	if principal != nil && principal.JTI != "" && c.authMgr != nil {
		c.authMgr.revoke(principal.JTI, time.Now().UTC().Add(c.authMgr.ttl))
		slog.Info("api session logged out", "component", "api", "username", principal.Username)
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true})
}
