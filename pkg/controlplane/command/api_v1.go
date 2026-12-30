package command

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

func applySecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

const (
	// APIVersion is the current /api/v1 REST/SSE contract version for UI/SDK handshake negotiation.
	APIVersion = "1.0"
	// MinAPIVersion is the minimum compatible /api/v1 contract version supported by this server.
	MinAPIVersion = "1.0"
)

type apiInfoResponse struct {
	Core               string                 `json:"core"`
	Version            string                 `json:"version"`
	APIVersion         string                 `json:"apiVersion"`
	MinAPIVersion      string                 `json:"minApiVersion"`
	PeerID             string                 `json:"peerId,omitempty"`
	SessionTTLMinutes  int                    `json:"sessionTtlMinutes,omitempty"`
	SessionIdleMinutes int                    `json:"sessionIdleMinutes,omitempty"`
	Features           []string               `json:"features"`
	Extensions         []kernel.ExtensionMeta `json:"extensions,omitempty"`
}

type apiValidateRequest struct {
	Path    string          `json:"path,omitempty"`
	Tag     model.ConfigTag `json:"tag,omitempty"`
	Content string          `json:"content,omitempty"`
}

// handleAPIv1 serves the versioned REST + SSE management API (/api/v1/*)
// over HTTP/TLS and cluster Tier-2 Step-Up proxying.
func (c *Cmd) handleAPIv1(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w)
	c.applyAPICORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if c.isClosing() {
		writeAPIError(w, http.StatusServiceUnavailable, "NODE_CLOSING", "node is shutting down", nil)
		return
	}
	if c._sdk == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "SDK_UNAVAILABLE", "control plane SDK is not initialized", nil)
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/api/v1")
	sub = strings.TrimSuffix(sub, "/")
	if sub == "" {
		sub = "/"
	}

	// Unauthenticated login endpoint (protected by per-IP rate limiter).
	if sub == "/auth/login" {
		c.handleAuthLogin(w, r)
		return
	}

	principal, ok := c.authorizeAPIv1(w, r, sub)
	if !ok {
		return
	}
	c.dispatchAPIv1Route(w, r, sub, principal)
}

func (c *Cmd) authorizeAPIv1(w http.ResponseWriter, r *http.Request, sub string) (*kernel.AuthPrincipal, bool) {
	principal, ok := c.authenticateRequest(r)
	if !ok {
		kernel.DefaultRegistry().EmitAudit(kernel.AuditEvent{
			Subject:    "anonymous",
			Method:     r.Method,
			Path:       r.URL.Path,
			Action:     r.Method + ":" + sub,
			Resource:   sub,
			Allowed:    false,
			Reason:     "unauthorized",
			RemoteAddr: r.RemoteAddr,
		})
		slog.Warn("api request unauthorized", "component", "api", "method", r.Method, "path", r.URL.Path, "remoteAddr", r.RemoteAddr)
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid credentials", nil)
		return nil, false
	}

	action := r.Method + ":" + sub
	if allowed, reason := kernel.DefaultRegistry().Authorize(*principal, action, sub, r); !allowed {
		if reason == "" {
			reason = "forbidden by authorization policy"
		}
		slog.Warn("api request forbidden", "component", "api", "subject", principal.Username, "tenantId", principal.TenantID, "action", action, "reason", reason, "remoteAddr", r.RemoteAddr)
		kernel.DefaultRegistry().EmitAudit(kernel.AuditEvent{
			Subject:    principal.Username,
			TenantID:   principal.TenantID,
			Roles:      append([]string(nil), principal.Roles...),
			Groups:     append([]string(nil), principal.Groups...),
			Method:     r.Method,
			Path:       r.URL.Path,
			Action:     action,
			Resource:   sub,
			Allowed:    false,
			Reason:     reason,
			RemoteAddr: r.RemoteAddr,
		})
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", reason, nil)
		return nil, false
	}

	kernel.DefaultRegistry().EmitAudit(kernel.AuditEvent{
		Subject:    principal.Username,
		TenantID:   principal.TenantID,
		Roles:      append([]string(nil), principal.Roles...),
		Groups:     append([]string(nil), principal.Groups...),
		Method:     r.Method,
		Path:       r.URL.Path,
		Action:     action,
		Resource:   sub,
		Allowed:    true,
		RemoteAddr: r.RemoteAddr,
	})
	return principal, true
}

func (c *Cmd) dispatchAPIv1Route(w http.ResponseWriter, r *http.Request, sub string, principal *kernel.AuthPrincipal) {
	switch {
	case sub == "/auth/logout":
		c.handleAuthLogout(w, r, principal)
	case sub == "/auth/me" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, principal)
	case sub == "/health" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": CmdVersion})
	case sub == "/info" && r.Method == http.MethodGet:
		c.handleAPIv1Info(w)
	case strings.HasPrefix(sub, "/node/"):
		if !c.handleAPIv1Node(w, r, sub, principal) {
			c.dispatchAPIv1ExtensionOrNotFound(w, r, sub)
		}
	case sub == "/logs":
		c.handleAPIv1NodeLogs(w, r)
	case sub == "/instances" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, c._sdk.LinkView())
	case strings.HasPrefix(sub, "/instances/"):
		c.handleAPIv1Instances(w, r, strings.TrimPrefix(sub, "/instances/"))
	case sub == "/configs" || strings.HasPrefix(sub, "/configs/"):
		if !c.handleAPIv1Configs(w, r, sub) {
			c.dispatchAPIv1ExtensionOrNotFound(w, r, sub)
		}
	case sub == "/templates" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, c._sdk.Templates())
	case sub == "/events" && r.Method == http.MethodGet:
		c.handleAPIv1EventsSSE(w, r)
	case sub == "/assets/certs" || strings.HasPrefix(sub, "/assets/certs/"):
		c.handleAPIv1CertAssets(w, r, strings.TrimPrefix(sub, "/assets/certs"))
	case sub == "/tools/keygen":
		c.handleAPIv1Keygen(w, r)
	default:
		c.dispatchAPIv1ExtensionOrNotFound(w, r, sub)
	}
}

func (c *Cmd) dispatchAPIv1ExtensionOrNotFound(w http.ResponseWriter, r *http.Request, sub string) {
	if mount, tail := kernel.DefaultRegistry().MatchAPIMount(sub); mount != nil {
		mount.Handler(c.hostContext(), w, r, tail)
		return
	}
	writeAPIError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("unknown endpoint %s %s", r.Method, r.URL.Path), nil)
}

func (c *Cmd) handleAPIv1Info(w http.ResponseWriter) {
	resp := apiInfoResponse{
		Core:          CmdProject,
		Version:       CmdVersion,
		APIVersion:    APIVersion,
		MinAPIVersion: MinAPIVersion,
		PeerID:        c.LocalPeerID(),
		Features:      kernel.DefaultRegistry().Features(),
		Extensions:    kernel.DefaultRegistry().Extensions(),
	}
	if c.authMgr != nil && c.hasAnyAuthConfigured() {
		resp.SessionTTLMinutes = int(c.authMgr.ttl / time.Minute)
		if c.authMgr.idleTimeout > 0 {
			resp.SessionIdleMinutes = int(c.authMgr.idleTimeout / time.Minute)
		}
	}
	writeAPIJSON(w, http.StatusOK, resp)
}

func (c *Cmd) handleAPIv1Node(w http.ResponseWriter, r *http.Request, sub string, principal *kernel.AuthPrincipal) bool {
	switch {
	case sub == "/node/status" && r.Method == http.MethodGet:
		view, err := c._sdk.ManageView()
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "NODE_STATUS_FAILED", err.Error(), nil)
			return true
		}
		writeAPIJSON(w, http.StatusOK, view)
	case sub == "/node/config" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, c._sdk.Config().RedactedClone())
	case sub == "/node/reload" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, c._sdk.ReloadView())
	case sub == "/node/reload" && r.Method == http.MethodPost:
		if err := c._sdk.Reload(); err != nil {
			slog.Error("node reload failed", "component", "api", "subject", principal.Username, "err", err)
			writeAPIError(w, http.StatusInternalServerError, "NODE_RELOAD_FAILED", err.Error(), nil)
			return true
		}
		if err := c.ReloadExtensions(); err != nil {
			slog.Error("extension runtime reload failed", "component", "api", "subject", principal.Username, "err", err)
			writeAPIError(w, http.StatusInternalServerError, "EXTENSION_RELOAD_FAILED", err.Error(), nil)
			return true
		}
		slog.Info("node reloaded", "component", "api", "subject", principal.Username)
		writeAPIJSON(w, http.StatusOK, c._sdk.ReloadView())
	case sub == "/node/network-change" && r.Method == http.MethodPost:
		n := kernel.DefaultRegistry().NotifyNetworkChange()
		slog.Info("network change notified", "component", "api", "subject", principal.Username, "notified", n)
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "notified": n})
	case sub == "/node/stop" && r.Method == http.MethodPost:
		slog.Info("node stop requested", "component", "api", "subject", principal.Username, "remoteAddr", r.RemoteAddr)
		c.closed.Store(true)
		writeAPIJSON(w, http.StatusAccepted, map[string]any{"ok": true})
		go func() {
			time.Sleep(500 * time.Millisecond)
			_ = c.Close()
		}()
	default:
		return false
	}
	return true
}

func (c *Cmd) handleAPIv1Configs(w http.ResponseWriter, r *http.Request, sub string) bool {
	switch {
	case sub == "/configs" && r.Method == http.MethodGet:
		writeAPIJSON(w, http.StatusOK, c._sdk.EditViewFull())
	case sub == "/configs/reload" && r.Method == http.MethodPost:
		tag := model.ConfigTag(strings.TrimSpace(r.URL.Query().Get("tag")))
		var err error
		if tag == "" {
			err = c._sdk.EditReload()
		} else {
			err = c._sdk.EditLoad(tag)
		}
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "CONFIG_RELOAD_FAILED", err.Error(), nil)
			return true
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true})
	case sub == "/configs/unused" && r.Method == http.MethodGet:
		res, err := c._sdk.EditUnused(r.Context())
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "CONFIG_UNUSED_FAILED", err.Error(), nil)
			return true
		}
		writeAPIJSON(w, http.StatusOK, res)
	case sub == "/configs/validate" && r.Method == http.MethodPost:
		c.handleAPIv1ConfigValidate(w, r)
	case sub == "/configs/rename" && r.Method == http.MethodPost:
		c.handleAPIv1ConfigRename(w, r)
	case sub == "/configs/item":
		c.handleAPIv1ConfigItem(w, r)
	default:
		return false
	}
	return true
}

func (c *Cmd) handleAPIv1Instances(w http.ResponseWriter, r *http.Request, tail string) {
	// Support both action suffixes (/instances/service/a.yaml/start) and query param (/instances/start?path=service/a.yaml).
	for _, action := range []string{"/start", "/stop", "/restart", "/reload", "/logs"} {
		bare := strings.TrimPrefix(action, "/")
		if tail == bare || strings.HasSuffix(tail, action) {
			instPath := ""
			if tail != bare {
				instPath = strings.TrimSuffix(tail, action)
			}
			if instPath == "" {
				instPath = r.URL.Query().Get("path")
			}
			c.dispatchInstanceAction(w, r, instPath, bare)
			return
		}
	}
	// GET /api/v1/instances/{path...} returns single instance view.
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET", nil)
		return
	}
	for _, u := range c._sdk.LinkView() {
		if u.Path == tail || u.Id == tail || (u.InstanceId != "" && u.InstanceId == tail) {
			writeAPIJSON(w, http.StatusOK, u)
			return
		}
	}
	writeAPIError(w, http.StatusNotFound, "INSTANCE_NOT_FOUND", fmt.Sprintf("instance %q not found", tail), nil)
}

func (c *Cmd) dispatchInstanceAction(w http.ResponseWriter, r *http.Request, instPath, action string) {
	if instPath == "" {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "instance path is required", nil)
		return
	}
	switch action {
	case "start":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
			return
		}
		if err := c._sdk.LinkStart(instPath); err != nil {
			writeAPIError(w, statusForErr(err), "INSTANCE_START_FAILED", err.Error(), nil)
			return
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "path": instPath, "action": "start"})
	case "stop":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
			return
		}
		if err := c._sdk.LinkStop(instPath); err != nil {
			writeAPIError(w, statusForErr(err), "INSTANCE_STOP_FAILED", err.Error(), nil)
			return
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "path": instPath, "action": "stop"})
	case "restart":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
			return
		}
		if err := c._sdk.LinkRestart(instPath); err != nil {
			writeAPIError(w, statusForErr(err), "INSTANCE_RESTART_FAILED", err.Error(), nil)
			return
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "path": instPath, "action": "restart"})
	case "reload":
		if r.Method != http.MethodPost {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected POST", nil)
			return
		}
		if err := c._sdk.LinkReload(instPath); err != nil {
			writeAPIError(w, statusForErr(err), "INSTANCE_RELOAD_FAILED", err.Error(), nil)
			return
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "path": instPath, "action": "reload"})
	case "logs":
		c.handleAPIv1InstanceLogs(w, r, instPath)
	}
}

func (c *Cmd) handleAPIv1ConfigValidate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "READ_BODY_FAILED", err.Error(), nil)
		return
	}
	var req apiValidateRequest
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
			return
		}
	}
	if req.Content != "" {
		res := c._sdk.EditValidateBytes(r.Context(), req.Path, []byte(req.Content))
		writeAPIJSON(w, http.StatusOK, res)
		return
	}
	res := c._sdk.EditValidate(r.Context(), req.Path, req.Tag)
	writeAPIJSON(w, http.StatusOK, res)
}

func (c *Cmd) handleAPIv1ConfigItem(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "query parameter 'path' is required", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		wantRaw := strings.EqualFold(r.URL.Query().Get("raw"), "true") ||
			strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/plain")
		if wantRaw {
			raw, err := c._sdk.EditReadRaw(p)
			if err != nil {
				writeAPIError(w, statusForErr(err), "CONFIG_GET_FAILED", err.Error(), nil)
				return
			}
			sum := sha256.Sum256(raw)
			etag := `"sha256-` + hex.EncodeToString(sum[:16]) + `"`
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Config-Path", p)
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		full := strings.EqualFold(r.URL.Query().Get("full"), "true")
		cfg, err := c._sdk.EditCheckout(r.Context(), p, full)
		if err != nil {
			writeAPIError(w, statusForErr(err), "CONFIG_GET_FAILED", err.Error(), nil)
			return
		}
		writeAPIJSON(w, http.StatusOK, cfg)
	case http.MethodPut:
		if ifMatch := strings.TrimSpace(r.Header.Get("If-Match")); ifMatch != "" && ifMatch != "*" {
			curRaw, rerr := c._sdk.EditReadRaw(p)
			if rerr != nil {
				writeAPIError(w, http.StatusPreconditionFailed, "CONFIG_CONFLICT", "config file does not match If-Match precondition", nil)
				return
			}
			sum := sha256.Sum256(curRaw)
			curETag := `"sha256-` + hex.EncodeToString(sum[:16]) + `"`
			if ifMatch != curETag {
				writeAPIError(w, http.StatusPreconditionFailed, "CONFIG_CONFLICT", "config file changed on disk; reload before saving", map[string]string{"etag": curETag})
				return
			}
		}
		bs, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "READ_BODY_FAILED", err.Error(), nil)
			return
		}
		if err := c._sdk.EditSave(p, bs); err != nil {
			slog.Warn("config save failed", "component", "api", "path", p, "err", err)
			errCode := model.ErrorCodeOf(err)
			if errCode == "" {
				errCode = "CONFIG_SAVE_FAILED"
			}
			writeAPIError(w, http.StatusBadRequest, errCode, err.Error(), nil)
			return
		}
		etagBytes := bs
		if savedRaw, rerr := c._sdk.EditReadRaw(p); rerr == nil && len(savedRaw) > 0 {
			etagBytes = savedRaw
		}
		sum := sha256.Sum256(etagBytes)
		newETag := `"sha256-` + hex.EncodeToString(sum[:16]) + `"`
		w.Header().Set("ETag", newETag)
		slog.Info("config saved", "component", "api", "path", p, "bytes", len(etagBytes))
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p, "etag": newETag})
	case http.MethodDelete:
		if err := c._sdk.EditDelete(p); err != nil {
			slog.Warn("config delete failed", "component", "api", "path", p, "err", err)
			writeAPIError(w, statusForErr(err), "CONFIG_DELETE_FAILED", err.Error(), nil)
			return
		}
		slog.Info("config deleted", "component", "api", "path", p)
		writeAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "expected GET, PUT, or DELETE", nil)
	}
}

func (c *Cmd) handleAPIv1ConfigRename(w http.ResponseWriter, r *http.Request) {
	var body struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Reload *bool  `json:"reload"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	from := strings.TrimSpace(body.From)
	to := strings.TrimSpace(body.To)
	if from == "" || to == "" {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "from and to paths are required", nil)
		return
	}
	if err := c._sdk.EditRename(from, to); err != nil {
		status := statusForErr(err)
		if errors.Is(err, model.ErrEditorInvalidPath) {
			status = http.StatusBadRequest
		} else if strings.Contains(strings.ToLower(err.Error()), "already exists") {
			status = http.StatusConflict
		}
		slog.Warn("config rename failed", "component", "api", "from", from, "to", to, "err", err)
		writeAPIError(w, status, "CONFIG_RENAME_FAILED", err.Error(), nil)
		return
	}
	shouldReload := true
	if body.Reload != nil {
		shouldReload = *body.Reload
	}
	reloaded := false
	if shouldReload {
		if err := c._sdk.Reload(); err != nil {
			details := map[string]any{
				"from": from,
				"to":   to,
			}
			if rbErr := c._sdk.EditRename(to, from); rbErr != nil {
				details["renamed"] = true
				details["rolledBack"] = false
				details["path"] = to
				details["rollbackErr"] = rbErr.Error()
				slog.Error("config rename reload and rollback failed", "component", "api", "from", from, "to", to, "reloadErr", err, "rollbackErr", rbErr)
			} else {
				details["renamed"] = false
				details["rolledBack"] = true
				details["path"] = from
				slog.Warn("config rename reload failed; rolled back rename", "component", "api", "from", from, "to", to, "err", err)
			}
			writeAPIError(w, http.StatusInternalServerError, "CONFIG_RELOAD_FAILED", err.Error(), details)
			return
		}
		reloaded = true
	}
	var newETag string
	if raw, err := c._sdk.EditReadRaw(to); err == nil && len(raw) > 0 {
		sum := sha256.Sum256(raw)
		newETag = `"sha256-` + hex.EncodeToString(sum[:16]) + `"`
		w.Header().Set("ETag", newETag)
	}
	slog.Info("config renamed", "component", "api", "from", from, "to", to, "reloaded", reloaded)
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"from":     from,
		"to":       to,
		"path":     to,
		"reloaded": reloaded,
		"etag":     newETag,
	})
}

func (c *Cmd) handleAPIv1EventsSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, http.StatusInternalServerError, "STREAMING_UNSUPPORTED", "HTTP flusher unavailable", nil)
		return
	}
	var topics []model.EventType
	if raw := strings.TrimSpace(r.URL.Query().Get("topics")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(strings.ToLower(part))
			switch model.EventType(p) {
			case model.EventMetrics, model.EventInstance, model.EventTunnel, model.EventGraph, model.EventCluster:
				topics = append(topics, model.EventType(p))
			}
		}
	}

	evCh, err := c._sdk.SubscribeEvents(r.Context(), topics)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "SUBSCRIBE_FAILED", err.Error(), nil)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, payload); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (c *Cmd) applyAPICORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	var allowed []string
	if c._sdk != nil && c._sdk.Config() != nil && c._sdk.Config().API != nil {
		allowed = c._sdk.Config().API.CORSOrigins
	}
	if len(allowed) == 0 {
		return
	}
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, origin) {
			w.Header().Set("Access-Control-Allow-Origin", a)
			if a != "*" {
				w.Header().Set("Vary", "Origin")
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-Target-Authorization, Content-Type, Content-Encoding, X-Expected-SHA256, X-Geo-Source, X-Geo-Tags, If-Match")
			w.Header().Set("Access-Control-Expose-Headers", "ETag, X-Config-Path")
			return
		}
	}
}

func writeAPIJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeAPIError(w http.ResponseWriter, status int, code, msg string, details any) {
	writeAPIJSON(w, status, &model.APIError{
		Code:    code,
		Message: msg,
		Details: details,
	})
}

func statusForErr(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if errors.Is(err, model.ErrManagerNotFoundLinkUnit) {
		return http.StatusNotFound
	}
	if strings.Contains(strings.ToLower(err.Error()), "not found") || strings.Contains(strings.ToLower(err.Error()), "no such file") {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}
