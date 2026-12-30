package admission

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
)

var (
	instMu         sync.RWMutex
	stores         = map[kernel.HostContext]*Store{}
	unregAdmitHook func()
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "admission",
		Layer:        "ext",
		Version:      model.Version,
		Description:  "Pluggable peer admission governance (denylist/blacklist, allowlist/whitelist, optional TTL & workspace persistence)",
		Capabilities: []string{"peer-admission", "peer-blacklist", "peer-whitelist"},
	})
	reg.RegisterLifecycleHook(kernel.HostLifecycleHook{
		Name:    "admission",
		OnStart: startAdmissionHook,
		OnStop:  stopAdmissionHook,
	})
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   "admission",
		Prefix:      "/admission",
		Exact:       false,
		RequireAuth: true,
		Handler:     handleAdmissionAPI,
	})
}

func startAdmissionHook(_ context.Context, h kernel.HostContext) error {
	if h == nil || h.ManagerConfig() == nil || h.ManagerConfig().Admission == nil || !h.ManagerConfig().Admission.Enable {
		return nil
	}
	st, err := NewStore(h.LocalDir(), h.ManagerConfig().Admission)
	if err != nil {
		return err
	}
	instMu.Lock()
	stores[h] = st
	if unregAdmitHook == nil {
		unregAdmitHook = kernel.DefaultRegistry().RegisterPeerAdmission("admission", evaluateAllStores)
	}
	instMu.Unlock()
	return nil
}

func stopAdmissionHook(h kernel.HostContext) error {
	instMu.Lock()
	delete(stores, h)
	if len(stores) == 0 && unregAdmitHook != nil {
		unregAdmitHook()
		unregAdmitHook = nil
	}
	instMu.Unlock()
	return nil
}

// ActiveStore returns the admission Store bound to host h, or nil when disabled.
func ActiveStore(h kernel.HostContext) *Store {
	instMu.RLock()
	defer instMu.RUnlock()
	return stores[h]
}

func evaluateAllStores(req kernel.PeerAdmissionRequest) kernel.PeerAdmissionDecision {
	instMu.RLock()
	list := make([]*Store, 0, len(stores))
	for _, s := range stores {
		list = append(list, s)
	}
	instMu.RUnlock()
	for _, s := range list {
		dec := s.Evaluate(req)
		if !dec.Allowed {
			return dec
		}
	}
	return kernel.PeerAdmissionDecision{Allowed: true}
}

func handleAdmissionAPI(h kernel.HostContext, w http.ResponseWriter, r *http.Request, tail string) {
	st := ActiveStore(h)
	if st == nil {
		if (tail == "" || tail == "/policy") && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, model.AdmissionPolicyView{
				Enabled:    false,
				Mode:       model.AdmissionModeDenylist,
				ScopeTiers: []string{},
				Blacklist:  []model.AdmissionEntry{},
				Whitelist:  []model.AdmissionEntry{},
			})
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "ADMISSION_DISABLED", "peer admission extension is not enabled in manager config")
		return
	}

	switch {
	case (tail == "" || tail == "/policy") && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, st.PolicyView())

	case tail == "/policy" && r.Method == http.MethodPut:
		var body struct {
			Mode       model.AdmissionMode `json:"mode"`
			ScopeTiers []string            `json:"scopeTiers"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
		if err := st.SetPolicy(body.Mode, body.ScopeTiers); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_POLICY", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st.PolicyView())

	case tail == "/blacklist" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, st.Blacklist())

	case tail == "/blacklist" && r.Method == http.MethodPost:
		var body struct {
			PeerID     string `json:"peerId"`
			Reason     string `json:"reason"`
			TTLSeconds int    `json:"ttlSeconds"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
		if body.TTLSeconds < 0 {
			writeErr(w, http.StatusBadRequest, "INVALID_ARGUMENT", "ttlSeconds must be non-negative")
			return
		}
		entry, kicked, err := st.AddBlacklist(body.PeerID, body.Reason, time.Duration(body.TTLSeconds)*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "BLACKLIST_ADD_FAILED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"entry":  entry,
			"kicked": kicked,
		})

	case strings.HasPrefix(tail, "/blacklist/") && r.Method == http.MethodDelete:
		peerID := strings.TrimSpace(strings.TrimPrefix(tail, "/blacklist/"))
		if peerID == "" || strings.Contains(peerID, "/") {
			writeErr(w, http.StatusBadRequest, "INVALID_PEER_ID", "invalid peerId")
			return
		}
		removed, err := st.RemoveBlacklist(peerID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "BLACKLIST_REMOVE_FAILED", err.Error())
			return
		}
		if !removed {
			writeErr(w, http.StatusNotFound, "ENTRY_NOT_FOUND", "peer not found in blacklist: "+peerID)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "peerId": peerID, "removed": true})

	case tail == "/whitelist" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, st.Whitelist())

	case tail == "/whitelist" && r.Method == http.MethodPost:
		var body struct {
			PeerID     string `json:"peerId"`
			Reason     string `json:"reason"`
			TTLSeconds int    `json:"ttlSeconds"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
			return
		}
		if body.TTLSeconds < 0 {
			writeErr(w, http.StatusBadRequest, "INVALID_ARGUMENT", "ttlSeconds must be non-negative")
			return
		}
		entry, err := st.AddWhitelist(body.PeerID, body.Reason, time.Duration(body.TTLSeconds)*time.Second)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "WHITELIST_ADD_FAILED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"entry": entry,
		})

	case strings.HasPrefix(tail, "/whitelist/") && r.Method == http.MethodDelete:
		peerID := strings.TrimSpace(strings.TrimPrefix(tail, "/whitelist/"))
		if peerID == "" || strings.Contains(peerID, "/") {
			writeErr(w, http.StatusBadRequest, "INVALID_PEER_ID", "invalid peerId")
			return
		}
		removed, kicked, err := st.RemoveWhitelist(peerID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "WHITELIST_REMOVE_FAILED", err.Error())
			return
		}
		if !removed {
			writeErr(w, http.StatusNotFound, "ENTRY_NOT_FOUND", "peer not found in whitelist: "+peerID)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "peerId": peerID, "removed": true, "kicked": kicked})

	default:
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "unknown admission endpoint")
	}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, &model.APIError{
		Code:    code,
		Message: msg,
	})
}
