package forward

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const maxRecentForwardSessions = 256

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "forward",
		Layer:        "layer3",
		Version:      model.Version,
		Description:  "Native zero-VLESS L4 TCP/UDP port-forwarding engine over Nexxara transports",
		Capabilities: []string{"native-forward", "tcp-forward", "udp-forward", "local-sessions"},
	})
	reg.RegisterEngine(model.EngineForward, newForwardEngine)
	reg.RegisterLocalSessionsProvider("forward", func(instanceID string) []model.LocalSessionRecord {
		return globalForwardSessions.snapshot(instanceID)
	})
	reg.RegisterServiceLaunchGuard("forward-linkmode1-cluster", checkForwardLinkMode1Guard)
	reg.RegisterTemplateProvider("forward", forwardTemplates)
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   "forward",
		Prefix:      "/sessions",
		Exact:       true,
		RequireAuth: true,
		Handler:     handleForwardSessionsAPI,
	})
}

func handleForwardSessionsAPI(h kernel.HostContext, w http.ResponseWriter, r *http.Request, _ string) {
	kernel.ServeAggregatedSessions(h, w, r)
}

func checkForwardLinkMode1Guard(linkMode uint8, cfg *model.ServiceConfig) error {
	if linkMode != 1 || cfg == nil || cfg.EffectiveEngine() != model.EngineForward {
		return nil
	}
	fc, err := cfg.DecodeForwardConfig()
	if err != nil {
		return nil //nolint:nilerr // invalid config is reported by DecodeForwardConfig during validation
	}
	localTransports := make(map[string]bool)
	for _, t := range cfg.EffectiveTransports() {
		if name := strings.TrimSpace(t.Name); name != "" {
			localTransports[name] = true
		}
	}
	needsClusterBus := func(backend string) bool {
		b := strings.TrimSpace(backend)
		if strings.EqualFold(b, "cluster") {
			return true
		}
		if b == "" {
			return len(localTransports) == 0
		}
		return false
	}
	instName := cfg.EffectiveInstanceID()
	for _, in := range fc.Inbounds {
		proto, _ := model.NormalizeForwardInboundProtocol(in.Protocol)
		if proto == "cluster" && needsClusterBus(in.Backend) {
			return fmt.Errorf("ext/forward: service %q inbound %q uses shared cluster data bus (backend=%q) which requires linkMode: 0; linkMode: 1 subprocesses cannot access Manager's shared cluster bus", instName, in.Tag, in.Backend)
		}
	}
	for _, ob := range fc.Outbounds {
		proto, _ := model.NormalizeForwardOutboundProtocol(ob.Protocol)
		if proto == "cluster" && needsClusterBus(ob.Backend) {
			return fmt.Errorf("ext/forward: service %q outbound %q uses shared cluster data bus (backend=%q) which requires linkMode: 0; linkMode: 1 subprocesses cannot access Manager's shared cluster bus", instName, ob.Tag, ob.Backend)
		}
	}
	return nil
}

func forwardTemplates() map[string]any {
	return map[string]any{
		"presets": map[string]any{
			"forward-entry": map[string]any{
				"_nexxara":   "service",
				"enable":     true,
				"instanceId": "forward-entry",
				"engine":     model.EngineForward,
				"inbounds": []any{
					map[string]any{
						"tag":      "nas-in",
						"protocol": "listen",
						"listen":   "127.0.0.1:15000",
						"networks": []string{"tcp"},
					},
				},
				"outbounds": []any{
					map[string]any{
						"tag":      "nas-out",
						"protocol": "cluster",
						"target":   "service:nas",
						"mode":     "auto",
					},
				},
				"routing": map[string]any{
					"defaultOutbound": "nas-out",
				},
			},
			"forward-exit": map[string]any{
				"_nexxara":   "service",
				"enable":     true,
				"instanceId": "forward-exit",
				"engine":     model.EngineForward,
				"inbounds": []any{
					map[string]any{
						"tag":      "nas-ep",
						"protocol": "cluster",
						"endpoint": "service:nas",
						"networks": []string{"tcp"},
					},
				},
				"outbounds": []any{
					map[string]any{
						"tag":      "local-nas",
						"protocol": "direct",
						"target":   "127.0.0.1:5000",
					},
				},
				"routing": map[string]any{
					"defaultOutbound": "local-nas",
				},
			},
		},
	}
}

type activeForwardSession struct {
	rxBytes atomic.Uint64
	_       [56]byte
	txBytes atomic.Uint64
	_       [56]byte

	rate model.SessionRateMeter
	rec  model.LocalSessionRecord
	done atomic.Bool
}

type forwardSessionTracker struct {
	mu          sync.RWMutex
	active      map[uint64]*activeForwardSession
	recent      [maxRecentForwardSessions]model.LocalSessionRecord
	recentHead  int
	recentCount int
}

var globalForwardSessions = &forwardSessionTracker{
	active: make(map[uint64]*activeForwardSession),
}

func (t *forwardSessionTracker) start(rec model.LocalSessionRecord) *activeForwardSession {
	id := model.NextLocalSessionID()
	now := time.Now()
	rec.ID = id
	rec.Active = true
	rec.Status = "active"
	rec.StartedAt = now.UTC()
	entry := &activeForwardSession{rec: rec}
	entry.rate.Init(now)
	t.mu.Lock()
	if len(t.active) < maxRecentForwardSessions {
		t.active[id] = entry
	}
	t.mu.Unlock()
	return entry
}

func (t *forwardSessionTracker) finish(entry *activeForwardSession) {
	if entry == nil || !entry.done.CompareAndSwap(false, true) {
		return
	}
	t.mu.Lock()
	delete(t.active, entry.rec.ID)
	rec := entry.rec
	rec.Active = false
	rec.Status = "closed"
	rec.RxBytes = entry.rxBytes.Load()
	rec.TxBytes = entry.txBytes.Load()
	rec.EndedAt = time.Now().UTC()
	t.recent[t.recentHead] = rec
	t.recentHead = (t.recentHead + 1) % maxRecentForwardSessions
	if t.recentCount < maxRecentForwardSessions {
		t.recentCount++
	}
	t.mu.Unlock()
}

func (t *forwardSessionTracker) snapshot(instanceID string) []model.LocalSessionRecord {
	now := time.Now()
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]model.LocalSessionRecord, 0, len(t.active)+t.recentCount)
	for _, a := range t.active {
		if instanceID != "" && a.rec.InstanceID != instanceID {
			continue
		}
		rec := a.rec
		rec.RxBytes = a.rxBytes.Load()
		rec.TxBytes = a.txBytes.Load()
		rec.RxBps, rec.TxBps = a.rate.Sample(now, rec.RxBytes, rec.TxBytes)
		out = append(out, rec)
	}
	for i := 0; i < t.recentCount; i++ {
		idx := (t.recentHead - 1 - i + maxRecentForwardSessions) % maxRecentForwardSessions
		r := t.recent[idx]
		if instanceID != "" && r.InstanceID != instanceID {
			continue
		}
		out = append(out, r)
	}
	return out
}

func extractStreamMeta(conn net.Conn) nxtransport.StreamPathMeta {
	var meta nxtransport.StreamPathMeta
	if mp, ok := conn.(nxtransport.StreamMetaProvider); ok {
		meta = mp.StreamMeta()
	} else if sc, ok := conn.(nxtransport.StreamConn); ok {
		meta = nxtransport.StreamPathMeta{PathType: sc.PathType()}
	}
	if meta.PeerAddr == "" && conn != nil && conn.RemoteAddr() != nil {
		if addr := conn.RemoteAddr().String(); addr != "" && addr != "127.0.0.1:1" {
			meta.PeerAddr = addr
		}
	}
	return meta
}
