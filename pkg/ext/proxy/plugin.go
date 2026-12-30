package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const maxRecentProxySessions = 256

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "proxy",
		Layer:        "layer3",
		Version:      model.Version,
		Description:  "Native zero-VLESS lightweight proxy engine (mixed/socks5/http, TLS SNI/HTTP Host sniffing, split routing, and dynamic egress)",
		Capabilities: []string{"native-proxy", "mixed-proxy", "socks5", "http-proxy", "sniffing", "split-routing", "geo-routing", "local-sessions"},
	})
	reg.RegisterEngine(model.EngineProxy, newProxyEngine)
	reg.RegisterLocalSessionsProvider("proxy", func(instanceID string) []model.LocalSessionRecord {
		return globalProxySessions.snapshot(instanceID)
	})
	reg.RegisterServiceLaunchGuard("proxy-linkmode1-cluster", checkProxyLinkMode1Guard)
	reg.RegisterTemplateProvider("proxy", proxyTemplates)
	reg.RegisterMetricsProvider("proxy", renderProxyMetrics)
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   "proxy",
		Prefix:      "/sessions",
		Exact:       true,
		RequireAuth: true,
		Handler:     handleProxySessionsAPI,
	})
	geodata.RegisterHostAPI(reg, "proxy")
	model.RegisterServiceValidator(model.EngineProxy, validateProxyWorkspaceGeoAssets)
}

func handleProxySessionsAPI(h kernel.HostContext, w http.ResponseWriter, r *http.Request, _ string) {
	kernel.ServeAggregatedSessions(h, w, r)
}

func validateProxyWorkspaceGeoAssets(_ string, baseDir string, routingMap map[string]any, _ map[string]string) error {
	if len(routingMap) == 0 {
		return nil
	}
	// Normalize via JSON round-trip to match DecodeProxyConfig's case-insensitive keys and typed slices.
	bs, err := json.Marshal(routingMap)
	if err != nil {
		return fmt.Errorf("routing: %w", err)
	}
	var rc model.ProxyRoutingConfig
	if err := json.Unmarshal(bs, &rc); err != nil {
		return fmt.Errorf("routing: %w", err)
	}
	for i, rule := range rc.Rules {
		for _, rawDom := range rule.Domains {
			s := strings.TrimSpace(rawDom)
			if s == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(s), "regexp:") {
				expr := strings.TrimSpace(s[len("regexp:"):])
				if _, rerr := regexp.Compile(expr); rerr != nil {
					return fmt.Errorf("routing.rules[%d]: invalid regexp %q: %w", i, rawDom, rerr)
				}
				continue
			}
			if ref, isGeo, perr := geodata.ParseGeoSiteRef(s); isGeo {
				if perr != nil {
					return model.WrapCoded("GEO_INVALID_FORMAT", fmt.Errorf("routing.rules[%d]: %w", i, perr))
				}
				if strings.TrimSpace(baseDir) == "" {
					return model.WrapCoded("GEO_ASSET_MISSING", fmt.Errorf("GEO_ASSET_MISSING routing.rules[%d] (%s): workspace directory is required (upload via PUT /api/v1/assets/geo/%s)", i, rawDom, ref.File))
				}
				if herr := geodata.HasTypedCode(baseDir, ref.File, "geosite", ref.Code); herr != nil {
					return classifyProxyGeoErr(i, rawDom, ref.File, herr)
				}
			}
		}
		for _, rawCIDR := range rule.CIDRs {
			s := strings.TrimSpace(rawCIDR)
			if s == "" {
				continue
			}
			if ref, isGeo, perr := geodata.ParseGeoIPRef(s); isGeo {
				if perr != nil {
					return model.WrapCoded("GEO_INVALID_FORMAT", fmt.Errorf("routing.rules[%d]: %w", i, perr))
				}
				if strings.TrimSpace(baseDir) == "" {
					return model.WrapCoded("GEO_ASSET_MISSING", fmt.Errorf("GEO_ASSET_MISSING routing.rules[%d] (%s): workspace directory is required (upload via PUT /api/v1/assets/geo/%s)", i, rawCIDR, ref.File))
				}
				if herr := geodata.HasTypedCode(baseDir, ref.File, "geoip", ref.Code); herr != nil {
					return classifyProxyGeoErr(i, rawCIDR, ref.File, herr)
				}
			}
		}
	}
	return nil
}

func classifyProxyGeoErr(ruleIdx int, ref, file string, err error) error {
	switch {
	case errors.Is(err, geodata.ErrGeoAssetMissing):
		return model.WrapCoded("GEO_ASSET_MISSING", fmt.Errorf("GEO_ASSET_MISSING routing.rules[%d] (%s): %w (upload via PUT /api/v1/assets/geo/%s)", ruleIdx, ref, err, file))
	case errors.Is(err, geodata.ErrGeoCodeNotFound):
		return model.WrapCoded("GEO_CODE_NOT_FOUND", fmt.Errorf("GEO_CODE_NOT_FOUND routing.rules[%d] (%s): %w (inspect available codes via GET /api/v1/assets/geo/%s/codes)", ruleIdx, ref, err, file))
	default:
		return model.WrapCoded("GEO_INVALID_FORMAT", fmt.Errorf("GEO_INVALID_FORMAT routing.rules[%d] (%s): %w", ruleIdx, ref, err))
	}
}

func checkProxyLinkMode1Guard(linkMode uint8, cfg *model.ServiceConfig) error {
	if linkMode != 1 || cfg == nil || cfg.EffectiveEngine() != model.EngineProxy {
		return nil
	}
	pc, err := cfg.DecodeProxyConfig()
	if err != nil {
		return nil //nolint:nilerr // invalid config is reported by DecodeProxyConfig during validation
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
	for _, in := range pc.Inbounds {
		proto, _ := model.NormalizeProxyInboundProtocol(in.Protocol)
		if proto == "cluster" && needsClusterBus(in.Backend) {
			return fmt.Errorf("ext/proxy: service %q inbound %q uses shared cluster data bus (backend=%q) which requires linkMode: 0; linkMode: 1 subprocesses cannot access Manager's shared cluster bus", instName, in.Tag, in.Backend)
		}
	}
	for _, ob := range pc.Outbounds {
		proto, _ := model.NormalizeProxyOutboundProtocol(ob.Protocol)
		if proto == "cluster" && needsClusterBus(ob.Backend) {
			return fmt.Errorf("ext/proxy: service %q outbound %q uses shared cluster data bus (backend=%q) which requires linkMode: 0; linkMode: 1 subprocesses cannot access Manager's shared cluster bus", instName, ob.Tag, ob.Backend)
		}
	}
	return nil
}

func proxyTemplates() map[string]any {
	return map[string]any{
		"presets": map[string]any{
			"proxy-mixed": map[string]any{
				"_nexxara":   "service",
				"enable":     true,
				"instanceId": "proxy-mixed",
				"engine":     model.EngineProxy,
				"inbounds": []any{
					map[string]any{
						"tag":      "mixed-in",
						"protocol": "mixed",
						"listen":   "127.0.0.1:10808",
						"sniffing": map[string]any{"enable": true},
					},
				},
				"outbounds": []any{
					map[string]any{
						"tag":      "egress",
						"protocol": "cluster",
						"target":   "egress:default",
						"mode":     "auto",
					},
					map[string]any{
						"tag":      "direct",
						"protocol": "direct",
					},
				},
				"routing": map[string]any{
					"defaultOutbound": "egress",
					"rules": []any{
						map[string]any{
							"cidrs":    []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"},
							"outbound": "direct",
						},
					},
				},
			},
			"proxy-exit": map[string]any{
				"_nexxara":   "service",
				"enable":     true,
				"instanceId": "proxy-exit",
				"engine":     model.EngineProxy,
				"inbounds": []any{
					map[string]any{
						"tag":      "egress-in",
						"protocol": "cluster",
						"endpoint": "egress:default",
						"networks": []string{"tcp", "udp"},
					},
				},
				"outbounds": []any{
					map[string]any{
						"tag":          "direct",
						"protocol":     "direct",
						"blockPrivate": true,
					},
				},
				"routing": map[string]any{
					"defaultOutbound": "direct",
				},
			},
		},
	}
}

type proxyMetricsCounters struct {
	reqDirect       atomic.Uint64
	reqCluster      atomic.Uint64
	reqBlock        atomic.Uint64
	sniffTLS        atomic.Uint64
	sniffHTTP       atomic.Uint64
	sniffNone       atomic.Uint64
	exportTCPOK     atomic.Uint64
	exportTCPForbid atomic.Uint64
	exportTCPErr    atomic.Uint64
	exportUDPOK     atomic.Uint64
	exportUDPForbid atomic.Uint64
	exportUDPErr    atomic.Uint64
}

var globalProxyMetrics proxyMetricsCounters

var proxyCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
}

var proxyUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPDatagramBytes)
		return &b
	},
}

var proxyUDPFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2+maxUDPDatagramBytes)
		return &b
	},
}

func renderProxyMetrics(_ kernel.HostContext) string {
	activeCount := globalProxySessions.activeCount.Load()
	if activeCount < 0 {
		activeCount = 0
	}

	var b strings.Builder
	b.WriteString("# HELP nexxara_proxy_sessions_active Number of currently active native proxy sessions.\n")
	b.WriteString("# TYPE nexxara_proxy_sessions_active gauge\n")
	fmt.Fprintf(&b, "nexxara_proxy_sessions_active %d\n", activeCount)

	b.WriteString("# HELP nexxara_proxy_requests_total Cumulative native proxy routing decisions by outbound action.\n")
	b.WriteString("# TYPE nexxara_proxy_requests_total counter\n")
	fmt.Fprintf(&b, "nexxara_proxy_requests_total{action=\"direct\"} %d\n", globalProxyMetrics.reqDirect.Load())
	fmt.Fprintf(&b, "nexxara_proxy_requests_total{action=\"cluster\"} %d\n", globalProxyMetrics.reqCluster.Load())
	fmt.Fprintf(&b, "nexxara_proxy_requests_total{action=\"block\"} %d\n", globalProxyMetrics.reqBlock.Load())

	b.WriteString("# HELP nexxara_proxy_sniff_total Cumulative native proxy sniffing outcomes by detected protocol.\n")
	b.WriteString("# TYPE nexxara_proxy_sniff_total counter\n")
	fmt.Fprintf(&b, "nexxara_proxy_sniff_total{protocol=\"tls\"} %d\n", globalProxyMetrics.sniffTLS.Load())
	fmt.Fprintf(&b, "nexxara_proxy_sniff_total{protocol=\"http\"} %d\n", globalProxyMetrics.sniffHTTP.Load())
	fmt.Fprintf(&b, "nexxara_proxy_sniff_total{protocol=\"none\"} %d\n", globalProxyMetrics.sniffNone.Load())

	b.WriteString("# HELP nexxara_proxy_export_requests_total Cumulative native proxy egress export requests by network and outcome.\n")
	b.WriteString("# TYPE nexxara_proxy_export_requests_total counter\n")
	fmt.Fprintf(&b, "nexxara_proxy_export_requests_total{network=\"tcp\",result=\"ok\"} %d\n", globalProxyMetrics.exportTCPOK.Load())
	fmt.Fprintf(&b, "nexxara_proxy_export_requests_total{network=\"tcp\",result=\"forbidden\"} %d\n", globalProxyMetrics.exportTCPForbid.Load())
	fmt.Fprintf(&b, "nexxara_proxy_export_requests_total{network=\"tcp\",result=\"error\"} %d\n", globalProxyMetrics.exportTCPErr.Load())
	fmt.Fprintf(&b, "nexxara_proxy_export_requests_total{network=\"udp\",result=\"ok\"} %d\n", globalProxyMetrics.exportUDPOK.Load())
	fmt.Fprintf(&b, "nexxara_proxy_export_requests_total{network=\"udp\",result=\"forbidden\"} %d\n", globalProxyMetrics.exportUDPForbid.Load())
	fmt.Fprintf(&b, "nexxara_proxy_export_requests_total{network=\"udp\",result=\"error\"} %d\n", globalProxyMetrics.exportUDPErr.Load())
	return b.String()
}

type activeProxySession struct {
	rxBytes atomic.Uint64
	_       [56]byte
	txBytes atomic.Uint64
	_       [56]byte

	rate model.SessionRateMeter
	rec  model.LocalSessionRecord
	done atomic.Bool
}

type proxySessionTracker struct {
	mu          sync.RWMutex
	activeCount atomic.Int64
	active      map[uint64]*activeProxySession
	recent      [maxRecentProxySessions]model.LocalSessionRecord
	recentHead  int
	recentCount int
}

var globalProxySessions = &proxySessionTracker{
	active: make(map[uint64]*activeProxySession),
}

func (t *proxySessionTracker) start(rec model.LocalSessionRecord) *activeProxySession {
	id := model.NextLocalSessionID()
	now := time.Now()
	rec.ID = id
	rec.Active = true
	rec.Status = "active"
	rec.StartedAt = now.UTC()
	entry := &activeProxySession{rec: rec}
	entry.rate.Init(now)
	t.activeCount.Add(1)
	t.mu.Lock()
	if len(t.active) < maxRecentProxySessions {
		t.active[id] = entry
	}
	t.mu.Unlock()
	return entry
}

func (t *proxySessionTracker) finish(entry *activeProxySession) {
	if entry == nil || !entry.done.CompareAndSwap(false, true) {
		return
	}
	t.activeCount.Add(-1)
	t.mu.Lock()
	delete(t.active, entry.rec.ID)
	rec := entry.rec
	rec.Active = false
	rec.Status = "closed"
	rec.RxBytes = entry.rxBytes.Load()
	rec.TxBytes = entry.txBytes.Load()
	rec.EndedAt = time.Now().UTC()
	t.recent[t.recentHead] = rec
	t.recentHead = (t.recentHead + 1) % maxRecentProxySessions
	if t.recentCount < maxRecentProxySessions {
		t.recentCount++
	}
	t.mu.Unlock()
}

func (t *proxySessionTracker) snapshot(instanceID string) []model.LocalSessionRecord {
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
		idx := (t.recentHead - 1 - i + maxRecentProxySessions) % maxRecentProxySessions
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
