package xray

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/dataplane/xrayadapter"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/geodata"
	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

func init() {
	reg := kernel.DefaultRegistry()
	reg.RegisterExtension(kernel.ExtensionMeta{
		Name:         "xray",
		Layer:        "layer3",
		Version:      model.Version,
		Description:  "Embedded non-invasive Xray-core proxy engine and local-only session inspector",
		Capabilities: []string{"native-xray", "nexxara-transport", "geo-routing", "local-sessions"},
	})
	reg.RegisterEngine("xray", newXrayEngine)
	reg.RegisterGeoAssetReloadHook("xray", xrayadapter.ReloadGeoAssets)
	reg.RegisterLocalSessionsProvider("xray", func(instanceID string) []model.LocalSessionRecord {
		return xrayadapter.GlobalSessionTracker().Snapshot(instanceID)
	})
	reg.RegisterServiceLaunchGuard("xray-linkmode1-cluster", checkLinkMode1ClusterGuard)
	reg.RegisterAPIMount(kernel.APIMount{
		Extension:   "xray",
		Prefix:      "/sessions",
		Exact:       true,
		RequireAuth: true,
		Handler:     handleSessionsAPI,
	})
	geodata.RegisterHostAPI(reg, "xray")
}

func handleSessionsAPI(h kernel.HostContext, w http.ResponseWriter, r *http.Request, _ string) {
	kernel.ServeAggregatedSessions(h, w, r)
}

func checkLinkMode1ClusterGuard(linkMode uint8, cfg *model.ServiceConfig) error {
	if linkMode != 1 || cfg == nil {
		return nil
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
	if native := cfg.EffectiveNativeXray(); len(native) > 0 {
		for _, section := range []string{"inbounds", "outbounds"} {
			items, _ := native[section].([]any)
			for _, raw := range items {
				obj, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				ss, _ := obj["streamSettings"].(map[string]any)
				if ss == nil {
					continue
				}
				netName, _ := ss["network"].(string)
				if !strings.EqualFold(strings.TrimSpace(netName), "nexxara") {
					continue
				}
				ns, _ := ss["nexxaraSettings"].(map[string]any)
				if ns == nil {
					ns, _ = ss["nexxara"].(map[string]any)
				}
				backend := ""
				if ns != nil {
					backend, _ = ns["backend"].(string)
					if strings.TrimSpace(backend) == "" {
						epName, _ := ns["endpoint"].(string)
						if epName != "" && localTransports[strings.TrimSpace(epName)] {
							backend = epName
						}
					}
				}
				if needsClusterBus(backend) {
					return fmt.Errorf("ext/xray: service %q uses shared cluster data bus (backend=%q) which requires linkMode: 0; linkMode: 1 subprocesses cannot access Manager's shared cluster bus", instName, backend)
				}
			}
		}
	}
	return nil
}

// xrayEngine hosts one embedded Xray-core instance plus any instance-owned
// "nexxara" transport backends built via the microkernel's TransportFactory registry.
type xrayEngine struct {
	ctx        context.Context
	cancel     context.CancelFunc
	instanceID string
	rt         *xrayadapter.Runtime
	trMu       sync.RWMutex
	transports []*kernel.ManagedTransport

	inMonitor  netutil.Monitor
	outMonitor netutil.Monitor
	prevSnap   xrayadapter.TrafficSnapshot
	monMu      sync.Mutex

	closeOnce sync.Once
	doneCh    chan struct{}
}

func newXrayEngine(ctx context.Context, instanceID string, cfg *model.ServiceConfig) (kernel.Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("ext/xray: service config is nil")
	}
	if !cfg.HasNativeXray() {
		return nil, fmt.Errorf("ext/xray: inbounds and outbounds are required")
	}
	runCtx, cancel := context.WithCancel(ctx)
	if instanceID == "" {
		instanceID = cfg.EffectiveInstanceID()
	}
	if instanceID == "" {
		instanceID = "xray-instance"
	}

	r := &xrayEngine{
		ctx:        runCtx,
		cancel:     cancel,
		instanceID: instanceID,
		inMonitor:  netutil.MustNewMonitor(),
		outMonitor: netutil.MustNewMonitor(),
		doneCh:     make(chan struct{}),
	}

	// 1. Instantiate and register any declared instance-local transports via kernel plugins.
	transports := cfg.EffectiveTransports()
	keyMap := make(map[string]string, len(transports))
	baseDir := model.GetBaseDirContext(ctx)
	for _, tcfg := range transports {
		mt, err := kernel.DefaultRegistry().BuildTransport(runCtx, instanceID, baseDir, tcfg)
		if err != nil {
			r.cleanupTransports()
			cancel()
			return nil, fmt.Errorf("ext/xray: transport %q: %w", tcfg.Name, err)
		}
		if err := nxtransport.DefaultRegistry().Replace(mt.RegKey, mt.Transport); err != nil {
			_ = mt.Transport.Close()
			r.cleanupTransports()
			cancel()
			return nil, fmt.Errorf("ext/xray: register transport %q: %w", mt.RegKey, err)
		}
		r.transports = append(r.transports, mt)
		keyMap[tcfg.Name] = mt.RegKey
	}

	// 2. Build embedded Xray runtime from unified top-level inbounds/outbounds/routing + xray extensions.
	rt, err := xrayadapter.NewRuntimeFromNativeWithBaseDir(instanceID, baseDir, cfg.EffectiveNativeXray(), keyMap)
	if err != nil {
		r.cleanupTransports()
		cancel()
		return nil, err
	}
	if err := rt.Start(); err != nil {
		_ = rt.Close()
		r.cleanupTransports()
		cancel()
		return nil, err
	}
	r.rt = rt
	return r, nil
}

func (r *xrayEngine) Serve() error {
	l := logger.GetLogger(r.ctx)
	if l != nil {
		r.trMu.RLock()
		trCount := len(r.transports)
		r.trMu.RUnlock()
		l.Info("xray instance started", "instanceId", r.instanceID, "transports", trCount)
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.sampleSpeed()
		case <-r.ctx.Done():
			_ = r.Close()
			return context.Cause(r.ctx)
		case <-r.doneCh:
			return nil
		}
	}
}

func (r *xrayEngine) Close() error {
	var err error
	r.closeOnce.Do(func() {
		r.cancel()
		close(r.doneCh)
		if r.rt != nil {
			err = r.rt.Close()
		}
		r.cleanupTransports()
		r.inMonitor.Dead()
		r.outMonitor.Dead()
	})
	return err
}

func (r *xrayEngine) Monitor() (netutil.MonitorInfo, netutil.MonitorInfo) {
	// Refresh cumulative byte counters on read, but never call RecordSpeed() here:
	// speed sampling belongs exclusively to the 1s Serve() ticker so API/manager polling
	// cannot create sub-millisecond delta spikes or zero-speed flickers.
	r.syncCounters()
	return r.inMonitor.Info(), r.outMonitor.Info()
}

func (r *xrayEngine) SessionStatusCount() map[uint64]string {
	return map[uint64]string{}
}

func (r *xrayEngine) SessionView(_ uint64) *model.SessionView {
	return nil
}

func (r *xrayEngine) TransportStatus() []model.TransportStatusView {
	r.trMu.RLock()
	trs := append([]*kernel.ManagedTransport(nil), r.transports...)
	r.trMu.RUnlock()
	out := make([]model.TransportStatusView, 0, len(trs))
	for _, mt := range trs {
		if mt.Status != nil {
			out = append(out, mt.Status(r.ctx))
			continue
		}
		out = append(out, model.TransportStatusView{
			Name:       mt.Name,
			Type:       mt.Kind,
			ActivePath: mt.Mode,
		})
	}
	return out
}

func (r *xrayEngine) syncCounters() {
	if r.rt == nil {
		return
	}
	r.monMu.Lock()
	defer r.monMu.Unlock()

	snap := r.rt.TrafficSnapshot()
	prev := r.prevSnap
	r.prevSnap = snap

	var inR, inW, outR, outW uint64
	if snap.InboundUplink > prev.InboundUplink {
		inR = snap.InboundUplink - prev.InboundUplink
	}
	if snap.InboundDownlink > prev.InboundDownlink {
		inW = snap.InboundDownlink - prev.InboundDownlink
	}
	if snap.OutboundUplink > prev.OutboundUplink {
		outW = snap.OutboundUplink - prev.OutboundUplink
	}
	if snap.OutboundDownlink > prev.OutboundDownlink {
		outR = snap.OutboundDownlink - prev.OutboundDownlink
	}
	if inR > 0 || inW > 0 {
		r.inMonitor.AddCount(inR, inW)
	}
	if outR > 0 || outW > 0 {
		r.outMonitor.AddCount(outR, outW)
	}
}

func (r *xrayEngine) sampleSpeed() {
	r.syncCounters()
	r.inMonitor.RecordSpeed()
	r.outMonitor.RecordSpeed()
}

func (r *xrayEngine) cleanupTransports() {
	r.trMu.Lock()
	trs := r.transports
	r.transports = nil
	r.trMu.Unlock()

	reg := nxtransport.DefaultRegistry()
	for _, mt := range trs {
		reg.Unregister(mt.RegKey)
		if mt.Transport != nil {
			_ = mt.Transport.Close()
		}
	}
}
