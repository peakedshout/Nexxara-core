package xrayadapter

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	xrayapplog "github.com/xtls/xray-core/app/log"
	xraylog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	featstats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

var globalLogBridgeOnce sync.Once

// EnsureGlobalLogBridge installs a single process-wide Xray log handler once,
// forwarding GeneralMessage entries to Nexxara's structured logger while ignoring
// AccessMessage (captured per-instance with full lifecycle by trackedOutboundHandler).
func EnsureGlobalLogBridge() {
	globalLogBridgeOnce.Do(func() {
		xraylog.RegisterHandler(slogLogBridge{})
	})
}

type slogLogBridge struct{}

func (slogLogBridge) Handle(msg xraylog.Message) {
	gm, ok := msg.(*xraylog.GeneralMessage)
	if !ok || gm == nil {
		return
	}
	switch gm.Severity {
	case xraylog.Severity_Error:
		slog.Error("xray", "component", "xray", "msg", gm.Content)
	case xraylog.Severity_Warning:
		slog.Warn("xray", "component", "xray", "msg", gm.Content)
	case xraylog.Severity_Info:
		if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
			slog.Debug("xray", "component", "xray", "severity", "info", "msg", gm.Content)
		}
	case xraylog.Severity_Debug:
		if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
			slog.Debug("xray", "component", "xray", "severity", "debug", "msg", gm.Content)
		}
	}
}

// newAssembledInstance builds a stopped *core.Instance with per-instance session tracking
// attached exclusively to DefaultDispatcher's private outbound.Manager reference:
//   - Strips per-instance app/log.Config so sibling instances never clobber the global
//     common/log handler on start or reload.
//   - Keeps dispatcher.Config, Inbound, and Outbound intact during core.New so apps that
//     RequireFeatures(routing.Dispatcher) (router, dns, reverse, observatory, geodata)
//     resolve cleanly without dependency errors.
//   - Before Start(), re-binds DefaultDispatcher.ohm via dd.Init to trackedOutboundManagerView
//     while leaving the instance's own outbound.Manager feature completely untouched
//     (preserving VLESS Reverse concrete type assertions) and preserving dd.fdns.
func newAssembledInstance(instanceID string, coreCfg *core.Config) (*core.Instance, error) {
	if coreCfg == nil {
		return nil, fmt.Errorf("xrayadapter: nil core config")
	}
	EnsureGlobalLogBridge()

	var (
		filteredApps []*serial.TypedMessage
		dispCfg      *dispatcher.Config
	)
	for _, app := range coreCfg.App {
		if app == nil {
			continue
		}
		raw, err := app.GetInstance()
		if err != nil {
			return nil, fmt.Errorf("xrayadapter: decode app config: %w", err)
		}
		switch cfg := raw.(type) {
		case *xrayapplog.Config:
			// Handled once at process level by EnsureGlobalLogBridge so sibling
			// instances never clobber the global common/log handler on start/reload.
			continue
		case *dispatcher.Config:
			dispCfg = cfg
			filteredApps = append(filteredApps, app)
		default:
			filteredApps = append(filteredApps, app)
		}
	}
	if dispCfg == nil {
		dispCfg = &dispatcher.Config{}
		filteredApps = append(filteredApps, serial.ToTypedMessage(dispCfg))
	}

	assembledCfg := &core.Config{
		App:       filteredApps,
		Inbound:   coreCfg.Inbound,
		Outbound:  coreCfg.Outbound,
		Extension: coreCfg.Extension,
	}

	xrayCoreNewMu.Lock()
	inst, err := core.New(assembledCfg)
	xrayCoreNewMu.Unlock()
	if err != nil {
		return nil, err
	}

	if err := attachTrackedDispatcher(inst, instanceID, dispCfg); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

func attachTrackedDispatcher(inst *core.Instance, instanceID string, dispCfg *dispatcher.Config) error {
	rawDisp := inst.GetFeature(routing.DispatcherType())
	if rawDisp == nil {
		return fmt.Errorf("xrayadapter: routing.Dispatcher feature missing")
	}
	dd, ok := rawDisp.(*dispatcher.DefaultDispatcher)
	if !ok {
		return fmt.Errorf("xrayadapter: unexpected dispatcher type %T", rawDisp)
	}
	realOHM, _ := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if realOHM == nil {
		return fmt.Errorf("xrayadapter: outbound.Manager feature missing")
	}
	realRouter, _ := inst.GetFeature(routing.RouterType()).(routing.Router)
	realPolicy, _ := inst.GetFeature(policy.ManagerType()).(policy.Manager)
	realStats, _ := inst.GetFeature(featstats.ManagerType()).(featstats.Manager)

	trackedOHM := &trackedOutboundManagerView{
		Manager:    realOHM,
		instanceID: instanceID,
		tracker:    GlobalSessionTracker(),
	}
	if err := dd.Init(dispCfg, trackedOHM, realRouter, realPolicy, realStats); err != nil {
		return fmt.Errorf("xrayadapter: init tracked dispatcher: %w", err)
	}
	return nil
}

type trackedOutboundManagerView struct {
	outbound.Manager
	instanceID string
	tracker    *SessionTracker
	cache      sync.Map // outbound.Handler -> *trackedOutboundHandler
}

func (m *trackedOutboundManagerView) wrapHandler(h outbound.Handler) outbound.Handler {
	if h == nil {
		return nil
	}
	if cached, ok := m.cache.Load(h); ok {
		return cached.(*trackedOutboundHandler)
	}
	wrapped := &trackedOutboundHandler{Handler: h, instanceID: m.instanceID, tracker: m.tracker}
	actual, _ := m.cache.LoadOrStore(h, wrapped)
	return actual.(*trackedOutboundHandler)
}

func (m *trackedOutboundManagerView) GetHandler(tag string) outbound.Handler {
	return m.wrapHandler(m.Manager.GetHandler(tag))
}

func (m *trackedOutboundManagerView) GetDefaultHandler() outbound.Handler {
	return m.wrapHandler(m.Manager.GetDefaultHandler())
}

func networkLabel(nw xnet.Network) string {
	switch nw {
	case xnet.Network_TCP:
		return "tcp"
	case xnet.Network_UDP:
		return "udp"
	case xnet.Network_UNIX:
		return "unix"
	default:
		return strings.ToLower(nw.String())
	}
}

type trackedOutboundHandler struct {
	outbound.Handler
	instanceID string
	tracker    *SessionTracker
}

func (h *trackedOutboundHandler) Dispatch(ctx context.Context, link *transport.Link) {
	var srcAddr, inTag, dstAddr, netName string
	if in := session.InboundFromContext(ctx); in != nil {
		inTag = in.Tag
		if in.Source.IsValid() {
			srcAddr = in.Source.NetAddr()
		}
	}
	if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 {
		ob := outbounds[len(outbounds)-1]
		target := ob.RouteTarget
		if !target.IsValid() {
			target = ob.Target
		}
		if !target.IsValid() {
			target = ob.OriginalTarget
		}
		if target.IsValid() {
			netName = networkLabel(target.Network)
			dstAddr = target.NetAddr()
		}
	}

	entry := h.tracker.startDispatchedSession(LocalSessionRecord{
		InstanceID:  h.instanceID,
		Network:     netName,
		SrcAddr:     srcAddr,
		DstAddr:     dstAddr,
		InboundTag:  inTag,
		OutboundTag: h.Tag(),
		Status:      "active",
		Active:      true,
		StartedAt:   time.Now().UTC(),
	})
	ctx = contextWithDispatchedSession(ctx, entry)

	defer h.tracker.finishDispatchedSession(entry)
	// Pass link untouched so XTLS Vision zero-copy splice and pipe.Reader assertions remain intact.
	h.Handler.Dispatch(ctx, link)
}
