package control

import (
	"context"
	"encoding/json"
	"github.com/peakedshout/Nexxara-core/pkg/kernel"
	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/misc/tmap"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

type linkUnit struct {
	m *Manager

	mux sync.Mutex

	ctx       context.Context
	cl        context.CancelCauseFunc
	local     linkType
	path      string
	id        string
	createdAt time.Time
	updatedAt time.Time
	lastEvent string
	lastError string

	cmd          *exec.Cmd
	servant      *Servant
	builtinReady bool

	rr     rpcutil.ReverseRpc
	cfg    *model.ServiceConfig
	cfgHex string

	linkCtx context.Context
	linked  context.CancelFunc

	logCh chan rpcutil.Stream

	sessionViewMap tmap.SyncMap[uint64, *model.SessionView]

	inMonitor                atomic.Pointer[netutil.MonitorInfo]
	outMonitor               atomic.Pointer[netutil.MonitorInfo]
	inMonitorR, inMonitorW   atomic.Uint64
	outMonitorR, outMonitorW atomic.Uint64

	transports atomic.Pointer[[]model.TransportStatusView]
}

// getLink returns the link unit that matches the given link ID.
func (m *Manager) getLink(id string) (*linkUnit, bool) {
	for _, unit := range m.linkList {
		unit.mux.Lock()
		if unit.id == id {
			unit.mux.Unlock()
			return unit, true
		}
		unit.mux.Unlock()
	}
	return nil, false
}

// getLinkErr returns the link unit for a link ID when its link context exists.
func (m *Manager) getLinkErr(id string) (*linkUnit, error) {
	for _, unit := range m.linkList {
		unit.mux.Lock()
		if unit.id == id {
			if unit.linkCtx == nil {
				unit.mux.Unlock()
				return nil, model.ErrManagerNotFoundLinkUnit
			}
			unit.mux.Unlock()
			return unit, nil
		}
		unit.mux.Unlock()
	}
	return nil, model.ErrManagerNotFoundLinkUnit
}

// getLinkByPath returns the link unit that owns the given config path.
func (m *Manager) getLinkByPath(p string) (*linkUnit, bool) {
	for _, unit := range m.linkList {
		if unit.path == p {
			return unit, true
		}
	}
	return nil, false
}

// status reports the current lifecycle state of the link unit.
func (u *linkUnit) status(lock bool) linkStateType {
	if lock {
		u.mux.Lock()
		defer u.mux.Unlock()
	}
	if u.servant != nil && u.servant.isBuiltin() {
		if u.builtinReady {
			return linkStateTypeReady
		}
		return linkStateTypeLaunch
	}
	if u.cmd != nil || u.servant != nil {
		if u.rr != nil {
			return linkStateTypeReady
		}
		return linkStateTypeLaunch
	}
	return linkStateTypeNone
}

// reload validates the updated config first (preserving the running instance on error),
// then restarts the link unit with the new config.
func (u *linkUnit) reload(lock bool) (err error) {
	if lock {
		u.mux.Lock()
		defer u.mux.Unlock()
	}
	if _, err := u.loadCheckedConfig(); err != nil {
		u.setRuntimeEvent("reload_failed", err)
		return err
	}
	u.setRuntimeEvent("reloading", nil)
	u.clear(false)
	return u.launchService(false)
}

func (u *linkUnit) loadCheckedConfig() (*model.ServiceConfig, error) {
	bs, err := os.ReadFile(u.m.Editor.Path(u.path))
	if err != nil {
		return nil, err
	}
	cfg := &model.ServiceConfig{}
	tctx, cl := context.WithTimeout(model.SetBaseDirContext(u.m.ctx, u.m.localDir), 10*time.Second)
	defer cl()
	if err := model.LoadConfig(tctx, bs, cfg); err != nil {
		return nil, err
	}
	if err := cfg.Checkout(tctx); err != nil {
		return nil, err
	}
	return cfg, nil
}

// clear releases all runtime resources held by the link unit.
func (u *linkUnit) clear(lock bool) {
	if lock {
		u.mux.Lock()
		defer u.mux.Unlock()
	}
	// For subprocess servants (u.servant == nil), request graceful shutdown over ReverseRpc
	// before falling back to Process.Kill; builtin servants are closed directly in-process below.
	if u.rr != nil && u.servant == nil {
		parentCtx := u.ctx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		closeCtx, closeCancel := context.WithTimeout(parentCtx, 500*time.Millisecond)
		err := u.rr.Rpc(closeCtx, callSClose, nil, nil)
		if err == nil {
			select {
			case <-u.rr.Context().Done():
			case <-closeCtx.Done():
			}
		}
		closeCancel()
	}
	if u.servant != nil {
		_ = u.servant.Close()
	}
	if u.cmd != nil && u.cmd.Process != nil {
		_ = u.cmd.Process.Kill()
	}
	if u.cl != nil {
		u.cl(model.ErrServantClosed)
	}
	if u.linked != nil {
		u.linked()
	}
	u.updatedAt = time.Now()
	u.cmd = nil
	u.servant = nil
	u.builtinReady = false
	u.rr = nil
	u.clearTelemetry()
}

func (u *linkUnit) clearTelemetry() {
	u.inMonitor.Store(nil)
	u.outMonitor.Store(nil)
	u.transports.Store(nil)
	u.sessionViewMap.Range(func(key uint64, value *model.SessionView) bool {
		u.sessionViewMap.Delete(key)
		return true
	})
}

// launchService starts the service owned by the link unit.
func (u *linkUnit) launchService(lock bool) error {
	if lock {
		u.mux.Lock()
		defer u.mux.Unlock()
	}
	if u.cmd != nil || u.servant != nil {
		return model.ErrLinkUnitRunning
	}
	now := time.Now()
	if u.createdAt.IsZero() {
		u.createdAt = now
	}
	u.updatedAt = now
	u.id = idgen.NewId(1)
	u.rr = nil
	u.builtinReady = false
	u.linked = nil
	u.cl = nil
	u.ctx = nil
	u.lastError = ""
	u.lastEvent = "launching"

	cfg, err := u.loadCheckedConfig()
	if err != nil {
		u.setRuntimeEvent("launch_failed", err)
		return err
	}
	if err := kernel.DefaultRegistry().CheckServiceLaunch(uint8(u.local), cfg); err != nil {
		u.setRuntimeEvent("launch_failed", err)
		return err
	}
	u.cfg = cfg

	switch u.local {
	case linkTypeBuiltin:
		u.launchServiceWithBuiltin()
	case linkTypeProcess:
		err = u.launchServiceWithProcess()
	default:
		err = model.ErrLinkUnitInvalid
	}
	if err != nil {
		u.setRuntimeEvent("launch_failed", err)
		return err
	}
	u.setRuntimeEvent("launch", nil)
	ctx := u.ctx
	go func() {
		_ = u.syncInfo(ctx)
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				// Only clear shared telemetry if no newer generation has replaced this ctx.
				u.mux.Lock()
				isCurrent := u.ctx == ctx
				u.mux.Unlock()
				if isCurrent {
					u.clearTelemetry()
				}
				return
			case <-ticker.C:
				_ = u.syncInfo(ctx)
			}
		}
	}()
	return nil
}

// setRuntimeEvent records the latest lifecycle event and error for this link unit.
func (u *linkUnit) setRuntimeEvent(event string, err error) {
	now := time.Now()
	if u.createdAt.IsZero() {
		u.createdAt = now
	}
	u.updatedAt = now
	u.lastEvent = event
	if err != nil {
		u.lastError = err.Error()
	} else if event == "launch" || event == "ready" || event == "removed" {
		u.lastError = ""
	}
	if u.m != nil {
		u.m.emitInstanceEvent(u.id, u.path, u.status(false).String(), u.lastEvent, u.lastError)
	}
}

// launchServiceWithBuiltin starts the service directly in-process without opening
// loopback TCP/nxrpc connections, avoiding per-instance socket and goroutine overhead.
func (u *linkUnit) launchServiceWithBuiltin() {
	scfg := &model.ServantConfig{
		Id:       u.id,
		Dir:      u.m.localDir,
		OtherCfg: u.cfg,
	}
	ctx, cl := context.WithCancelCause(u.m.ctx)
	s := newBuiltinServant(ctx, scfg)
	u.ctx, u.cl = ctx, cl
	u.servant = s
	u.builtinReady = false

	u.linkCtx, u.linked = context.WithCancel(u.ctx)
	linkID := u.id
	linkPath := u.path
	u.m.linkWg.Add(1)
	go func() {
		defer u.m.linkWg.Done()
		defer cl(model.ErrServantClosed)
		defer func() { _ = s.Close() }()

		if err := s.StartBuiltin(); err != nil {
			u.m.l.Warn("builtin link unit start failed:", linkPath, err)
			u.mux.Lock()
			if u.servant == s {
				u.setRuntimeEvent("register_failed", err)
				u.clear(false)
			}
			u.mux.Unlock()
			return
		}
		u.mux.Lock()
		if u.servant == s {
			u.builtinReady = true
			if u.linked != nil {
				u.linked()
			}
			u.setRuntimeEvent("ready", nil)
		}
		u.mux.Unlock()
		u.m.l.Info("link unit register success:", linkPath)

		<-s.Done()
		sErr := context.Cause(s.ctx)
		if sErr != nil {
			u.m.l.Warn("builtin servant exited", "id", linkID, "path", linkPath, "err", sErr)
		}
		u.mux.Lock()
		if u.servant == s {
			u.setRuntimeEvent("stopped", sErr)
			u.clear(false)
		}
		u.mux.Unlock()
	}()
}

// launchServiceWithProcess starts the service in a separate process.
func (u *linkUnit) launchServiceWithProcess() error {
	p := u.m.servantBin
	if p == "" {
		var err error
		p, err = os.Executable()
		if err != nil {
			return err
		}
	}
	arg := linkUnitArgs{
		Id:   u.id,
		Key:  u.m.xKey,
		Addr: u.m.getXAddr().String(),
		Dir:  u.m.localDir,
	}
	bs, err := json.Marshal(arg)
	if err != nil {
		return err
	}
	ctx, cl := context.WithCancelCause(u.m.ctx)
	u.ctx, u.cl = ctx, cl
	defer func() {
		if err != nil {
			cl(err)
		}
	}()
	cmd := exec.CommandContext(ctx, p, "__servant")
	u.m.l.Debug("launching service process",
		"id", u.id,
		"path", u.path,
		"cmd", cmd.String())
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	err = cmd.Start()
	if err != nil {
		return err
	}
	linkID := u.id
	linkPath := u.path
	u.m.linkWg.Add(1)
	go func() {
		_ = cmd.Wait()
		u.m.l.Debug("service process exited",
			"id", linkID,
			"path", linkPath)
		u.m.linkWg.Done()
		cl(model.ErrServantClosed)
	}()
	u.cmd = cmd
	defer func() {
		_ = stdinPipe.Close()
		if err != nil {
			u.clear(false)
		}
	}()
	_, err = stdinPipe.Write(bs)
	if err != nil {
		return err
	}
	u.linkCtx, u.linked = context.WithTimeout(ctx, u.m.linkTimeout)
	ctxtool.GWaitFunc(u.linkCtx, func() {
		u.mux.Lock()
		defer u.mux.Unlock()
		if cmd == u.cmd && u.rr == nil {
			u.m.l.Warn("link unit connection timeout",
				"id", u.id,
				"path", u.path)
			u.clear(false)
		}
	})
	return nil
}

// waitLink blocks until the servant link has been established or ctx is canceled.
func (u *linkUnit) waitLink(ctx context.Context) error {
	if ctx == nil {
		return model.ErrLinkUnitNotReady
	}
	u.mux.Lock()
	lctx := u.linkCtx
	u.mux.Unlock()
	if lctx == nil {
		return model.ErrLinkUnitNotReady
	}
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-lctx.Done():
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return nil
	}
}

// call returns the currently usable reverse RPC handle.
func (u *linkUnit) call() (rpcutil.ReverseRpc, error) {
	u.mux.Lock()
	defer u.mux.Unlock()
	if u.rr != nil && u.rr.Context().Err() == nil {
		return u.rr, nil
	}
	return nil, model.ErrLinkUnitNotReady
}

// syncInfo refreshes monitor and session view data from the servant using either direct
// in-process calls (builtin mode) or a concurrency-safe ReverseRpc snapshot (subprocess mode).
func (u *linkUnit) syncInfo(ctx context.Context) error {
	if err := u.waitLink(ctx); err != nil {
		return err
	}
	if srv := u.readyBuiltinServant(); srv != nil {
		return u.syncInfoBuiltin(ctx, srv)
	}
	rr, err := u.call()
	if err != nil {
		return err
	}
	rctx, cl := context.WithTimeout(ctx, time.Second*5)
	defer cl()
	var mresp [2]netutil.MonitorInfo
	err = rr.Rpc(rctx, callSMonitor, nil, &mresp)
	if err == nil {
		u.applyMonitorSnapshot(ctx, mresp)
	} else if rctx.Err() != nil || rr.Context().Err() != nil {
		u.zeroCachedSpeeds(ctx)
		return err
	}
	sresp := make(map[uint64]string)
	if err := rr.Rpc(rctx, callSSessionStatusCount, nil, &sresp); err != nil {
		if rctx.Err() != nil || rr.Context().Err() != nil {
			return err
		}
	}
	for uid := range sresp {
		var resp model.SessionView
		err = rr.Rpc(rctx, callSSessionView, uid, &resp)
		if err == nil {
			u.sessionViewMap.Store(uid, &resp)
		} else {
			u.sessionViewMap.Delete(uid)
		}
	}
	u.sessionViewMap.Range(func(key uint64, value *model.SessionView) bool {
		if _, ok := sresp[key]; !ok {
			u.sessionViewMap.Delete(key)
		}
		return true
	})
	var trResp []model.TransportStatusView
	if err := rr.Rpc(rctx, callSTransportStatus, nil, &trResp); err == nil {
		cp := append([]model.TransportStatusView(nil), trResp...)
		u.transports.Store(&cp)
	}
	return nil
}

func (u *linkUnit) readyBuiltinServant() *Servant {
	u.mux.Lock()
	defer u.mux.Unlock()
	if u.servant != nil && u.servant.isBuiltin() && u.builtinReady {
		return u.servant
	}
	return nil
}

func (u *linkUnit) syncInfoBuiltin(ctx context.Context, srv *Servant) error {
	if mresp, err := srv.Monitor(); err == nil {
		u.applyMonitorSnapshot(ctx, mresp)
	}
	sresp, err := srv.SessionStatusCount()
	if err == nil {
		for uid := range sresp {
			if view, vErr := srv.SessionView(uid); vErr == nil {
				u.sessionViewMap.Store(uid, view)
			} else {
				u.sessionViewMap.Delete(uid)
			}
		}
		u.sessionViewMap.Range(func(key uint64, _ *model.SessionView) bool {
			if _, ok := sresp[key]; !ok {
				u.sessionViewMap.Delete(key)
			}
			return true
		})
	}
	if trResp, err := srv.TransportStatus(); err == nil {
		cp := append([]model.TransportStatusView(nil), trResp...)
		u.transports.Store(&cp)
	}
	return nil
}

func (u *linkUnit) applyMonitorSnapshot(ctx context.Context, mresp [2]netutil.MonitorInfo) {
	u.mux.Lock()
	defer u.mux.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if u.ctx != nil && ctx != nil && u.ctx != ctx {
		return
	}
	in := u.inMonitor.Swap(&mresp[0])
	out := u.outMonitor.Swap(&mresp[1])
	var prevInR, prevInW, prevOutR, prevOutW uint64
	if in != nil {
		prevInR, prevInW = in.RCount, in.WCount
	}
	if out != nil {
		prevOutR, prevOutW = out.RCount, out.WCount
	}
	if mresp[0].RCount >= prevInR {
		u.inMonitorR.Add(mresp[0].RCount - prevInR)
	} else {
		u.inMonitorR.Add(mresp[0].RCount)
	}
	if mresp[0].WCount >= prevInW {
		u.inMonitorW.Add(mresp[0].WCount - prevInW)
	} else {
		u.inMonitorW.Add(mresp[0].WCount)
	}
	if mresp[1].RCount >= prevOutR {
		u.outMonitorR.Add(mresp[1].RCount - prevOutR)
	} else {
		u.outMonitorR.Add(mresp[1].RCount)
	}
	if mresp[1].WCount >= prevOutW {
		u.outMonitorW.Add(mresp[1].WCount - prevOutW)
	} else {
		u.outMonitorW.Add(mresp[1].WCount)
	}
}

func (u *linkUnit) zeroCachedSpeeds(ctx context.Context) {
	u.mux.Lock()
	defer u.mux.Unlock()
	if u.ctx != nil && ctx != nil && u.ctx != ctx {
		return
	}
	if cur := u.inMonitor.Load(); cur != nil && (cur.RSpeed != 0 || cur.WSpeed != 0) {
		cp := *cur
		cp.RSpeed, cp.WSpeed = 0, 0
		cp.RSpeedView, cp.WSpeedView = netutil.FormatSpeed(0), netutil.FormatSpeed(0)
		u.inMonitor.Store(&cp)
	}
	if cur := u.outMonitor.Load(); cur != nil && (cur.RSpeed != 0 || cur.WSpeed != 0) {
		cp := *cur
		cp.RSpeed, cp.WSpeed = 0, 0
		cp.RSpeedView, cp.WSpeedView = netutil.FormatSpeed(0), netutil.FormatSpeed(0)
		u.outMonitor.Store(&cp)
	}
}
