package control

import (
	"context"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

// initRPCHandlers registers the manager RPC handlers used by servants.
func (m *Manager) initRPCHandlers() error {
	err := m.rpcServer.AddReverseRpcHandler(callMReply, m.registerLinkUnit)
	if err != nil {
		return err
	}
	err = m.rpcServer.AddRpcHandler(callMLog, m.servantLogMsg)
	if err != nil {
		return err
	}
	err = m.rpcServer.AddStreamHandler(callMLog, m.servantLogStream)
	if err != nil {
		return err
	}
	return nil
}

// registerLinkUnit handles servant registration for a link unit.
func (m *Manager) registerLinkUnit(ctx rpcutil.ReverseRpc) error {
	var b bool
	err := ctx.Bind(&b)
	if err != nil {
		m.l.Warn("registerLinkUnit bind failed:", err)
		return err
	}

	id := rpcutil.GetSessionAuthInfo(ctx.Context()).Get(linkIdKey)
	m.linkMux.Lock()
	unit, err := m.getLinkErr(id)
	if err != nil {
		m.linkMux.Unlock()
		m.l.Warn("registerLinkUnit getLinkErr failed:", id, err)
		return err
	}
	unit.mux.Lock()
	if !b && unit.cfg == nil {
		unit.mux.Unlock()
		m.linkMux.Unlock()
		return model.ErrManagerInvalidRequest
	}
	if unit.rr != nil {
		unit.mux.Unlock()
		m.linkMux.Unlock()
		return model.ErrManagerLinkUnitAlreadyRegistered
	}
	unit.rr = ctx
	unitCl := unit.cl
	unit.linked()
	unit.setRuntimeEvent("registering", nil)
	cfg := unit.cfg
	unit.mux.Unlock()
	m.linkMux.Unlock()
	err = ctx.Rpc(m.ctx, callSLaunch, cfg, nil)
	if err != nil {
		m.l.Warn("link unit register failed:", unit.path, err)
		unit.mux.Lock()
		if unit.rr == ctx {
			unit.setRuntimeEvent("register_failed", err)
			unit.clear(false)
		}
		unit.mux.Unlock()
		return err
	}
	unit.mux.Lock()
	if unit.rr == ctx {
		unit.setRuntimeEvent("ready", nil)
	}
	unit.mux.Unlock()
	m.l.Info("link unit register success:", unit.path)
	select {
	case <-m.ctx.Done():
		err = context.Cause(m.ctx)
	case <-ctx.Context().Done():
		err = context.Cause(ctx.Context())
	}
	if unitCl != nil {
		unitCl(model.ErrServantClosed)
	}
	unit.mux.Lock()
	if unit.rr == ctx {
		unit.setRuntimeEvent("stopped", err)
		unit.clear(false)
	}
	unit.mux.Unlock()
	return err
}

// servantLogMsg handles non-stream servant log messages.
func (m *Manager) servantLogMsg(ctx rpcutil.Rpc) (any, error) {
	id := rpcutil.GetSessionAuthInfo(ctx.Context()).Get(linkIdKey)
	m.linkMux.Lock()
	unit, err := m.getLinkErr(id)
	if err != nil {
		m.linkMux.Unlock()
		return nil, err
	}
	m.linkMux.Unlock()

	err = unit.waitLink(ctx.Context())
	if err != nil {
		return nil, err
	}

	var msg linkLogMsg
	err = ctx.Bind(&msg)
	if err != nil {
		return nil, err
	}

	levels := logger.GetLogLevelStrList()
	lv := "INFO"
	if idx := int(msg.Level) + 2; idx >= 0 && idx < len(levels) {
		lv = levels[idx]
	}
	m.l.Debug("link unit:", id, "| log: [", lv, "]", msg.Msg)
	return nil, nil
}

// servantLogStream connects a servant log stream to the waiting caller.
func (m *Manager) servantLogStream(ctx rpcutil.Stream) error {
	id := rpcutil.GetSessionAuthInfo(ctx.Context()).Get(linkIdKey)
	m.linkMux.Lock()
	unit, err := m.getLinkErr(id)
	if err != nil {
		m.linkMux.Unlock()
		return err
	}
	m.linkMux.Unlock()
	unit.mux.Lock()
	ch := unit.logCh
	unit.mux.Unlock()
	tctx, tcl := context.WithTimeout(ctx.Context(), 1*time.Second)
	select {
	case <-tctx.Done():
		tcl()
		return context.Cause(tctx)
	case ch <- ctx:
		tcl()
	}
	<-ctx.Context().Done()
	return nil
}
