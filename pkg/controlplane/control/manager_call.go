package control

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

func (m *Manager) CallLinkStart(p string) error {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return model.ErrManagerNotFoundLinkUnit
	}
	return unit.launchService(true)
}

func (m *Manager) CallLinkStop(p string) error {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return model.ErrManagerNotFoundLinkUnit
	}
	unit.clear(true)
	return nil
}

func (m *Manager) CallLinkReload(p string) error {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return model.ErrManagerNotFoundLinkUnit
	}
	return unit.reload(true)
}

func (m *Manager) QueryLogs(q model.LogQuery) model.LogSnapshot {
	snap := m.l.RingBuffer().Snapshot(q.ToLoggerQuery())
	return model.LogSnapshot{
		Source:        "node",
		Entries:       snap.Entries,
		TotalBuffered: snap.TotalBuffered,
		Capacity:      snap.Capacity,
		Dropped:       snap.Dropped,
		NextSeq:       snap.NextSeq,
		Truncated:     snap.Truncated,
	}
}

func (m *Manager) SubscribeLogs(ctx context.Context, q model.LogQuery) ([]model.LogEntry, <-chan model.LogEntry, func()) {
	subCtx, cancel := context.WithCancel(m.ctx)
	var stopCaller func() bool
	if ctx != nil {
		stopCaller = context.AfterFunc(ctx, cancel)
	}
	hist, ch, unsub := m.l.RingBuffer().Subscribe(subCtx, q.ToLoggerQuery())
	cleanup := func() {
		if stopCaller != nil {
			stopCaller()
		}
		cancel()
		unsub()
	}
	return hist, ch, cleanup
}

func (m *Manager) CallLinkLogQuery(p string, q model.LogQuery) (*model.LogSnapshot, error) {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return nil, model.ErrManagerNotFoundLinkUnit
	}
	if srv := unit.readyBuiltinServant(); srv != nil {
		snap := srv.QueryLogs(q)
		snap.Source = "instance:" + unit.path
		return &snap, nil
	}
	rrpc, err := unit.call()
	if err != nil {
		return nil, err
	}
	ctx, cl := context.WithTimeout(m.ctx, 5*time.Second)
	defer cl()
	var snap model.LogSnapshot
	if err := rrpc.Rpc(ctx, callSLogQuery, q, &snap); err != nil {
		return nil, err
	}
	snap.Source = "instance:" + unit.path
	return &snap, nil
}

// CallLinkLogSubscribe returns buffered history plus a live structured entry channel when the
// instance runs in built-in mode (linkMode 0), or falls back to history + raw text stream for
// subprocess servants (linkMode 1).
func (m *Manager) CallLinkLogSubscribe(ctx context.Context, p string, q model.LogQuery) (hist []model.LogEntry, liveCh <-chan model.LogEntry, rawStream io.ReadCloser, cleanup func(), err error) {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return nil, nil, nil, nil, model.ErrManagerNotFoundLinkUnit
	}
	if srv := unit.readyBuiltinServant(); srv != nil {
		h, ch, unsub := srv.SubscribeLogs(ctx, q)
		return h, ch, nil, unsub, nil
	}
	snap, qerr := m.CallLinkLogQuery(p, q)
	if qerr != nil {
		return nil, nil, nil, nil, qerr
	}
	rc, serr := m.CallLinkLog(p)
	if serr != nil {
		return nil, nil, nil, nil, serr
	}
	return snap.Entries, nil, rc, func() { _ = rc.Close() }, nil
}

func (m *Manager) CallLinkLog(p string) (io.ReadCloser, error) {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	if !ok {
		m.linkMux.Unlock()
		return nil, model.ErrManagerNotFoundLinkUnit
	}
	unit.mux.Lock()
	if unit.servant != nil && unit.servant.isBuiltin() && unit.builtinReady {
		srv := unit.servant
		unit.mux.Unlock()
		m.linkMux.Unlock()
		return srv.OpenLogStream(m.ctx)
	}
	if unit.logCh == nil {
		unit.logCh = make(chan rpcutil.Stream)
	}
	ch := unit.logCh
	unit.mux.Unlock()
	m.linkMux.Unlock()
	ctx, cl := context.WithTimeout(m.ctx, 5*time.Second)
	defer cl()
	err := unit.waitLink(ctx)
	if err != nil {
		return nil, err
	}
	if srv := unit.readyBuiltinServant(); srv != nil {
		return srv.OpenLogStream(m.ctx)
	}
	rpc, err := unit.call()
	if err != nil {
		return nil, err
	}
	err = rpc.Rpc(ctx, callSLog, nil, nil)
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case stream := <-ch:
		return newXStreamIO(stream), nil
	}
}

func (m *Manager) CallLinkSessionList(p string) (map[uint64]string, error) {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return nil, model.ErrManagerNotFoundLinkUnit
	}
	if srv := unit.readyBuiltinServant(); srv != nil {
		return srv.SessionStatusCount()
	}
	rrpc, err := unit.call()
	if err != nil {
		return nil, err
	}
	ctx, cl := context.WithTimeout(m.ctx, 5*time.Second)
	defer cl()
	var resp map[uint64]string
	err = rrpc.Rpc(ctx, callSSessionStatusCount, nil, &resp)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (m *Manager) CallLinkSessionView(p string, id uint64) (*model.SessionView, error) {
	m.linkMux.Lock()
	unit, ok := m.getLinkByPath(p)
	m.linkMux.Unlock()
	if !ok {
		return nil, model.ErrManagerNotFoundLinkUnit
	}
	if srv := unit.readyBuiltinServant(); srv != nil {
		return srv.SessionView(id)
	}
	rrpc, err := unit.call()
	if err != nil {
		return nil, err
	}
	ctx, cl := context.WithTimeout(m.ctx, 5*time.Second)
	defer cl()
	var resp model.SessionView
	err = rrpc.Rpc(ctx, callSSessionView, id, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

// CollectSubprocessSessions queries all online linkMode=1 subprocess servants concurrently
// (bounded by a 1s per-servant timeout) and aggregates their local session snapshots.
func (m *Manager) CollectSubprocessSessions(ctx context.Context, instanceID string) []model.LocalSessionRecord {
	if m == nil {
		return nil
	}
	m.linkMux.Lock()
	var units []*linkUnit
	for _, u := range m.linkList {
		if u != nil && u.local == linkTypeProcess {
			units = append(units, u)
		}
	}
	m.linkMux.Unlock()
	if len(units) == 0 {
		return nil
	}

	var (
		mu  sync.Mutex
		out []model.LocalSessionRecord
		wg  sync.WaitGroup
	)
	for _, u := range units {
		wg.Add(1)
		go func(unit *linkUnit) {
			defer wg.Done()
			rrpc, err := unit.call()
			if err != nil {
				return
			}
			qCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
			defer cancel()
			var recs []model.LocalSessionRecord
			if err := rrpc.Rpc(qCtx, callSLocalSessions, instanceID, &recs); err != nil || len(recs) == 0 {
				return
			}
			mu.Lock()
			out = append(out, recs...)
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	return out
}
