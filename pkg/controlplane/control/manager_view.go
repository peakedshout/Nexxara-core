package control

import (
	"encoding/json"
	"maps"

	"github.com/peakedshout/Nexxara-core/pkg/misc/bio"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
)

func (m *Manager) ManageView() (*model.ManagerView, error) {
	load := m.status.Load()
	if !load {
		return nil, model.ErrManagerClosed
	}
	workAddr := "in-process"
	if m.linkMode == linkTypeProcess {
		if addr := m.getXAddr(); addr != nil {
			workAddr = addr.String()
		}
	}
	redactedKey := ""
	if m.xKey != "" {
		redactedKey = "***"
	}
	view := &model.ManagerView{
		WorkDir:      m.localDir,
		LinkMode:     m.linkMode.String(),
		WorkKey:      redactedKey,
		WorkAddress:  workAddr,
		EditCount:    m.Editor.Count(),
		LinkCount:    map[string]uint64{},
		SessionCount: map[string]uint64{},
	}
	var (
		pendingInR, pendingInW     uint64
		pendingOutR, pendingOutW   uint64
		sumInRSpeed, sumInWSpeed   float64
		sumOutRSpeed, sumOutWSpeed float64
	)
	m.linkMux.Lock()
	// Snapshot cumulative counters under linkMux so m.inMonitor + pending unit deltas
	// stay exact with zero double-counting or missed bytes during runtime aggregation.
	in := m.inMonitor.Info()
	out := m.outMonitor.Info()
	view.LinkCount = maps.Clone(m.linkCount)
	for k, v := range view.LinkCount {
		if k == "" {
			continue
		}
		view.LinkCount[""] += v
	}
	view.SessionCount = maps.Clone(m.sessionCount)
	for k, v := range view.SessionCount {
		if k == "" {
			continue
		}
		view.SessionCount[""] += v
	}
	view.EngineCount = map[string]uint64{}
	for _, unit := range m.linkList {
		unit.mux.Lock()
		eng := unit.cfg.EffectiveEngine()
		ready := unit.status(false) == linkStateTypeReady
		unit.mux.Unlock()
		view.EngineCount[eng]++

		pendingInR += unit.inMonitorR.Load()
		pendingInW += unit.inMonitorW.Load()
		pendingOutR += unit.outMonitorR.Load()
		pendingOutW += unit.outMonitorW.Load()
		if ready {
			if ui := unit.inMonitor.Load(); ui != nil {
				sumInRSpeed += ui.RSpeed
				sumInWSpeed += ui.WSpeed
			}
			if uo := unit.outMonitor.Load(); uo != nil {
				sumOutRSpeed += uo.RSpeed
				sumOutWSpeed += uo.WSpeed
			}
		}
	}
	m.linkMux.Unlock()

	in.RCount += pendingInR
	in.WCount += pendingInW
	in.RCountView, in.WCountView = bio.FormatCount(in.RCount), bio.FormatCount(in.WCount)
	// Aggregate live speed directly from active engines' own 1s speedometers to eliminate
	// dual-timer beat-frequency aliasing (0 B/s <-> 2x spikes) between syncInfo and manager ticks.
	in.RSpeed, in.WSpeed = sumInRSpeed, sumInWSpeed
	in.RSpeedView, in.WSpeedView = netutil.FormatSpeed(in.RSpeed), netutil.FormatSpeed(in.WSpeed)

	out.RCount += pendingOutR
	out.WCount += pendingOutW
	out.RCountView, out.WCountView = bio.FormatCount(out.RCount), bio.FormatCount(out.WCount)
	out.RSpeed, out.WSpeed = sumOutRSpeed, sumOutWSpeed
	out.RSpeedView, out.WSpeedView = netutil.FormatSpeed(out.RSpeed), netutil.FormatSpeed(out.WSpeed)

	view.InMonitor = &in
	view.WorkLife = in.LifeDuration
	view.WorkStart = in.CreateTime
	view.OutMonitor = &out
	return view, nil
}

func resolvedInstanceID(cfg *model.ServiceConfig, fallback string) string {
	if cfg != nil {
		if id := cfg.EffectiveInstanceID(); id != "" {
			return id
		}
	}
	return fallback
}

func (m *Manager) ViewLinkList() []*model.ViewManagerLinkUnit {
	m.linkMux.Lock()
	ls := make([]*model.ViewManagerLinkUnit, 0, len(m.linkList))
	for _, unit := range m.linkList {
		unit.mux.Lock()
		status := unit.status(false)
		v := &model.ViewManagerLinkUnit{
			Id:         unit.id,
			InstanceId: resolvedInstanceID(unit.cfg, unit.id),
			Path:       unit.path,
			Engine:     unit.cfg.EffectiveEngine(),
			State:      status.String(),
			Preview:    "{}",
			LastEvent:  unit.lastEvent,
			LastError:  unit.lastError,
			CreatedAt:  unit.createdAt,
			UpdatedAt:  unit.updatedAt,
		}
		if bs, err := json.Marshal(unit.cfg); err == nil {
			v.Preview = string(bs)
		}
		if unit.cmd != nil {
			v.Cmd = unit.cmd.String()
		}
		if status == linkStateTypeReady {
			v.InMonitor = unit.inMonitor.Load()
			v.OutMonitor = unit.outMonitor.Load()
			if tp := unit.transports.Load(); tp != nil {
				v.Transports = append([]model.TransportStatusView(nil), (*tp)...)
			}
			v.Session = make(map[uint64]string)
			v.SessionCount = make(map[string]uint64)
			unit.sessionViewMap.Range(func(uid uint64, view *model.SessionView) bool {
				v.Session[uid] = view.Status
				v.SessionCount[view.Status]++
				return true
			})
		}
		unit.mux.Unlock()
		ls = append(ls, v)
	}
	m.linkMux.Unlock()
	return ls
}

// collectInstanceMetricsSamples gathers lightweight per-instance traffic counters for the
// 1-second SSE sampler without JSON-marshaling configs or copying session maps under lock.
func (m *Manager) collectInstanceMetricsSamples() []model.InstanceMetricsSample {
	m.linkMux.Lock()
	samples := make([]model.InstanceMetricsSample, 0, len(m.linkList))
	for _, unit := range m.linkList {
		unit.mux.Lock()
		status := unit.status(false)
		s := model.InstanceMetricsSample{
			ID:    unit.id,
			Path:  unit.path,
			State: status.String(),
		}
		if status == linkStateTypeReady {
			if in := unit.inMonitor.Load(); in != nil {
				s.InReadBytes = in.RCount
				s.InWriteBytes = in.WCount
				s.InReadBps = clampSpeedUint64(in.RSpeed)
				s.InWriteBps = clampSpeedUint64(in.WSpeed)
			}
			if out := unit.outMonitor.Load(); out != nil {
				s.OutReadBytes = out.RCount
				s.OutWriteBytes = out.WCount
				s.OutReadBps = clampSpeedUint64(out.RSpeed)
				s.OutWriteBps = clampSpeedUint64(out.WSpeed)
			}
		}
		unit.mux.Unlock()
		samples = append(samples, s)
	}
	m.linkMux.Unlock()
	return samples
}
