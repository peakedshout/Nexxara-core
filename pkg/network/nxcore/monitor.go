package nxcore

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/bio"
)

type Monitor interface {
	AddCount(r, w uint64)
	GetCount() (r uint64, w uint64)
	GetCountView() (r string, w string)
	RecordSpeed()
	Speed() (r float64, w float64)
	SpeedView() (r string, w string)
	Dead()
	LifeDuration() time.Duration
	CreateTime() time.Time
	DeadTime() time.Time
	RecordDelay(td time.Duration)
	GetDelay() time.Duration
	Info() MonitorInfo
}

func newMonitor(ex Monitor) *monitor {
	now := time.Now()
	m := &monitor{
		ex:    ex,
		ct:    now,
		lastT: now,
	}
	m.lastTickNs.Store(1)
	return m
}

// NewMonitor creates a monitor instance.
func NewMonitor() (Monitor, error) {
	return newMonitor(nil), nil
}

// MustNewMonitor creates a monitor and panics on init error.
func MustNewMonitor() Monitor {
	return newMonitor(nil)
}

// NewMonitorWithExtension creates a monitor with upstream aggregation monitor.
func NewMonitorWithExtension(ex Monitor) (Monitor, error) {
	return newMonitor(ex), nil
}

// MustNewMonitorWithExtension creates a monitor and panics on init error.
func MustNewMonitorWithExtension(ex Monitor) Monitor {
	return newMonitor(ex)
}

type monitor struct {
	// Separate read and write hot counters onto distinct 64-byte cache lines to avoid
	// false sharing between concurrent bidirectional forwarding goroutines.
	rCount atomic.Uint64
	_      [56]byte

	wCount atomic.Uint64
	_      [56]byte

	ex         Monitor
	ct         time.Time
	rSpeedBits atomic.Uint64
	wSpeedBits atomic.Uint64
	lastTickNs atomic.Int64 // monotonic offset since ct in ns + 1 (0 = unset)
	deadOff    atomic.Int64 // monotonic offset since ct in ns + 1 (0 = alive)
	delayNs    atomic.Int64 // time.Duration in nanoseconds

	speedMu sync.Mutex
	lastR   uint64
	lastW   uint64
	lastT   time.Time
}

func (m *monitor) AddCount(r, w uint64) {
	if r != 0 {
		m.rCount.Add(r)
	}
	if w != 0 {
		m.wCount.Add(w)
	}
	if m.ex != nil {
		m.ex.AddCount(r, w)
	}
}

func (m *monitor) GetCount() (r uint64, w uint64) {
	return m.rCount.Load(), m.wCount.Load()
}

func (m *monitor) GetCountView() (r string, w string) {
	rc, wc := m.GetCount()
	return bio.FormatCount(rc), bio.FormatCount(wc)
}

func (m *monitor) RecordSpeed() {
	m.speedMu.Lock()
	if m.deadOff.Load() != 0 {
		m.rSpeedBits.Store(0)
		m.wSpeedBits.Store(0)
		m.speedMu.Unlock()
		return
	}
	r := m.rCount.Load()
	w := m.wCount.Load()
	t := time.Now()
	td := t.Sub(m.lastT)
	if td <= 0 {
		// Guard against non-monotonic or same-instant ticks that would produce absurd spikes.
		m.speedMu.Unlock()
		return
	}
	sec := td.Seconds()
	var rSpd, wSpd float64
	if r > m.lastR {
		rSpd = float64(r-m.lastR) / sec
	}
	if w > m.lastW {
		wSpd = float64(w-m.lastW) / sec
	}
	m.lastR = r
	m.lastW = w
	m.lastT = t
	m.rSpeedBits.Store(math.Float64bits(rSpd))
	m.wSpeedBits.Store(math.Float64bits(wSpd))
	off := t.Sub(m.ct).Nanoseconds()
	if off < 0 {
		off = 0
	}
	m.lastTickNs.Store(off + 1)
	m.speedMu.Unlock()
}

func (m *monitor) Speed() (r, w float64) {
	if m.deadOff.Load() != 0 {
		return 0, 0
	}
	if tickOff := m.lastTickNs.Load(); tickOff > 0 {
		elapsed := time.Since(m.ct) - time.Duration(tickOff-1)
		if elapsed > speedometerStaleWindow {
			return 0, 0
		}
	}
	return math.Float64frombits(m.rSpeedBits.Load()), math.Float64frombits(m.wSpeedBits.Load())
}

func (m *monitor) SpeedView() (r, w string) {
	rs, ws := m.Speed()
	return formatSpeed(rs), formatSpeed(ws)
}

func (m *monitor) Dead() {
	off := time.Since(m.ct).Nanoseconds()
	if off < 0 {
		off = 0
	}
	if m.deadOff.CompareAndSwap(0, off+1) {
		m.speedMu.Lock()
		m.rSpeedBits.Store(0)
		m.wSpeedBits.Store(0)
		m.speedMu.Unlock()
	}
}

func (m *monitor) LifeDuration() time.Duration {
	if off := m.deadOff.Load(); off != 0 {
		return time.Duration(off - 1)
	}
	return time.Since(m.ct)
}

func (m *monitor) CreateTime() time.Time {
	return m.ct
}

func (m *monitor) DeadTime() time.Time {
	if off := m.deadOff.Load(); off != 0 {
		return m.ct.Add(time.Duration(off - 1))
	}
	return time.Time{}
}

func (m *monitor) RecordDelay(td time.Duration) {
	m.delayNs.Store(int64(td))
}

func (m *monitor) GetDelay() time.Duration {
	return time.Duration(m.delayNs.Load())
}

func (m *monitor) Info() MonitorInfo {
	rCount, wCount := m.GetCount()
	rSpeed, wSpeed := m.Speed()
	deadOff := m.deadOff.Load()
	var deadTime time.Time
	var life time.Duration
	if deadOff != 0 {
		life = time.Duration(deadOff - 1)
		deadTime = m.ct.Add(life)
	} else {
		life = time.Since(m.ct)
	}
	return MonitorInfo{
		RCount:       rCount,
		WCount:       wCount,
		RCountView:   bio.FormatCount(rCount),
		WCountView:   bio.FormatCount(wCount),
		RSpeed:       rSpeed,
		WSpeed:       wSpeed,
		RSpeedView:   formatSpeed(rSpeed),
		WSpeedView:   formatSpeed(wSpeed),
		CreateTime:   m.ct,
		DeadTime:     deadTime,
		LifeDuration: life,
		Delay:        time.Duration(m.delayNs.Load()),
	}
}

type MonitorInfo struct {
	RCount       uint64        `json:"rCount"`
	WCount       uint64        `json:"wCount"`
	RCountView   string        `json:"rCountView,omitempty"`
	WCountView   string        `json:"wCountView,omitempty"`
	RSpeed       float64       `json:"rSpeed"`
	WSpeed       float64       `json:"wSpeed"`
	RSpeedView   string        `json:"rSpeedView,omitempty"`
	WSpeedView   string        `json:"wSpeedView,omitempty"`
	CreateTime   time.Time     `json:"createTime,omitempty"`
	DeadTime     time.Time     `json:"deadTime,omitempty"`
	LifeDuration time.Duration `json:"lifeDuration,omitempty"`
	Delay        time.Duration `json:"delay,omitempty"`
}

// FormatMonitorInfo formats any monitor-compatible value into a MonitorInfo snapshot.
func FormatMonitorInfo(a any) MonitorInfo {
	if m, ok := a.(*monitor); ok {
		return m.Info()
	}
	info := MonitorInfo{}
	if i, ok := a.(interface{ GetDelay() time.Duration }); ok {
		info.Delay = i.GetDelay()
	}
	if i, ok := a.(interface{ CreateTime() time.Time }); ok {
		info.CreateTime = i.CreateTime()
	}
	if i, ok := a.(interface{ DeadTime() time.Time }); ok {
		info.DeadTime = i.DeadTime()
		if !info.CreateTime.IsZero() {
			if !info.DeadTime.IsZero() {
				info.LifeDuration = info.DeadTime.Sub(info.CreateTime)
			} else {
				info.LifeDuration = time.Since(info.CreateTime)
			}
		}
	}
	if i, ok := a.(interface{ GetCount() (r uint64, w uint64) }); ok {
		info.RCount, info.WCount = i.GetCount()
		info.RCountView, info.WCountView = bio.FormatCount(info.RCount), bio.FormatCount(info.WCount)
	}
	if i, ok := a.(interface{ Speed() (r float64, w float64) }); ok {
		info.RSpeed, info.WSpeed = i.Speed()
		info.RSpeedView, info.WSpeedView = formatSpeed(info.RSpeed), formatSpeed(info.WSpeed)
	}
	return info
}
