package nxcore

import (
	"errors"
	"strconv"
	"sync"
	"time"
)

var ErrInvalidSpeedometerSize = errors.New("invalid speedometer size")
var ErrSpeedometerValueCountMismatch = errors.New("speedometer value count mismatch")

// FormatSpeed converts bytes-per-second value to a readable unit string.
func FormatSpeed(speed float64) string {
	return formatSpeed(speed)
}

func formatSpeed(speed float64) string {
	var buf [32]byte
	var unit string
	var val float64
	switch {
	case speed < 1024:
		val, unit = speed, "B/s"
	case speed < 1024*1024:
		val, unit = speed/(1024), "KB/s"
	case speed < 1024*1024*1024:
		val, unit = speed/(1024*1024), "MB/s"
	case speed < 1024*1024*1024*1024:
		val, unit = speed/(1024*1024*1024), "GB/s"
	case speed < 1024*1024*1024*1024*1024:
		val, unit = speed/(1024*1024*1024*1024), "TB/s"
	case speed < 1024*1024*1024*1024*1024*1024:
		val, unit = speed/(1024*1024*1024*1024*1024), "PB/s"
	default:
		val, unit = speed/(1024*1024*1024*1024*1024*1024), "EB/s"
	}
	b := strconv.AppendFloat(buf[:0], val, 'f', 2, 64)
	b = append(b, unit...)
	return string(b)
}

// NewSpeedometer creates a speedometer for num counters.
func NewSpeedometer(num int) (*Speedometer, error) {
	if num <= 0 {
		return nil, ErrInvalidSpeedometerSize
	}
	return &Speedometer{
		speed: make([]float64, num),
		lastV: make([]uint64, num),
		l:     num,
	}, nil
}

// MustNewSpeedometer creates a speedometer and panics on invalid size.
func MustNewSpeedometer(num int) *Speedometer {
	s, err := NewSpeedometer(num)
	if err != nil {
		panic(err)
	}
	return s
}

// Speedometer calculates per-second speed based on cumulative counters.
type Speedometer struct {
	mux   sync.Mutex
	lastT time.Time
	lastV []uint64
	speed []float64
	once  bool
	l     int
}

// Set updates cumulative counters and refreshes speed snapshot.
func (s *Speedometer) Set(vs ...uint64) {
	if err := s.SetErr(vs...); err != nil {
		panic(err)
	}
}

// SetErr updates cumulative counters and refreshes speed snapshot.
func (s *Speedometer) SetErr(vs ...uint64) error {
	if s.l != len(vs) {
		return ErrSpeedometerValueCountMismatch
	}
	s.mux.Lock()
	defer s.mux.Unlock()
	t := time.Now()
	if !s.once {
		copy(s.lastV, vs)
		s.lastT = t
		s.once = true
		return nil
	}
	td := t.Sub(s.lastT)
	if td <= 0 {
		// Guard against non-monotonic or same-instant ticks that would produce absurd spikes.
		return nil
	}
	for i, v := range vs {
		if v == s.lastV[i] {
			s.speed[i] = 0
		} else if v < s.lastV[i] {
			s.lastV[i] = v
			s.speed[i] = 0
		} else {
			s.speed[i] = float64(v-s.lastV[i]) / td.Seconds()
			s.lastV[i] = v
		}
	}
	s.lastT = t
	return nil
}

const speedometerStaleWindow = 3 * time.Second

// Reset zeroes the reported speeds without altering cumulative baselines.
func (s *Speedometer) Reset() {
	s.mux.Lock()
	clear(s.speed)
	s.mux.Unlock()
}

// Speed returns a snapshot of current speed values, decaying stale samples to zero when
// no refresh has occurred within speedometerStaleWindow.
func (s *Speedometer) Speed() []float64 {
	s.mux.Lock()
	defer s.mux.Unlock()
	snapshot := make([]float64, len(s.speed))
	if s.once && !s.lastT.IsZero() && time.Since(s.lastT) > speedometerStaleWindow {
		return snapshot
	}
	copy(snapshot, s.speed)
	return snapshot
}

// View returns readable speed strings for each tracked counter.
func (s *Speedometer) View() []string {
	speed := s.Speed()
	sl := make([]string, 0, len(speed))
	for _, f := range speed {
		sl = append(sl, formatSpeed(f))
	}
	return sl
}
