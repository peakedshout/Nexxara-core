package nxcore

import (
	"sync"
	"testing"
	"time"
)

func TestSpeedometerAndFormatSpeed(t *testing.T) {
	if FormatSpeed(1) == "" {
		t.Fatal("format speed empty")
	}
	if _, err := NewSpeedometer(0); err == nil {
		t.Fatal("expected invalid size error")
	}

	sp, err := NewSpeedometer(2)
	if err != nil {
		t.Fatal(err)
	}
	if err = sp.SetErr(1); err == nil {
		t.Fatal("expected mismatch error")
	}
	sp.Set(10, 20)
	time.Sleep(2 * time.Millisecond)
	if err = sp.SetErr(20, 40); err != nil {
		t.Fatal(err)
	}
	v := sp.Speed()
	if len(v) != 2 {
		t.Fatal("invalid speed length")
	}
	if vs := sp.View(); len(vs) != 2 {
		t.Fatal("invalid speed view length")
	}
	if err = sp.SetErr(5, 10); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorAndFormatMonitorInfo(t *testing.T) {
	m, err := NewMonitor()
	if err != nil {
		t.Fatal(err)
	}
	m.AddCount(uint64(3), uint64(5))
	r, w := m.GetCount()
	if r != 3 || w != 5 {
		t.Fatalf("count r=%d w=%d", r, w)
	}
	m.RecordSpeed()
	_, _ = m.Speed()
	_, _ = m.SpeedView()
	m.RecordDelay(10 * time.Millisecond)
	if m.GetDelay() != 10*time.Millisecond {
		t.Fatal("delay mismatch")
	}
	if m.CreateTime().IsZero() {
		t.Fatal("create time is zero")
	}
	if m.LifeDuration() < 0 {
		t.Fatal("life duration invalid")
	}
	m.Dead()
	if m.DeadTime().IsZero() {
		t.Fatal("dead time is zero")
	}
	if info := m.Info(); info.RCount != 3 || info.WCount != 5 {
		t.Fatal("monitor info count mismatch")
	}

	ext := MustNewMonitor()
	me := MustNewMonitorWithExtension(ext)
	me.AddCount(uint64(2), uint64(4))
	er, ew := ext.GetCount()
	if er != 2 || ew != 4 {
		t.Fatalf("extension count r=%d w=%d", er, ew)
	}

	fi := FormatMonitorInfo(m)
	if fi.RCountView == "" || fi.WCountView == "" {
		t.Fatal("monitor view should not be empty")
	}
}

func TestMonitorFirstIntervalSpeedAccuracy(t *testing.T) {
	m, err := NewMonitor()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate 100 KiB read and 200 KiB write over ~100ms -> ~1 MiB/s read, ~2 MiB/s write.
	time.Sleep(100 * time.Millisecond)
	m.AddCount(uint64(100<<10), uint64(200<<10))
	m.RecordSpeed()
	rSpd, wSpd := m.Speed()
	if rSpd < 200<<10 || rSpd > 4<<20 {
		t.Fatalf("first-tick read speed out of reasonable range: %.2f B/s", rSpd)
	}
	if wSpd < 400<<10 || wSpd > 8<<20 {
		t.Fatalf("first-tick write speed out of reasonable range: %.2f B/s", wSpd)
	}
}

func TestMonitorDeadZeroesSpeedAndIsImmutable(t *testing.T) {
	m := MustNewMonitor()
	time.Sleep(20 * time.Millisecond)
	m.AddCount(64<<10, 64<<10)
	m.RecordSpeed()
	if r, w := m.Speed(); r <= 0 || w <= 0 {
		t.Fatalf("expected positive speed before Dead, got r=%f w=%f", r, w)
	}

	m.Dead()
	dt1 := m.DeadTime()
	life1 := m.LifeDuration()
	if dt1.IsZero() || life1 <= 0 {
		t.Fatalf("invalid deadTime=%v life=%v", dt1, life1)
	}
	if r, w := m.Speed(); r != 0 || w != 0 {
		t.Fatalf("expected zero speed after Dead, got r=%f w=%f", r, w)
	}

	time.Sleep(20 * time.Millisecond)
	m.AddCount(128<<10, 128<<10)
	m.RecordSpeed()
	m.Dead()
	if r, w := m.Speed(); r != 0 || w != 0 {
		t.Fatalf("RecordSpeed after Dead must keep speed zero, got r=%f w=%f", r, w)
	}
	if !m.DeadTime().Equal(dt1) || m.LifeDuration() != life1 {
		t.Fatalf("second Dead() mutated deadTime/lifeDuration: dt=%v/%v life=%v/%v", dt1, m.DeadTime(), life1, m.LifeDuration())
	}
}

func TestMonitorConcurrentStress(t *testing.T) {
	ext := MustNewMonitor()
	m := MustNewMonitorWithExtension(ext)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				if id%2 == 0 {
					m.AddCount(1024, 0)
				} else {
					m.AddCount(0, 2048)
				}
				if i%100 == 0 {
					m.RecordSpeed()
					_, _ = m.Speed()
					m.RecordDelay(time.Duration(i) * time.Microsecond)
					_ = m.GetDelay()
					_ = m.Info()
				}
			}
		}(g)
	}
	wg.Wait()
	r, w := m.GetCount()
	er, ew := ext.GetCount()
	if r != 4*2000*1024 || w != 4*2000*2048 || er != r || ew != w {
		t.Fatalf("unexpected concurrent totals: m=(%d,%d) ext=(%d,%d)", r, w, er, ew)
	}
}

func BenchmarkMonitor_New(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m, err := NewMonitor()
		if err != nil {
			b.Fatal(err)
		}
		_ = m
	}
}

func BenchmarkMonitor_AddCount_Serial(b *testing.B) {
	m := MustNewMonitor()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		chunk := uint64(1024 + (i & 0x7fff))
		m.AddCount(chunk, 0)
		m.AddCount(0, chunk)
	}
}

func BenchmarkMonitor_AddCount_ParallelBidi(b *testing.B) {
	m := MustNewMonitor()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i uint64
		for pb.Next() {
			i++
			chunk := 1024 + (i & 0x7fff)
			if i&1 == 0 {
				m.AddCount(chunk, 0)
			} else {
				m.AddCount(0, chunk)
			}
		}
	})
}

func BenchmarkMonitor_Speed(b *testing.B) {
	m := MustNewMonitor()
	m.AddCount(uint64(64<<10), uint64(64<<10))
	m.RecordSpeed()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = m.Speed()
	}
}

func BenchmarkMonitor_RecordDelay(b *testing.B) {
	m := MustNewMonitor()
	d := 12 * time.Millisecond
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.RecordDelay(d)
	}
}

func BenchmarkMonitor_Info(b *testing.B) {
	m := MustNewMonitor()
	m.AddCount(uint64(128<<10), uint64(256<<10))
	m.RecordSpeed()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Info()
	}
}
