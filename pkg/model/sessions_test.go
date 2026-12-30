package model

import (
	"sync"
	"testing"
	"time"
)

func TestNextLocalSessionID_UniqueMonotonicAndJSSafe(t *testing.T) {
	const (
		goroutines = 8
		perWorker  = 200
		maxSafeJS  = uint64(1)<<53 - 1
	)
	var (
		mu   sync.Mutex
		seen = make(map[uint64]struct{}, goroutines*perWorker)
		wg   sync.WaitGroup
	)
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			local := make([]uint64, 0, perWorker)
			for i := 0; i < perWorker; i++ {
				id := NextLocalSessionID()
				if id == 0 || id > maxSafeJS {
					t.Errorf("session ID %d out of JS-safe positive range", id)
				}
				local = append(local, id)
			}
			mu.Lock()
			for _, id := range local {
				if _, dup := seen[id]; dup {
					t.Errorf("duplicate session ID %d", id)
				}
				seen[id] = struct{}{}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != goroutines*perWorker {
		t.Fatalf("expected %d unique session IDs, got %d", goroutines*perWorker, len(seen))
	}
}

func TestSessionRateMeter_JitterImmuneAndAccurate(t *testing.T) {
	t0 := time.Now()
	var m SessionRateMeter
	m.Init(t0)

	// 1. Sub-second startup clamp: 1 MiB in 50ms clamps denominator to 250ms -> 4 MiB/s (no 20 MiB/s spike).
	rx, tx := m.Sample(t0.Add(50*time.Millisecond), 1<<20, 256<<10)
	if rx != 4<<20 || tx != 1<<20 {
		t.Fatalf("expected startup clamped rate 4MiB/s rx & 1MiB/s tx, got rx=%d tx=%d", rx, tx)
	}

	// 2. Steady 5 MiB/s download & 1 MiB/s upload polled every 2s.
	const (
		rxRate = 5 << 20
		txRate = 1 << 20
	)
	rx, tx = m.Sample(t0.Add(2*time.Second), 2*rxRate, 2*txRate)
	if rx != rxRate || tx != txRate {
		t.Fatalf("t=2s: expected %d/%d, got %d/%d", rxRate, txRate, rx, tx)
	}

	// 3. Multi-tab concurrent poll 50ms later must NOT collapse dt or drop rate to 0.
	rx, tx = m.Sample(t0.Add(2050*time.Millisecond), 2*rxRate+rxRate/20, 2*txRate+txRate/20)
	if rx < rxRate-1024 || rx > rxRate+1024 || tx < txRate-1024 || tx > txRate+1024 {
		t.Fatalf("t=2.05s multi-tab poll: expected ~%d/%d, got %d/%d", rxRate, txRate, rx, tx)
	}

	// 4. Next 2s poll at t=4s advances window cleanly.
	rx, tx = m.Sample(t0.Add(4*time.Second), 4*rxRate, 4*txRate)
	if rx != rxRate || tx != txRate {
		t.Fatalf("t=4s: expected %d/%d, got %d/%d", rxRate, txRate, rx, tx)
	}

	// 5. Traffic stops at t=4s -> t=6s sample drops cleanly to 0 B/s.
	rx, tx = m.Sample(t0.Add(6*time.Second), 4*rxRate, 4*txRate)
	if rx != 0 || tx != 0 {
		t.Fatalf("t=6s idle: expected 0/0, got %d/%d", rx, tx)
	}
}

func BenchmarkSessionRateMeterSample(b *testing.B) {
	now := time.Now()
	var m SessionRateMeter
	m.Init(now)
	b.ReportAllocs()
	b.ResetTimer()
	var bytes uint64
	for b.Loop() {
		bytes += 65536
		now = now.Add(2 * time.Second)
		_, _ = m.Sample(now, bytes, bytes/4)
	}
}
