package ticker

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestNewTicker(t *testing.T) {
	tr := NewTicker(context.Background())
	defer tr.Stop()
	did := ""
	var didMux sync.RWMutex
	setDid := func(id string) {
		didMux.Lock()
		did = id
		didMux.Unlock()
	}
	getDid := func() string {
		didMux.RLock()
		id := did
		didMux.RUnlock()
		return id
	}
	go func() {
		time.Sleep(1 * time.Second)
		tr.Record(getDid())
	}()
	to := tr.DelayOnce(context.Background(), func(id string) error {
		setDid(id)
		return nil
	})
	fmt.Println(to)
	go func() {
		for i := 0; i < 3; i++ {
			time.Sleep(1 * time.Second)
			tr.Record(getDid())
		}
		time.Sleep(1 * time.Second)
		tr.Stop()
	}()
	ch := tr.DelayTick(context.Background(), 0*time.Second, func(id string) error {
		setDid(id)
		return nil
	})
	for one := range ch {
		fmt.Println(one)
	}
}

func TestTicker_DelayTickEmitsTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	tr := NewTicker(ctx)
	defer tr.Stop()

	ch := tr.DelayTick(ctx, 20*time.Millisecond, func(id string) error {
		// Intentionally do not call tr.Record(id) to simulate a blackholed/unresponsive peer.
		return nil
	})
	timeouts := 0
	for td := range ch {
		if td < 0 {
			timeouts++
			if timeouts >= 3 {
				return
			}
		}
	}
	t.Fatalf("expected at least 3 timeout (-1) ticks from DelayTick, got %d", timeouts)
}
