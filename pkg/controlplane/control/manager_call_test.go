package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/model"
)

// TestManagerCallLinkLogDoesNotHoldManagerLock verifies that waiting for a
// servant log stream does not block the manager global lock, otherwise link
// registration and other manager operations can deadlock.
func TestManagerCallLinkLogDoesNotHoldManagerLock(t *testing.T) {
	ctx, cl := context.WithCancelCause(context.Background())
	defer cl(model.ErrManagerClosed)

	m := &Manager{
		ctx: ctx,
		cl:  cl,
	}
	unitCtx, unitCl := context.WithCancelCause(ctx)
	defer unitCl(model.ErrServantClosed)
	unit := &linkUnit{
		m:       m,
		path:    "svc.json",
		ctx:     unitCtx,
		cl:      unitCl,
		linkCtx: context.Background(),
	}
	m.linkList = []*linkUnit{unit}

	errCh := make(chan error, 1)
	go func() {
		_, err := m.CallLinkLog(unit.path)
		errCh <- err
	}()

	deadline := time.Now().Add(300 * time.Millisecond)
	for {
		unit.mux.Lock()
		ready := unit.logCh != nil
		unit.mux.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CallLinkLog did not prepare log channel in time")
		}
		time.Sleep(5 * time.Millisecond)
	}

	locked := make(chan struct{})
	go func() {
		m.linkMux.Lock()
		m.linkMux.Unlock() //nolint:staticcheck // intentionally verifying mutex is not held while waiting
		close(locked)
	}()

	select {
	case <-locked:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("manager link mutex remained blocked while waiting for link")
	}

	cl(model.ErrManagerClosed)

	select {
	case err := <-errCh:
		if !errors.Is(err, model.ErrManagerClosed) {
			t.Fatalf("CallLinkLog error = %v, want %v", err, model.ErrManagerClosed)
		}
	case <-time.After(time.Second):
		t.Fatal("CallLinkLog did not return after link context closed")
	}
}
