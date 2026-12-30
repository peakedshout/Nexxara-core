package ctxtool

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

func TestContextsWithCancelAndCause(t *testing.T) {
	parent, pCancel := context.WithCancel(context.Background())
	defer pCancel()
	side, sCancel := context.WithCancel(context.Background())

	merged, mCancel := ContextsWithCancel(parent, side)
	defer mCancel()
	if Disable(merged) {
		t.Fatal("merged ctx should be active")
	}
	sCancel()
	if err := Wait(merged); err == nil {
		t.Fatal("expected merged ctx to cancel when side ctx cancels")
	}
	var nilCtx context.Context
	if !Disable(merged) || !Disable(nilCtx) {
		t.Fatal("Disable should return true for canceled or nil ctx")
	}

	causeErr := errors.New("custom-cause")
	c1, cl1 := context.WithCancelCause(context.Background())
	merged2, mcl2 := ContextsWithCancelCause(context.Background(), c1)
	defer mcl2(nil)
	cl1(causeErr)
	<-merged2.Done()
	if !errors.Is(merged2.Err(), causeErr) {
		t.Fatalf("expected cause %v, got %v", causeErr, merged2.Err())
	}
}

func TestWaitFuncGWaitFuncAndRunTimerFunc(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var called atomic.Bool
	GWaitFunc(ctx, func() { called.Store(true) })
	cancel()

	deadline := time.Now().Add(2 * time.Second)
	for !called.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !called.Load() {
		t.Fatal("expected GWaitFunc callback to execute on cancel")
	}

	var ticks atomic.Int32
	tCtx, tCancel := context.WithCancel(context.Background())
	err := RunTimerFunc(tCtx, 15*time.Millisecond, func(context.Context) error {
		if ticks.Add(1) >= 3 {
			tCancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || ticks.Load() < 3 {
		t.Fatalf("unexpected RunTimerFunc result: ticks=%d err=%v", ticks.Load(), err)
	}

	// RcTry probe on closed pipe.
	pr, pw := io.Pipe()
	_ = pw.Close()
	if err := RcTry(pr); err == nil {
		t.Fatal("expected RcTry to detect closed pipe")
	}
	if err := RcTry(nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected ErrClosedPipe for nil rc, got %v", err)
	}
}
