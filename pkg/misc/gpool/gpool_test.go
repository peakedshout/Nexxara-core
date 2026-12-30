package gpool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewRejectsInvalidOptions(t *testing.T) {
	ctx := context.Background()
	if _, err := New(ctx, Options{MaxWorkers: 0, MinWorkers: 0, QueueSize: 1, IdleTimeout: time.Second, QueuePolicy: QueuePolicyBlock}); err == nil {
		t.Fatal("expected invalid MaxWorkers error")
	}
	if _, err := New(ctx, Options{MaxWorkers: 1, MinWorkers: 2, QueueSize: 1, IdleTimeout: time.Second, QueuePolicy: QueuePolicyBlock}); err == nil {
		t.Fatal("expected MinWorkers > MaxWorkers error")
	}
	if _, err := New(ctx, Options{MaxWorkers: 1, MinWorkers: 1, QueueSize: 1, IdleTimeout: time.Second, QueuePolicy: QueuePolicy(99)}); err == nil {
		t.Fatal("expected invalid QueuePolicy error")
	}
}

func TestSubmitExecutesTasksAndStats(t *testing.T) {
	p, err := New(context.Background(), Options{MaxWorkers: 4, MinWorkers: 1, QueueSize: 32, IdleTimeout: 100 * time.Millisecond, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(time.Second)

	const n = 32
	var counter atomic.Int64
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		if err := p.Submit(context.Background(), func() {
			counter.Add(1)
			wg.Done()
		}); err != nil {
			t.Fatalf("Submit failed at %d: %v", i, err)
		}
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting tasks")
	}
	if got := counter.Load(); got != n {
		t.Fatalf("unexpected counter: got %d want %d", got, n)
	}
	stats := p.Stats()
	if stats.Submitted != n || stats.Completed != n {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestSubmitRejectPolicyReturnsQueueFull(t *testing.T) {
	p, err := New(context.Background(), Options{MaxWorkers: 1, MinWorkers: 1, QueueSize: 1, IdleTimeout: time.Second, QueuePolicy: QueuePolicyReject})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(time.Second)

	block := make(chan struct{})
	started := make(chan struct{}, 1)
	if err := p.Submit(context.Background(), func() {
		started <- struct{}{}
		<-block
	}); err != nil {
		t.Fatalf("first submit failed: %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first task should start")
	}
	if err := p.Submit(context.Background(), func() {}); err != nil {
		t.Fatalf("second submit failed: %v", err)
	}
	if err := p.Submit(context.Background(), func() {}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
	close(block)
}

func TestSubmitTryReturnsQueueFullWhenBusy(t *testing.T) {
	p, err := New(context.Background(), Options{MaxWorkers: 1, MinWorkers: 1, QueueSize: 1, IdleTimeout: time.Second, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(time.Second)

	block := make(chan struct{})
	started := make(chan struct{}, 1)
	if err := p.Submit(context.Background(), func() {
		started <- struct{}{}
		<-block
	}); err != nil {
		t.Fatalf("first submit failed: %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first task should start")
	}
	if err := p.Submit(context.Background(), func() {}); err != nil {
		t.Fatalf("second submit failed: %v", err)
	}
	if err := p.SubmitTry(context.Background(), func() {}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
	close(block)
}

func TestCloseAndShutdownSemantics(t *testing.T) {
	p, err := NewDefault(context.Background())
	if err != nil {
		t.Fatalf("NewDefault failed: %v", err)
	}
	p.Close()
	if err := p.Submit(context.Background(), func() {}); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
	if ok := p.Shutdown(time.Second); !ok {
		t.Fatal("expected graceful shutdown")
	}

	p2, err := New(context.Background(), Options{MaxWorkers: 1, MinWorkers: 1, QueueSize: 8, IdleTimeout: 100 * time.Millisecond, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	started := make(chan struct{}, 1)
	if err := p2.Submit(context.Background(), func() {
		started <- struct{}{}
		time.Sleep(100 * time.Millisecond)
	}); err != nil {
		t.Fatalf("submit failed: %v", err)
	}
	<-started
	if ok := p2.Shutdown(0); ok {
		t.Fatal("expected forced shutdown to return false")
	}
}

func TestWaitIdleAndPanicRecovery(t *testing.T) {
	p, err := New(context.Background(), Options{MaxWorkers: 2, MinWorkers: 1, QueueSize: 8, IdleTimeout: 100 * time.Millisecond, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(time.Second)

	if !p.WaitIdle(0) {
		t.Fatal("new pool should be idle")
	}
	if err := p.Submit(context.Background(), func() { panic("boom") }); err != nil {
		t.Fatalf("submit panic task failed: %v", err)
	}
	if err := p.Submit(context.Background(), func() { time.Sleep(30 * time.Millisecond) }); err != nil {
		t.Fatalf("submit normal task failed: %v", err)
	}
	if p.WaitIdle(5 * time.Millisecond) {
		t.Fatal("wait idle should timeout while running")
	}
	if !p.WaitIdle(time.Second) {
		t.Fatal("wait idle should eventually succeed")
	}
	if p.Stats().Panics == 0 {
		t.Fatal("panic counter should be greater than zero")
	}
}

func TestOptionsAndSubmitErrorBranches(t *testing.T) {
	if DefaultOptions().QueuePolicy != QueuePolicyBlock {
		t.Fatal("default options queue policy mismatch")
	}
	if ZeroQueueOptions().QueueSize != 0 {
		t.Fatal("zero queue options mismatch")
	}
	if NonBlockingOptions().QueuePolicy != QueuePolicyReject {
		t.Fatal("non-blocking options queue policy mismatch")
	}

	panicCalled := atomic.Bool{}
	p, err := New(context.Background(), Options{
		MaxWorkers:  1,
		MinWorkers:  1,
		QueueSize:   1,
		IdleTimeout: 100 * time.Millisecond,
		QueuePolicy: QueuePolicyBlock,
		PanicHandler: func(v any) {
			_ = v
			panicCalled.Store(true)
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer p.Shutdown(time.Second)

	if err = p.Submit(context.Background(), nil); !errors.Is(err, ErrNilTask) {
		t.Fatalf("expected ErrNilTask, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = p.Submit(ctx, func() {}); err == nil {
		t.Fatal("expected canceled context error")
	}

	if err = p.Submit(context.Background(), func() { panic("boom") }); err != nil {
		t.Fatalf("submit panic task failed: %v", err)
	}
	if !p.WaitIdle(time.Second) {
		t.Fatal("pool should become idle")
	}
	if !panicCalled.Load() {
		t.Fatal("panic handler should be called")
	}

	p.Close()
	if err = p.SubmitTry(context.Background(), func() {}); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
}

func TestShutdownAndWaitIdleNegativeTimeout(t *testing.T) {
	p, err := New(context.Background(), Options{MaxWorkers: 1, MinWorkers: 1, QueueSize: 4, IdleTimeout: 100 * time.Millisecond, QueuePolicy: QueuePolicyBlock})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if err = p.Submit(context.Background(), func() {}); err != nil {
		t.Fatalf("submit failed: %v", err)
	}
	if !p.WaitIdle(-1) {
		t.Fatal("wait idle with negative timeout should wait until drained")
	}
	if !p.Shutdown(-1) {
		t.Fatal("shutdown with negative timeout should be graceful")
	}
}
