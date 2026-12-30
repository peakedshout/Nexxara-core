package gpool

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrNilTask indicates a nil task was submitted.
	ErrNilTask = errors.New("gpool: nil task")
	// ErrClosed indicates the pool is no longer accepting tasks.
	ErrClosed = errors.New("gpool: pool closed")
	// ErrQueueFull indicates the queue is full and submission cannot proceed immediately.
	ErrQueueFull = errors.New("gpool: queue full")
)

// QueuePolicy defines behavior when the queue is full.
type QueuePolicy int

const (
	// QueuePolicyBlock blocks submission until the queue accepts the task or context/pool closes.
	QueuePolicyBlock QueuePolicy = iota
	// QueuePolicyReject returns ErrQueueFull when the queue is full.
	QueuePolicyReject
)

// Options defines worker pool behavior.
type Options struct {
	MaxWorkers   int
	MinWorkers   int
	QueueSize    int
	IdleTimeout  time.Duration
	QueuePolicy  QueuePolicy
	PanicHandler func(any)
}

// DefaultOptions returns defaults suitable for runtime integration.
func DefaultOptions() Options {
	const maxWorkers = 32
	return Options{
		MaxWorkers:  maxWorkers,
		MinWorkers:  1,
		QueueSize:   maxWorkers * 8,
		IdleTimeout: 10 * time.Second,
		QueuePolicy: QueuePolicyBlock,
	}
}

// ZeroQueueOptions returns options that prioritize immediate backpressure.
func ZeroQueueOptions() Options {
	const maxWorkers = 32
	return Options{
		MaxWorkers:  maxWorkers,
		MinWorkers:  1,
		QueueSize:   0,
		IdleTimeout: 10 * time.Second,
		QueuePolicy: QueuePolicyBlock,
	}
}

// NonBlockingOptions returns options that reject when full.
func NonBlockingOptions() Options {
	const maxWorkers = 32
	return Options{
		MaxWorkers:  maxWorkers,
		MinWorkers:  1,
		QueueSize:   maxWorkers * 2,
		IdleTimeout: 10 * time.Second,
		QueuePolicy: QueuePolicyReject,
	}
}

// Stats represents a snapshot of pool state.
type Stats struct {
	Workers   int
	Submitted int64
	Completed int64
	Panics    int64
	Rejected  int64
	Queued    int64
	Running   int64
}

type task struct{ fn func() }

// Pool is a dynamically scaled goroutine worker pool.
//
// The pool is intended for runtime-side asynchronous work in runtime integration.
// It does not provide VM-safe parallel execution by itself.
type Pool struct {
	ctx    context.Context
	cancel context.CancelFunc

	opts Options

	taskCh chan task

	mu        sync.Mutex
	accepting bool
	closedCh  chan struct{}

	workersWG sync.WaitGroup
	workers   int32

	submitted atomic.Int64
	completed atomic.Int64
	panics    atomic.Int64
	rejected  atomic.Int64
	queued    atomic.Int64
	running   atomic.Int64

	stateCh chan struct{}
}

// New creates a new pool with validated options.
func New(ctx context.Context, opts Options) (*Pool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.MaxWorkers <= 0 {
		return nil, fmt.Errorf("gpool: invalid MaxWorkers=%d", opts.MaxWorkers)
	}
	if opts.MinWorkers < 0 {
		return nil, fmt.Errorf("gpool: invalid MinWorkers=%d", opts.MinWorkers)
	}
	if opts.MinWorkers > opts.MaxWorkers {
		return nil, fmt.Errorf("gpool: MinWorkers(%d) > MaxWorkers(%d)", opts.MinWorkers, opts.MaxWorkers)
	}
	if opts.QueueSize < 0 {
		return nil, fmt.Errorf("gpool: invalid QueueSize=%d", opts.QueueSize)
	}
	if opts.QueuePolicy < QueuePolicyBlock || opts.QueuePolicy > QueuePolicyReject {
		return nil, fmt.Errorf("gpool: invalid QueuePolicy=%d", opts.QueuePolicy)
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 10 * time.Second
	}

	pCtx, cancel := context.WithCancel(ctx)
	p := &Pool{
		ctx:       pCtx,
		cancel:    cancel,
		opts:      opts,
		taskCh:    make(chan task, opts.QueueSize),
		accepting: true,
		closedCh:  make(chan struct{}),
		stateCh:   make(chan struct{}, 1),
	}
	for i := 0; i < opts.MinWorkers; i++ {
		p.startWorker()
	}
	return p, nil
}

// NewDefault creates a pool with DefaultOptions.
func NewDefault(ctx context.Context) (*Pool, error) { return New(ctx, DefaultOptions()) }

// Submit submits a task according to queue policy.
func (p *Pool) Submit(ctx context.Context, fn func()) error {
	if fn == nil {
		p.rejected.Add(1)
		return ErrNilTask
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		p.rejected.Add(1)
		return err
	}
	if !p.isAccepting() {
		p.rejected.Add(1)
		return ErrClosed
	}
	p.tryScaleUp()
	t := task{fn: fn}
	if p.trySubmitFast(t) {
		return nil
	}
	if p.opts.QueuePolicy == QueuePolicyReject {
		p.rejected.Add(1)
		return ErrQueueFull
	}
	select {
	case <-ctx.Done():
		p.rejected.Add(1)
		return ctx.Err()
	case <-p.closedCh:
		p.rejected.Add(1)
		return ErrClosed
	case <-p.ctx.Done():
		p.rejected.Add(1)
		return ErrClosed
	case p.taskCh <- t:
		p.submitted.Add(1)
		p.queued.Add(1)
		p.notifyStateChange()
		return nil
	}
}

// SubmitTry tries to submit immediately without waiting for queue space.
func (p *Pool) SubmitTry(ctx context.Context, fn func()) error {
	if fn == nil {
		p.rejected.Add(1)
		return ErrNilTask
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		p.rejected.Add(1)
		return err
	}
	if !p.isAccepting() {
		p.rejected.Add(1)
		return ErrClosed
	}
	p.tryScaleUp()
	if p.trySubmitFast(task{fn: fn}) {
		return nil
	}
	select {
	case <-p.closedCh:
		p.rejected.Add(1)
		return ErrClosed
	case <-p.ctx.Done():
		p.rejected.Add(1)
		return ErrClosed
	default:
		p.rejected.Add(1)
		return ErrQueueFull
	}
}

// Close stops accepting new tasks.
func (p *Pool) Close() {
	p.mu.Lock()
	if p.accepting {
		p.accepting = false
		close(p.closedCh)
	}
	p.mu.Unlock()
}

// Shutdown stops accepting tasks and waits for workers according to timeout policy.
//
//   - timeout == 0: immediate forced stop, returns false.
//   - timeout < 0: wait indefinitely for drain, returns true on graceful stop.
//   - timeout > 0: wait until timeout for drain, false on forced stop.
func (p *Pool) Shutdown(timeout time.Duration) bool {
	p.Close()
	if timeout == 0 {
		p.cancel()
		p.workersWG.Wait()
		return false
	}
	if timeout < 0 {
		for {
			if p.drained() {
				p.cancel()
				p.workersWG.Wait()
				return true
			}
			if !p.waitStateChange(nil) {
				p.cancel()
				p.workersWG.Wait()
				return false
			}
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		if p.drained() {
			p.cancel()
			p.workersWG.Wait()
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			p.cancel()
			p.workersWG.Wait()
			return false
		}
		if !p.waitStateChange(&remaining) && p.drained() {
			p.cancel()
			p.workersWG.Wait()
			return true
		}
	}
}

// WaitIdle waits until queued and running tasks are both zero.
func (p *Pool) WaitIdle(timeout time.Duration) bool {
	if timeout == 0 {
		return p.drained()
	}
	if timeout < 0 {
		for {
			if p.drained() {
				return true
			}
			if !p.waitStateChange(nil) {
				return p.drained()
			}
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		if p.drained() {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return p.drained()
		}
		if !p.waitStateChange(&remaining) {
			return p.drained()
		}
	}
}

// Stats returns a snapshot of pool counters.
func (p *Pool) Stats() Stats {
	return Stats{
		Workers:   int(atomic.LoadInt32(&p.workers)),
		Submitted: p.submitted.Load(),
		Completed: p.completed.Load(),
		Panics:    p.panics.Load(),
		Rejected:  p.rejected.Load(),
		Queued:    p.queued.Load(),
		Running:   p.running.Load(),
	}
}

func (p *Pool) startWorker() {
	atomic.AddInt32(&p.workers, 1)
	p.workersWG.Add(1)
	go p.runWorker()
}

func (p *Pool) runWorker() {
	defer func() {
		atomic.AddInt32(&p.workers, -1)
		p.workersWG.Done()
		p.notifyStateChange()
	}()
	idleTimer := time.NewTimer(p.opts.IdleTimeout)
	defer idleTimer.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-idleTimer.C:
			if int(atomic.LoadInt32(&p.workers)) > p.opts.MinWorkers && p.queued.Load() == 0 {
				return
			}
			idleTimer.Reset(p.opts.IdleTimeout)
		case t := <-p.taskCh:
			if !idleTimer.Stop() {
				select {
				case <-idleTimer.C:
				default:
				}
			}
			p.queued.Add(-1)
			p.running.Add(1)
			p.notifyStateChange()
			func() {
				defer func() {
					if r := recover(); r != nil {
						p.panics.Add(1)
						if p.opts.PanicHandler != nil {
							p.opts.PanicHandler(r)
						}
					}
					p.running.Add(-1)
					p.completed.Add(1)
					p.notifyStateChange()
				}()
				t.fn()
			}()
			idleTimer.Reset(p.opts.IdleTimeout)
		}
	}
}

func (p *Pool) tryScaleUp() {
	workers := int(atomic.LoadInt32(&p.workers))
	if workers >= p.opts.MaxWorkers || p.queued.Load() < int64(workers) {
		return
	}
	p.mu.Lock()
	workers = int(atomic.LoadInt32(&p.workers))
	if workers < p.opts.MaxWorkers && p.queued.Load() >= int64(workers) {
		p.startWorker()
	}
	p.mu.Unlock()
}

func (p *Pool) trySubmitFast(t task) bool {
	select {
	case <-p.closedCh:
		p.rejected.Add(1)
		return false
	case <-p.ctx.Done():
		p.rejected.Add(1)
		return false
	case p.taskCh <- t:
		p.submitted.Add(1)
		p.queued.Add(1)
		p.notifyStateChange()
		return true
	default:
		return false
	}
}

func (p *Pool) isAccepting() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepting
}

func (p *Pool) drained() bool {
	return p.queued.Load() == 0 && p.running.Load() == 0
}

func (p *Pool) notifyStateChange() {
	select {
	case p.stateCh <- struct{}{}:
	default:
	}
}

func (p *Pool) waitStateChange(timeout *time.Duration) bool {
	if timeout == nil {
		select {
		case <-p.stateCh:
			return true
		case <-p.ctx.Done():
			return false
		}
	}
	t := time.NewTimer(*timeout)
	defer t.Stop()
	select {
	case <-p.stateCh:
		return true
	case <-p.ctx.Done():
		return false
	case <-t.C:
		return false
	}
}
