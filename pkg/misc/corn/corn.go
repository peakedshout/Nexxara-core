package corn

import (
	"container/heap"
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// NewCornCtx creates a lightweight in-memory scheduler bound to ctx.
//
// Tasks are executed by a single internal goroutine in due-time order.
// When ctx is canceled, the scheduler stops accepting and running tasks.
func NewCornCtx(ctx context.Context) *CornCtx {
	if ctx == nil {
		ctx = context.Background()
	}
	cCtx, cancel := context.WithCancel(ctx)

	cc := &CornCtx{
		ctx:    cCtx,
		cancel: cancel,
		// Use a buffered queue to avoid cyclic waiting when callbacks
		// register new delayed tasks.
		taskCh: make(chan *cornTaskUnit, 1),
		// stopCh is also buffered for the same reason as taskCh:
		// callbacks may trigger clearTimeout/clearInterval, and buffering
		// prevents mutual blocking while the scheduler waits for callback return.
		stopCh:  make(chan int64, 1),
		tasks:   make(cornTasks, 0, 32),
		taskID:  make(map[int64]*cornTaskUnit, 32),
		stateCh: make(chan struct{}, 1),
		doneCh:  make(chan struct{}),
	}
	heap.Init(&cc.tasks)
	go cc.async()
	return cc
}

type CornCtx struct {
	ctx    context.Context
	cancel context.CancelFunc
	taskCh chan *cornTaskUnit
	stopCh chan int64
	idSeq  atomic.Int64
	tasks  cornTasks
	taskID map[int64]*cornTaskUnit

	mu      sync.Mutex
	pending int
	stateCh chan struct{}
	doneCh  chan struct{}
}

// TaskHandle is a handle of a submitted task that can be canceled later.
type TaskHandle struct {
	cc *CornCtx
	id int64
}

// ID returns the task ID associated with the handle.
func (h TaskHandle) ID() int64 {
	return h.id
}

// Cancel cancels the task associated with the handle.
func (h TaskHandle) Cancel() bool {
	if h.cc == nil {
		return false
	}
	return h.cc.Cancel(h.id)
}

// ScheduleAt schedules fn to run at absolute time t.
// It returns false when the scheduler is closed or fn is nil.
func (cc *CornCtx) ScheduleAt(t time.Time, fn func()) bool {
	return cc.pushT(t, fn)
}

// ScheduleAtID schedules fn to run at absolute time t and returns the task ID.
func (cc *CornCtx) ScheduleAtID(t time.Time, fn func()) (int64, bool) {
	return cc.pushTID(t, fn)
}

// ScheduleAtHandle schedules fn to run at absolute time t and returns a task handle.
func (cc *CornCtx) ScheduleAtHandle(t time.Time, fn func()) (TaskHandle, bool) {
	id, ok := cc.pushTID(t, fn)
	if !ok {
		return TaskHandle{}, false
	}
	return TaskHandle{cc: cc, id: id}, true
}

// ScheduleAfter schedules fn to run after td.
// It returns false when the scheduler is closed or fn is nil.
func (cc *CornCtx) ScheduleAfter(td time.Duration, fn func()) bool {
	return cc.pushTD(td, fn)
}

// ScheduleAfterID schedules fn to run after td and returns the task ID.
func (cc *CornCtx) ScheduleAfterID(td time.Duration, fn func()) (int64, bool) {
	return cc.pushTDID(td, fn)
}

// ScheduleAfterHandle schedules fn to run after td and returns a task handle.
func (cc *CornCtx) ScheduleAfterHandle(td time.Duration, fn func()) (TaskHandle, bool) {
	id, ok := cc.pushTDID(td, fn)
	if !ok {
		return TaskHandle{}, false
	}
	return TaskHandle{cc: cc, id: id}, true
}

// Cancel cancels a scheduled task by task ID.
func (cc *CornCtx) Cancel(id int64) bool {
	return cc.stop(id)
}

// Close closes the scheduler immediately and stops accepting new tasks.
func (cc *CornCtx) Close() {
	cc.cancel()
}

// Shutdown gracefully shuts down the scheduler.
//
// It first waits for accepted tasks to finish. If timeout is reached,
// it force-closes and returns false.
// timeout == 0 means immediate forced shutdown.
// timeout < 0 means wait indefinitely until accepted tasks finish.
func (cc *CornCtx) Shutdown(timeout time.Duration) bool {
	if timeout == 0 {
		cc.cancel()
		<-cc.doneCh
		return false
	}

	if timeout < 0 {
		_ = cc.WaitAll(-1)
		cc.cancel()
		<-cc.doneCh
		return true
	}

	if !cc.WaitAll(timeout) {
		cc.cancel()
		<-cc.doneCh
		return false
	}

	cc.cancel()
	return cc.WaitDone(timeout)
}

// pushT schedules fn to run at absolute time t.
// It returns false when scheduler context is canceled or fn is nil.
func (cc *CornCtx) pushT(t time.Time, fn func()) bool {
	_, ok := cc.pushTID(t, fn)
	return ok
}

// pushTID schedules fn to run at absolute time t and returns the task ID.
func (cc *CornCtx) pushTID(t time.Time, fn func()) (int64, bool) {
	if fn == nil {
		return 0, false
	}
	if cc.ctx.Err() != nil {
		return 0, false
	}
	id := cc.idSeq.Add(1)

	select {
	case <-cc.ctx.Done():
		return 0, false
	case cc.taskCh <- &cornTaskUnit{
		id: id,
		t:  t,
		fn: fn,
	}:
		cc.changePending(1)
		return id, true
	}
}

// pushTD schedules fn to run after td.
// It returns false when scheduler context is canceled or fn is nil.
func (cc *CornCtx) pushTD(td time.Duration, fn func()) bool {
	_, ok := cc.pushTDID(td, fn)
	return ok
}

// pushTDID schedules fn to run after td and returns the task ID.
func (cc *CornCtx) pushTDID(td time.Duration, fn func()) (int64, bool) {
	if fn == nil {
		return 0, false
	}
	if cc.ctx.Err() != nil {
		return 0, false
	}
	id := cc.idSeq.Add(1)

	select {
	case <-cc.ctx.Done():
		return 0, false
	case cc.taskCh <- &cornTaskUnit{
		id: id,
		t:  time.Now().Add(td),
		fn: fn,
	}:
		cc.changePending(1)
		return id, true
	}
}

// stop cancels a scheduled task by task ID.
// It returns true only when the cancel request enters the scheduler queue.
func (cc *CornCtx) stop(id int64) bool {
	if id <= 0 {
		return false
	}
	if cc.ctx.Err() != nil {
		return false
	}

	select {
	case <-cc.ctx.Done():
		return false
	case cc.stopCh <- id:
		return true
	}
}

// WaitAll waits until all accepted tasks are completed.
// timeout == 0 performs a single non-blocking state check.
// timeout < 0 waits indefinitely.
func (cc *CornCtx) WaitAll(timeout time.Duration) bool {
	if timeout == 0 {
		return cc.pendingCount() == 0
	}
	if timeout < 0 {
		for {
			if cc.pendingCount() == 0 {
				return true
			}
			if !cc.waitStateChange(nil) {
				return cc.pendingCount() == 0
			}
		}
	}

	deadline := time.Now().Add(timeout)
	for {
		if cc.pendingCount() == 0 {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return cc.pendingCount() == 0
		}
		if !cc.waitStateChange(&remaining) {
			return cc.pendingCount() == 0
		}
	}
}

// WaitIdle waits for no pending tasks and keeps idle for an idle window.
// timeout == 0 performs a single non-blocking state check.
// timeout < 0 waits indefinitely.
func (cc *CornCtx) WaitIdle(idle, timeout time.Duration) bool {
	if idle <= 0 {
		return cc.WaitAll(timeout)
	}
	if timeout == 0 {
		// Non-blocking check: return true only when there is no pending task,
		// without waiting for the idle window.
		return cc.pendingCount() == 0
	}

	checkIdleWindow := func() bool {
		if cc.pendingCount() != 0 {
			return false
		}
		t := time.NewTimer(idle)
		defer t.Stop()
		select {
		case <-t.C:
			return cc.pendingCount() == 0
		case <-cc.stateCh:
			return false
		case <-cc.doneCh:
			return true
		}
	}

	if timeout < 0 {
		for {
			if checkIdleWindow() {
				return true
			}
			if !cc.waitStateChange(nil) {
				return checkIdleWindow()
			}
		}
	}

	deadline := time.Now().Add(timeout)
	for {
		if checkIdleWindow() {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		if !cc.waitStateChange(&remaining) {
			return checkIdleWindow()
		}
	}
}

// WaitDone waits for the scheduler goroutine to fully exit.
// timeout == 0 performs a single non-blocking check.
// timeout < 0 waits indefinitely.
func (cc *CornCtx) WaitDone(timeout time.Duration) bool {
	if timeout == 0 {
		select {
		case <-cc.doneCh:
			return true
		default:
			return false
		}
	}
	if timeout < 0 {
		<-cc.doneCh
		return true
	}

	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-cc.doneCh:
		return true
	case <-t.C:
		return false
	}
}

// WaitDoneAndCancel waits for exit first; if timeout occurs, it cancels
// the scheduler and then blocks until full exit.
func (cc *CornCtx) WaitDoneAndCancel(timeout time.Duration) bool {
	if cc.WaitDone(timeout) {
		return true
	}
	cc.cancel()
	<-cc.doneCh
	return false
}

func (cc *CornCtx) async() {
	defer close(cc.doneCh)

	tr := time.NewTimer(time.Hour)
	defer tr.Stop()
	if !tr.Stop() {
		select {
		case <-tr.C:
		default:
		}
	}

	var timerCh <-chan time.Time
	var task *cornTaskUnit
	stopped := make(map[int64]struct{})
	closing := false
	for {
		if closing && cc.pendingCount() == 0 {
			return
		}

		task = cc.peek()
		if task == nil {
			timerCh = nil
		} else {
			d := time.Until(task.t)
			if d < 0 {
				d = 0
			}
			resetTimer(tr, d)
			timerCh = tr.C
		}

		select {
		case <-timerCh:
			for {
				task = cc.peek()
				if task == nil || task.t.After(time.Now()) {
					break
				}
				task = cc.pop()
				if task != nil {
					delete(cc.taskID, task.id)
				}
				if _, ok := stopped[task.id]; ok {
					delete(stopped, task.id)
					cc.changePending(-1)
					continue
				}
				if task != nil && task.fn != nil {
					runTask(task.fn)
				}
				cc.changePending(-1)
			}
		case task = <-cc.taskCh:
			if _, ok := stopped[task.id]; ok {
				delete(stopped, task.id)
				cc.changePending(-1)
				continue
			}
			heap.Push(&cc.tasks, task)
			cc.taskID[task.id] = task
		case id := <-cc.stopCh:
			if task, ok := cc.taskID[id]; ok && task.index >= 0 {
				heap.Remove(&cc.tasks, task.index)
				delete(cc.taskID, id)
				cc.changePending(-1)
				continue
			}
			stopped[id] = struct{}{}
		case <-cc.ctx.Done():
			closing = true
		}
	}
}

func (cc *CornCtx) changePending(delta int) {
	cc.mu.Lock()
	cc.pending += delta
	if cc.pending < 0 {
		cc.pending = 0
	}
	cc.mu.Unlock()
	cc.notifyStateChange()
}

func (cc *CornCtx) pendingCount() int {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.pending
}

func (cc *CornCtx) notifyStateChange() {
	select {
	case cc.stateCh <- struct{}{}:
	default:
	}
}

func (cc *CornCtx) waitStateChange(timeout *time.Duration) bool {
	if timeout == nil {
		select {
		case <-cc.stateCh:
			return true
		case <-cc.doneCh:
			return false
		}
	}
	t := time.NewTimer(*timeout)
	defer t.Stop()
	select {
	case <-cc.stateCh:
		return true
	case <-cc.doneCh:
		return false
	case <-t.C:
		return false
	}
}

func (cc *CornCtx) peek() *cornTaskUnit {
	if len(cc.tasks) == 0 {
		return nil
	}
	return cc.tasks[0]
}

func (cc *CornCtx) pop() *cornTaskUnit {
	if len(cc.tasks) == 0 {
		return nil
	}
	return heap.Pop(&cc.tasks).(*cornTaskUnit)
}

func resetTimer(tr *time.Timer, d time.Duration) {
	if !tr.Stop() {
		select {
		case <-tr.C:
		default:
		}
	}
	tr.Reset(d)
}

func runTask(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			// At minimum, log panic information.
			log.Printf("Task panic recovered: %v", r)
		}
	}()
	fn()
}

type cornTaskUnit struct {
	id    int64
	t     time.Time
	fn    func()
	index int
}

type cornTasks []*cornTaskUnit

// Len returns the number of elements in the task heap.
func (c *cornTasks) Len() int {
	return len(*c)
}

// Less compares due time order of two tasks.
func (c *cornTasks) Less(i, j int) bool {
	return (*c)[i].t.Before((*c)[j].t)
}

// Swap swaps two tasks and updates their indexes.
func (c *cornTasks) Swap(i, j int) {
	(*c)[i], (*c)[j] = (*c)[j], (*c)[i]
	(*c)[i].index = i
	(*c)[j].index = j
}

// Push appends one task element to the heap tail.
func (c *cornTasks) Push(x any) {
	task := x.(*cornTaskUnit)
	task.index = len(*c)
	*c = append(*c, task)
}

// Pop removes one task element from the heap tail.
func (c *cornTasks) Pop() (v any) {
	old := *c
	n := len(old)
	v = old[n-1]
	if task, ok := v.(*cornTaskUnit); ok {
		task.index = -1
	}
	next := old[:n-1]

	// Release oversized backing array after burst traffic
	// to avoid retaining large memory during low traffic.
	if cap(next) > 4096 && len(next)*4 < cap(next) {
		shrink := make(cornTasks, len(next))
		copy(shrink, next)
		*c = shrink
		return
	}

	*c = next
	return
}
