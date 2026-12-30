package bio

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

// Broadcast fans out byte stream writes to registered listeners.
type Broadcast struct {
	listener  sync.Map
	spokesman chan []byte
	count     int64
	ctx       context.Context
	cancel    context.CancelFunc
	errMu     sync.RWMutex
	closeErr  error
	closeOnce sync.Once
}

// NewBroadcastWithReader builds a Broadcast and forwards data read from r.
func NewBroadcastWithReader(r io.Reader, size int) *Broadcast {
	bc := NewBroadcast()
	go func() {
		for {
			buf := make([]byte, size)
			n, err := r.Read(buf)
			if err != nil {
				_ = bc.CloseErr(err)
				return
			}
			select {
			case bc.spokesman <- buf[:n]:
			case <-bc.ctx.Done():
				return
			}
		}
	}()
	return bc
}

// NewBroadcast creates an empty Broadcast.
func NewBroadcast() *Broadcast {
	bc := &Broadcast{
		spokesman: make(chan []byte),
		count:     0,
	}
	bc.ctx, bc.cancel = context.WithCancel(context.Background())

	go func() {
		for {
			select {
			case data := <-bc.spokesman:
				bc.allRWCopy(data)
			case <-bc.ctx.Done():
				return
			}
		}
	}()
	return bc
}

// Write publishes bytes to all current listeners.
func (bc *Broadcast) Write(b []byte) (n int, err error) {
	data := append([]byte(nil), b...)
	select {
	case bc.spokesman <- data:
		return len(b), nil
	case <-bc.ctx.Done():
		return 0, bc.Err()
	}
}

// SetListener registers one listener and returns its id.
func (bc *Broadcast) SetListener(wc io.WriteCloser) int64 {
	id := atomic.AddInt64(&bc.count, 1)
	bc.listener.Store(id, wc)
	return id
}

// DelListener removes listener by id.
func (bc *Broadcast) DelListener(id int64) {
	bc.listener.Delete(id)
}

// DelAndCloseListener removes and closes listener by id.
func (bc *Broadcast) DelAndCloseListener(id int64) {
	a, ok := bc.listener.LoadAndDelete(id)
	if ok {
		a.(io.WriteCloser).Close()
	}
}

func (bc *Broadcast) allRWCopy(b []byte) {
	bc.listener.Range(func(key, value any) bool {
		if _, err := value.(io.WriteCloser).Write(b); err != nil {
			bc.listener.Delete(key)
			value.(io.WriteCloser).Close()
		}
		return true
	})
}

// CloseErr closes broadcast with explicit error cause.
func (bc *Broadcast) CloseErr(err error) error {
	bc.closeOnce.Do(func() {
		if err == nil {
			err = errors.New("broadcast closed")
		}
		bc.errMu.Lock()
		bc.closeErr = err
		bc.errMu.Unlock()
		bc.cancel()
		bc.listener.Range(func(key, value any) bool {
			bc.listener.Delete(key)
			_ = value.(io.WriteCloser).Close()
			return true
		})
	})
	return bc.Err()
}

// Close closes broadcast with default error.
func (bc *Broadcast) Close() error {
	return bc.CloseErr(nil)
}

// Err returns broadcast close error.
func (bc *Broadcast) Err() error {
	bc.errMu.RLock()
	defer bc.errMu.RUnlock()
	return bc.closeErr
}
