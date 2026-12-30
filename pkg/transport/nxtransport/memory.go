package nxtransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// MemoryMesh is an in-memory, full-duplex, half-close-capable Transport used for
// testing, PoCs, and single-process virtual links without binding OS sockets.
type MemoryMesh struct {
	mu        sync.RWMutex
	listeners map[string]*memoryListener
	closed    bool
}

// NewMemoryMesh creates a new in-memory transport mesh.
func NewMemoryMesh() *MemoryMesh {
	return &MemoryMesh{
		listeners: make(map[string]*memoryListener),
	}
}

// DialStream opens a bidirectional half-close-capable pipe stream to the
// listener registered under opts.Target (falling back to opts.EndpointKey or opts.Backend).
func (m *MemoryMesh) DialStream(ctx context.Context, opts DialOptions) (StreamConn, error) {
	target := opts.Target
	if target == "" {
		target = opts.EndpointKey
	}
	if target == "" {
		target = opts.Backend
	}
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return nil, net.ErrClosed
	}
	ln, ok := m.listeners[target]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("nxtransport memory mesh: target %q not listening", target)
	}

	cSide, sSide := newHalfClosePipePair(
		memoryAddr("client:"+opts.InstanceID),
		memoryAddr("server:"+target),
	)
	select {
	case <-ctx.Done():
		_ = cSide.Close()
		_ = sSide.Close()
		return nil, ctx.Err()
	case <-ln.closedCh:
		_ = cSide.Close()
		_ = sSide.Close()
		return nil, net.ErrClosed
	case ln.acceptCh <- sSide:
		return cSide, nil
	}
}

// ListenStream registers a virtual listener under opts.EndpointKey (falling back to opts.Backend or opts.InstanceID).
func (m *MemoryMesh) ListenStream(ctx context.Context, opts ListenOptions) (net.Listener, error) {
	key := opts.EndpointKey
	if key == "" {
		key = opts.Backend
	}
	if key == "" {
		key = opts.InstanceID
	}
	if key == "" {
		return nil, errors.New("nxtransport memory mesh: empty listen key")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	if _, exists := m.listeners[key]; exists {
		return nil, fmt.Errorf("nxtransport memory mesh: key %q already listening", key)
	}
	ln := &memoryListener{
		mesh:     m,
		key:      key,
		addr:     memoryAddr("server:" + key),
		acceptCh: make(chan StreamConn, 64),
		closedCh: make(chan struct{}),
	}
	m.listeners[key] = ln
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = ln.Close()
			case <-ln.closedCh:
			}
		}()
	}
	return ln, nil
}

// Close shuts down the mesh and all active listeners.
func (m *MemoryMesh) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	lns := make([]*memoryListener, 0, len(m.listeners))
	for _, ln := range m.listeners {
		lns = append(lns, ln)
	}
	m.listeners = make(map[string]*memoryListener)
	m.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}
	return nil
}

type memoryListener struct {
	mesh      *MemoryMesh
	key       string
	addr      net.Addr
	acceptCh  chan StreamConn
	closedCh  chan struct{}
	closeOnce sync.Once
}

func (l *memoryListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.acceptCh:
		return conn, nil
	case <-l.closedCh:
		return nil, net.ErrClosed
	}
}

func (l *memoryListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closedCh)
		l.mesh.mu.Lock()
		if cur, ok := l.mesh.listeners[l.key]; ok && cur == l {
			delete(l.mesh.listeners, l.key)
		}
		l.mesh.mu.Unlock()
		for {
			select {
			case conn := <-l.acceptCh:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *memoryListener) Addr() net.Addr {
	return l.addr
}

type memoryAddr string

func (a memoryAddr) Network() string { return ProtocolName }
func (a memoryAddr) String() string  { return string(a) }

// halfClosePipeConn implements StreamConn + CloseWriter using two io.Pipes
// so CloseWrite sends an EOF on the write direction without closing reads.
type halfClosePipeConn struct {
	r         *io.PipeReader
	w         *io.PipeWriter
	laddr     net.Addr
	raddr     net.Addr
	closeOnce sync.Once
	cwOnce    sync.Once
}

func newHalfClosePipePair(aAddr, bAddr net.Addr) (StreamConn, StreamConn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	a := &halfClosePipeConn{r: r1, w: w2, laddr: aAddr, raddr: bAddr}
	b := &halfClosePipeConn{r: r2, w: w1, laddr: bAddr, raddr: aAddr}
	return a, b
}

func (c *halfClosePipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *halfClosePipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *halfClosePipeConn) PathType() string            { return "memory" }
func (c *halfClosePipeConn) LocalAddr() net.Addr         { return c.laddr }
func (c *halfClosePipeConn) RemoteAddr() net.Addr        { return c.raddr }

func (c *halfClosePipeConn) CloseWrite() error {
	var err error
	c.cwOnce.Do(func() {
		err = c.w.Close()
	})
	return err
}

func (c *halfClosePipeConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.CloseWrite()
		err = c.r.Close()
	})
	return err
}

func (c *halfClosePipeConn) SetDeadline(t time.Time) error      { return nil }
func (c *halfClosePipeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *halfClosePipeConn) SetWriteDeadline(t time.Time) error { return nil }
