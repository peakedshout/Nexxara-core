package cluster

import (
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

type endpointListener struct {
	bus      *clusterDataBus
	endpoint string
	acceptCh chan net.Conn
	done     chan struct{}
	mu       sync.RWMutex
	closed   bool
}

func newEndpointListener(bus *clusterDataBus, endpoint string) *endpointListener {
	return &endpointListener{
		bus:      bus,
		endpoint: endpoint,
		acceptCh: make(chan net.Conn, relayAcceptBacklog),
		done:     make(chan struct{}),
	}
}

func (l *endpointListener) deliver(c net.Conn) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return false
	}
	select {
	case l.acceptCh <- c:
		return true
	case <-l.done:
		return false
	default:
		// Listener accept backlog is saturated; reject rather than blocking inbound handlers forever.
		return false
	}
}

func (l *endpointListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *endpointListener) closeInternal() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()
	for {
		select {
		case c := <-l.acceptCh:
			_ = c.Close()
		default:
			return nil
		}
	}
}

func (l *endpointListener) Close() error {
	removed := false
	l.bus.mu.Lock()
	if cur, ok := l.bus.listeners[l.endpoint]; ok && cur == l {
		delete(l.bus.listeners, l.endpoint)
		removed = true
	}
	l.bus.mu.Unlock()
	if removed {
		if _, ok := parseLiveExportEndpoint(l.endpoint); ok {
			l.bus.driver.unregisterLiveExport(l.endpoint)
		}
	}
	return l.closeInternal()
}

func (l *endpointListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

type trackedDataConn struct {
	net.Conn
	bus    *clusterDataBus
	peerID string
	closed atomic.Bool
}

func (t *trackedDataConn) Close() error {
	if t.closed.CompareAndSwap(false, true) {
		t.bus.untrackConn(t.peerID, t)
	}
	return t.Conn.Close()
}

type trackedHalfCloseDataConn struct {
	*trackedDataConn
	cw nxtransport.CloseWriter
}

func (t *trackedHalfCloseDataConn) CloseWrite() error {
	return t.cw.CloseWrite()
}

// Compile-time check: clusterDataBus implements nxtransport.Transport and trackedDataConn implements io.Closer.
var (
	_ nxtransport.Transport   = (*clusterDataBus)(nil)
	_ io.Closer               = (*trackedDataConn)(nil)
	_ nxtransport.CloseWriter = (*trackedHalfCloseDataConn)(nil)
)
