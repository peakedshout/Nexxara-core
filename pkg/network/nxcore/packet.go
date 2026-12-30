package nxcore

import (
	"context"
	"net"
	"sync"
	"time"
)

func NewXPacketListenCfg(gc, timeout time.Duration) *XPacketListenCfg {
	return &XPacketListenCfg{GCDuration: gc, TimeoutDuration: timeout}
}

type XPacketListenCfg struct {
	GCDuration      time.Duration
	TimeoutDuration time.Duration
}

func (p *XPacketListenCfg) Listen(network string, address string) (net.Listener, error) {
	return p.ListenContext(context.Background(), network, address)
}

func (p *XPacketListenCfg) ListenContext(ctx context.Context, network string, address string) (net.Listener, error) {
	pconn, err := NewDefaultListenerConfig(nil).ListenPacketContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	listener := newPacketListener(ctx, pconn, p.GCDuration, p.TimeoutDuration)
	return listener, nil
}

func newPacketListener(ctx context.Context, conn net.PacketConn, gc, timeout time.Duration) net.Listener {
	ln := &xPacketListener{
		conn:            conn,
		wchan:           make(chan *AddrData),
		ch:              make(chan net.Conn, 64),
		connMap:         make(map[string]*connInfo),
		gcDuration:      gc,
		timeoutDuration: timeout,
	}
	ln.ctx, ln.cl = context.WithCancel(ctx)
	go ln.gcHandle()
	go ln.writeHandle()
	go ln.readHandle()
	return ln
}

type xPacketListener struct {
	conn            net.PacketConn
	mux             sync.Mutex
	wchan           chan *AddrData
	ch              chan net.Conn
	ctx             context.Context
	cl              context.CancelFunc
	connMap         map[string]*connInfo
	gcDuration      time.Duration
	timeoutDuration time.Duration
}

func (x *xPacketListener) Accept() (net.Conn, error) {
	select {
	case <-x.ctx.Done():
		return nil, x.ctx.Err()
	case conn := <-x.ch:
		return conn, nil
	}
}

func (x *xPacketListener) Close() error {
	x.cl()
	return x.conn.Close()
}

func (x *xPacketListener) Addr() net.Addr {
	return x.conn.LocalAddr()
}

func (x *xPacketListener) gcHandle() {
	if x.gcDuration <= 0 {
		x.gcDuration = 30 * time.Second
	}
	if x.timeoutDuration <= 0 {
		x.timeoutDuration = 30 * time.Second
	}
	ticker := time.NewTicker(x.gcDuration)
	defer ticker.Stop()
	for {
		select {
		case <-x.ctx.Done():
			return
		case t := <-ticker.C:
			t = t.Add(-x.timeoutDuration)
			x.mux.Lock()
			var dl []string
			for k, info := range x.connMap {
				if info.lastT.Before(t) {
					dl = append(dl, k)
				}
			}
			for _, k := range dl {
				info := x.connMap[k]
				_ = info.Close()
				delete(x.connMap, k)
			}
			x.mux.Unlock()
		}
	}

}

func (x *xPacketListener) writeHandle() {
	defer func() { _ = x.Close() }()
	for {
		select {
		case <-x.ctx.Done():
			return
		case data := <-x.wchan:
			str := data.Addr.String()
			x.mux.Lock()
			c := x.connMap[str]
			if c != nil {
				c.lastT = time.Now()
			}
			x.mux.Unlock()
			_, err := x.conn.WriteTo(data.Data, data.Addr)
			if err != nil {
				if c != nil {
					_ = c.Close()
				}
				continue
			}
		}
	}
}

func (x *xPacketListener) readHandle() {
	defer func() { _ = x.Close() }()
	buf := make([]byte, 65535)
	for {
		n, addr, err := x.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		x.readData(pkt, addr)
	}
}

func (x *xPacketListener) readData(b []byte, addr net.Addr) {
	str := addr.String()
	x.mux.Lock()
	c, ok := x.connMap[str]
	if ok {
		c.lastT = time.Now()
		x.mux.Unlock()
		c.read(b)
		return
	}
	if len(x.connMap) >= 4096 {
		x.mux.Unlock()
		return
	}
	cinfo := &connInfo{
		ch:    make(chan []byte, 16),
		lastT: time.Now(),
	}
	cinfo.Conn, cinfo.ctx = NewFakeConn(x.ctx, addr, x.conn.LocalAddr(), cinfo.ch, x.wchan)
	x.connMap[str] = cinfo
	x.mux.Unlock()

	select {
	case <-x.ctx.Done():
		_ = cinfo.Close()
		return
	case x.ch <- cinfo.Conn:
	default:
		// Accept backlog full; drop new UDP session instead of stalling readHandle for active peers.
		x.mux.Lock()
		delete(x.connMap, str)
		x.mux.Unlock()
		_ = cinfo.Close()
		return
	}
	cinfo.read(b)
}

type connInfo struct {
	net.Conn
	ch    chan []byte
	ctx   context.Context
	lastT time.Time
}

func (c *connInfo) read(b []byte) {
	select {
	case c.ch <- b:
	case <-c.ctx.Done():
	default:
		// Drop excess UDP datagrams for a stalled peer consumer instead of deadlocking the listener.
	}
}
