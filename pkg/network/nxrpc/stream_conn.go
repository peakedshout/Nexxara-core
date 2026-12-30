package nxrpc

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
)

const defaultStreamConnChunkSize = 64 * 1024

type fastStream interface {
	sendRawBytes(raw []byte) error
	readChan() <-chan *nxmsg.XMsg
	doneChan() <-chan struct{}
	markReadEOF()
	isReadEOF() bool
	isClosed() bool
	canRecv() bool
	ctxErr() error
}

type streamRecvItem struct {
	data []byte
	err  error
}

// StreamConn adapts an nxrpc.Stream into a high-throughput net.Conn using a
// direct slice cursor (zero intermediate bytes.Buffer copies), chunked writes,
// native protocol-level CloseWrite half-close, lock-free atomic deadlines,
// pooled zero-copy receive frames for native streams, and a lossless reader path.
type StreamConn struct {
	stream    Stream
	fast      fastStream
	laddr     net.Addr
	raddr     net.Addr
	chunkSize int

	rmu        sync.Mutex
	rem        []byte
	curMsg     *nxmsg.XMsg
	readErr    error
	readerOnce sync.Once
	recvCh     chan streamRecvItem

	wmu         sync.Mutex
	writeClosed bool

	readDeadlineNs  atomic.Int64
	writeDeadlineNs atomic.Int64
	readWake        chan struct{}
	closeOnce       sync.Once
	closedCh        chan struct{}
}

// NewStreamConn wraps stream as a net.Conn. Optional laddr/raddr default to
// loopback-safe nxrpc addresses if nil.
func NewStreamConn(stream Stream, laddr, raddr net.Addr) *StreamConn {
	if laddr == nil {
		laddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	}
	if raddr == nil {
		raddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	}
	fs, _ := stream.(fastStream)
	sc := &StreamConn{
		stream:    stream,
		fast:      fs,
		laddr:     laddr,
		raddr:     raddr,
		chunkSize: defaultStreamConnChunkSize,
		readWake:  make(chan struct{}, 1),
		closedCh:  make(chan struct{}),
	}
	if fs == nil {
		sc.recvCh = make(chan streamRecvItem, 16)
	}
	return sc
}

func (c *StreamConn) startReader() {
	c.readerOnce.Do(func() {
		go func() {
			defer close(c.recvCh)
			for {
				var b []byte
				err := c.stream.Recv(&b)
				if err != nil {
					select {
					case c.recvCh <- streamRecvItem{err: err}:
					case <-c.closedCh:
					}
					return
				}
				if len(b) == 0 {
					continue
				}
				select {
				case c.recvCh <- streamRecvItem{data: b}:
				case <-c.closedCh:
					return
				}
			}
		}()
	})
}

func (c *StreamConn) releaseCurMsg() {
	if c.curMsg != nil {
		c.curMsg.Release()
		c.curMsg = nil
	}
}

func (c *StreamConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if len(c.rem) > 0 {
		n := copy(p, c.rem)
		c.rem = c.rem[n:]
		if len(c.rem) == 0 {
			c.releaseCurMsg()
		}
		return n, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	if err := c.checkDeadline(true); err != nil {
		return 0, err
	}

	if c.fast != nil {
		return c.readFastLocked(p)
	}

	c.startReader()

	for len(c.rem) == 0 {
		b, err := c.recvWithDeadline()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return 0, err
			}
			if errors.Is(err, io.EOF) || errors.Is(err, ErrStreamClosed) || errors.Is(err, context.Canceled) {
				c.readErr = io.EOF
				return 0, io.EOF
			}
			c.readErr = err
			return 0, err
		}
		c.rem = b
	}
	n := copy(p, c.rem)
	c.rem = c.rem[n:]
	return n, nil
}

func (c *StreamConn) readFastLocked(p []byte) (int, error) {
	fs := c.fast
	if !fs.canRecv() {
		c.readErr = ErrStreamInvalidAction
		return 0, ErrStreamInvalidAction
	}
	if fs.isReadEOF() {
		c.readErr = io.EOF
		return 0, io.EOF
	}

	for len(c.rem) == 0 {
		xMsg, err := c.recvFastWithDeadline(fs)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return 0, err
			}
			if errors.Is(err, io.EOF) || errors.Is(err, ErrStreamClosed) || errors.Is(err, context.Canceled) {
				c.readErr = io.EOF
				return 0, io.EOF
			}
			c.readErr = err
			return 0, err
		}
		if xMsg.Opt() == optStreamHalfClose {
			xMsg.Release()
			fs.markReadEOF()
			c.readErr = io.EOF
			return 0, io.EOF
		}
		if raw, ok := xMsg.RawBytes(); ok {
			if len(raw) == 0 {
				xMsg.Release()
				continue
			}
			n := copy(p, raw)
			if n == len(raw) {
				xMsg.Release()
				return n, nil
			}
			c.curMsg = xMsg
			c.rem = raw[n:]
			return n, nil
		}
		var b []byte
		if uerr := xMsg.Unmarshal(&b); uerr != nil {
			xMsg.Release()
			c.readErr = uerr
			return 0, uerr
		}
		if len(b) == 0 {
			xMsg.Release()
			continue
		}
		n := copy(p, b)
		if n == len(b) {
			xMsg.Release()
			return n, nil
		}
		c.curMsg = xMsg
		c.rem = b[n:]
		return n, nil
	}
	n := copy(p, c.rem)
	c.rem = c.rem[n:]
	if len(c.rem) == 0 {
		c.releaseCurMsg()
	}
	return n, nil
}

func (c *StreamConn) recvFastWithDeadline(fs fastStream) (*nxmsg.XMsg, error) {
	readCh := fs.readChan()
	doneCh := fs.doneChan()
	for {
		// Non-blocking fast path: frame already queued in stream channel.
		select {
		case xMsg, ok := <-readCh:
			if !ok {
				return nil, io.EOF
			}
			return xMsg, nil
		default:
		}

		dlNs := c.readDeadlineNs.Load()
		if dlNs == 0 {
			select {
			case xMsg, ok := <-readCh:
				if !ok {
					return nil, io.EOF
				}
				return xMsg, nil
			case <-c.readWake:
				continue
			case <-doneCh:
				// Drain any trailing frame queued before peer close so no data is silently lost.
				select {
				case xMsg, ok := <-readCh:
					if ok {
						return xMsg, nil
					}
				default:
				}
				return nil, streamDoneErr(fs)
			case <-c.closedCh:
				return nil, io.EOF
			}
		}

		wait := time.Until(time.Unix(0, dlNs))
		if wait <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(wait)
		select {
		case xMsg, ok := <-readCh:
			timer.Stop()
			if !ok {
				return nil, io.EOF
			}
			return xMsg, nil
		case <-timer.C:
			return nil, os.ErrDeadlineExceeded
		case <-c.readWake:
			timer.Stop()
			continue
		case <-doneCh:
			timer.Stop()
			select {
			case xMsg, ok := <-readCh:
				if ok {
					return xMsg, nil
				}
			default:
			}
			return nil, streamDoneErr(fs)
		case <-c.closedCh:
			timer.Stop()
			return nil, io.EOF
		}
	}
}

func streamDoneErr(fs fastStream) error {
	err := fs.ctxErr()
	if fs.isClosed() && (err == nil || errors.Is(err, context.Canceled) || errors.Is(err, ErrStreamClosed)) {
		return io.EOF
	}
	if err != nil {
		return err
	}
	return io.EOF
}

func (c *StreamConn) recvWithDeadline() ([]byte, error) {
	for {
		// Fast path: non-blocking check if a frame is already buffered in recvCh.
		select {
		case item, ok := <-c.recvCh:
			if !ok {
				return nil, io.EOF
			}
			return item.data, item.err
		default:
		}

		dlNs := c.readDeadlineNs.Load()
		if dlNs == 0 {
			select {
			case item, ok := <-c.recvCh:
				if !ok {
					return nil, io.EOF
				}
				return item.data, item.err
			case <-c.readWake:
				continue
			case <-c.closedCh:
				return nil, io.EOF
			}
		}

		wait := time.Until(time.Unix(0, dlNs))
		if wait <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(wait)
		select {
		case item, ok := <-c.recvCh:
			timer.Stop()
			if !ok {
				return nil, io.EOF
			}
			return item.data, item.err
		case <-timer.C:
			return nil, os.ErrDeadlineExceeded
		case <-c.readWake:
			timer.Stop()
			continue
		case <-c.closedCh:
			timer.Stop()
			return nil, io.EOF
		}
	}
}

func (c *StreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	if c.writeClosed {
		return 0, net.ErrClosed
	}
	if err := c.checkDeadline(false); err != nil {
		return 0, err
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > c.chunkSize {
			chunk = p[:c.chunkSize]
		}
		var err error
		if c.fast != nil {
			err = c.fast.sendRawBytes(chunk)
		} else {
			err = c.stream.Send(chunk)
		}
		if err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// CloseWrite half-closes the write side of the stream via the native nxrpc half-close frame
// while keeping the read side open to drain the peer's response.
func (c *StreamConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.writeClosed {
		return nil
	}
	c.writeClosed = true
	if cw, ok := c.stream.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *StreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closedCh)
		err = c.stream.Close()
		if c.fast != nil {
			c.rmu.Lock()
			c.rem = nil
			c.releaseCurMsg()
			readCh := c.fast.readChan()
			for {
				select {
				case xMsg, ok := <-readCh:
					if !ok {
						goto doneDrain
					}
					xMsg.Release()
				default:
					goto doneDrain
				}
			}
		doneDrain:
			c.rmu.Unlock()
		}
	})
	return err
}

func (c *StreamConn) LocalAddr() net.Addr  { return c.laddr }
func (c *StreamConn) RemoteAddr() net.Addr { return c.raddr }

func (c *StreamConn) wakeReader() {
	select {
	case c.readWake <- struct{}{}:
	default:
	}
}

func deadlineToUnixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	ns := t.UnixNano()
	if ns == 0 {
		return 1
	}
	return ns
}

func (c *StreamConn) SetDeadline(t time.Time) error {
	ns := deadlineToUnixNano(t)
	c.readDeadlineNs.Store(ns)
	c.writeDeadlineNs.Store(ns)
	c.wakeReader()
	return nil
}

func (c *StreamConn) SetReadDeadline(t time.Time) error {
	c.readDeadlineNs.Store(deadlineToUnixNano(t))
	c.wakeReader()
	return nil
}

func (c *StreamConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlineNs.Store(deadlineToUnixNano(t))
	return nil
}

func (c *StreamConn) checkDeadline(isRead bool) error {
	var dlNs int64
	if isRead {
		dlNs = c.readDeadlineNs.Load()
	} else {
		dlNs = c.writeDeadlineNs.Load()
	}
	if dlNs != 0 && time.Now().UnixNano() >= dlNs {
		return os.ErrDeadlineExceeded
	}
	return nil
}
