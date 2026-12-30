package nxrpc

import (
	"context"
	"errors"
	"fmt"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	"github.com/peakedshout/Nexxara-core/pkg/network/nxmsg"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type streamHandshakeInfo struct {
	AuthInfo AuthInfo
	Data     any
}

type StreamHandler func(ctx Stream) error

type serverStream struct {
	sess        *serverSession
	header      string
	id          uint32
	ctx         context.Context
	cl          context.CancelCauseFunc
	read        chan *nxmsg.XMsg
	ping        chan struct{}
	closer      sync.Once
	status      atomic.Bool
	writeClosed atomic.Bool
	readEOF     atomic.Bool
	st          typeStream
	monitor     nxcore.Monitor
}

func (ss *serverStream) sendRawBytes(raw []byte) error {
	if ss.st != typeStreamFullDuplex && ss.st != typeStreamSimplexSend {
		return ErrStreamInvalidAction
	}
	if ss.status.Load() || ss.writeClosed.Load() {
		return ErrStreamClosed
	}
	_, n, err := ss.sess.RecvRawBytes(ss.header, ss.id, optStreamRecv, raw)
	if n > 0 {
		ss.monitor.AddCount(0, uint64(n))
	}
	return err
}

func (ss *serverStream) readChan() <-chan *nxmsg.XMsg { return ss.read }
func (ss *serverStream) doneChan() <-chan struct{}    { return ss.ctx.Done() }
func (ss *serverStream) markReadEOF()                 { ss.readEOF.Store(true) }
func (ss *serverStream) isReadEOF() bool              { return ss.readEOF.Load() }
func (ss *serverStream) isClosed() bool               { return ss.status.Load() }
func (ss *serverStream) canRecv() bool {
	return ss.st == typeStreamFullDuplex || ss.st == typeStreamSimplexRecv
}
func (ss *serverStream) ctxErr() error { return context.Cause(ss.ctx) }

func (ss *serverStream) Id() string {
	return fmt.Sprintf("%s_%d", ss.sess.Id(), ss.id)
}

func (ss *serverStream) Recv(out any) error {
	if ss.st != typeStreamFullDuplex && ss.st != typeStreamSimplexRecv {
		return ErrStreamInvalidAction
	}
	if ss.readEOF.Load() {
		return io.EOF
	}
	if ss.status.Load() {
		return ErrStreamClosed
	}
	select {
	case <-ss.ctx.Done():
		return ss.ctx.Err()
	case xMsg, ok := <-ss.read:
		if !ok {
			return ErrStreamClosed
		}
		if xMsg.Opt() == optStreamHalfClose {
			xMsg.Release()
			ss.readEOF.Store(true)
			return io.EOF
		}
		if out == nil {
			xMsg.Release()
			return nil
		}
		return xMsg.Unmarshal(out)
	}
}

func (ss *serverStream) Send(data any) error {
	if ss.st != typeStreamFullDuplex && ss.st != typeStreamSimplexSend {
		return ErrStreamInvalidAction
	}
	if ss.writeClosed.Load() {
		return ErrStreamClosed
	}
	return ss.rawSend(data)
}

// CloseWrite sends a protocol-level half-close EOF frame to the peer while keeping the read side open.
func (ss *serverStream) CloseWrite() error {
	if ss.st != typeStreamFullDuplex && ss.st != typeStreamSimplexSend {
		return ErrStreamInvalidAction
	}
	if ss.status.Load() {
		return ErrStreamClosed
	}
	if !ss.writeClosed.CompareAndSwap(false, true) {
		return nil
	}
	_, n, err := ss.sess.RecvXMsg(ss.header, ss.id, optStreamHalfClose, nil)
	if n > 0 {
		ss.monitor.AddCount(0, uint64(n))
	}
	return err
}

func (ss *serverStream) Close() error {
	return ss.close(ErrStreamClosed)
}

func (ss *serverStream) Context() context.Context {
	return ss.ctx
}

func (ss *serverStream) Type() string {
	return ss.st.String()
}

func (ss *serverStream) GetCount() (r, w uint64) {
	return ss.monitor.GetCount()
}

func (ss *serverStream) GetCountView() (r, w string) {
	return ss.monitor.GetCountView()
}

func (ss *serverStream) Speed() (r, w float64) {
	return ss.monitor.Speed()
}

func (ss *serverStream) SpeedView() (r, w string) {
	return ss.monitor.SpeedView()
}

// LifeDuration The duration from the creation of the object to the closure is recorded, not the duration from the time it starts working to the time it stops working.
func (ss *serverStream) LifeDuration() time.Duration {
	return ss.monitor.LifeDuration()
}

func (ss *serverStream) CreateTime() time.Time {
	return ss.monitor.CreateTime()
}

func (ss *serverStream) DeadTime() time.Time {
	return ss.monitor.DeadTime()
}

func (ss *serverStream) GetDelay() time.Duration {
	return ss.monitor.GetDelay()
}

func (ss *serverStream) keepPing(pt time.Duration) {
	defer func() {
		err := context.Cause(ss.ctx)
		var n int
		if err == nil || errors.Is(err, ErrStreamClosed) {
			_, n, _ = ss.sess.RecvXMsg(ss.header, ss.id, optStreamClose, nil)
		} else {
			_, n, _ = ss.sess.RecvXMsg(ss.header, ss.id, optStreamFailed, err)
		}
		if n > 0 {
			ss.monitor.AddCount(0, uint64(n))
		}
	}()
	defer func() { _ = ss.close(ErrStreamClosed) }()
	timeout := time.NewTimer(pt * 4)
	timePing := time.NewTimer(pt)
	defer timeout.Stop()
	defer timePing.Stop()
	for {
		select {
		case <-timePing.C:
			//t := ss.activeTime.Load()
			//if t != nil && t.Sub(time.Now()) > 30*time.Second {
			//	return
			//}
			_, n, err := ss.sess.RecvXMsg(ss.header, ss.id, optStreamPing, nil)
			if n > 0 {
				ss.monitor.AddCount(0, uint64(n))
			}
			ss.monitor.RecordSpeed()
			ss.monitor.RecordDelay(ss.GetDelay())
			if err != nil {
				return
			}
			timePing.Reset(pt)
		case <-ss.ping:
			timeout.Reset(pt * 4)
		case <-timeout.C:
			return
		case <-ss.ctx.Done():
			return
		}
	}
}

func (ss *serverStream) close(err error) error {
	ss.closer.Do(func() {
		ss.status.Store(true)
		cause := err
		if cause == nil {
			cause = ErrStreamClosed
		}
		ss.cl(cause)
		err = nil
		ss.monitor.Dead()
		ss.sess.ssMux.Lock()
		if cur, ok := ss.sess.streamMap[ss.id]; ok && cur == ss {
			delete(ss.sess.streamMap, ss.id)
		}
		if ss.sess.s.cache != nil {
			ss.sess.cacheMap[ss.id] = ss
			ss.sess.s.cache.ScheduleAfter(ss.sess.s.cacheTime, func() {
				ss.sess.ssMux.Lock()
				delete(ss.sess.cacheMap, ss.id)
				ss.sess.ssMux.Unlock()
			})
		}
		ss.sess.ssMux.Unlock()
	})
	return err
}

func (ss *serverStream) rawSend(data any) error {
	if ss.status.Load() {
		return ErrStreamClosed
	}
	_, n, err := ss.sess.RecvXMsg(ss.header, ss.id, optStreamRecv, data)
	if n > 0 {
		ss.monitor.AddCount(0, uint64(n))
	}
	return err
}

type clientStream struct {
	sess        *ClientSession
	header      string
	id          uint32
	ctx         context.Context
	cl          context.CancelCauseFunc
	read        chan *nxmsg.XMsg
	ping        chan struct{}
	closer      sync.Once
	mux         sync.Mutex
	status      atomic.Bool
	writeClosed atomic.Bool
	readEOF     atomic.Bool
	inited      atomic.Bool
	st          typeStream
	opt         nxmsg.OptType
	monitor     nxcore.Monitor
	initialize  sync.Once
	initCh      chan error
	initErr     error
}

func (cs *clientStream) sendRawBytes(raw []byte) error {
	if cs.st != typeStreamFullDuplex && cs.st != typeStreamSimplexSend {
		return ErrStreamInvalidAction
	}
	if cs.status.Load() || cs.writeClosed.Load() {
		return ErrStreamClosed
	}
	if !cs.inited.Load() {
		if _, err := cs.toInit(nil); err != nil {
			_ = cs.Close()
			return err
		}
		if !cs.inited.Load() {
			return ErrStreamClosed
		}
	}
	_, n, err := cs.sess.xsess.SendRawBytes(cs.header, cs.id, optStreamSend, raw)
	if n > 0 {
		cs.monitor.AddCount(0, uint64(n))
	}
	return err
}

func (cs *clientStream) readChan() <-chan *nxmsg.XMsg { return cs.read }
func (cs *clientStream) doneChan() <-chan struct{}    { return cs.ctx.Done() }
func (cs *clientStream) markReadEOF()                 { cs.readEOF.Store(true) }
func (cs *clientStream) isReadEOF() bool              { return cs.readEOF.Load() }
func (cs *clientStream) isClosed() bool               { return cs.status.Load() }
func (cs *clientStream) canRecv() bool {
	return cs.st == typeStreamFullDuplex || cs.st == typeStreamSimplexRecv
}
func (cs *clientStream) ctxErr() error { return context.Cause(cs.ctx) }

func (cs *clientStream) Id() string {
	cs.mux.Lock()
	id := cs.id
	cs.mux.Unlock()
	return fmt.Sprintf("%s_%d", cs.sess.Id(), id)
}

func (cs *clientStream) Recv(out any) error {
	if cs.st != typeStreamFullDuplex && cs.st != typeStreamSimplexRecv {
		return ErrStreamInvalidAction
	}
	if cs.readEOF.Load() {
		return io.EOF
	}
	if cs.status.Load() {
		return ErrStreamClosed
	}
	select {
	case <-cs.ctx.Done():
		return cs.ctx.Err()
	case xMsg, ok := <-cs.read:
		if !ok {
			return ErrStreamClosed
		}
		if xMsg.Opt() == optStreamHalfClose {
			xMsg.Release()
			cs.readEOF.Store(true)
			return io.EOF
		}
		if out == nil {
			xMsg.Release()
			return nil
		}
		return xMsg.Unmarshal(out)
	}
}

// Send If the first message is empty, it is considered an activation signal and is not treated as a message
func (cs *clientStream) Send(data any) error {
	if cs.st != typeStreamFullDuplex && cs.st != typeStreamSimplexSend {
		return ErrStreamInvalidAction
	}
	if cs.status.Load() || cs.writeClosed.Load() {
		return ErrStreamClosed
	}
	deferData := false
	if cs.opt == optStreamOpen {
		switch data.(type) {
		case nxmsg.FastBytes, nxmsg.Msgpack:
			deferData = true
		}
	}
	isInit, err := cs.toInit(data)
	if isInit {
		if err != nil {
			_ = cs.Close()
			return err
		}
		if deferData {
			_, n, err := cs.sess.xsess.SendXMsg(cs.header, cs.id, optStreamSend, data)
			if n > 0 {
				cs.monitor.AddCount(0, uint64(n))
			}
			return err
		}
		return nil
	}
	_, n, err := cs.sess.xsess.SendXMsg(cs.header, cs.id, optStreamSend, data)
	if n > 0 {
		cs.monitor.AddCount(0, uint64(n))
	}
	return err
}

func (cs *clientStream) Close() error {
	return cs.close(ErrStreamClosed)
}

// CloseWrite sends a protocol-level half-close EOF frame to the peer while keeping the read side open.
func (cs *clientStream) CloseWrite() error {
	if cs.st != typeStreamFullDuplex && cs.st != typeStreamSimplexSend {
		return ErrStreamInvalidAction
	}
	if cs.status.Load() {
		return ErrStreamClosed
	}
	if !cs.writeClosed.CompareAndSwap(false, true) {
		return nil
	}
	if _, err := cs.toInit(nil); err != nil {
		return err
	}
	_, n, err := cs.sess.xsess.SendXMsg(cs.header, cs.id, optStreamHalfClose, nil)
	if n > 0 {
		cs.monitor.AddCount(0, uint64(n))
	}
	return err
}

func (cs *clientStream) Context() context.Context {
	return cs.ctx
}

func (cs *clientStream) Type() string {
	return cs.st.String()
}

func (cs *clientStream) GetCount() (r, w uint64) {
	return cs.monitor.GetCount()
}

func (cs *clientStream) GetCountView() (r, w string) {
	return cs.monitor.GetCountView()
}

func (cs *clientStream) Speed() (r, w float64) {
	return cs.monitor.Speed()
}

func (cs *clientStream) SpeedView() (r, w string) {
	return cs.monitor.SpeedView()
}

// LifeDuration The duration from the creation of the object to the closure is recorded, not the duration from the time it starts working to the time it stops working.
func (cs *clientStream) LifeDuration() time.Duration {
	return cs.monitor.LifeDuration()
}

func (cs *clientStream) CreateTime() time.Time {
	return cs.monitor.CreateTime()
}

func (cs *clientStream) DeadTime() time.Time {
	return cs.monitor.DeadTime()
}

func (cs *clientStream) GetDelay() time.Duration {
	return cs.monitor.GetDelay()
}

func (cs *clientStream) toInit(data any) (bool, error) {
	var i bool
	cs.initialize.Do(func() {
		i = true
		send := streamHandshakeInfo{
			AuthInfo: GetStreamAuthInfo(cs.Context()),
		}
		if data != nil {
			if cs.opt == optStreamOpen {
				switch data.(type) {
				case nxmsg.FastBytes, nxmsg.Msgpack:
					data = nil
				}
			}
		}
		if data != nil {
			send.Data = data
		}
		var n int
		var err error
		cs.sess.streamMux.Lock()
		cs.mux.Lock()
		cs.id = cs.sess.xsess.GetXMsgId()
		cs.mux.Unlock()
		id := cs.id
		cs.sess.streamMap[id] = cs
		cs.sess.streamMux.Unlock()
		id, n, err = cs.sess.xsess.SendXMsg(cs.header, id, cs.opt, send)
		cs.mux.Lock()
		cs.id = id
		cs.mux.Unlock()
		if n > 0 {
			cs.monitor.AddCount(0, uint64(n))
		}
		if err != nil {
			cs.sess.streamMux.Lock()
			delete(cs.sess.streamMap, id)
			cs.sess.streamMux.Unlock()
			cs.initErr = err
			_ = cs.Close()
			return
		}
		initTimeout := cs.sess.c.handshakeTimeout
		if initTimeout <= 0 {
			initTimeout = 5 * time.Second
		}
		initTimer := time.NewTimer(initTimeout)
		defer initTimer.Stop()
		select {
		case err = <-cs.initCh:
			cs.initErr = err
			if err == nil {
				cs.inited.Store(true)
				go cs.keepPing(cs.sess.c.streamPing)
			}
			return
		case <-initTimer.C:
			cs.sess.streamMux.Lock()
			delete(cs.sess.streamMap, id)
			cs.sess.streamMux.Unlock()
			cs.initErr = context.DeadlineExceeded
			_ = cs.Close()
			return
		case <-cs.ctx.Done():
			select {
			case err = <-cs.initCh:
				cs.initErr = err
			default:
				cs.initErr = context.Cause(cs.ctx)
			}
			return
		}
	})
	return i, cs.initErr
}

func (cs *clientStream) close(err error) error {
	cs.closer.Do(func() {
		defer cs.sess.streamNum.Add(-1)
		defer cs.sess.wg.Done()
		cause := err
		if cause == nil {
			cause = ErrStreamClosed
		}
		cs.cl(cause)
		cs.status.Store(true)
		err = nil
		cs.monitor.Dead()
		cs.mux.Lock()
		id := cs.id
		cs.mux.Unlock()
		if id == 0 {
			return
		}
		cs.sess.streamMux.Lock()
		delete(cs.sess.streamMap, id)
		if cs.sess.c.cache != nil {
			cs.sess.cacheMap[id] = cs
			cs.sess.c.cache.ScheduleAfter(cs.sess.c.cacheTime, func() {
				cs.sess.streamMux.Lock()
				delete(cs.sess.cacheMap, id)
				cs.sess.streamMux.Unlock()
			})
		}
		cs.sess.streamMux.Unlock()
	})
	return err
}

func (cs *clientStream) keepPing(pt time.Duration) {
	defer func() {
		err := context.Cause(cs.ctx)
		var n int
		cs.mux.Lock()
		id := cs.id
		cs.mux.Unlock()
		if err == nil || errors.Is(err, ErrStreamClosed) {
			_, n, _ = cs.sess.xsess.SendXMsg(cs.header, id, optStreamClose, nil)
		} else {
			_, n, _ = cs.sess.xsess.SendXMsg(cs.header, id, optStreamFailed, err)
		}
		if n > 0 {
			cs.monitor.AddCount(0, uint64(n))
		}
	}()
	defer func() { _ = cs.close(ErrStreamClosed) }()
	timeout := time.NewTimer(pt * 4)
	defer timeout.Stop()
	select {
	case <-cs.ctx.Done():
		return
	case <-timeout.C:
		return
	case <-cs.ping:
		timeout.Reset(pt * 4)
	}
	timePing := time.NewTimer(pt)
	defer timePing.Stop()
	for {
		select {
		case <-timePing.C:
			//t := cs.activeTime.Load()
			//if t != nil && t.Sub(time.Now()) > 30*time.Second {
			//	return
			//}
			_, n, err := cs.sess.xsess.SendXMsg(cs.header, cs.id, optStreamPing, nil)
			if n > 0 {
				cs.monitor.AddCount(0, uint64(n))
			}
			cs.monitor.RecordSpeed()
			cs.monitor.RecordDelay(cs.sess.GetDelay())
			if err != nil {
				return
			}
			timePing.Reset(pt)
		case <-cs.ping:
			timeout.Reset(pt * 4)
		case <-timeout.C:
			return
		case <-cs.ctx.Done():
			return
		}
	}
}
