package nxmsg

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"

	"github.com/peakedshout/Nexxara-core/pkg/misc/bio"
	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol"
	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol/cfcprotocol"
)

const (
	defaultWirePoolCap = 64*1024 + 512
	maxPooledWireSize  = 64*1024 + 1024
)

var wireBufPool = sync.Pool{New: func() any {
	b := make([]byte, 0, defaultWirePoolCap)
	return &b
}}

func readWithFlowCount(reader bio.FlowReader, cp protocol.Protocol, dst *[]byte) (int, error) {
	l := 0
	var err error
	func() {
		defer reader.Count(&l)()
		err = cp.Decode(reader, dst)
	}()
	return l, err
}

func ReadXMsg(reader io.Reader, cp protocol.Protocol) (xMsg *XMsg, n int, err error) {
	xMsg = new(XMsg)
	var b []byte
	var l int
	if rc, ok := reader.(bio.FlowReader); ok {
		l, err = readWithFlowCount(rc, cp, &b)
	} else {
		err = cp.Decode(reader, &b)
	}
	if err != nil {
		return nil, 0, err
	}
	if l == 0 {
		l = len(b)
	}
	if err = xMsg.unmarshalOwned(b); err != nil {
		return nil, 0, err
	}
	return xMsg, l, nil
}

func WriteCMsg(writer io.Writer, cp protocol.Protocol, xMsg *XMsg) (int, error) {
	b, err := xMsg.marshal()
	if err != nil {
		return 0, err
	}
	l := len(b)
	if wc, ok := writer.(bio.FlowWriter); ok {
		l = 0
		defer wc.Count(&l)()
	}
	err = cp.Encode(writer, b)
	return l, err
}

type XLauncher interface {
	XReadLauncher
	XWriteLauncher
}

type XReadLauncher interface {
	ReadXMsg() (xMsg *XMsg, n int, err error)
}

type XWriteLauncher interface {
	SendXMsg(header string, id uint32, opt OptType, data any) (uint32, int, error)
	RecvXMsg(header string, id uint32, opt OptType, data any) (uint32, int, error)
	SetStructCodec(codec StructCodec)
}

func NewXReadLauncher(reader io.Reader, cp protocol.Protocol) XReadLauncher {
	rl := &xReadLauncher{
		reader: reader,
		cp:     cp,
	}
	if cfc, ok := cp.(*cfcprotocol.CFCProtocol); ok {
		rl.cfc = cfc
	}
	if fr, ok := reader.(bio.FlowReader); ok {
		rl.flowReader = fr
	} else if _, ok := reader.(*bufio.Reader); !ok {
		// Buffer underlying socket reads (64 KiB matches default StreamConn chunk size)
		// so the 54B CFC header and payload coalesce into one read(2) syscall while keeping
		// idle per-session memory bounded.
		rl.reader = bufio.NewReaderSize(reader, 64*1024)
	}
	return rl
}

// xReadLauncher is designed for single-goroutine session readers (such as nxrpc).
type xReadLauncher struct {
	reader     io.Reader
	flowReader bio.FlowReader
	cp         protocol.Protocol
	cfc        *cfcprotocol.CFCProtocol
	hdrBuf     [cfcprotocol.HeaderSize]byte
	lastHeader string
}

// decodeWithFlowCount isolates the &l escape to the rare FlowReader path so standard
// reads stay 0 allocs/op.
func (r *xReadLauncher) decodeWithFlowCount() ([]byte, *[]byte, int, error) {
	l := 0
	var (
		b       []byte
		poolBuf *[]byte
		err     error
	)
	func() {
		defer r.flowReader.Count(&l)()
		b, poolBuf, err = r.cfc.DecodeRawPooled(r.reader, &r.hdrBuf)
	}()
	return b, poolBuf, l, err
}

func (r *xReadLauncher) ReadXMsg() (xMsg *XMsg, n int, err error) {
	if r.cfc != nil {
		var (
			b       []byte
			poolBuf *[]byte
			l       int
		)
		if r.flowReader != nil {
			b, poolBuf, l, err = r.decodeWithFlowCount()
		} else {
			b, poolBuf, err = r.cfc.DecodeRawPooled(r.reader, &r.hdrBuf)
		}
		if err != nil {
			return nil, 0, err
		}
		if l == 0 {
			l = len(b)
		}
		xMsg = xMsgPool.Get().(*XMsg)
		xMsg.pooled = true
		xMsg.poolBuf = poolBuf
		if err = xMsg.unmarshalOwnedWithCache(b, &r.lastHeader); err != nil {
			xMsg.Release()
			return nil, 0, err
		}
		return xMsg, l, nil
	}
	return ReadXMsg(r.reader, r.cp)
}

func NewXWriteLauncher(writer io.Writer, cp protocol.Protocol, flag flagEnum) XWriteLauncher {
	wl := &xWriteLauncher{
		writer: writer,
		cp:     cp,
		flag:   flag,
		codec:  StructCodecJSON,
	}
	if cfc, ok := cp.(*cfcprotocol.CFCProtocol); ok {
		wl.cfc = cfc
	}
	if fw, ok := writer.(bio.FlowWriter); ok {
		wl.flowWriter = fw
	}
	return wl
}

type xWriteLauncher struct {
	wmu        sync.Mutex
	writer     io.Writer
	flowWriter bio.FlowWriter
	cp         protocol.Protocol
	cfc        *cfcprotocol.CFCProtocol
	flag       flagEnum
	id         uint32
	codec      StructCodec
}

func (x *xWriteLauncher) encodeGenericLocked(b []byte) (int, error) {
	if x.flowWriter != nil {
		l := 0
		var err error
		func() {
			defer x.flowWriter.Count(&l)()
			err = x.cp.Encode(x.writer, b)
		}()
		return l, err
	}
	if err := x.cp.Encode(x.writer, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// writeRawBytes writes a dataTypeRawBytes frame directly into CFCProtocol's single output
// buffer without any intermediate wireBufPool copy or any-interface boxing.
func (x *xWriteLauncher) writeRawBytes(header string, flag flagEnum, id uint32, opt OptType, raw []byte) (uint32, int, error) {
	hl := len(header)
	if hl > 255 {
		return 0, 0, ErrHeaderMustBeLessEqual
	}
	if id == 0 {
		id = x.getId()
	}
	if x.cfc != nil {
		var hdrBuf [264]byte
		hdrBuf[0] = byte(hl)
		pos := 1
		copy(hdrBuf[pos:], header)
		pos += hl
		masked := id & 0x7fffffff
		if flag == FlagOne {
			masked |= 0x80000000
		}
		binary.BigEndian.PutUint32(hdrBuf[pos:], masked)
		pos += 4
		hdrBuf[pos] = byte(opt)
		pos++
		hdrBuf[pos] = byte(dataTypeRawBytes)
		pos++

		// Build & AEAD-seal the frame OUTSIDE x.wmu so multiplexed streams scale across CPU cores;
		// acquire x.wmu ONLY for the atomic socket write.
		frame, poolBuf, err := x.cfc.EncodeRawPartsToPooled(hdrBuf[:pos], raw)
		if err != nil {
			return 0, 0, err
		}
		x.wmu.Lock()
		n, werr := x.writeFrameLocked(frame)
		x.wmu.Unlock()
		cfcprotocol.ReleaseEncodeBuf(poolBuf)
		if werr != nil {
			return 0, 0, werr
		}
		return id, n, nil
	}
	return x.writeXMsg(header, flag, id, opt, raw)
}

func (x *xWriteLauncher) writeFrameLocked(frame []byte) (int, error) {
	if x.flowWriter != nil {
		return x.writeFrameWithFlowCount(frame)
	}
	return x.writer.Write(frame)
}

func (x *xWriteLauncher) writeFrameWithFlowCount(frame []byte) (int, error) {
	l := 0
	var err error
	func() {
		defer x.flowWriter.Count(&l)()
		_, err = x.writer.Write(frame)
	}()
	return l, err
}

func (x *xWriteLauncher) writeXMsg(header string, flag flagEnum, id uint32, opt OptType, data any) (uint32, int, error) {
	if raw, ok := data.([]byte); ok && x.cfc != nil {
		return x.writeRawBytes(header, flag, id, opt, raw)
	}
	hl := len(header)
	if hl > 255 {
		return 0, 0, ErrHeaderMustBeLessEqual
	}
	if id == 0 {
		id = x.getId()
	}

	var (
		hasData  bool
		dt       dataType
		rawBytes []byte
		rawStr   string
		useStr   bool
	)
	if data != nil {
		hasData = true
		switch v := data.(type) {
		case []byte:
			dt = dataTypeRawBytes
			rawBytes = v
		case FastBytes:
			dt = dataTypeMsgpackBytes
			rawBytes = v
		case Msgpack:
			dt = dataTypeMsgpackBytes
			rawBytes = v
		case NoBytes:
			dt = dataTypeJsonBytes
			rawBytes = v
		case string:
			dt = dataTypeStringBytes
			rawStr = v
			useStr = true
		case error:
			dt = dataTypeErrorBytes
			rawStr = v.Error()
			useStr = true
		case io.Reader:
			all, err := io.ReadAll(v)
			if err != nil {
				return 0, 0, err
			}
			dt = dataTypeRawBytes
			rawBytes = all
		default:
			switch x.codec {
			case StructCodecMsgpack:
				mb, err := marshalMsgpack(data)
				if err != nil {
					return 0, 0, err
				}
				dt = dataTypeMsgpackBytes
				rawBytes = mb
			default:
				jb, err := json.Marshal(data)
				if err != nil {
					return 0, 0, err
				}
				dt = dataTypeJsonBytes
				rawBytes = jb
			}
		}
	}

	if x.cfc != nil && !useStr {
		var hdrBuf [264]byte
		hdrBuf[0] = byte(hl)
		pos := 1
		copy(hdrBuf[pos:], header)
		pos += hl
		masked := id & 0x7fffffff
		if flag == FlagOne {
			masked |= 0x80000000
		}
		binary.BigEndian.PutUint32(hdrBuf[pos:], masked)
		pos += 4
		hdrBuf[pos] = byte(opt)
		pos++
		if hasData {
			hdrBuf[pos] = byte(dt)
			pos++
		}
		frame, poolBuf, err := x.cfc.EncodeRawPartsToPooled(hdrBuf[:pos], rawBytes)
		if err != nil {
			return 0, 0, err
		}
		x.wmu.Lock()
		n, werr := x.writeFrameLocked(frame)
		x.wmu.Unlock()
		cfcprotocol.ReleaseEncodeBuf(poolBuf)
		if werr != nil {
			return 0, 0, werr
		}
		return id, n, nil
	}

	payloadLen := 0
	if hasData {
		if useStr {
			payloadLen = 1 + len(rawStr)
		} else {
			payloadLen = 1 + len(rawBytes)
		}
	}
	total := 1 + hl + 4 + 1 + payloadLen

	bsp := wireBufPool.Get().(*[]byte)
	if cap(*bsp) < total {
		*bsp = make([]byte, total)
	}
	b := (*bsp)[:total]
	defer func() {
		if cap(b) <= maxPooledWireSize {
			*bsp = b[:0]
			wireBufPool.Put(bsp)
		}
	}()

	b[0] = byte(hl)
	pos := 1
	copy(b[pos:], header)
	pos += hl
	masked := id & 0x7fffffff
	if flag == FlagOne {
		masked |= 0x80000000
	}
	binary.BigEndian.PutUint32(b[pos:], masked)
	pos += 4
	b[pos] = byte(opt)
	pos++
	if hasData {
		b[pos] = byte(dt)
		pos++
		if useStr {
			copy(b[pos:], rawStr)
		} else {
			copy(b[pos:], rawBytes)
		}
	}

	x.wmu.Lock()
	l, err := x.encodeGenericLocked(b)
	x.wmu.Unlock()
	if err != nil {
		return 0, 0, err
	}
	return id, l, nil
}

func (x *xWriteLauncher) SendXMsg(header string, id uint32, opt OptType, data any) (xid uint32, n int, err error) {
	return x.writeXMsg(header, x.flag, id, opt, data)
}

func (x *xWriteLauncher) RecvXMsg(header string, id uint32, opt OptType, data any) (xid uint32, n int, err error) {
	return x.writeXMsg(header, x.flag^1, id, opt, data)
}

func (x *xWriteLauncher) SendRawBytes(header string, id uint32, opt OptType, raw []byte) (xid uint32, n int, err error) {
	return x.writeRawBytes(header, x.flag, id, opt, raw)
}

func (x *xWriteLauncher) RecvRawBytes(header string, id uint32, opt OptType, raw []byte) (xid uint32, n int, err error) {
	return x.writeRawBytes(header, x.flag^1, id, opt, raw)
}

func (x *xWriteLauncher) getId() uint32 {
	for {
		if id := atomic.AddUint32(&x.id, 1) & 0x7fffffff; id != 0 {
			return id
		}
	}
}

func (x *xWriteLauncher) SetStructCodec(codec StructCodec) {
	x.codec = codec
}

func NewXLauncher(rw io.ReadWriter, cp protocol.Protocol, flag flagEnum) XLauncher {
	return &xLauncher{
		XReadLauncher:  NewXReadLauncher(rw, cp),
		XWriteLauncher: NewXWriteLauncher(rw, cp, flag),
	}
}

type xLauncher struct {
	XReadLauncher
	XWriteLauncher
}
