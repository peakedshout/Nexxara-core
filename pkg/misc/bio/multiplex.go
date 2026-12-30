package bio

import (
	"bytes"
	"errors"
	"github.com/peakedshout/Nexxara-core/pkg/misc/xbit"
	"io"
)

// ErrInvalidMultiplexChunkSize indicates an invalid chunk size argument.
var ErrInvalidMultiplexChunkSize = errors.New("invalid multiplex chunk size")

const (
	multiplexHeaderSize = 12
	multiplexRIdSize    = 4
	multiplexLIdSize    = 4
	multiplexLenSize    = 4
)

func NewMultiplexIO(rwc io.ReadWriteCloser) *MultiplexIO {
	return &MultiplexIO{rwc: rwc}
}

type MultiplexIO struct {
	rwc io.ReadWriteCloser
}

// ReadMsg reads one framed multiplex message.
func (mio *MultiplexIO) ReadMsg() ([]byte, uint32, uint32, error) {
	buf := make([]byte, multiplexHeaderSize)
	_, err := io.ReadFull(mio.rwc, buf)
	if err != nil {
		return nil, 0, 0, err
	}
	rid, _ := xbit.BigFromBytes[uint32](buf[0:multiplexRIdSize])
	lid, _ := xbit.BigFromBytes[uint32](buf[multiplexRIdSize : multiplexRIdSize+multiplexLIdSize])
	lens, _ := xbit.BigFromBytes[uint32](buf[multiplexRIdSize+multiplexLIdSize : multiplexRIdSize+multiplexLIdSize+multiplexLenSize])
	buf = make([]byte, lens)
	_, err = io.ReadFull(mio.rwc, buf)
	if err != nil {
		return nil, 0, 0, err
	}
	return buf, rid, lid, nil
}

// WriteMsg writes one framed multiplex message.
func (mio *MultiplexIO) WriteMsg(b []byte, rid, lid uint32) error {
	ridbs := xbit.BigToBytes[uint32](rid)
	lidbs := xbit.BigToBytes[uint32](lid)
	lens := xbit.BigToBytes[uint32](uint32(len(b)))
	return writeFull(mio.rwc, bytes.Join([][]byte{ridbs, lidbs, lens, b}, nil))
}

// WriteMsgWithSize writes multiplex message in chunked frames by size.
func (mio *MultiplexIO) WriteMsgWithSize(b []byte, rid, lid uint32, size int) error {
	if size == 0 {
		return mio.WriteMsg(b, rid, lid)
	}
	if size < 0 {
		return ErrInvalidMultiplexChunkSize
	}
	ridbs := xbit.BigToBytes[uint32](rid)
	lidbs := xbit.BigToBytes[uint32](lid)
	lens := len(b)
	for j := 0; j < lens; j += size {
		next := j + size
		if lens <= next {
			next = lens
		}
		lenbs := xbit.BigToBytes[uint32](uint32(len(b[j:next])))
		err := writeFull(mio.rwc, bytes.Join([][]byte{ridbs, lidbs, lenbs, b[j:next]}, nil))
		if err != nil {
			return err
		}
	}
	return nil
}

// WriteMsgWithPreSize writes multiplex message with prefix in chunked frames.
func (mio *MultiplexIO) WriteMsgWithPreSize(b, pre []byte, rid, lid uint32, size int) error {
	if size == 0 {
		return mio.WriteMsg(bytes.Join([][]byte{pre, b}, nil), rid, lid)
	}
	if size < 0 {
		return ErrInvalidMultiplexChunkSize
	}
	size -= len(pre)
	if size <= 0 {
		return errors.New("pre size too long")
	}
	ridbs := xbit.BigToBytes[uint32](rid)
	lidbs := xbit.BigToBytes[uint32](lid)
	lens := len(b)
	for j := 0; j < lens; j += size {
		next := j + size
		if lens <= next {
			next = lens
		}
		lenbs := xbit.BigToBytes[uint32](uint32(len(b[j:next]) + len(pre)))
		err := writeFull(mio.rwc, bytes.Join([][]byte{ridbs, lidbs, lenbs, pre, b[j:next]}, nil))
		if err != nil {
			return err
		}
	}
	return nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// Close closes underlying multiplex stream.
func (mio *MultiplexIO) Close() error {
	return mio.rwc.Close()
}
