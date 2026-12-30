package cfcprotocol

import (
	"encoding/json"
	"io"
	"reflect"
)

type msgType uint8

const (
	msgTypeRawBytes = msgType(iota)
	msgTypeJsonBytes
)

func encode(a any) ([]byte, error) {
	switch v := a.(type) {
	case []byte:
		return append([]byte{byte(msgTypeRawBytes)}, v...), nil
	case io.Reader:
		all, err := io.ReadAll(a.(io.Reader))
		if err != nil {
			return nil, err
		}
		return append([]byte{byte(msgTypeRawBytes)}, all...), nil
	default:
		jb, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		return append([]byte{byte(msgTypeJsonBytes)}, jb...), nil
	}
}

func encodePooled(a any) ([]byte, func(), error) {
	if v, ok := a.([]byte); ok {
		total := 1 + len(v)
		bsp := encodePayloadPool.Get().(*[]byte)
		if cap(*bsp) < total {
			*bsp = make([]byte, total)
		}
		buf := (*bsp)[:total]
		buf[0] = byte(msgTypeRawBytes)
		copy(buf[1:], v)
		return buf, func() {
			if cap(buf) <= maxPooledBufSize {
				*bsp = buf[:0]
				encodePayloadPool.Put(bsp)
			}
		}, nil
	}
	b, err := encode(a)
	return b, nil, err
}

func decode(b []byte, a any) error {
	if len(b) == 0 {
		return ErrCFCProtocolDecodeNilData.Errorf()
	}
	// Fast paths avoid reflect.ValueOf on hot-path []byte / io.Writer decoding.
	if msgType(b[0]) == msgTypeRawBytes {
		switch dst := a.(type) {
		case *[]byte:
			if dst == nil {
				return ErrCFCProtocolDecodeToNonNilPointer.Errorf("[]byte")
			}
			*dst = b[1:]
			return nil
		case io.Writer:
			if dst == nil {
				return ErrCFCProtocolDecodeToNonNilPointer.Errorf("io.Writer")
			}
			_, err := dst.Write(b[1:])
			return err
		}
	}
	rv := reflect.ValueOf(a)
	if !rv.IsValid() || rv.Kind() != reflect.Pointer || rv.IsNil() {
		name := "<nil>"
		if rv.IsValid() {
			name = rv.Type().Name()
		}
		return ErrCFCProtocolDecodeToNonNilPointer.Errorf(name)
	}
	switch msgType(b[0]) {
	case msgTypeRawBytes:
		return ErrCFCProtocolDecodeInvalidContainer.Errorf()
	case msgTypeJsonBytes:
		return json.Unmarshal(b[1:], a)
	default:
		return ErrCFCProtocolDecodeInvalidMsgType.Errorf()
	}
}
