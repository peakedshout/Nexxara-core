package nxmsg

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"reflect"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/misc/protocol/cfcprotocol"
	"github.com/vmihailenco/msgpack/v5"
)

// NoBytes wraps raw JSON payloads and sends them without an extra JSON marshal.
type NoBytes []byte

type OptType byte

type flagEnum byte

const (
	FlagZero flagEnum = iota
	FlagOne
)

type dataType byte

// StructCodec controls how non-special structured payloads are encoded.
type StructCodec byte

const (
	// StructCodecJSON encodes structured payloads with JSON.
	StructCodecJSON StructCodec = iota
	// StructCodecMsgpack encodes structured payloads with msgpack.
	StructCodecMsgpack
)

const (
	dataTypeRawBytes dataType = iota
	dataTypeStringBytes
	dataTypeJsonBytes
	dataTypeErrorBytes
	dataTypeMsgpackBytes
)

// Msgpack wraps msgpack-encoded payloads for fast structured transport.
type Msgpack []byte

// FastBytes wraps the current high-throughput structured payload bytes.
// Callers should use MarshalFast/UnmarshalFast instead of depending on the underlying codec.
type FastBytes []byte

var msgpackBufferPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func marshalMsgpack(v any) ([]byte, error) {
	buf := msgpackBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer msgpackBufferPool.Put(buf)
	enc := msgpack.NewEncoder(buf)
	enc.SetCustomStructTag("json")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return append([]byte(nil), buf.Bytes()...), nil
}

func unmarshalMsgpack(data []byte, out any) error {
	dec := msgpack.NewDecoder(bytes.NewReader(data))
	dec.SetCustomStructTag("json")
	return dec.Decode(out)
}

// MarshalMsgpack encodes v into a msgpack payload for nxmsg transport.
func MarshalMsgpack(v any) (Msgpack, error) {
	b, err := marshalMsgpack(v)
	if err != nil {
		return nil, err
	}
	return Msgpack(b), nil
}

// MustMarshalMsgpack encodes v into msgpack and panics on failure.
func MustMarshalMsgpack(v any) Msgpack {
	b, err := MarshalMsgpack(v)
	if err != nil {
		panic(err)
	}
	return b
}

// UnmarshalMsgpack decodes a msgpack payload into out.
func UnmarshalMsgpack(data Msgpack, out any) error {
	return unmarshalMsgpack(data, out)
}

// MarshalFast encodes v using the current high-throughput structured codec.
func MarshalFast(v any) (FastBytes, error) {
	b, err := marshalMsgpack(v)
	if err != nil {
		return nil, err
	}
	return FastBytes(b), nil
}

// MustMarshalFast encodes v and panics on failure.
func MustMarshalFast(v any) FastBytes {
	b, err := MarshalFast(v)
	if err != nil {
		panic(err)
	}
	return b
}

// UnmarshalFast decodes data using the current high-throughput structured codec.
func UnmarshalFast(data FastBytes, out any) error {
	return unmarshalMsgpack(data, out)
}

func newXMsg(header string, flag flagEnum, id uint32, opt OptType, data any) (*XMsg, error) { //nolint:unparam // internal test helper preserving flag parameter
	return newXMsgWithCodec(header, flag, id, opt, data, StructCodecJSON)
}

func newXMsgWithCodec(header string, flag flagEnum, id uint32, opt OptType, data any, codec StructCodec) (*XMsg, error) {
	if len(header) > 255 {
		return nil, ErrHeaderMustBeLessEqual
	}
	xMsg := &XMsg{
		header: header,
		flag:   flag,
		id:     id,
		opt:    opt,
	}
	if data != nil {
		err := xMsg.MarshalWithCodec(data, codec)
		if err != nil {
			return nil, err
		}
	}
	return xMsg, nil
}

var xMsgPool = sync.Pool{New: func() any { return new(XMsg) }}

type XMsg struct {
	header  string   // len must be <= 255
	flag    flagEnum // 1 or 0 to id
	id      uint32   // 0 ~ (1 << 31 -1)
	opt     OptType
	data    []byte // json bytes , string bytes or raw bytes , set ptr if only use json byte
	poolBuf *[]byte
	pooled  bool
}

// Release returns any pooled backing decode buffer and the XMsg struct itself to internal pools.
// Callers must not access x or slices returned by x.Unmarshal/RawBytes after Release.
func (x *XMsg) Release() {
	if x == nil {
		return
	}
	if x.poolBuf != nil {
		cfcprotocol.ReleaseDecodeBuf(x.poolBuf)
		x.poolBuf = nil
	}
	if x.pooled {
		*x = XMsg{}
		xMsgPool.Put(x)
	}
}

// RawBytes returns the raw-bytes payload slice directly without reflection or allocation.
func (x *XMsg) RawBytes() ([]byte, bool) {
	if x == nil || len(x.data) == 0 || dataType(x.data[0]) != dataTypeRawBytes {
		return nil, false
	}
	return x.data[1:], true
}

func (x *XMsg) Header() string {
	if x == nil {
		return ""
	}
	return x.header
}

func (x *XMsg) Opt() OptType {
	if x == nil {
		return OptUnknown
	}
	return x.opt
}

func (x *XMsg) Id() uint32 {
	if x == nil {
		return 0
	}
	return x.id
}

func (x *XMsg) Flag() flagEnum {
	if x == nil {
		return 0
	}
	return x.flag
}

func (x *XMsg) NilData() bool {
	return len(x.data) == 0
}

// Unmarshal If the transmitted content is of type error, then it will not be filled out, but will be returned from the function.
func (x *XMsg) Unmarshal(out any) (err error) {
	if len(x.data) == 0 {
		return ErrDataOutputNotData
	}
	dt := dataType(x.data[0])
	payload := x.data[1:]
	// Fast paths avoid reflect.ValueOf on common hot-path stream/RPC output types.
	switch dt {
	case dataTypeRawBytes:
		switch v := out.(type) {
		case *[]byte:
			if v == nil {
				return ErrDataOutputToNonNilPointer.Errorf("[]byte")
			}
			*v = payload
			return nil
		case io.Writer:
			if v == nil {
				return ErrDataOutputToNonNilPointer.Errorf("io.Writer")
			}
			_, err = v.Write(payload)
			return err
		}
	case dataTypeStringBytes:
		if o, ok := out.(*string); ok {
			if o == nil {
				return ErrDataOutputToNonNilPointer.Errorf("string")
			}
			*o = string(payload)
			return nil
		}
	case dataTypeJsonBytes:
		if o, ok := out.(*NoBytes); ok {
			if o == nil {
				return ErrDataOutputToNonNilPointer.Errorf("NoBytes")
			}
			*o = payload
			return nil
		}
	case dataTypeMsgpackBytes:
		switch o := out.(type) {
		case *FastBytes:
			if o == nil {
				return ErrDataOutputToNonNilPointer.Errorf("FastBytes")
			}
			*o = payload
			return nil
		case *Msgpack:
			if o == nil {
				return ErrDataOutputToNonNilPointer.Errorf("Msgpack")
			}
			*o = payload
			return nil
		}
	case dataTypeErrorBytes:
		return ErrDataOutputError.Errorf(string(payload))
	}

	rv := reflect.ValueOf(out)
	if !rv.IsValid() || rv.Kind() != reflect.Pointer || rv.IsNil() {
		name := "<nil>"
		if rv.IsValid() {
			name = rv.Type().Name()
		}
		return ErrDataOutputToNonNilPointer.Errorf(name)
	}
	switch dt {
	case dataTypeJsonBytes:
		return json.Unmarshal(payload, out)
	case dataTypeMsgpackBytes:
		return unmarshalMsgpack(payload, out)
	default:
		return ErrDataOutputTypeInvalid
	}
}

// Marshal If the content of the transmission is of type error, then the error will be transmitted in a special form, and the deserialization side will get an error. If you don't want to do that, you should pass err.Error().
func (x *XMsg) Marshal(data any) error {
	return x.MarshalWithCodec(data, StructCodecJSON)
}

// MarshalWithCodec encodes structured payloads using the provided codec.
func (x *XMsg) MarshalWithCodec(data any, codec StructCodec) error {
	if data == nil {
		x.data = nil
		return nil
	}
	switch v := data.(type) {
	case []byte:
		x.data = append(make([]byte, 0, len(v)+1), byte(dataTypeRawBytes))
		x.data = append(x.data, v...)
	case io.Reader:
		all, err := io.ReadAll(data.(io.Reader))
		if err != nil {
			return err
		}
		x.data = append(make([]byte, 0, len(all)+1), byte(dataTypeRawBytes))
		x.data = append(x.data, all...)
	case string:
		x.data = append(make([]byte, 0, len(v)+1), byte(dataTypeStringBytes))
		x.data = append(x.data, v...)
	case error:
		s := v.Error()
		x.data = append(make([]byte, 0, len(s)+1), byte(dataTypeErrorBytes))
		x.data = append(x.data, s...)
	case NoBytes:
		x.data = append(make([]byte, 0, len(v)+1), byte(dataTypeJsonBytes))
		x.data = append(x.data, v...)
	case Msgpack:
		x.data = append(make([]byte, 0, len(v)+1), byte(dataTypeMsgpackBytes))
		x.data = append(x.data, v...)
	case FastBytes:
		x.data = append(make([]byte, 0, len(v)+1), byte(dataTypeMsgpackBytes))
		x.data = append(x.data, v...)
	default:
		switch codec {
		case StructCodecMsgpack:
			mb, err := marshalMsgpack(data)
			if err != nil {
				return err
			}
			x.data = append(make([]byte, 0, len(mb)+1), byte(dataTypeMsgpackBytes))
			x.data = append(x.data, mb...)
		default:
			jb, err := json.Marshal(data)
			if err != nil {
				return err
			}
			x.data = append(make([]byte, 0, len(jb)+1), byte(dataTypeJsonBytes))
			x.data = append(x.data, jb...)
		}
	}
	return nil
}

func (x *XMsg) marshal() ([]byte, error) {
	hl := len(x.header)
	if hl > 255 {
		return nil, ErrHeaderMustBeLessEqual
	}
	total := 1 + hl + 4 + 1 + len(x.data)
	b := make([]byte, total)
	b[0] = byte(hl)
	pos := 1
	copy(b[pos:], x.header)
	pos += hl
	binary.BigEndian.PutUint32(b[pos:], x.mask())
	pos += 4
	b[pos] = byte(x.opt)
	pos++
	copy(b[pos:], x.data)
	return b, nil
}

func (x *XMsg) unmarshalOwned(b []byte) error {
	return x.unmarshalSlice(b, false, nil)
}

func (x *XMsg) unmarshalOwnedWithCache(b []byte, lastHeader *string) error {
	return x.unmarshalSlice(b, false, lastHeader)
}

func (x *XMsg) unmarshal(b []byte) error {
	return x.unmarshalSlice(b, true, nil)
}

func (x *XMsg) unmarshalSlice(b []byte, copyData bool, lastHeader *string) error {
	if len(b) < 6 {
		return io.ErrUnexpectedEOF
	}
	hl := int(b[0])
	minLen := 1 + hl + 4 + 1
	if len(b) < minLen {
		return io.ErrUnexpectedEOF
	}
	pos := 1
	hdrBytes := b[pos : pos+hl]
	if lastHeader != nil && string(hdrBytes) == *lastHeader {
		x.header = *lastHeader
	} else {
		h := string(hdrBytes)
		x.header = h
		if lastHeader != nil {
			*lastHeader = h
		}
	}
	pos += hl
	id := binary.BigEndian.Uint32(b[pos : pos+4])
	x.unmask(id)
	pos += 4
	x.opt = OptType(b[pos])
	pos++
	if len(b) > pos {
		if copyData {
			x.data = append([]byte(nil), b[pos:]...)
		} else {
			x.data = b[pos:]
		}
	} else {
		x.data = nil
	}
	return nil
}

const lower31BitMask uint32 = 1 << 31

func (x *XMsg) mask() uint32 {
	return (x.id & ^lower31BitMask) | (uint32(x.flag) << 31)
}

func (x *XMsg) unmask(id uint32) {
	x.flag = flagEnum(id >> 31)
	x.id = id &^ (lower31BitMask)
}
