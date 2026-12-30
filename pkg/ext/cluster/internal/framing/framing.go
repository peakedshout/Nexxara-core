package framing

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	MaxControlFrameBytes = 64 << 10 // 64 KiB cap for probe/relay/data handshake frames
	pooledFrameBufSize   = 4 << 10
	// Allow up to 2s for high-RTT or lossy WAN QUIC/TCP clients to read the final response frame
	// and close first before sending QUIC CONNECTION_CLOSE (Application error 0x0: closed).
	// Fast clients trigger EOF immediately with zero extra wait.
	gracefulDrainTimeout = 2 * time.Second
)

var controlFrameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, pooledFrameBufSize)
		return &b
	},
}

// WriteFramedJSON writes a 4-byte big-endian length prefix followed by JSON payload
// in a single conn.Write call so stream/TLS framing emits only one record.
func WriteFramedJSON(conn net.Conn, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > MaxControlFrameBytes {
		return fmt.Errorf("cluster: frame too large (%d bytes)", len(payload))
	}
	total := 4 + len(payload)
	if total <= pooledFrameBufSize {
		bufPtr := controlFrameBufPool.Get().(*[]byte)
		defer controlFrameBufPool.Put(bufPtr)
		frame := (*bufPtr)[:total]
		binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
		copy(frame[4:], payload)
		_, err = conn.Write(frame)
		return err
	}
	frame := make([]byte, total)
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	_, err = conn.Write(frame)
	return err
}

// ReadFramedJSON reads a 4-byte big-endian length-prefixed JSON payload into dst.
func ReadFramedJSON(conn net.Conn, dst any) error {
	bufPtr := controlFrameBufPool.Get().(*[]byte)
	defer controlFrameBufPool.Put(bufPtr)
	hdr := (*bufPtr)[:4]
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n == 0 || n > MaxControlFrameBytes {
		return fmt.Errorf("cluster: invalid frame size %d", n)
	}
	var payload []byte
	if int(n) <= pooledFrameBufSize {
		payload = (*bufPtr)[:n]
	} else {
		payload = make([]byte, n)
	}
	if _, err := io.ReadFull(conn, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, dst)
}

// CloseAfterResponse gracefully flushes a small response/rejection frame before tearing down conn.
func CloseAfterResponse(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		_ = conn.SetReadDeadline(time.Now().Add(gracefulDrainTimeout))
		var drain [1]byte
		_, _ = conn.Read(drain[:])
	}
	_ = conn.Close()
}
