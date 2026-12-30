package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/transport/nxtransport"
)

const (
	proxyWireMagic   = byte(0x50) // 'P'
	proxyWireVersion = byte(0x01)

	proxyCmdTCP = byte(0x01)
	proxyCmdUDP = byte(0x02)

	proxyAtypIPv4   = byte(0x01)
	proxyAtypDomain = byte(0x03)
	proxyAtypIPv6   = byte(0x04)

	proxyStatusOK          = byte(0x00)
	proxyStatusGeneralErr  = byte(0x01)
	proxyStatusForbidden   = byte(0x02)
	proxyStatusUnreachable = byte(0x03)

	defaultProxyDialWait  = 15 * time.Second
	defaultUDPIdleTimeout = 60 * time.Second
	maxUDPDatagramBytes   = 65507
)

type targetAddr struct {
	Host string
	Port uint16
}

func (a targetAddr) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

func parseTargetAddr(raw string) (targetAddr, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return targetAddr{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return targetAddr{}, fmt.Errorf("invalid port %q", portStr)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return targetAddr{}, errors.New("empty host")
	}
	return targetAddr{Host: host, Port: uint16(port)}, nil
}

// appendSocksAddr appends RFC 1928 [atyp][addr][port(2B)] encoding to dstBuf.
func appendSocksAddr(dstBuf []byte, dst targetAddr) ([]byte, error) {
	if ip, err := netip.ParseAddr(dst.Host); err == nil {
		if ip.Is4() {
			b4 := ip.As4()
			dstBuf = append(dstBuf, proxyAtypIPv4, b4[0], b4[1], b4[2], b4[3], byte(dst.Port>>8), byte(dst.Port))
			return dstBuf, nil
		}
		if ip.Is4In6() {
			b4 := ip.Unmap().As4()
			dstBuf = append(dstBuf, proxyAtypIPv4, b4[0], b4[1], b4[2], b4[3], byte(dst.Port>>8), byte(dst.Port))
			return dstBuf, nil
		}
		b16 := ip.As16()
		dstBuf = append(dstBuf, proxyAtypIPv6)
		dstBuf = append(dstBuf, b16[:]...)
		dstBuf = append(dstBuf, byte(dst.Port>>8), byte(dst.Port))
		return dstBuf, nil
	}
	if len(dst.Host) == 0 || len(dst.Host) > 255 {
		return nil, fmt.Errorf("ext/proxy: invalid domain length %d", len(dst.Host))
	}
	dstBuf = append(dstBuf, proxyAtypDomain, byte(len(dst.Host)))
	dstBuf = append(dstBuf, dst.Host...)
	dstBuf = append(dstBuf, byte(dst.Port>>8), byte(dst.Port))
	return dstBuf, nil
}

// encodeSocksAddr encodes host:port in RFC 1928 [atyp][addr][port(2B)] format.
func encodeSocksAddr(dst targetAddr) ([]byte, error) {
	return appendSocksAddr(make([]byte, 0, 1+1+len(dst.Host)+2), dst)
}

var proxyWireScratchPool = sync.Pool{
	New: func() any {
		return new([300]byte)
	},
}

// readSocksAddr reads an RFC 1928 [atyp][addr][port(2B)] tuple from r.
func readSocksAddr(r io.Reader) (targetAddr, error) {
	bufPtr := proxyWireScratchPool.Get().(*[300]byte)
	defer proxyWireScratchPool.Put(bufPtr)
	return readSocksAddrScratch(r, bufPtr[:])
}

func readSocksAddrScratch(r io.Reader, scratch []byte) (targetAddr, error) {
	if _, err := io.ReadFull(r, scratch[:1]); err != nil {
		return targetAddr{}, err
	}
	switch scratch[0] {
	case proxyAtypIPv4:
		if _, err := io.ReadFull(r, scratch[:6]); err != nil {
			return targetAddr{}, err
		}
		var b4 [4]byte
		copy(b4[:], scratch[:4])
		return targetAddr{
			Host: netip.AddrFrom4(b4).String(),
			Port: binary.BigEndian.Uint16(scratch[4:6]),
		}, nil
	case proxyAtypIPv6:
		if _, err := io.ReadFull(r, scratch[:18]); err != nil {
			return targetAddr{}, err
		}
		var b16 [16]byte
		copy(b16[:], scratch[:16])
		return targetAddr{
			Host: netip.AddrFrom16(b16).String(),
			Port: binary.BigEndian.Uint16(scratch[16:18]),
		}, nil
	case proxyAtypDomain:
		if _, err := io.ReadFull(r, scratch[:1]); err != nil {
			return targetAddr{}, err
		}
		dlen := int(scratch[0])
		if dlen == 0 {
			return targetAddr{}, errors.New("ext/proxy: empty domain address")
		}
		if _, err := io.ReadFull(r, scratch[:dlen+2]); err != nil {
			return targetAddr{}, err
		}
		return targetAddr{
			Host: string(scratch[:dlen]),
			Port: binary.BigEndian.Uint16(scratch[dlen : dlen+2]),
		}, nil
	default:
		return targetAddr{}, fmt.Errorf("ext/proxy: unsupported address type 0x%02x", scratch[0])
	}
}

func writeProxyWireRequest(w io.Writer, cmd byte, dst targetAddr) error {
	bufPtr := proxyWireScratchPool.Get().(*[300]byte)
	defer proxyWireScratchPool.Put(bufPtr)
	frame := bufPtr[:3]
	frame[0] = proxyWireMagic
	frame[1] = proxyWireVersion
	frame[2] = cmd
	frame, err := appendSocksAddr(frame, dst)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

func readProxyWireRequest(r io.Reader) (byte, targetAddr, error) {
	bufPtr := proxyWireScratchPool.Get().(*[300]byte)
	defer proxyWireScratchPool.Put(bufPtr)
	hdr := bufPtr[:3]
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, targetAddr{}, err
	}
	if hdr[0] != proxyWireMagic {
		return 0, targetAddr{}, errors.New("ext/proxy: invalid wire header magic")
	}
	if hdr[1] != proxyWireVersion {
		return 0, targetAddr{}, fmt.Errorf("ext/proxy: unsupported wire version %d", hdr[1])
	}
	cmd := hdr[2]
	if cmd != proxyCmdTCP && cmd != proxyCmdUDP {
		return 0, targetAddr{}, fmt.Errorf("ext/proxy: unsupported wire command %d", cmd)
	}
	dst, err := readSocksAddrScratch(r, bufPtr[:])
	if err != nil {
		return 0, targetAddr{}, err
	}
	return cmd, dst, nil
}

func writeProxyWireStatus(w io.Writer, status byte) error {
	_, err := w.Write([]byte{status})
	return err
}

func readProxyWireStatus(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func writeUDPFrameBuf(w io.Writer, scratch, payload []byte) error {
	if len(payload) > 0xFFFF {
		return fmt.Errorf("ext/proxy: udp datagram too large (%d bytes)", len(payload))
	}
	need := 2 + len(payload)
	buf := scratch
	if len(buf) < need {
		buf = make([]byte, need)
	}
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:need], payload)
	_, err := w.Write(buf[:need])
	return err
}

func readUDPFrameInto(r io.Reader, buf []byte) ([]byte, error) {
	// Reuse buf[:2] as header scratch when available so the common path allocates 0 bytes.
	var hdr []byte
	if len(buf) >= 2 {
		hdr = buf[:2]
	} else {
		var tmp [2]byte
		hdr = tmp[:]
	}
	// Read first header byte separately so a clean idle timeout with 0 bytes consumed
	// remains retryable, while a mid-frame timeout returns a non-timeout framing error
	// instead of letting callers continue on a desynchronized stream.
	if _, err := io.ReadFull(r, hdr[:1]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, hdr[1:2]); err != nil {
		return nil, fmt.Errorf("ext/proxy: truncated udp frame header: %v", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	if n == 0 {
		return nil, nil
	}
	if n > maxUDPDatagramBytes {
		return nil, fmt.Errorf("ext/proxy: udp frame size %d exceeds max datagram %d", n, maxUDPDatagramBytes)
	}
	dst := buf
	if len(dst) < n {
		dst = make([]byte, n)
	}
	if _, err := io.ReadFull(r, dst[:n]); err != nil {
		return nil, fmt.Errorf("ext/proxy: truncated udp frame payload: %v", err)
	}
	return dst[:n], nil
}

// bufferedConn replays prefetched bytes before reading directly from the underlying net.Conn.
type bufferedConn struct {
	net.Conn
	buf []byte
}

func newBufferedConn(c net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return c
	}
	// Flatten nested *bufferedConn so unwrapTCPConn always sees the raw *net.TCPConn
	// underneath (preserving Linux splice(2) zero-copy in mixed + sniffing mode).
	if bc, ok := c.(*bufferedConn); ok {
		if len(bc.buf) == 0 {
			cp := append([]byte(nil), prefix...)
			return &bufferedConn{Conn: bc.Conn, buf: cp}
		}
		merged := make([]byte, len(prefix)+len(bc.buf))
		copy(merged, prefix)
		copy(merged[len(prefix):], bc.buf)
		return &bufferedConn{Conn: bc.Conn, buf: merged}
	}
	cp := append([]byte(nil), prefix...)
	return &bufferedConn{Conn: c, buf: cp}
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if len(b.buf) > 0 {
		n := copy(p, b.buf)
		b.buf = b.buf[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	closeWriteConn(b.Conn)
	return nil
}

func closeWriteConn(c net.Conn) {
	if c == nil {
		return
	}
	if cw, ok := c.(nxtransport.CloseWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}
