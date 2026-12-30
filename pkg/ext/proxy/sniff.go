package proxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	sniffPeekTimeout  = 150 * time.Millisecond
	sniffMaxPeekBytes = 4096
)

var sniffPeekBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, sniffMaxPeekBytes)
		return &b
	},
}

type sniffResult struct {
	Protocol string // "tls" | "http" | ""
	Domain   string
}

// sniffConn non-destructively peeks the initial client payload (with a short timeout so
// server-first protocols like SSH/SMTP never stall) and extracts TLS ClientHello SNI or HTTP Host.
// It always returns a net.Conn that replays every peeked byte verbatim.
func sniffConn(conn net.Conn) (net.Conn, sniffResult) {
	bufPtr := sniffPeekBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer sniffPeekBufPool.Put(bufPtr)

	_ = conn.SetReadDeadline(time.Now().Add(sniffPeekTimeout))
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n <= 0 {
		return conn, sniffResult{}
	}
	peeked := buf[:n]

	// If a TLS ClientHello header arrived split across two small TCP writes, try one quick read to finish the record.
	if err == nil && len(peeked) >= 5 && peeked[0] == 0x16 && peeked[1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(peeked[3:5]))
		want := 5 + recLen
		if want > len(peeked) && want <= sniffMaxPeekBytes {
			_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			for len(peeked) < want {
				m, rerr := conn.Read(buf[len(peeked):want])
				if m > 0 {
					peeked = buf[:len(peeked)+m]
				}
				if rerr != nil {
					break
				}
			}
			_ = conn.SetReadDeadline(time.Time{})
		}
	}

	res := sniffPayload(peeked)
	return newBufferedConn(conn, peeked), res
}

// sniffPayload inspects raw initial client bytes for TLS ClientHello SNI or HTTP Host header.
func sniffPayload(data []byte) sniffResult {
	if len(data) == 0 {
		return sniffResult{}
	}
	if host, ok := extractTLSSNI(data); ok {
		return sniffResult{Protocol: "tls", Domain: host}
	}
	if host, ok := extractHTTPHost(data); ok {
		return sniffResult{Protocol: "http", Domain: host}
	}
	return sniffResult{}
}

// extractTLSSNI parses a TLS 1.0–1.3 ClientHello record and returns the SNI host_name if present.
func extractTLSSNI(data []byte) (string, bool) {
	// TLS record header: type(1) == 0x16 (Handshake), version(2) == 0x03 0x00..0x04, length(2).
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen <= 0 || 5+recLen > len(data) {
		// Allow parsing if we already have enough bytes inside the single record buffer.
		if len(data) < 43 {
			return "", false
		}
	}
	payload := data[5:]
	if len(payload) > recLen {
		payload = payload[:recLen]
	}

	// Handshake header: msg_type(1) == 0x01 (ClientHello), length(3).
	if len(payload) < 4 || payload[0] != 0x01 {
		return "", false
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	hello := payload[4:]
	if len(hello) > hsLen {
		hello = hello[:hsLen]
	}

	// client_version(2) + random(32) = 34 bytes
	if len(hello) < 35 {
		return "", false
	}
	pos := 34

	// session_id
	sidLen := int(hello[pos])
	pos++
	if pos+sidLen+2 > len(hello) {
		return "", false
	}
	pos += sidLen

	// cipher_suites
	csLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if pos+csLen+1 > len(hello) {
		return "", false
	}
	pos += csLen

	// compression_methods
	cmLen := int(hello[pos])
	pos++
	if pos+cmLen+2 > len(hello) {
		return "", false
	}
	pos += cmLen

	// extensions_length
	extLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(hello) {
		end = len(hello)
	}

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hello[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > end {
			break
		}
		if extType == 0x0000 { // server_name extension
			ext := hello[pos : pos+eLen]
			if len(ext) < 2 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if listLen+2 > len(ext) {
				listLen = len(ext) - 2
			}
			cur := 2
			listEnd := 2 + listLen
			for cur+3 <= listEnd {
				nameType := ext[cur]
				nameLen := int(binary.BigEndian.Uint16(ext[cur+1 : cur+3]))
				cur += 3
				if cur+nameLen > listEnd {
					break
				}
				if nameType == 0x00 { // host_name
					host := sanitizeSniffedHostBytes(ext[cur : cur+nameLen])
					if host != "" {
						return host, true
					}
				}
				cur += nameLen
			}
		}
		pos += eLen
	}
	return "", false
}

var httpMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
}

// extractHTTPHost parses an HTTP/1.x request head with zero intermediate slice splits
// and extracts the Host header domain.
func extractHTTPHost(data []byte) (string, bool) {
	matched := false
	for _, m := range httpMethodPrefixes {
		if bytes.HasPrefix(data, m) {
			matched = true
			break
		}
	}
	if !matched {
		return "", false
	}
	// Skip request line.
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 || nl+1 >= len(data) {
		return "", false
	}
	rem := data[nl+1:]
	for len(rem) > 0 {
		var line []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			line = rem[:idx]
			rem = rem[idx+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			break
		}
		colon := bytes.IndexByte(line, ':')
		if colon != 4 {
			continue
		}
		// Zero-alloc ASCII case-insensitive match for "host".
		if (line[0]|0x20) == 'h' && (line[1]|0x20) == 'o' && (line[2]|0x20) == 's' && (line[3]|0x20) == 't' {
			val := bytes.TrimSpace(line[5:])
			if len(val) == 0 {
				return "", false
			}
			// Strip optional :port without splitting IPv6 brackets.
			hostBytes := val
			if hostBytes[0] == '[' {
				if rb := bytes.IndexByte(hostBytes, ']'); rb > 0 {
					hostBytes = hostBytes[1:rb]
				}
			} else if c := bytes.LastIndexByte(hostBytes, ':'); c > 0 {
				hostBytes = hostBytes[:c]
			}
			host := sanitizeSniffedHostBytes(hostBytes)
			if host != "" {
				return host, true
			}
			return "", false
		}
	}
	return "", false
}

func sanitizeSniffedHostBytes(raw []byte) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[len(raw)-1] == '.' {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 || len(raw) > 253 {
		return ""
	}
	var stackBuf [256]byte
	out := stackBuf[:len(raw)]
	hasLetter := false
	for i, c := range raw {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c >= 'a' && c <= 'z' {
			hasLetter = true
		} else if (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return ""
		}
		out[i] = c
	}
	host := string(out)
	// Fast reject literal IPs: only call ParseAddr when the candidate contains no letters or has ':' (IPv6).
	if !hasLetter {
		if _, err := netip.ParseAddr(host); err == nil {
			return ""
		}
	}
	return host
}

func sanitizeSniffedHost(raw string) string {
	return sanitizeSniffedHostBytes([]byte(raw))
}
