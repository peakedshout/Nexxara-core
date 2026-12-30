package idgen

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"uuid"
)

// NewV4 returns a standard RFC 9562 version 4 UUID string (xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx).
// Preferred for protocol and business identifiers such as VLESS client IDs, instance IDs, and JTIs.
func NewV4() string {
	return uuid.NewV4().String()
}

// NewV7 returns a standard RFC 9562 version 7 time-ordered UUID string.
// Preferred for sortable event and session identifiers.
func NewV7() string {
	return uuid.NewV7().String()
}

// NewRandomBytes returns n cryptographically secure random bytes from crypto/rand.
// Preferred over UUID slicing for cryptographic keys, nonces, and secrets.
func NewRandomBytes(n int) []byte {
	if n <= 0 {
		return nil
	}
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return buf
}

// NewHex returns 2*byteLen lowercase hex characters backed by crypto/rand (full 8-bit entropy/byte).
func NewHex(byteLen int) string {
	if byteLen <= 0 {
		return ""
	}
	return hex.EncodeToString(NewRandomBytes(byteLen))
}

// NewToken returns a URL-safe raw base64 random token backed by byteLen crypto/rand bytes.
// Ideal for API bearer tokens, passwords, and secrets.
func NewToken(byteLen int) string {
	if byteLen <= 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(NewRandomBytes(byteLen))
}

// NewId returns 32*n lowercase hex characters backed by crypto/rand.
func NewId(n int) string {
	if n <= 0 {
		return ""
	}
	return NewHex(16 * n)
}

// NewIdn returns n lowercase hex characters backed by crypto/rand.
func NewIdn(n int) string {
	if n <= 0 {
		return ""
	}
	byteLen := (n + 1) / 2
	return NewHex(byteLen)[:n]
}

// NewBytes returns a 16-byte RFC 9562 UUIDv4 byte slice.
func NewBytes() []byte {
	uid := uuid.NewV4()
	return uid[:]
}

// NewMMInt64 returns two random int64 values derived from 16 random bytes.
func NewMMInt64() (int64, int64) {
	b := NewBytes()
	return int64(binary.BigEndian.Uint64(b[:8])), int64(binary.BigEndian.Uint64(b[8:16]))
}

// NewStdBase64 returns 16 UUIDv4 bytes encoded in raw standard base64.
func NewStdBase64() string {
	return base64.RawStdEncoding.EncodeToString(NewBytes())
}

// NewUrlBase64 returns 16 UUIDv4 bytes encoded in raw URL base64.
func NewUrlBase64() string {
	return base64.RawURLEncoding.EncodeToString(NewBytes())
}
