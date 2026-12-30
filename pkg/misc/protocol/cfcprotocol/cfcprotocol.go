package cfcprotocol

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"sync"

	"github.com/peakedshout/Nexxara-core/pkg/misc/mhash"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
)

var CFCPlaintext = NewCFCProtocol(pcrypto.CryptoPlaintext)

const version = `go-CFC-v03.00.00`

type ChecksumLevel uint8

const (
	ChecksumNone ChecksumLevel = iota
	ChecksumCRC32
	ChecksumHash32
)

const (
	flagEncrypted uint16 = 1 << iota
	flagChecksum

	flagsSize   = 2
	lenSize     = 4
	checksumLen = 32
	headerSize  = versionSize + flagsSize + lenSize + checksumLen
)

// HeaderSize is the fixed byte length of a CFC wire frame header.
const HeaderSize = headerSize

const (
	defaultPoolCap      = 64*1024 + headerSize + 512
	maxPooledBufSize    = 64*1024 + headerSize + 1024
	maxFramePayloadSize = 16 << 20 // 16 MiB hard cap against OOM DoS / 32-bit int overflow
)

var decodePayloadPool = sync.Pool{New: func() any {
	b := make([]byte, 0, defaultPoolCap)
	return &b
}}

var hashScratchPool = sync.Pool{New: func() any {
	b := make([]byte, 0, BufferSize)
	return &b
}}

var encodePayloadPool = sync.Pool{New: func() any {
	b := make([]byte, 0, defaultPoolCap)
	return &b
}}

var encodeBufPool = sync.Pool{New: func() any {
	b := make([]byte, 0, defaultPoolCap)
	return &b
}}

// ReleaseDecodeBuf returns a pooled decode buffer acquired via DecodeRawPooled.
func ReleaseDecodeBuf(bsp *[]byte) {
	if bsp == nil {
		return
	}
	if cap(*bsp) <= maxPooledBufSize {
		*bsp = (*bsp)[:0]
		decodePayloadPool.Put(bsp)
	}
}

type CFCProtocol struct {
	crypto        pcrypto.PCrypto
	fastCrypto    pcrypto.FastCrypto
	checksumLevel ChecksumLevel
}

func NewCFCProtocol(c pcrypto.PCrypto) *CFCProtocol {
	// Normalize CryptoPlaintext (*CryptoEmpty) to nil so plaintext frames always hit
	// the zero-copy fast paths and never set flagEncrypted unnecessarily.
	if _, ok := c.(*pcrypto.CryptoEmpty); ok {
		c = nil
	}
	cp := &CFCProtocol{crypto: c, checksumLevel: ChecksumCRC32}
	if fc, ok := c.(pcrypto.FastCrypto); ok && fc.HasPrepared() {
		cp.fastCrypto = fc
		if fc.IsAEAD() {
			// AEAD ciphers (e.g. AES-GCM) already provide a 128-bit cryptographic tag;
			// skip redundant per-frame CRC32 by default (still overridable via WithChecksumLevel).
			cp.checksumLevel = ChecksumNone
		}
	}
	return cp
}

func (cp *CFCProtocol) WithChecksumLevel(level ChecksumLevel) *CFCProtocol {
	cp.checksumLevel = level
	return cp
}

// ReleaseEncodeBuf returns a pooled buffer acquired via EncodeRawPartsToPooled.
func ReleaseEncodeBuf(bsp *[]byte) {
	if bsp == nil {
		return
	}
	if cap(*bsp) <= maxPooledBufSize {
		*bsp = (*bsp)[:0]
		encodeBufPool.Put(bsp)
	}
}

// EncodeRawPartsToPooled builds a complete wire frame (including optional AEAD encryption and
// checksum) into a pooled buffer WITHOUT writing to a socket yet, allowing multiplexed sessions
// to perform CPU-heavy AEAD sealing concurrently outside the session write mutex.
// Callers MUST invoke ReleaseEncodeBuf(poolBuf) after writing the returned slice.
func (cp *CFCProtocol) EncodeRawPartsToPooled(prefix, payload []byte) ([]byte, *[]byte, error) {
	plainLen := 1 + len(prefix) + len(payload)

	// Fast path 1: plaintext single-buffer build.
	if cp.crypto == nil {
		total := headerSize + plainLen
		bsp := encodeBufPool.Get().(*[]byte)
		if cap(*bsp) < total {
			*bsp = make([]byte, total)
		}
		out := (*bsp)[:total]
		out[headerSize] = byte(msgTypeRawBytes)
		copy(out[headerSize+1:], prefix)
		copy(out[headerSize+1+len(prefix):], payload)
		flags := uint16(0)
		clear(out[versionSize+flagsSize+lenSize : headerSize])
		if cp.checksumLevel != ChecksumNone {
			flags |= flagChecksum
			if err := cp.fillChecksum(out[headerSize:], out[versionSize+flagsSize+lenSize:headerSize]); err != nil {
				ReleaseEncodeBuf(bsp)
				return nil, nil, err
			}
		}
		copy(out[:versionSize], version)
		binary.LittleEndian.PutUint16(out[versionSize:versionSize+flagsSize], flags)
		binary.LittleEndian.PutUint32(out[versionSize+flagsSize:versionSize+flagsSize+lenSize], uint32(plainLen))
		return out, bsp, nil
	}

	// Fast path 2: prepared AEAD (e.g. AES-256-GCM) single-buffer in-place seal.
	if cp.fastCrypto != nil {
		nonceSize := cp.fastCrypto.NonceSize()
		overhead := cp.fastCrypto.Overhead()
		cipherLen := nonceSize + plainLen + overhead
		total := headerSize + cipherLen
		bsp := encodeBufPool.Get().(*[]byte)
		if cap(*bsp) < total {
			*bsp = make([]byte, total)
		}
		out := (*bsp)[:total]
		plainStart := headerSize + nonceSize
		out[plainStart] = byte(msgTypeRawBytes)
		copy(out[plainStart+1:], prefix)
		copy(out[plainStart+1+len(prefix):], payload)
		sealed, err := cp.fastCrypto.EncryptInPlace(out[headerSize:plainStart+plainLen], nonceSize)
		if err != nil {
			ReleaseEncodeBuf(bsp)
			return nil, nil, err
		}
		flags := flagEncrypted
		clear(out[versionSize+flagsSize+lenSize : headerSize])
		if cp.checksumLevel != ChecksumNone {
			flags |= flagChecksum
			if err := cp.fillChecksum(sealed, out[versionSize+flagsSize+lenSize:headerSize]); err != nil {
				ReleaseEncodeBuf(bsp)
				return nil, nil, err
			}
		}
		copy(out[:versionSize], version)
		binary.LittleEndian.PutUint16(out[versionSize:versionSize+flagsSize], flags)
		binary.LittleEndian.PutUint32(out[versionSize+flagsSize:versionSize+flagsSize+lenSize], uint32(len(sealed)))
		return out[:headerSize+len(sealed)], bsp, nil
	}

	// Generic fallback for non-prepared ciphers (e.g. RSA / legacy modes).
	pbsp := encodePayloadPool.Get().(*[]byte)
	if cap(*pbsp) < plainLen {
		*pbsp = make([]byte, plainLen)
	}
	plain := (*pbsp)[:plainLen]
	defer func() {
		if cap(plain) <= maxPooledBufSize {
			*pbsp = plain[:0]
			encodePayloadPool.Put(pbsp)
		}
	}()
	plain[0] = byte(msgTypeRawBytes)
	copy(plain[1:], prefix)
	copy(plain[1+len(prefix):], payload)
	enc, err := cp.crypto.Encrypt(plain)
	if err != nil {
		return nil, nil, err
	}
	total := headerSize + len(enc)
	bsp := encodeBufPool.Get().(*[]byte)
	if cap(*bsp) < total {
		*bsp = make([]byte, total)
	}
	out := (*bsp)[:total]
	flags := flagEncrypted
	clear(out[versionSize+flagsSize+lenSize : headerSize])
	if cp.checksumLevel != ChecksumNone {
		flags |= flagChecksum
		if err := cp.fillChecksum(enc, out[versionSize+flagsSize+lenSize:headerSize]); err != nil {
			ReleaseEncodeBuf(bsp)
			return nil, nil, err
		}
	}
	copy(out[:versionSize], version)
	binary.LittleEndian.PutUint16(out[versionSize:versionSize+flagsSize], flags)
	binary.LittleEndian.PutUint32(out[versionSize+flagsSize:versionSize+flagsSize+lenSize], uint32(len(enc)))
	copy(out[headerSize:], enc)
	return out, bsp, nil
}

// EncodeRawParts encodes a raw-bytes payload formed by concatenating prefix + payload
// directly into a single pooled output frame (single copy, zero allocations on both
// plaintext and prepared AEAD ciphers).
func (cp *CFCProtocol) EncodeRawParts(writer io.Writer, prefix, payload []byte) error {
	out, bsp, err := cp.EncodeRawPartsToPooled(prefix, payload)
	if err != nil {
		return err
	}
	_, werr := writer.Write(out)
	ReleaseEncodeBuf(bsp)
	return werr
}

func (cp *CFCProtocol) writeEncryptedFrame(writer io.Writer, payload []byte, flags uint16) error {
	total := headerSize + len(payload)
	bsp := encodeBufPool.Get().(*[]byte)
	if cap(*bsp) < total {
		*bsp = make([]byte, total)
	}
	out := (*bsp)[:total]
	defer func() {
		if cap(out) <= maxPooledBufSize {
			*bsp = out[:0]
			encodeBufPool.Put(bsp)
		}
	}()
	clear(out[versionSize+flagsSize+lenSize : headerSize])
	if cp.checksumLevel != ChecksumNone {
		flags |= flagChecksum
		if err := cp.fillChecksum(payload, out[versionSize+flagsSize+lenSize:headerSize]); err != nil {
			return err
		}
	}
	copy(out[:versionSize], version)
	binary.LittleEndian.PutUint16(out[versionSize:versionSize+flagsSize], flags)
	binary.LittleEndian.PutUint32(out[versionSize+flagsSize:versionSize+flagsSize+lenSize], uint32(len(payload)))
	copy(out[headerSize:], payload)
	_, err := writer.Write(out)
	return err
}

func (cp *CFCProtocol) Encode(writer io.Writer, a any) error {
	if raw, ok := a.([]byte); ok {
		return cp.EncodeRawParts(writer, nil, raw)
	}
	payload, releasePayload, err := encodePooled(a)
	if err != nil {
		return err
	}
	if releasePayload != nil {
		defer releasePayload()
	}
	flags := uint16(0)
	if cp.crypto != nil {
		payload, err = cp.crypto.Encrypt(payload)
		if err != nil {
			return err
		}
		flags |= flagEncrypted
	}
	return cp.writeEncryptedFrame(writer, payload, flags)
}

// DecodeRawPooled decodes a raw-bytes frame into a pooled buffer and transfers ownership
// of the pooled buffer to the caller (who must pass pooled to ReleaseDecodeBuf when done).
// Using caller-provided hdrBuf avoids escaping a 54-byte header array on every frame.
func (cp *CFCProtocol) DecodeRawPooled(reader io.Reader, hdrBuf *[HeaderSize]byte) ([]byte, *[]byte, error) {
	if _, err := io.ReadFull(reader, hdrBuf[:]); err != nil {
		return nil, nil, err
	}
	if string(hdrBuf[:versionSize]) != version {
		return nil, nil, ErrCFCProtocolIsNotGoCFC.Errorf(string(hdrBuf[:versionSize]), version)
	}
	flags := binary.LittleEndian.Uint16(hdrBuf[versionSize : versionSize+flagsSize])
	payloadLen := binary.LittleEndian.Uint32(hdrBuf[versionSize+flagsSize : versionSize+flagsSize+lenSize])
	if payloadLen == 0 || payloadLen > maxFramePayloadSize {
		return nil, nil, ErrCFCProtocolDecodeNilData.Errorf()
	}
	if cp.crypto != nil && flags&flagEncrypted == 0 {
		return nil, nil, ErrCFCProtocolHashCheckFailed
	}
	if cp.checksumLevel != ChecksumNone && flags&flagChecksum == 0 {
		return nil, nil, ErrCFCProtocolHashCheckFailed
	}

	bsp := decodePayloadPool.Get().(*[]byte)
	if cap(*bsp) < int(payloadLen) {
		*bsp = make([]byte, int(payloadLen))
	}
	pooledSlice := (*bsp)[:payloadLen]
	if _, err := io.ReadFull(reader, pooledSlice); err != nil {
		ReleaseDecodeBuf(bsp)
		return nil, nil, err
	}
	if flags&flagChecksum != 0 {
		checksum := hdrBuf[versionSize+flagsSize+lenSize:]
		if err := cp.verifyChecksum(pooledSlice, checksum); err != nil {
			ReleaseDecodeBuf(bsp)
			return nil, nil, err
		}
	}
	rawPayload := pooledSlice
	stillPooled := true
	if flags&flagEncrypted != 0 && cp.crypto != nil {
		if cp.fastCrypto != nil {
			data, err := cp.fastCrypto.DecryptInPlace(rawPayload)
			if err != nil {
				ReleaseDecodeBuf(bsp)
				return nil, nil, err
			}
			rawPayload = data
		} else {
			data, err := cp.crypto.Decrypt(rawPayload)
			if err != nil {
				ReleaseDecodeBuf(bsp)
				return nil, nil, err
			}
			stillPooled = false
			rawPayload = data
		}
	}
	if len(rawPayload) == 0 {
		ReleaseDecodeBuf(bsp)
		return nil, nil, ErrCFCProtocolDecodeNilData.Errorf()
	}
	if msgType(rawPayload[0]) != msgTypeRawBytes {
		ReleaseDecodeBuf(bsp)
		return nil, nil, ErrCFCProtocolDecodeInvalidContainer.Errorf()
	}
	if !stillPooled {
		ReleaseDecodeBuf(bsp)
		return rawPayload[1:], nil, nil
	}
	return rawPayload[1:], bsp, nil
}

func (cp *CFCProtocol) Decode(reader io.Reader, a any) error {
	var header [headerSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return err
	}
	if string(header[:versionSize]) != version {
		return ErrCFCProtocolIsNotGoCFC.Errorf(string(header[:versionSize]), version)
	}
	flags := binary.LittleEndian.Uint16(header[versionSize : versionSize+flagsSize])
	payloadLen := binary.LittleEndian.Uint32(header[versionSize+flagsSize : versionSize+flagsSize+lenSize])
	if payloadLen == 0 || payloadLen > maxFramePayloadSize {
		return ErrCFCProtocolDecodeNilData.Errorf()
	}
	if cp.crypto != nil && flags&flagEncrypted == 0 {
		return ErrCFCProtocolHashCheckFailed
	}
	if cp.checksumLevel != ChecksumNone && flags&flagChecksum == 0 {
		return ErrCFCProtocolHashCheckFailed
	}

	_, wantOwnedBytes := a.(*[]byte)
	isEncrypted := flags&flagEncrypted != 0 && cp.crypto != nil
	if wantOwnedBytes && !isEncrypted {
		rawPayload := make([]byte, payloadLen)
		if _, err := io.ReadFull(reader, rawPayload); err != nil {
			return err
		}
		if flags&flagChecksum != 0 {
			checksum := header[versionSize+flagsSize+lenSize:]
			if err := cp.verifyChecksum(rawPayload, checksum); err != nil {
				return err
			}
		}
		return decode(rawPayload, a)
	}

	bsp := decodePayloadPool.Get().(*[]byte)
	if cap(*bsp) < int(payloadLen) {
		*bsp = make([]byte, int(payloadLen))
	}
	pooledSlice := (*bsp)[:payloadLen]
	rawPayload := pooledSlice
	defer ReleaseDecodeBuf(bsp)

	if _, err := io.ReadFull(reader, rawPayload); err != nil {
		return err
	}
	if flags&flagChecksum != 0 {
		checksum := header[versionSize+flagsSize+lenSize:]
		if err := cp.verifyChecksum(rawPayload, checksum); err != nil {
			return err
		}
	}
	stillPooled := true
	if isEncrypted {
		if cp.fastCrypto != nil {
			data, err := cp.fastCrypto.DecryptInPlace(rawPayload)
			if err != nil {
				return err
			}
			rawPayload = data
		} else {
			data, err := cp.crypto.Decrypt(rawPayload)
			if err != nil {
				return err
			}
			stillPooled = false
			rawPayload = data
		}
	}
	if stillPooled && wantOwnedBytes {
		rawPayload = append([]byte(nil), rawPayload...)
	}
	return decode(rawPayload, a)
}

func (cp *CFCProtocol) EncodeBytes(a any) ([]byte, error) {
	payload, err := encode(a)
	if err != nil {
		return nil, err
	}
	flags := uint16(0)
	if cp.crypto != nil {
		payload, err = cp.crypto.Encrypt(payload)
		if err != nil {
			return nil, err
		}
		flags |= flagEncrypted
	}
	var checksum [checksumLen]byte
	if cp.checksumLevel != ChecksumNone {
		flags |= flagChecksum
		if err = cp.fillChecksum(payload, checksum[:]); err != nil {
			return nil, err
		}
	}
	out := make([]byte, headerSize+len(payload))
	copy(out[:versionSize], version)
	binary.LittleEndian.PutUint16(out[versionSize:versionSize+flagsSize], flags)
	binary.LittleEndian.PutUint32(out[versionSize+flagsSize:versionSize+flagsSize+lenSize], uint32(len(payload)))
	copy(out[versionSize+flagsSize+lenSize:headerSize], checksum[:])
	copy(out[headerSize:], payload)
	return out, nil
}

func (cp *CFCProtocol) DecodeBytes(b []byte, a any) error {
	return cp.Decode(bytes.NewReader(b), a)
}

func (cp *CFCProtocol) fillChecksum(payload []byte, out []byte) error {
	switch cp.checksumLevel {
	case ChecksumNone:
		return nil
	case ChecksumCRC32:
		crc := crc32.ChecksumIEEE(payload)
		binary.LittleEndian.PutUint32(out[:4], crc)
		return nil
	case ChecksumHash32:
		h, err := cp.makeHash(payload)
		if err != nil {
			return err
		}
		copy(out, h)
		return nil
	default:
		return nil
	}
}

func (cp *CFCProtocol) verifyChecksum(payload []byte, checksum []byte) error {
	switch cp.checksumLevel {
	case ChecksumNone:
		return nil
	case ChecksumCRC32:
		crc := crc32.ChecksumIEEE(payload)
		if binary.LittleEndian.Uint32(checksum[:4]) != crc {
			return ErrCFCProtocolHashCheckFailed
		}
		return nil
	case ChecksumHash32:
		h, err := cp.makeHash(payload)
		if err != nil {
			return err
		}
		if !bytes.Equal(checksum[:checksumLen], h) {
			return ErrCFCProtocolHashCheckFailed
		}
		return nil
	default:
		return nil
	}
}

func (cp *CFCProtocol) makeHash(payload []byte) ([]byte, error) {
	if cp.crypto != nil {
		bsp := hashScratchPool.Get().(*[]byte)
		combined := (*bsp)[:0]
		defer func() {
			if cap(combined) <= maxPooledBufSize {
				*bsp = combined[:0]
				hashScratchPool.Put(bsp)
			}
		}()
		combined = append(combined, payload...)
		combined = append(combined, cp.crypto.Hash()...)
		return mhash.ToHash(combined), nil
	}
	return mhash.ToHash(payload), nil
}
