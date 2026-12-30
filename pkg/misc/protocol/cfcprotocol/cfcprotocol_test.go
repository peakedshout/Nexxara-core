package cfcprotocol

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/aesgcm"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/rsa"
	"strings"
	"testing"
)

func TestBytes(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	data := idgen.NewId(1024)
	cp := NewCFCProtocol(pc)
	var bf bytes.Buffer
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	reader := bufio.NewReader(&bf)
	var s string

	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
}

func TestBytes2(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	data := []byte(idgen.NewId(1024))
	cp := NewCFCProtocol(pc)
	var bf bytes.Buffer
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	reader := bufio.NewReader(&bf)
	var s []byte

	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s, data) {
		t.Failed()
	}
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s, data) {
		t.Failed()
	}
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s, data) {
		t.Failed()
	}
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s, data) {
		t.Failed()
	}
}

func TestBytes3(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	rs := idgen.NewIdn(1024)
	data := strings.NewReader(rs)
	cp := NewCFCProtocol(pc)
	var bf bytes.Buffer
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	data.Reset(rs)
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	data.Reset(rs)
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	data.Reset(rs)
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	reader := bufio.NewReader(&bf)
	var s bytes.Buffer

	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	eb := []byte(rs)
	if bytes.Equal(s.Bytes(), eb) {
		t.Failed()
	}
	s.Reset()
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s.Bytes(), eb) {
		t.Failed()
	}
	s.Reset()
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s.Bytes(), eb) {
		t.Failed()
	}
	s.Reset()
	err = cp.Decode(reader, &s)
	if err != nil {
		t.Error(err)
	}
	if bytes.Equal(s.Bytes(), eb) {
		t.Failed()
	}
}

func TestNewCFCProtocol(t *testing.T) {
	key := []byte("00000000000000000000000000000000")
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Error(err)
	}
	data := "hello,world!"
	cp := NewCFCProtocol(pc)
	var bf bytes.Buffer
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	var s string
	err = cp.Decode(&bf, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
}

func TestNewCFCProtocol2(t *testing.T) {
	pub, pri, err := rsa.PCryptoRsa.GenRsaKey(1024)
	if err != nil {
		t.Error(err)
	}
	pc, err := pcrypto.NewPCrypto(rsa.PCryptoRsa, pub, pri)
	if err != nil {
		t.Error(err)
	}

	data := "hello,world!"
	cp := NewCFCProtocol(pc)
	var bf bytes.Buffer
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	var s string
	err = cp.Decode(&bf, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
}

func TestNewCFCProtocol3(t *testing.T) {
	pc, err := pcrypto.NewPCrypto(nil)
	if err != nil {
		t.Error(err)
	}

	data := "hello,world!"
	cp := NewCFCProtocol(pc)
	var bf bytes.Buffer
	err = cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	var s string
	err = cp.Decode(&bf, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
}

func TestNewCFCProtocol4(t *testing.T) {
	data := "hello,world!"
	cp := NewCFCProtocol(pcrypto.CryptoPlaintext)
	var bf bytes.Buffer
	err := cp.Encode(&bf, data)
	if err != nil {
		t.Error(err)
	}
	var s string
	err = cp.Decode(&bf, &s)
	if err != nil {
		t.Error(err)
	}
	if s != data {
		t.Failed()
	}
}

func BenchmarkCFCProtocolString4KB(b *testing.B) {
	cp := NewCFCProtocol(pcrypto.CryptoPlaintext)
	payload := idgen.NewIdn(4096)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		data, err := cp.EncodeBytes(payload)
		if err != nil {
			b.Fatal(err)
		}
		var out string
		if err = cp.DecodeBytes(data, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCFCProtocolString4KBHash32(b *testing.B) {
	cp := NewCFCProtocol(pcrypto.CryptoPlaintext).WithChecksumLevel(ChecksumHash32)
	payload := idgen.NewIdn(4096)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		data, err := cp.EncodeBytes(payload)
		if err != nil {
			b.Fatal(err)
		}
		var out string
		if err = cp.DecodeBytes(data, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCFCProtocolString4KBNoChecksum(b *testing.B) {
	cp := NewCFCProtocol(pcrypto.CryptoPlaintext).WithChecksumLevel(ChecksumNone)
	payload := idgen.NewIdn(4096)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		data, err := cp.EncodeBytes(payload)
		if err != nil {
			b.Fatal(err)
		}
		var out string
		if err = cp.DecodeBytes(data, &out); err != nil {
			b.Fatal(err)
		}
	}
}

func TestCFCProtocol_RawPartsAndPooledDecode(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	gcmPC, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		cp   *CFCProtocol
	}{
		{name: "plaintext-normalized", cp: NewCFCProtocol(pcrypto.CryptoPlaintext)},
		{name: "aes256gcm-aead", cp: NewCFCProtocol(gcmPC)},
		{name: "aes256gcm-crc32", cp: NewCFCProtocol(gcmPC).WithChecksumLevel(ChecksumCRC32)},
	}
	prefix := []byte("hdr-prefix:")
	payload := bytes.Repeat([]byte("payload-block-"), 2048)
	want := append(append([]byte(nil), prefix...), payload...)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "plaintext-normalized" && tc.cp.crypto != nil {
				t.Fatalf("expected CryptoPlaintext to normalize to nil crypto fast path")
			}
			var wire bytes.Buffer
			if err := tc.cp.EncodeRawParts(&wire, prefix, payload); err != nil {
				t.Fatalf("EncodeRawParts: %v", err)
			}
			var hdr [HeaderSize]byte
			got, poolBuf, err := tc.cp.DecodeRawPooled(&wire, &hdr)
			if err != nil {
				t.Fatalf("DecodeRawPooled: %v", err)
			}
			defer ReleaseDecodeBuf(poolBuf)
			if !bytes.Equal(got, want) {
				t.Fatalf("payload mismatch: got %d bytes want %d", len(got), len(want))
			}
		})
	}
}

func TestCFCProtocol_RejectOversizedPayloadAndEncryptionDowngrade(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	gcmPC, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, key)
	if err != nil {
		t.Fatal(err)
	}
	encCP := NewCFCProtocol(gcmPC)
	plainCP := NewCFCProtocol(pcrypto.CryptoPlaintext)

	// 1. Oversized payloadLen header (0xFFFFFFFF and maxFramePayloadSize+1) must be rejected immediately
	// without allocating huge buffers.
	for _, badLen := range []uint32{0xFFFFFFFF, maxFramePayloadSize + 1} {
		var frame [HeaderSize]byte
		copy(frame[:versionSize], version)
		binary.LittleEndian.PutUint16(frame[versionSize:versionSize+flagsSize], 0)
		binary.LittleEndian.PutUint32(frame[versionSize+flagsSize:versionSize+flagsSize+lenSize], badLen)

		var hdr [HeaderSize]byte
		if _, _, err := plainCP.DecodeRawPooled(bytes.NewReader(frame[:]), &hdr); err == nil {
			t.Fatalf("DecodeRawPooled accepted oversized payloadLen=%d", badLen)
		}
		var out string
		if err := plainCP.Decode(bytes.NewReader(frame[:]), &out); err == nil {
			t.Fatalf("Decode accepted oversized payloadLen=%d", badLen)
		}
	}

	// 2. Encryption downgrade: a plaintext frame (flagEncrypted == 0) MUST be rejected by an encrypted protocol.
	var plainRaw bytes.Buffer
	if err := plainCP.EncodeRawParts(&plainRaw, []byte("spoofed-"), []byte("plaintext")); err != nil {
		t.Fatal(err)
	}
	var hdr [HeaderSize]byte
	if _, _, err := encCP.DecodeRawPooled(bytes.NewReader(plainRaw.Bytes()), &hdr); err == nil {
		t.Fatal("DecodeRawPooled accepted unencrypted frame on encrypted CFCProtocol")
	}

	var plainVal bytes.Buffer
	if err := plainCP.Encode(&plainVal, "spoofed-value"); err != nil {
		t.Fatal(err)
	}
	var out string
	if err := encCP.Decode(bytes.NewReader(plainVal.Bytes()), &out); err == nil {
		t.Fatal("Decode accepted unencrypted frame on encrypted CFCProtocol")
	}
}
