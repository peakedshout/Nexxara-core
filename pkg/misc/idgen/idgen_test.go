package idgen

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
	"uuid"
)

func TestIDGenHelpers(t *testing.T) {
	// Standard RFC 9562 UUIDv4 & UUIDv7.
	if _, err := uuid.Parse(NewV4()); err != nil {
		t.Fatalf("NewV4 invalid RFC 9562 UUID: %v", err)
	}
	if _, err := uuid.Parse(NewV7()); err != nil {
		t.Fatalf("NewV7 invalid RFC 9562 UUID: %v", err)
	}

	// Cryptographic random helpers.
	if got := NewRandomBytes(0); got != nil {
		t.Fatalf("NewRandomBytes(0) = %v, want nil", got)
	}
	if got := NewRandomBytes(32); len(got) != 32 {
		t.Fatalf("len(NewRandomBytes(32)) = %d, want 32", len(got))
	}
	if got := NewHex(0); got != "" {
		t.Fatalf("NewHex(0) = %q, want empty", got)
	}
	if h := NewHex(16); len(h) != 32 {
		t.Fatalf("len(NewHex(16)) = %d, want 32", len(h))
	}
	if got := NewToken(0); got != "" {
		t.Fatalf("NewToken(0) = %q, want empty", got)
	}
	if tok := NewToken(24); len(tok) != 32 {
		t.Fatalf("len(NewToken(24)) = %d, want 32", len(tok))
	}

	// Compact hex ID helpers.
	if got := NewId(0); got != "" {
		t.Fatalf("NewId(0) = %q, want empty", got)
	}
	id1 := NewId(1)
	if len(id1) != 32 {
		t.Fatalf("len(NewId(1)) = %d, want 32", len(id1))
	}
	if _, err := hex.DecodeString(id1); err != nil {
		t.Fatalf("NewId(1) not valid hex: %v", err)
	}
	if id2 := NewId(2); len(id2) != 64 {
		t.Fatalf("len(NewId(2)) = %d, want 64", len(id2))
	}
	if got := NewIdn(12); len(got) != 12 {
		t.Fatalf("len(NewIdn(12)) = %d, want 12", len(got))
	}
	if got := NewIdn(0); got != "" {
		t.Fatalf("NewIdn(0) = %q, want empty", got)
	}

	// RFC 9562 v4 byte helper.
	b := NewBytes()
	if len(b) != 16 {
		t.Fatalf("len(NewBytes()) = %d, want 16", len(b))
	}
	if b[6]>>4 != 4 {
		t.Fatalf("uuid version nibble = %d, want 4", b[6]>>4)
	}
	if b[8]>>6 != 2 {
		t.Fatalf("uuid variant bits = %b, want 10", b[8]>>6)
	}
	if raw, err := base64.RawStdEncoding.DecodeString(NewStdBase64()); err != nil || len(raw) != 16 {
		t.Fatalf("NewStdBase64 invalid: len=%d err=%v", len(raw), err)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(NewUrlBase64()); err != nil || len(raw) != 16 {
		t.Fatalf("NewUrlBase64 invalid: len=%d err=%v", len(raw), err)
	}
	_, _ = NewMMInt64()
}
