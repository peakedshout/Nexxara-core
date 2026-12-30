package aesgcm

import (
	"bytes"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
)

func Test(t *testing.T) {
	key := []byte(idgen.NewId(1))
	b, err := PCryptoAes256Gcm.Encrypt([]byte("hello!"), key)
	if err != nil {
		t.Error(err)
	}
	b, err = PCryptoAes256Gcm.Decrypt(b, key)
	if err != nil {
		t.Error(err)
	}
	if string(b) != "hello!" {
		t.Failed()
	}

	// hash
	key = []byte(idgen.NewId(1)[5:])
	b, err = PCryptoAesHashGcm.Encrypt([]byte("hello!"), key)
	if err != nil {
		t.Error(err)
	}
	b, err = PCryptoAesHashGcm.Decrypt(b, key)
	if err != nil {
		t.Error(err)
	}
	if string(b) != "hello!" {
		t.Failed()
	}
}

func TestPreparedAesGcmInPlaceAndInterop(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	prep, err := PCryptoAes256Gcm.Prepare(key)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	plain := bytes.Repeat([]byte("nexxara-aead-"), 1024)
	ns := prep.NonceSize()
	oh := prep.Overhead()

	buf := make([]byte, ns+len(plain), ns+len(plain)+oh)
	copy(buf[ns:], plain)
	sealed, err := prep.EncryptInPlace(buf, ns)
	if err != nil {
		t.Fatalf("EncryptInPlace: %v", err)
	}
	// Stateless Decrypt must decrypt in-place sealed ciphertext.
	dec1, err := PCryptoAes256Gcm.Decrypt(append([]byte(nil), sealed...), key)
	if err != nil || !bytes.Equal(dec1, plain) {
		t.Fatalf("interop stateless Decrypt failed: err=%v eq=%v", err, bytes.Equal(dec1, plain))
	}
	// Prepared DecryptInPlace must open in-place with zero allocations.
	dec2, err := prep.DecryptInPlace(sealed)
	if err != nil || !bytes.Equal(dec2, plain) {
		t.Fatalf("DecryptInPlace failed: err=%v eq=%v", err, bytes.Equal(dec2, plain))
	}

	// Verify EncryptInPlace + DecryptInPlace allocate 0 bytes/op.
	allocs := testing.AllocsPerRun(50, func() {
		copy(buf[ns:], plain)
		s, e1 := prep.EncryptInPlace(buf[:ns+len(plain)], ns)
		if e1 != nil {
			t.Fatal(e1)
		}
		if _, e2 := prep.DecryptInPlace(s); e2 != nil {
			t.Fatal(e2)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op for prepared in-place AES-256-GCM, got %.1f", allocs)
	}
}
