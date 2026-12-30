package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"github.com/peakedshout/Nexxara-core/pkg/misc/mhash"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/icrypto"
)

var (
	PCryptoAesHashGcm = AesGcm{name: "aes-hash-gcm", isHashKey: true}
	PCryptoAesXxxGcm  = AesGcm{name: "aes-xxx-gcm", keyLens: icrypto.AesKeyLens}
	PCryptoAes128Gcm  = AesGcm{name: "aes-128-gcm", keyLens: []int{16}}
	PCryptoAes192Gcm  = AesGcm{name: "aes-192-gcm", keyLens: []int{24}}
	PCryptoAes256Gcm  = AesGcm{name: "aes-256-gcm", keyLens: []int{32}}
)

type AesGcm struct {
	name      string
	keyLens   []int
	isHashKey bool
}

func (ag AesGcm) Name() string {
	return ag.name
}

func (ag AesGcm) IsSymmetric() bool {
	return true
}

func (ag AesGcm) newAEAD(key []byte) (cipher.AEAD, error) {
	if ag.isHashKey {
		key = ag.hashKey(key)
	} else {
		if err := icrypto.KeyLenCheck(key, ag.keyLens); err != nil {
			return nil, err
		}
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

// Prepare expands the AES key schedule and GCM table once for concurrency-safe reuse.
func (ag AesGcm) Prepare(key []byte) (icrypto.PreparedCipher, error) {
	aead, err := ag.newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &preparedAesGcm{
		aead:      aead,
		nonceSize: aead.NonceSize(),
		overhead:  aead.Overhead(),
	}, nil
}

func (ag AesGcm) Encrypt(plaintext []byte, key []byte) (data []byte, err error) {
	defer func() {
		if err != nil {
			err = icrypto.ErrEncrypt.Errorf(err)
		}
	}()
	gcm, err := ag.newAEAD(key)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	out := make([]byte, nonceSize, nonceSize+len(plaintext)+gcm.Overhead())
	if _, err = io.ReadFull(rand.Reader, out); err != nil {
		return nil, err
	}
	return gcm.Seal(out, out, plaintext, nil), nil
}

func (ag AesGcm) Decrypt(ciphertext []byte, key []byte) (data []byte, err error) {
	defer func() {
		if err != nil {
			err = icrypto.ErrDecrypt.Errorf(err)
		}
	}()
	gcm, err := ag.newAEAD(key)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ct, nil)
}

func (ag AesGcm) hashKey(key []byte) []byte {
	return mhash.ToHash(key)
}

type preparedAesGcm struct {
	aead      cipher.AEAD
	nonceSize int
	overhead  int
}

func (p *preparedAesGcm) NonceSize() int { return p.nonceSize }
func (p *preparedAesGcm) Overhead() int  { return p.overhead }
func (p *preparedAesGcm) IsAEAD() bool   { return true }

func (p *preparedAesGcm) Encrypt(plaintext []byte) ([]byte, error) {
	out := make([]byte, p.nonceSize, p.nonceSize+len(plaintext)+p.overhead)
	if _, err := io.ReadFull(rand.Reader, out); err != nil {
		return nil, icrypto.ErrEncrypt.Errorf(err)
	}
	return p.aead.Seal(out, out, plaintext, nil), nil
}

func (p *preparedAesGcm) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < p.nonceSize {
		return nil, icrypto.ErrDecrypt.Errorf(errors.New("ciphertext too short"))
	}
	plain, err := p.aead.Open(nil, ciphertext[:p.nonceSize], ciphertext[p.nonceSize:], nil)
	if err != nil {
		return nil, icrypto.ErrDecrypt.Errorf(err)
	}
	return plain, nil
}

// EncryptInPlace seals buf[plainOffset:] in place with exact overlap, writing the random
// nonce into buf[:nonceSize] and returning buf[:len(buf)+overhead] with zero allocations.
// Caller must guarantee plainOffset == NonceSize() and cap(buf) >= len(buf)+Overhead().
func (p *preparedAesGcm) EncryptInPlace(buf []byte, plainOffset int) ([]byte, error) {
	if plainOffset != p.nonceSize || len(buf) < plainOffset || cap(buf) < len(buf)+p.overhead {
		return nil, icrypto.ErrEncrypt.Errorf(errors.New("invalid in-place encrypt buffer"))
	}
	nonce := buf[:p.nonceSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, icrypto.ErrEncrypt.Errorf(err)
	}
	return p.aead.Seal(nonce, nonce, buf[p.nonceSize:], nil), nil
}

// DecryptInPlace opens ciphertext in place with exact overlap on ciphertext[nonceSize:],
// returning the decrypted plaintext subslice with zero allocations.
func (p *preparedAesGcm) DecryptInPlace(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < p.nonceSize+p.overhead {
		return nil, icrypto.ErrDecrypt.Errorf(errors.New("ciphertext too short"))
	}
	nonce := ciphertext[:p.nonceSize]
	ct := ciphertext[p.nonceSize:]
	plain, err := p.aead.Open(ct[:0], nonce, ct, nil)
	if err != nil {
		return nil, icrypto.ErrDecrypt.Errorf(err)
	}
	return plain, nil
}
