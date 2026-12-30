package pcrypto

import (
	"bytes"
	"github.com/peakedshout/Nexxara-core/pkg/misc/mhash"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/icrypto"
)

type PCrypto interface {
	Encrypt(plaintext []byte) (data []byte, err error)
	Decrypt(ciphertext []byte) (data []byte, err error)
	Name() string
	Hash() []byte
	IsSymmetric() bool
}

// FastCrypto is an optional interface exposed by pre-expanded symmetric ciphers (such as
// AES-GCM) enabling zero-allocation in-place seal/open and AEAD detection.
type FastCrypto interface {
	EncryptInPlace(buf []byte, plainOffset int) ([]byte, error)
	DecryptInPlace(ciphertext []byte) ([]byte, error)
	NonceSize() int
	Overhead() int
	IsAEAD() bool
	HasPrepared() bool
}

var CryptoPlaintext = &CryptoEmpty{}

// NewPCrypto
//
//	Symmetric len(keys) must 1; keys[0] will be SymmetricKey
//	Asymmetric len(keys) must 2; keys[0] will be PublicKey, keys[1] will be PrivateKey
func NewPCrypto(c icrypto.Interface, keys ...[]byte) (PCrypto, error) {
	if c == nil {
		ce := &CryptoEmpty{}
		return ce, nil
	}
	l := len(keys)
	if c.IsSymmetric() {
		if l != 1 {
			return nil, icrypto.ErrUnexpectedKeys.Errorf(l, 1)
		}
		cs := &CryptoSymmetric{
			symmetricKey: keys[0],
			hash:         mhash.ToHash(bytes.Join([][]byte{keys[0], keys[0]}, nil)),
			crypto:       c,
		}
		if ps, ok := c.(icrypto.PreparedSymmetric); ok {
			if prep, err := ps.Prepare(keys[0]); err == nil {
				cs.prepared = prep
			}
		}
		return cs, nil
	} else {
		if l != 2 {
			return nil, icrypto.ErrUnexpectedKeys.Errorf(l, 2)
		}
		ca := &CryptoAsymmetric{
			publicKey:  keys[0],
			privateKey: keys[1],
			hash:       mhash.ToHash(bytes.Join([][]byte{keys[0], keys[0]}, nil)),
			crypto:     c,
		}
		return ca, nil
	}
}

func MustNewPCrypto(c icrypto.Interface, keys ...[]byte) PCrypto {
	crypto, err := NewPCrypto(c, keys...)
	if err != nil {
		panic(err)
	}
	return crypto
}

type CryptoEmpty struct {
}

func (pe *CryptoEmpty) Encrypt(plaintext []byte) (data []byte, err error) {
	return plaintext, nil
}

func (pe *CryptoEmpty) Decrypt(ciphertext []byte) (data []byte, err error) {
	return ciphertext, nil
}

func (pe *CryptoEmpty) Name() string {
	return "_"
}

func (pe *CryptoEmpty) Hash() []byte {
	return nil
}

func (pe *CryptoEmpty) IsSymmetric() bool {
	return true
}

type CryptoSymmetric struct {
	symmetricKey []byte
	hash         []byte
	crypto       icrypto.Interface
	prepared     icrypto.PreparedCipher
}

func (pc *CryptoSymmetric) Encrypt(plaintext []byte) (data []byte, err error) {
	if pc.prepared != nil {
		return pc.prepared.Encrypt(plaintext)
	}
	return pc.crypto.Encrypt(plaintext, pc.symmetricKey)
}

func (pc *CryptoSymmetric) Decrypt(ciphertext []byte) (data []byte, err error) {
	if pc.prepared != nil {
		return pc.prepared.Decrypt(ciphertext)
	}
	return pc.crypto.Decrypt(ciphertext, pc.symmetricKey)
}

func (pc *CryptoSymmetric) HasPrepared() bool {
	return pc.prepared != nil
}

func (pc *CryptoSymmetric) EncryptInPlace(buf []byte, plainOffset int) ([]byte, error) {
	if pc.prepared == nil {
		return nil, icrypto.ErrEncrypt.Errorf("cipher not prepared")
	}
	return pc.prepared.EncryptInPlace(buf, plainOffset)
}

func (pc *CryptoSymmetric) DecryptInPlace(ciphertext []byte) ([]byte, error) {
	if pc.prepared == nil {
		return nil, icrypto.ErrDecrypt.Errorf("cipher not prepared")
	}
	return pc.prepared.DecryptInPlace(ciphertext)
}

func (pc *CryptoSymmetric) NonceSize() int {
	if pc.prepared == nil {
		return 0
	}
	return pc.prepared.NonceSize()
}

func (pc *CryptoSymmetric) Overhead() int {
	if pc.prepared == nil {
		return 0
	}
	return pc.prepared.Overhead()
}

func (pc *CryptoSymmetric) IsAEAD() bool {
	return pc.prepared != nil && pc.prepared.IsAEAD()
}

func (pc *CryptoSymmetric) Name() string {
	return pc.crypto.Name()
}

func (pc *CryptoSymmetric) Hash() []byte {
	return pc.hash
}

func (pc *CryptoSymmetric) IsSymmetric() bool {
	return pc.crypto.IsSymmetric()
}

type CryptoAsymmetric struct {
	publicKey  []byte
	privateKey []byte
	hash       []byte
	crypto     icrypto.Interface
}

func (pa *CryptoAsymmetric) Encrypt(plaintext []byte) (data []byte, err error) {
	return pa.crypto.Encrypt(plaintext, pa.publicKey)
}

func (pa *CryptoAsymmetric) Decrypt(ciphertext []byte) (data []byte, err error) {
	return pa.crypto.Decrypt(ciphertext, pa.privateKey)
}

func (pa *CryptoAsymmetric) Name() string {
	return pa.crypto.Name()
}

func (pa *CryptoAsymmetric) Hash() []byte {
	return pa.hash
}

func (pa *CryptoAsymmetric) IsSymmetric() bool {
	return pa.crypto.IsSymmetric()
}
