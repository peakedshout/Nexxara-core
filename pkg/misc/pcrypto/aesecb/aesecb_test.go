package aesecb

import (
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"testing"
)

func Test(t *testing.T) {
	key := []byte(idgen.NewId(1))
	b, err := PCryptoAes256Ecb.Encrypt([]byte("hello!"), key)
	if err != nil {
		t.Error(err)
	}
	b, err = PCryptoAes256Ecb.Decrypt(b, key)
	if err != nil {
		t.Error(err)
	}
	if string(b) != "hello!" {
		t.Failed()
	}

	// hash
	key = []byte(idgen.NewId(1)[5:])
	b, err = PCryptoAesHashEcb.Encrypt([]byte("hello!"), key)
	if err != nil {
		t.Error(err)
	}
	b, err = PCryptoAesHashEcb.Decrypt(b, key)
	if err != nil {
		t.Error(err)
	}
	if string(b) != "hello!" {
		t.Failed()
	}
}
