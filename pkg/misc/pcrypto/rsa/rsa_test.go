package rsa

import (
	"bytes"
	"fmt"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"testing"
)

func Test(t *testing.T) {
	pub, pri, err := PCryptoRsa.GenRsaKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(idgen.NewIdn(117))
	b, err := PCryptoRsa.Encrypt(data, pub)
	if err != nil {
		t.Fatal(err)
	}
	b, err = PCryptoRsa.Decrypt(b, pri)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, b) {
		t.Fatal("rsa decrypt mismatch")
	}

	data = []byte(idgen.NewIdn(1024))
	b, err = PCryptoRsaChunks.Encrypt(data, pub)
	if err != nil {
		t.Fatal(err)
	}
	b, err = PCryptoRsaChunks.Decrypt(b, pri)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, b) {
		t.Fatal("rsa-chunks decrypt mismatch")
	}
}

func TestCert(t *testing.T) {
	cert, key, err := PCryptoRsaCert.GenRsaCert(2048, nil)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(idgen.NewIdn(117))
	b, err := PCryptoRsaCert.Encrypt(data, cert)
	if err != nil {
		t.Fatal(err)
	}
	b, err = PCryptoRsaCert.Decrypt(b, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, b) {
		t.Fatal("rsa-cert decrypt mismatch")
	}

	data = []byte(idgen.NewIdn(1024))
	b, err = PCryptoRsaCertChunks.Encrypt(data, cert)
	if err != nil {
		t.Fatal(err)
	}
	b, err = PCryptoRsaCertChunks.Decrypt(b, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, b) {
		t.Fatal("rsa-cert-chunks decrypt mismatch")
	}
}

func TestGenRsaCert(t *testing.T) {
	cert, key, err := PCryptoRsaCert.GenRsaCert(4096, nil)
	if err != nil {
		t.Error(err)
	}
	fmt.Println(string(cert))
	fmt.Println(string(key))
}

func TestGenRsaKey(t *testing.T) {
	pub, pri, err := PCryptoRsa.GenRsaKey(4096)
	if err != nil {
		t.Error(err)
	}
	fmt.Println(string(pub))
	fmt.Println(string(pri))
}
