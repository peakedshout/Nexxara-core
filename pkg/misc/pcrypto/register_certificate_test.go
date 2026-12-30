package pcrypto

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/aesgcm"
)

func TestRegisterAndLookup(t *testing.T) {
	RegisterAll()
	list := GetAllCryptoNameList()
	if len(list) == 0 {
		t.Fatal("empty crypto list")
	}

	p, err := GetCrypto(CryptoPlaintext.Name())
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != CryptoPlaintext.Name() {
		t.Fatal("plaintext crypto mismatch")
	}

	if _, err = GetCrypto("not-exists"); err == nil {
		t.Fatal("expected get crypto error")
	}

	if ok, err := IsSymmetric(CryptoPlaintext.Name()); err != nil || !ok {
		t.Fatalf("is symmetric err=%v ok=%v", err, ok)
	}

	if _, err = IsSymmetric("not-exists"); err == nil {
		t.Fatal("expected symmetric error")
	}

	key := []byte("12345678901234567890123456789012")
	if _, err = GetCrypto(aesgcm.PCryptoAes256Gcm.Name(), key); err != nil {
		t.Fatal(err)
	}
}

func TestCertificateHelpers(t *testing.T) {
	if _, err := MakeTlsConfig([]byte("bad"), []byte("bad")); err == nil {
		t.Fatal("expected x509 parse error")
	}

	defer func() {
		if recover() == nil {
			t.Fatal("MustMakeTlsConfig should panic with invalid cert")
		}
	}()
	_ = MustMakeTlsConfig([]byte("bad"), []byte("bad"))
}

func TestDefaultCertificateAndFromFile(t *testing.T) {
	cfg, cert, key, err := NewDefaultTlsConfigWithRaw()
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil || len(cert) == 0 || len(key) == 0 {
		t.Fatal("invalid default tls config with raw")
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err = os.WriteFile(certFile, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err = MakeTlsConfigFromFile(certFile, keyFile); err != nil {
		t.Fatal(err)
	}

	if _, err = NewDefaultTlsConfig(); err != nil {
		t.Fatal(err)
	}
	if MustNewDefaultTlsConfig() == nil {
		t.Fatal("must default tls config is nil")
	}
}
