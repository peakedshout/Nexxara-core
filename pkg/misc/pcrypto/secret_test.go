package pcrypto

import (
	"strings"
	"sync"
	"testing"
)

func TestHashAndVerifySecretAllAlgorithms(t *testing.T) {
	const raw = "S3cr3t:With:Colons!2026"

	for _, algo := range []string{SecretAlgoArgon2id, SecretAlgoBcrypt, SecretAlgoSHA256, SecretAlgoPlain} {
		t.Run(algo, func(t *testing.T) {
			stored, err := HashSecret(algo, raw)
			if err != nil {
				t.Fatalf("HashSecret(%s): %v", algo, err)
			}
			if !strings.HasPrefix(stored, algo+":") {
				t.Fatalf("expected prefix %s:, got %q", algo, stored)
			}
			gotAlgo, vErr := ValidateSecretFormat(stored)
			if vErr != nil || gotAlgo != algo {
				t.Fatalf("ValidateSecretFormat(%s) = (%q, %v)", algo, gotAlgo, vErr)
			}
			if !VerifySecret(stored, raw) {
				t.Fatalf("VerifySecret(%s) failed for matching password", algo)
			}
			if VerifySecret(stored, raw+"x") {
				t.Fatalf("VerifySecret(%s) accepted wrong password", algo)
			}
		})
	}

	// Unprefixed plaintext with colons still works cleanly as plaintext.
	if !VerifySecret("my:legacy:pass", "my:legacy:pass") {
		t.Fatal("expected unprefixed plaintext with colons to verify")
	}
	if VerifySecret("my:legacy:pass", "wrong") {
		t.Fatal("expected wrong unprefixed plaintext to fail")
	}

	// Explicit plain: prefix allows literal passwords starting with a known algo prefix.
	explicit, err := HashSecret(SecretAlgoPlain, "sha256:literal-password")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySecret(explicit, "sha256:literal-password") {
		t.Fatal("expected plain:-escaped literal password to verify")
	}
}

func TestSecretFailClosedOnMalformedHashes(t *testing.T) {
	badCases := []string{
		"argon2id:broken",
		"argon2id:$argon2id$v=19$m=99999999,t=1,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"bcrypt:not-a-valid-bcrypt-hash",
		"sha256:deadbeef",
		"sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
	}
	for _, bad := range badCases {
		if _, err := ValidateSecretFormat(bad); err == nil {
			t.Errorf("expected ValidateSecretFormat(%q) to return error", bad)
		}
		// Must fail closed: never fall back to comparing the raw malformed string as plaintext.
		if VerifySecret(bad, bad) {
			t.Errorf("VerifySecret(%q, %q) must fail closed on malformed hash", bad, bad)
		}
	}
	if VerifySecret("", "") || VerifySecret("abc", "") || VerifySecret("", "abc") {
		t.Fatal("empty secrets must never verify")
	}
}

func TestArgon2idOWASPDefaultsAndLegacyCompatAndConcurrency(t *testing.T) {
	stored, err := HashSecret(SecretAlgoArgon2id, "pass@test1")
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}
	if !strings.Contains(stored, "$m=19456,t=2,p=1$") {
		t.Fatalf("expected OWASP 19 MiB (m=19456,t=2,p=1) defaults, got %q", stored)
	}

	// Verify previously issued m=65536,t=1,p=4 hashes continue to verify seamlessly.
	const legacy64MiB = "argon2id:$argon2id$v=19$m=65536,t=1,p=4$X7BERrLSGaLoWc14rZldFQ$L9cU5hemV1+0Ir63lyCcgQplR7RZekPJM4vHJgKjzXo"
	if !VerifySecret(legacy64MiB, "pass@test1") {
		t.Fatal("expected legacy 64 MiB argon2id hash to remain compatible")
	}
	if VerifySecret(legacy64MiB, "wrong") {
		t.Fatal("expected wrong password to fail against legacy hash")
	}

	// Verify concurrent derivations under -race respect the semaphore cleanly.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !VerifySecret(stored, "pass@test1") {
				t.Errorf("concurrent VerifySecret failed")
			}
		}()
	}
	wg.Wait()
}
