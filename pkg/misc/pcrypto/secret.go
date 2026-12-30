package pcrypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	// SecretAlgoArgon2id is the recommended KDF for human passwords (format: argon2id:$argon2id$v=19$m=...,t=...,p=...$salt$hash).
	SecretAlgoArgon2id = "argon2id"
	// SecretAlgoBcrypt is a standard bcrypt password hash (format: bcrypt:$2a$10$...).
	SecretAlgoBcrypt = "bcrypt"
	// SecretAlgoSHA256 is a fast SHA-256 hex digest suited for high-entropy bearer tokens (format: sha256:<64-hex>).
	SecretAlgoSHA256 = "sha256"
	// SecretAlgoPlain explicitly marks a plaintext secret (format: plain:<value>).
	SecretAlgoPlain = "plain"

	// OWASP Password Storage Cheat Sheet recommended Argon2id baseline (19 MiB, t=2, p=1):
	// strong GPU/ASIC resistance with 70% lower peak heap allocation than 64 MiB.
	argon2DefaultMemory  uint32 = 19 * 1024 // 19 MiB (19456 KiB)
	argon2DefaultTime    uint32 = 2
	argon2DefaultThreads uint8  = 1
	argon2SaltLen               = 16
	argon2KeyLen         uint32 = 32

	argon2MaxMemory        uint32 = 512 * 1024 // 512 MiB cap to avoid config-induced OOM
	argon2MaxTime          uint32 = 16
	argon2MaxThreads       uint8  = 16
	argon2MaxConcurrentOps        = 2
)

// argon2Sem caps concurrent Argon2id derivations to prevent login bursts from
// multiplying transient memory usage on constrained hosts.
var argon2Sem = make(chan struct{}, argon2MaxConcurrentOps)

func deriveArgon2idKey(password, salt []byte, timeCost, mem uint32, threads uint8, keyLen uint32) []byte {
	argon2Sem <- struct{}{}
	defer func() { <-argon2Sem }()
	return argon2.IDKey(password, salt, timeCost, mem, threads, keyLen)
}

// HashSecret encodes a plaintext credential using the specified algorithm ("argon2id", "bcrypt", "sha256", or "plain").
func HashSecret(algo, plaintext string) (string, error) {
	if plaintext == "" {
		return "", errors.New("secret cannot be empty")
	}
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "", SecretAlgoArgon2id:
		salt := make([]byte, argon2SaltLen)
		if _, err := rand.Read(salt); err != nil {
			return "", fmt.Errorf("generate argon2id salt: %w", err)
		}
		hash := deriveArgon2idKey([]byte(plaintext), salt, argon2DefaultTime, argon2DefaultMemory, argon2DefaultThreads, argon2KeyLen)
		phc := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
			argon2.Version,
			argon2DefaultMemory,
			argon2DefaultTime,
			argon2DefaultThreads,
			base64.RawStdEncoding.EncodeToString(salt),
			base64.RawStdEncoding.EncodeToString(hash),
		)
		return SecretAlgoArgon2id + ":" + phc, nil

	case SecretAlgoBcrypt:
		if len(plaintext) > 72 {
			return "", errors.New("bcrypt supports passwords up to 72 bytes; use argon2id instead")
		}
		bs, err := bcrypt.GenerateFromPassword([]byte(plaintext), bcrypt.DefaultCost)
		if err != nil {
			return "", fmt.Errorf("generate bcrypt hash: %w", err)
		}
		return SecretAlgoBcrypt + ":" + string(bs), nil

	case SecretAlgoSHA256:
		sum := sha256.Sum256([]byte(plaintext))
		return SecretAlgoSHA256 + ":" + hex.EncodeToString(sum[:]), nil

	case SecretAlgoPlain:
		return SecretAlgoPlain + ":" + plaintext, nil

	default:
		return "", fmt.Errorf("unsupported secret algorithm %q (supported: argon2id, bcrypt, sha256, plain)", algo)
	}
}

// ParseSecretPrefix returns the detected algorithm name and payload.
// Only recognized algorithm prefixes (argon2id:, bcrypt:, sha256:, plain:) are treated as typed;
// arbitrary strings containing colons fall back cleanly to plaintext.
func ParseSecretPrefix(stored string) (algo, payload string) {
	idx := strings.IndexByte(stored, ':')
	if idx > 0 {
		prefix := strings.ToLower(strings.TrimSpace(stored[:idx]))
		switch prefix {
		case SecretAlgoArgon2id, SecretAlgoBcrypt, SecretAlgoSHA256, SecretAlgoPlain:
			return prefix, stored[idx+1:]
		}
	}
	return SecretAlgoPlain, stored
}

// ValidateSecretFormat verifies that a stored credential value is well-formed.
// Returns the resolved algorithm ("argon2id", "bcrypt", "sha256", "plain") and any format error.
func ValidateSecretFormat(stored string) (string, error) {
	if stored == "" {
		return SecretAlgoPlain, nil
	}
	algo, payload := ParseSecretPrefix(stored)
	switch algo {
	case SecretAlgoPlain:
		return SecretAlgoPlain, nil
	case SecretAlgoArgon2id:
		if _, _, _, _, _, err := parseArgon2idPHC(payload); err != nil {
			return SecretAlgoArgon2id, err
		}
		return SecretAlgoArgon2id, nil
	case SecretAlgoBcrypt:
		if _, err := bcrypt.Cost([]byte(payload)); err != nil {
			return SecretAlgoBcrypt, fmt.Errorf("invalid bcrypt hash: %w", err)
		}
		return SecretAlgoBcrypt, nil
	case SecretAlgoSHA256:
		raw, err := hex.DecodeString(strings.TrimSpace(payload))
		if err != nil || len(raw) != sha256.Size {
			return SecretAlgoSHA256, errors.New("invalid sha256 digest (expected 64 hex characters)")
		}
		return SecretAlgoSHA256, nil
	default:
		return algo, fmt.Errorf("unsupported secret algorithm %q", algo)
	}
}

// VerifySecret verifies a caller-provided credential against a stored config value
// supporting argon2id:, bcrypt:, sha256:, plain:, and legacy unprefixed plaintext.
// Malformed typed hashes fail closed (always return false).
func VerifySecret(stored, provided string) bool {
	if stored == "" || provided == "" {
		return false
	}
	algo, payload := ParseSecretPrefix(stored)
	switch algo {
	case SecretAlgoArgon2id:
		mem, timeCost, threads, salt, expectedHash, err := parseArgon2idPHC(payload)
		if err != nil {
			return false
		}
		actual := deriveArgon2idKey([]byte(provided), salt, timeCost, mem, threads, uint32(len(expectedHash)))
		return subtle.ConstantTimeCompare(actual, expectedHash) == 1

	case SecretAlgoBcrypt:
		if payload == "" {
			return false
		}
		return bcrypt.CompareHashAndPassword([]byte(payload), []byte(provided)) == nil

	case SecretAlgoSHA256:
		expected, err := hex.DecodeString(strings.TrimSpace(payload))
		if err != nil || len(expected) != sha256.Size {
			return false
		}
		sum := sha256.Sum256([]byte(provided))
		return subtle.ConstantTimeCompare(sum[:], expected) == 1

	case SecretAlgoPlain:
		return subtle.ConstantTimeCompare([]byte(provided), []byte(payload)) == 1

	default:
		return false
	}
}

func parseArgon2idPHC(phc string) (mem uint32, timeCost uint32, threads uint8, salt, hash []byte, err error) {
	parts := strings.Split(strings.TrimSpace(phc), "$")
	// Expected: ["", "argon2id", "v=19", "m=65536,t=1,p=4", "<salt>", "<hash>"]
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return 0, 0, 0, nil, nil, errors.New("invalid argon2id PHC format (expected $argon2id$v=19$m=...,t=...,p=...$salt$hash)")
	}
	if !strings.HasPrefix(parts[2], "v=") {
		return 0, 0, 0, nil, nil, errors.New("missing argon2id version field")
	}
	ver, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || ver != argon2.Version {
		return 0, 0, 0, nil, nil, fmt.Errorf("unsupported argon2id version %q", parts[2])
	}
	var mVal, tVal, pVal uint64
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return 0, 0, 0, nil, nil, fmt.Errorf("invalid argon2id parameter %q", kv)
		}
		n, perr := strconv.ParseUint(v, 10, 32)
		if perr != nil || n == 0 {
			return 0, 0, 0, nil, nil, fmt.Errorf("invalid argon2id parameter value %q", kv)
		}
		switch k {
		case "m":
			mVal = n
		case "t":
			tVal = n
		case "p":
			pVal = n
		default:
			return 0, 0, 0, nil, nil, fmt.Errorf("unknown argon2id parameter %q", k)
		}
	}
	if mVal == 0 || tVal == 0 || pVal == 0 {
		return 0, 0, 0, nil, nil, errors.New("argon2id parameters m, t, and p are required")
	}
	if uint32(mVal) > argon2MaxMemory || uint32(tVal) > argon2MaxTime || pVal > uint64(argon2MaxThreads) {
		return 0, 0, 0, nil, nil, errors.New("argon2id parameters exceed safe upper bounds")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return 0, 0, 0, nil, nil, errors.New("invalid argon2id salt")
	}
	hash, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) < 16 {
		return 0, 0, 0, nil, nil, errors.New("invalid argon2id hash digest")
	}
	return uint32(mVal), uint32(tVal), uint8(pVal), salt, hash, nil
}
