package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 65536
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16

	// Upper bounds applied to parameters read from a stored hash. Hashes replicate between
	// nodes, so a tampered record must not be able to demand unbounded memory or CPU.
	maxArgonMemoryKiB uint32 = 256 * 1024
	maxArgonTime      uint32 = 10
	maxArgonThreads   uint32 = 16
)

const (
	// MinPasswordLength is the shortest password (in characters) accepted for a new or changed password.
	MinPasswordLength = 10
	// MaxPasswordBytes bounds the input handed to Argon2.
	MaxPasswordBytes = 512
)

// ValidatePassword checks a new password against the cluster policy. It is applied where a person
// chooses a password (first-run setup, user creation, password change), not when verifying one, so
// existing accounts keep working. The username is used to refuse a password equal to it.
func ValidatePassword(password, username string) error {
	if strings.TrimSpace(password) == "" {
		return errors.New("password must not be empty")
	}
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordBytes)
	}
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if u := strings.TrimSpace(username); u != "" && strings.EqualFold(password, u) {
		return errors.New("password must not be the same as the username")
	}
	return nil
}

// HashPassword hashes a plaintext password using Argon2id (t=3, m=65536, p=2, keyLen=32)
// and returns it encoded in standard PHC string format.
func HashPassword(plain string) (string, error) {
	if plain == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(plain), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	encoded := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
	return encoded, nil
}

// VerifyPassword performs constant-time verification of a plaintext password against
// an Argon2id PHC-encoded hash string.
func VerifyPassword(plain, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id PHC format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version || fmt.Sprintf("v=%d", version) != parts[2] {
		return false, errors.New("unsupported argon2id version")
	}

	var mem, timeCost, threads uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil || fmt.Sprintf("m=%d,t=%d,p=%d", mem, timeCost, threads) != parts[3] {
		return false, errors.New("invalid argon2id parameters")
	}
	if mem == 0 || timeCost == 0 || threads == 0 ||
		mem > maxArgonMemoryKiB || timeCost > maxArgonTime || threads > maxArgonThreads {
		return false, errors.New("argon2id parameters out of range")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, errors.New("invalid argon2id salt")
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 || len(expectedHash) > 1024 {
		return false, errors.New("invalid argon2id hash")
	}

	derived := argon2.IDKey([]byte(plain), salt, timeCost, mem, uint8(threads), uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(derived, expectedHash) == 1, nil
}

var (
	burnHashOnce sync.Once
	burnHash     string
)

// BurnPasswordVerify performs a full-cost Argon2id verification against a throwaway hash and
// discards the result. Login calls it for unknown or disabled users so that response time does
// not reveal whether a username exists.
func BurnPasswordVerify(plain string) {
	burnHashOnce.Do(func() {
		burnHash, _ = HashPassword("deka-dns-timing-equalizer")
	})
	if burnHash == "" {
		return
	}
	_, _ = VerifyPassword(plain, burnHash)
}
