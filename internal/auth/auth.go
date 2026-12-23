package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	RoleAdmin  = "admin"
	RoleMember = "member"

	StatusInvited  = "invited"
	StatusActive   = "active"
	StatusDisabled = "disabled"

	argonMemory      = 64 * 1024
	argonIterations  = 3
	argonParallelism = 2
	argonSaltLength  = 16
	argonKeyLength   = 32
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)

func ValidateUsername(username string) error {
	if !usernamePattern.MatchString(username) {
		return fmt.Errorf("username must be 3-32 characters using letters, numbers, dot, underscore or hyphen")
	}
	return nil
}

func ValidatePassword(password string) error {
	if len(password) < 10 {
		return fmt.Errorf("password must be at least 10 characters")
	}
	if len(password) > 1024 {
		return fmt.Errorf("password is too long")
	}
	return nil
}

func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	if !validArgonVersion(parts[2]) {
		return false
	}
	memory, iterations, parallelism, ok := parseArgonParams(parts[3])
	if !ok {
		return false
	}
	salt, ok := decodeArgonSalt(parts[4])
	if !ok {
		return false
	}
	expected, ok := decodeArgonKey(parts[5])
	if !ok {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, argonKeyLength)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func validArgonVersion(raw string) bool {
	version, err := strconv.Atoi(strings.TrimPrefix(raw, "v="))
	return err == nil && version == argon2.Version
}

func parseArgonParams(raw string) (uint32, uint32, uint8, bool) {
	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(raw, "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return 0, 0, 0, false
	}
	if memory < 8 || iterations == 0 || parallelism == 0 || memory > 1024*1024 || iterations > 100 || parallelism > 32 {
		return 0, 0, 0, false
	}
	return memory, iterations, parallelism, true
}

func decodeArgonSalt(raw string) ([]byte, bool) {
	salt, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil || len(salt) == 0 {
		return nil, false
	}
	return salt, true
}

func decodeArgonKey(raw string) ([]byte, bool) {
	expected, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil || len(expected) != argonKeyLength {
		return nil, false
	}
	return expected, true
}

func RandomToken(bytes int) (string, error) {
	if bytes < 16 {
		bytes = 32
	}
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type Cipher struct {
	aead cipher.AEAD
}

func LoadCipher(path string) (*Cipher, error) {
	if path == "" {
		return nil, fmt.Errorf("master key path is empty")
	}
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return LoadCipher(path)
			}
			return nil, err
		}
		if _, err := f.Write(key); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		return LoadCipher(path)
	}
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be exactly 32 bytes")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

func (c *Cipher) Encrypt(plaintext string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawStdEncoding.EncodeToString(out), nil
}

func (c *Cipher) Decrypt(encoded string) (string, error) {
	data, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	if len(data) < c.aead.NonceSize() {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := data[:c.aead.NonceSize()], data[c.aead.NonceSize():]
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt backend password: %w", err)
	}
	return string(plaintext), nil
}
