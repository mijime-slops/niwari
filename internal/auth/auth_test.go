package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func TestPasswordRoundTrip(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		password := rapid.StringMatching(`[a-zA-Z0-9!@#$%^&*_-]{10,64}`).Draw(t, "password")
		hash, err := HashPassword(password)
		if err != nil {
			t.Fatalf("HashPassword: %v", err)
		}
		if !VerifyPassword(password, hash) {
			t.Fatal("correct password did not verify")
		}
		wrong := password + "x"
		if VerifyPassword(wrong, hash) {
			t.Fatal("wrong password verified")
		}
	})
}

func TestPasswordValidation(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		password := rapid.StringMatching(`[a-z]{0,9}`).Draw(t, "short password")
		if _, err := HashPassword(password); err == nil {
			t.Fatalf("short password %q was accepted", password)
		}
	})
}

func TestMalformedPasswordHashesAreRejected(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		password := rapid.StringMatching(`[a-zA-Z0-9]{1,32}`).Draw(t, "password")
		hash := rapid.StringMatching(`[a-zA-Z0-9$=/+.-]{0,80}`).Draw(t, "malformed hash")
		if VerifyPassword(password, hash) {
			t.Fatalf("malformed hash %q verified", hash)
		}
	})
}

func TestTokenHashIsStableAndLengthPreserving(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		token := rapid.StringMatching(`[a-zA-Z0-9_-]{16,128}`).Draw(t, "token")
		first := HashToken(token)
		second := HashToken(token)
		if first != second {
			t.Fatal("token hash is not stable")
		}
		if len(first) != 64 {
			t.Fatalf("token hash length = %d, want 64", len(first))
		}
		if strings.Count(first, token) > 0 && len(token) > 32 {
			t.Fatal("token hash unexpectedly contains the raw token")
		}
	})
}

func TestCipherRoundTrip(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		dir, err := os.MkdirTemp("", "niwari-auth-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		cipher, err := LoadCipher(filepath.Join(dir, "master.key"))
		if err != nil {
			t.Fatalf("LoadCipher: %v", err)
		}
		plaintext := rapid.StringMatching(`[a-zA-Z0-9!@#$%^&*_+\-=]{0,256}`).Draw(t, "plaintext")
		encrypted, err := cipher.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		decrypted, err := cipher.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if decrypted != plaintext {
			t.Fatalf("round trip = %q, want %q", decrypted, plaintext)
		}
	})
}
