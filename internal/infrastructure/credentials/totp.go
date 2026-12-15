package credentials

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

// AESGCMTOTPCipher encrypts and decrypts TOTP secrets using AES-256-GCM.
type AESGCMTOTPCipher struct {
	aead cipher.AEAD
}

// NewAESGCMTOTPCipher constructs an AES-256-GCM cipher from a 32-byte key.
func NewAESGCMTOTPCipher(key []byte) (*AESGCMTOTPCipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("totp encryption key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	return &AESGCMTOTPCipher{aead: aead}, nil
}

// Encrypt seals plaintext with a random 12-byte nonce prepended to the output.
func (c *AESGCMTOTPCipher) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("read nonce: %w", err)
	}
	return c.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt opens ciphertext produced by Encrypt.
func (c *AESGCMTOTPCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(ciphertext) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, body := ciphertext[:ns], ciphertext[ns:]
	plaintext, err := c.aead.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt totp secret: %w", err)
	}
	return plaintext, nil
}

// GenerateTOTPSecret returns a cryptographically random 20-byte TOTP secret.
func GenerateTOTPSecret() ([]byte, error) {
	buf := make([]byte, domain.TOTPSecretBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("generate totp secret: %w", err)
	}
	return buf, nil
}

const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GenerateRecoveryCodes generates count human-friendly 8-character recovery
// codes formatted as XXXX-XXXX, returning both plaintext and SHA-256 hashes.
func GenerateRecoveryCodes(count int) (plaintext []string, hashes []string, err error) {
	plaintext = make([]string, 0, count)
	hashes = make([]string, 0, count)
	buf := make([]byte, 8)
	for i := 0; i < count; i++ {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		raw := make([]byte, 8)
		for j := 0; j < 8; j++ {
			raw[j] = recoveryAlphabet[int(buf[j])%len(recoveryAlphabet)]
		}
		formatted := string(raw[:4]) + "-" + string(raw[4:])
		plaintext = append(plaintext, formatted)
		hashes = append(hashes, HashRecoveryCode(formatted))
	}
	return plaintext, hashes, nil
}

// HashRecoveryCode returns the SHA-256 hex digest of a normalized recovery code.
func HashRecoveryCode(code string) string {
	norm := domain.NormalizeRecoveryCode(code)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// TOTPCodes implements domain.TOTPGenerator using crypto/rand and SHA-256.
type TOTPCodes struct{}

// NewTOTPCodes returns the TOTP secret and recovery-code generator.
func NewTOTPCodes() TOTPCodes { return TOTPCodes{} }

func (TOTPCodes) NewTOTPSecret() ([]byte, error) { return GenerateTOTPSecret() }
func (TOTPCodes) NewRecoveryCodes(count int) ([]string, []string, error) {
	return GenerateRecoveryCodes(count)
}
func (TOTPCodes) HashRecoveryCode(code string) string { return HashRecoveryCode(code) }
