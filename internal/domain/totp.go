package domain

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPPeriodSeconds is the RFC 6238 time-step duration.
	TOTPPeriodSeconds int64 = 30
	// TOTPDigits is the number of digits in a TOTP code.
	TOTPDigits = 6
	// TOTPSkewSteps is the +/- step tolerance for clock drift.
	TOTPSkewSteps int64 = 1
	// TOTPSecretBytes is the raw secret length (160 bits per RFC 6238).
	TOTPSecretBytes = 20
	// TOTPRecoveryCodeCount is the number of one-time recovery codes issued on confirmation.
	TOTPRecoveryCodeCount = 8
	// StepUpTokenTTL is the lifetime of a short-lived TOTP step-up token.
	StepUpTokenTTL = 5 * time.Minute
)

var (
	ErrTOTPNotEnabled     = errors.New("totp is not enabled")
	ErrTOTPAlreadyEnabled = errors.New("totp is already enabled")
	ErrTOTPNotPending     = errors.New("totp setup is not pending")
	ErrInvalidTOTPCode    = errors.New("invalid totp code")
	ErrTOTPReplay         = errors.New("totp code already used in this time window")
)

// TOTPCredential holds a user's encrypted TOTP secret and state.
type TOTPCredential struct {
	UserID           string
	SecretCiphertext []byte
	EnabledAt        *time.Time
	LastUsedStep     *int64
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// TOTPSetup is returned when beginning TOTP enrollment.
type TOTPSetup struct {
	Secret     string
	OTPAuthURI string
}

// StepUpVerification is returned when a TOTP or recovery code is verified.
type StepUpVerification struct {
	StepUpToken string
	ExpiresAt   time.Time
	Method      string // "totp" or "recovery_code"
}

// TOTPCipher encrypts and decrypts raw TOTP secrets at rest.
type TOTPCipher interface {
	Encrypt(plaintext []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}

// TOTPGenerator generates TOTP secrets and recovery codes.
type TOTPGenerator interface {
	NewTOTPSecret() ([]byte, error)
	NewRecoveryCodes(count int) (plaintext []string, hashes []string, err error)
	HashRecoveryCode(code string) string
}

// StepUpSigner signs short-lived RS256 step-up tokens.
type StepUpSigner interface {
	SignStepUpToken(subject, method string, expires time.Time) (string, error)
}

// TOTPStore persists TOTP credentials and recovery codes.
type TOTPStore interface {
	GetCredential(ctx context.Context, userID string) (TOTPCredential, bool, error)
	UpsertPending(ctx context.Context, userID string, secretCiphertext []byte, now time.Time) error
	Enable(ctx context.Context, userID string, step int64, recoveryCodeHashes []string, now time.Time, actor AuditActor) error
	UpdateLastUsedStep(ctx context.Context, userID string, step int64, expectedPrev *int64, now time.Time, actor AuditActor) (bool, error)
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time, actor AuditActor) (bool, error)
	Disable(ctx context.Context, userID string, now time.Time, actor AuditActor) error
}

// BuildOTPAuthURI builds an otpauth://totp URI for authenticator apps.
func BuildOTPAuthURI(issuer, accountLabel string, rawSecret []byte) string {
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)
	label := url.PathEscape(issuer) + ":" + url.PathEscape(accountLabel)
	q := url.Values{}
	q.Set("secret", b32)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	q.Set("period", fmt.Sprintf("%d", TOTPPeriodSeconds))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// EncodeTOTPSecretBase32 encodes a raw secret as unpadded uppercase base32.
func EncodeTOTPSecretBase32(rawSecret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)
}

// ComputeTOTPCode computes the 6-digit RFC 6238 HMAC-SHA1 code for a given time step.
func ComputeTOTPCode(rawSecret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, rawSecret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		int(sum[offset+3]&0xff)
	return fmt.Sprintf("%06d", codeInt%1_000_000)
}

// VerifyTOTPCode checks code against rawSecret around now (+/- TOTPSkewSteps).
// If lastUsedStep is non-nil and the matching step <= *lastUsedStep, it returns
// ErrTOTPReplay to prevent code reuse within the same window.
func VerifyTOTPCode(rawSecret []byte, code string, now time.Time, lastUsedStep *int64) (int64, error) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != TOTPDigits {
		return 0, ErrInvalidTOTPCode
	}
	for _, r := range trimmed {
		if r < '0' || r > '9' {
			return 0, ErrInvalidTOTPCode
		}
	}
	currentStep := now.UTC().Unix() / TOTPPeriodSeconds
	for delta := -TOTPSkewSteps; delta <= TOTPSkewSteps; delta++ {
		step := currentStep + delta
		if step < 0 {
			continue
		}
		expected := ComputeTOTPCode(rawSecret, step)
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
			if lastUsedStep != nil && step <= *lastUsedStep {
				return 0, ErrTOTPReplay
			}
			return step, nil
		}
	}
	return 0, ErrInvalidTOTPCode
}

// NormalizeRecoveryCode normalizes user-entered recovery codes (case-insensitive,
// stripping spaces and hyphens).
func NormalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(code)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
