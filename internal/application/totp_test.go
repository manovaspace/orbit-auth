package application

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

type memTOTPStore struct {
	creds map[string]domain.TOTPCredential
	codes map[string]map[string]bool // userID -> hash -> unused
}

func newMemTOTPStore() *memTOTPStore {
	return &memTOTPStore{
		creds: map[string]domain.TOTPCredential{},
		codes: map[string]map[string]bool{},
	}
}

func (m *memTOTPStore) GetCredential(_ context.Context, userID string) (domain.TOTPCredential, bool, error) {
	c, ok := m.creds[userID]
	return c, ok, nil
}

func (m *memTOTPStore) UpsertPending(_ context.Context, userID string, secretCiphertext []byte, now time.Time) error {
	m.creds[userID] = domain.TOTPCredential{
		UserID:           userID,
		SecretCiphertext: secretCiphertext,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	return nil
}

func (m *memTOTPStore) Enable(_ context.Context, userID string, step int64, recoveryCodeHashes []string, now time.Time, _ domain.AuditActor) error {
	c := m.creds[userID]
	c.EnabledAt = &now
	c.LastUsedStep = &step
	c.UpdatedAt = now
	m.creds[userID] = c
	m.codes[userID] = map[string]bool{}
	for _, h := range recoveryCodeHashes {
		m.codes[userID][h] = true
	}
	return nil
}

func (m *memTOTPStore) UpdateLastUsedStep(_ context.Context, userID string, step int64, _ *int64, now time.Time, _ domain.AuditActor) (bool, error) {
	c := m.creds[userID]
	if c.EnabledAt == nil || (c.LastUsedStep != nil && step <= *c.LastUsedStep) {
		return false, nil
	}
	c.LastUsedStep = &step
	c.UpdatedAt = now
	m.creds[userID] = c
	return true, nil
}

func (m *memTOTPStore) ConsumeRecoveryCode(_ context.Context, userID, codeHash string, _ time.Time, _ domain.AuditActor) (bool, error) {
	if !m.codes[userID][codeHash] {
		return false, nil
	}
	delete(m.codes[userID], codeHash)
	return true, nil
}

func (m *memTOTPStore) Disable(_ context.Context, userID string, _ time.Time, _ domain.AuditActor) error {
	delete(m.creds, userID)
	delete(m.codes, userID)
	return nil
}

type testStepUpSigner struct{}

func (testStepUpSigner) SignStepUpToken(subject, method string, _ time.Time) (string, error) {
	return "stepup:" + subject + ":" + method, nil
}

type totpTestClock struct{ now time.Time }

func (c *totpTestClock) Now() time.Time { return c.now }

type totpTestUsers struct {
	domain.UserStore
	byID map[string]domain.User
}

func (u *totpTestUsers) FindByID(_ context.Context, id string) (domain.User, error) {
	usr, ok := u.byID[id]
	if !ok {
		return domain.User{}, domain.ErrUserNotFound
	}
	return usr, nil
}

type totpTestCipher struct{}

func (totpTestCipher) Encrypt(p []byte) ([]byte, error) { return append([]byte(nil), p...), nil }
func (totpTestCipher) Decrypt(c []byte) ([]byte, error) { return append([]byte(nil), c...), nil }

type totpTestGen struct{}

func (totpTestGen) NewTOTPSecret() ([]byte, error) {
	return []byte("12345678901234567890"), nil
}
func (totpTestGen) NewRecoveryCodes(count int) ([]string, []string, error) {
	plain := make([]string, count)
	hashes := make([]string, count)
	for i := 0; i < count; i++ {
		plain[i] = fmt.Sprintf("REC-%04d", i)
		hashes[i] = (totpTestGen{}).HashRecoveryCode(plain[i])
	}
	return plain, hashes, nil
}
func (totpTestGen) HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(domain.NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func TestTOTP_Lifecycle(t *testing.T) {
	users := &totpTestUsers{byID: map[string]domain.User{
		"u1": {ID: "u1", Email: "u1@example.com", Status: domain.UserActive},
	}}
	clock := &totpTestClock{now: time.Unix(1700000010, 0).UTC()}
	svc := NewService(Deps{
		Users:        users,
		Account:      &fakeAccount{},
		Clock:        clock,
		TOTP:         newMemTOTPStore(),
		TOTPCipher:   totpTestCipher{},
		TOTPGen:      totpTestGen{},
		StepUpSigner: testStepUpSigner{},
	})

	setup, err := svc.BeginTOTPSetup(context.Background(), "u1")
	if err != nil {
		t.Fatalf("BeginTOTPSetup: %v", err)
	}
	rawSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	step := clock.now.Unix() / domain.TOTPPeriodSeconds
	code := domain.ComputeTOTPCode(rawSecret, step)

	recovery, err := svc.ConfirmTOTPSetup(context.Background(), "u1", code)
	if err != nil {
		t.Fatalf("ConfirmTOTPSetup: %v", err)
	}
	if len(recovery) != domain.TOTPRecoveryCodeCount {
		t.Fatalf("recovery count = %d, want %d", len(recovery), domain.TOTPRecoveryCodeCount)
	}

	// Same step replay must fail.
	if _, err := svc.VerifyTOTP(context.Background(), "u1", code); !errors.Is(err, domain.ErrTOTPReplay) {
		t.Fatalf("expected ErrTOTPReplay, got %v", err)
	}

	// Next step succeeds and returns step-up token.
	clock.now = clock.now.Add(30 * time.Second)
	nextCode := domain.ComputeTOTPCode(rawSecret, clock.now.Unix()/domain.TOTPPeriodSeconds)
	res, err := svc.VerifyTOTP(context.Background(), "u1", nextCode)
	if err != nil {
		t.Fatalf("VerifyTOTP: %v", err)
	}
	if res.StepUpToken != "stepup:u1:totp" || res.Method != "totp" {
		t.Fatalf("unexpected stepup res: %+v", res)
	}

	// Recovery code works once, fails second time.
	recRes, err := svc.VerifyTOTP(context.Background(), "u1", recovery[0])
	if err != nil {
		t.Fatalf("VerifyTOTP recovery: %v", err)
	}
	if recRes.Method != "recovery_code" {
		t.Fatalf("method = %q, want recovery_code", recRes.Method)
	}
	if _, err := svc.VerifyTOTP(context.Background(), "u1", recovery[0]); !errors.Is(err, domain.ErrInvalidTOTPCode) {
		t.Fatalf("reused recovery code: got %v, want ErrInvalidTOTPCode", err)
	}

	// Disable with another recovery code.
	if err := svc.DisableTOTP(context.Background(), "u1", recovery[1]); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if _, err := svc.VerifyTOTP(context.Background(), "u1", recovery[2]); !errors.Is(err, domain.ErrTOTPNotEnabled) {
		t.Fatalf("after disable: got %v, want ErrTOTPNotEnabled", err)
	}
}
