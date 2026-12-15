package domain

import (
	"testing"
	"time"
)

func TestVerifyTOTPCode_AndReplayProtection(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1700000010, 0).UTC()
	step := now.Unix() / TOTPPeriodSeconds

	code := ComputeTOTPCode(secret, step)
	gotStep, err := VerifyTOTPCode(secret, code, now, nil)
	if err != nil {
		t.Fatalf("VerifyTOTPCode failed: %v", err)
	}
	if gotStep != step {
		t.Fatalf("got step %d, want %d", gotStep, step)
	}

	// Reusing the same code in the same step must fail with ErrTOTPReplay.
	if _, err := VerifyTOTPCode(secret, code, now, &gotStep); err != ErrTOTPReplay {
		t.Fatalf("expected ErrTOTPReplay, got %v", err)
	}

	// Clock skew: previous step is accepted when not yet used.
	prevCode := ComputeTOTPCode(secret, step-1)
	if _, err := VerifyTOTPCode(secret, prevCode, now, nil); err != nil {
		t.Fatalf("expected prev step within skew to pass, got %v", err)
	}

	// Outside +/- 1 skew must fail.
	oldCode := ComputeTOTPCode(secret, step-2)
	if _, err := VerifyTOTPCode(secret, oldCode, now, nil); err != ErrInvalidTOTPCode {
		t.Fatalf("expected ErrInvalidTOTPCode for step-2, got %v", err)
	}

	// Non-digit or wrong length must fail.
	if _, err := VerifyTOTPCode(secret, "12345a", now, nil); err != ErrInvalidTOTPCode {
		t.Fatalf("expected ErrInvalidTOTPCode for non-digits, got %v", err)
	}
}

func TestBuildOTPAuthURI(t *testing.T) {
	uri := BuildOTPAuthURI("Manova", "user@example.com", []byte("12345678901234567890"))
	wantPrefix := "otpauth://totp/Manova:user@example.com?"
	if len(uri) < len(wantPrefix) || uri[:len(wantPrefix)] != wantPrefix {
		t.Fatalf("unexpected uri: %s", uri)
	}
}

func TestNormalizeRecoveryCode(t *testing.T) {
	if got := NormalizeRecoveryCode(" abcd-1234 "); got != "ABCD1234" {
		t.Fatalf("got %q, want ABCD1234", got)
	}
}
