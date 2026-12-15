package application

import (
	"context"
	"fmt"
	"strings"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

func (s *Service) ensureTOTPConfigured() error {
	if s.totp == nil || s.totpCipher == nil || s.totpGen == nil {
		return fmt.Errorf("totp is not configured")
	}
	return nil
}

func totpAccountLabel(u domain.User) string {
	if u.Email != "" {
		return u.Email
	}
	if u.Username != "" {
		return u.Username
	}
	if u.Mobile != "" {
		return u.Mobile
	}
	return u.ID
}

// BeginTOTPSetup creates a pending TOTP secret for the active user and returns
// the base32 secret and otpauth:// URI. Refuses if TOTP is already enabled.
func (s *Service) BeginTOTPSetup(ctx context.Context, userID string) (domain.TOTPSetup, error) {
	userID = strings.TrimSpace(userID)
	user, err := s.activeUser(ctx, userID)
	if err != nil {
		return domain.TOTPSetup{}, err
	}
	if err := s.ensureTOTPConfigured(); err != nil {
		return domain.TOTPSetup{}, err
	}
	cred, found, err := s.totp.GetCredential(ctx, userID)
	if err != nil {
		return domain.TOTPSetup{}, err
	}
	if found && cred.EnabledAt != nil {
		return domain.TOTPSetup{}, domain.ErrTOTPAlreadyEnabled
	}
	rawSecret, err := s.totpGen.NewTOTPSecret()
	if err != nil {
		return domain.TOTPSetup{}, err
	}
	ct, err := s.totpCipher.Encrypt(rawSecret)
	if err != nil {
		return domain.TOTPSetup{}, err
	}
	if err := s.totp.UpsertPending(ctx, userID, ct, s.clock.Now()); err != nil {
		return domain.TOTPSetup{}, err
	}
	return domain.TOTPSetup{
		Secret:     domain.EncodeTOTPSecretBase32(rawSecret),
		OTPAuthURI: domain.BuildOTPAuthURI(s.totpIssuer, totpAccountLabel(user), rawSecret),
	}, nil
}

// ConfirmTOTPSetup verifies the initial 6-digit code against the pending TOTP
// secret, enables TOTP, and returns one-time plaintext recovery codes.
func (s *Service) ConfirmTOTPSetup(ctx context.Context, userID, code string) ([]string, error) {
	userID = strings.TrimSpace(userID)
	if _, err := s.activeUser(ctx, userID); err != nil {
		return nil, err
	}
	if err := s.ensureTOTPConfigured(); err != nil {
		return nil, err
	}
	cred, found, err := s.totp.GetCredential(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, domain.ErrTOTPNotPending
	}
	if cred.EnabledAt != nil {
		return nil, domain.ErrTOTPAlreadyEnabled
	}
	rawSecret, err := s.totpCipher.Decrypt(cred.SecretCiphertext)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now()
	step, err := domain.VerifyTOTPCode(rawSecret, code, now, nil)
	if err != nil {
		return nil, err
	}
	plainCodes, hashes, err := s.totpGen.NewRecoveryCodes(domain.TOTPRecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.totp.Enable(ctx, userID, step, hashes, now, domain.UserAuditActor(userID)); err != nil {
		return nil, err
	}
	return plainCodes, nil
}

// VerifyTOTP verifies a 6-digit TOTP code (with replay protection) or a
// one-time recovery code and returns a short-lived signed step-up token.
func (s *Service) VerifyTOTP(ctx context.Context, userID, code string) (domain.StepUpVerification, error) {
	userID = strings.TrimSpace(userID)
	if _, err := s.activeUser(ctx, userID); err != nil {
		return domain.StepUpVerification{}, err
	}
	if err := s.ensureTOTPConfigured(); err != nil {
		return domain.StepUpVerification{}, err
	}
	if s.stepUpSigner == nil {
		return domain.StepUpVerification{}, fmt.Errorf("step-up signer is not configured")
	}
	cred, found, err := s.totp.GetCredential(ctx, userID)
	if err != nil {
		return domain.StepUpVerification{}, err
	}
	if !found || cred.EnabledAt == nil {
		return domain.StepUpVerification{}, domain.ErrTOTPNotEnabled
	}
	rawSecret, err := s.totpCipher.Decrypt(cred.SecretCiphertext)
	if err != nil {
		return domain.StepUpVerification{}, err
	}
	now := s.clock.Now()
	actor := domain.UserAuditActor(userID)

	method := "totp"
	step, verifyErr := domain.VerifyTOTPCode(rawSecret, code, now, cred.LastUsedStep)
	if verifyErr == nil {
		updated, err := s.totp.UpdateLastUsedStep(ctx, userID, step, cred.LastUsedStep, now, actor)
		if err != nil {
			return domain.StepUpVerification{}, err
		}
		if !updated {
			return domain.StepUpVerification{}, domain.ErrTOTPReplay
		}
	} else {
		// Fall back to recovery code only if not an explicit replay of a valid TOTP code.
		if verifyErr == domain.ErrTOTPReplay {
			return domain.StepUpVerification{}, domain.ErrTOTPReplay
		}
		norm := domain.NormalizeRecoveryCode(code)
		if norm == "" {
			return domain.StepUpVerification{}, domain.ErrInvalidTOTPCode
		}
		consumed, err := s.totp.ConsumeRecoveryCode(ctx, userID, s.totpGen.HashRecoveryCode(norm), now, actor)
		if err != nil {
			return domain.StepUpVerification{}, err
		}
		if !consumed {
			return domain.StepUpVerification{}, domain.ErrInvalidTOTPCode
		}
		method = "recovery_code"
	}

	expires := now.Add(domain.StepUpTokenTTL)
	tok, err := s.stepUpSigner.SignStepUpToken(userID, method, expires)
	if err != nil {
		return domain.StepUpVerification{}, err
	}
	return domain.StepUpVerification{
		StepUpToken: tok,
		ExpiresAt:   expires,
		Method:      method,
	}, nil
}

// DisableTOTP disables TOTP after verifying a valid TOTP or recovery code.
func (s *Service) DisableTOTP(ctx context.Context, userID, code string) error {
	userID = strings.TrimSpace(userID)
	if _, err := s.activeUser(ctx, userID); err != nil {
		return err
	}
	if err := s.ensureTOTPConfigured(); err != nil {
		return err
	}
	cred, found, err := s.totp.GetCredential(ctx, userID)
	if err != nil {
		return err
	}
	if !found || cred.EnabledAt == nil {
		return domain.ErrTOTPNotEnabled
	}
	rawSecret, err := s.totpCipher.Decrypt(cred.SecretCiphertext)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	actor := domain.UserAuditActor(userID)
	if _, err := domain.VerifyTOTPCode(rawSecret, code, now, cred.LastUsedStep); err != nil {
		if err == domain.ErrTOTPReplay {
			return domain.ErrTOTPReplay
		}
		norm := domain.NormalizeRecoveryCode(code)
		if norm == "" {
			return domain.ErrInvalidTOTPCode
		}
		consumed, err := s.totp.ConsumeRecoveryCode(ctx, userID, s.totpGen.HashRecoveryCode(norm), now, actor)
		if err != nil {
			return err
		}
		if !consumed {
			return domain.ErrInvalidTOTPCode
		}
	}
	return s.totp.Disable(ctx, userID, now, actor)
}
