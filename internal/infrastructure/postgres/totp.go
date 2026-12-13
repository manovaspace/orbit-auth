package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/manovaspace/orbit-auth/internal/domain"
	"github.com/manovaspace/orbit-auth/internal/infrastructure/postgres/sqlcgen"
)

var _ domain.TOTPStore = (*Store)(nil)

func (s *Store) GetCredential(ctx context.Context, userID string) (domain.TOTPCredential, bool, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return domain.TOTPCredential{}, false, fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	row, err := s.queries.GetTOTPCredential(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.TOTPCredential{}, false, nil
	}
	if err != nil {
		return domain.TOTPCredential{}, false, fmt.Errorf("postgres: get totp credential: %w", err)
	}
	out := domain.TOTPCredential{
		UserID:           row.UserID.String(),
		SecretCiphertext: row.SecretCiphertext,
		LastUsedStep:     row.LastUsedStep,
		CreatedAt:        row.CreatedAt.Time,
		UpdatedAt:        row.UpdatedAt.Time,
	}
	if row.EnabledAt.Valid {
		t := row.EnabledAt.Time
		out.EnabledAt = &t
	}
	return out, true, nil
}

func (s *Store) UpsertPending(ctx context.Context, userID string, secretCiphertext []byte, now time.Time) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	if err := s.queries.UpsertPendingTOTPCredential(ctx, sqlcgen.UpsertPendingTOTPCredentialParams{
		UserID:           uid,
		SecretCiphertext: secretCiphertext,
		CreatedAt:        timestamptz(now),
	}); err != nil {
		return fmt.Errorf("postgres: upsert pending totp: %w", err)
	}
	return nil
}

func (s *Store) Enable(ctx context.Context, userID string, step int64, recoveryCodeHashes []string, now time.Time, actor domain.AuditActor) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: begin enable totp: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.queries.WithTx(tx)

	if err := q.EnableTOTPCredential(ctx, sqlcgen.EnableTOTPCredentialParams{
		UserID:       uid,
		EnabledAt:    timestamptz(now),
		LastUsedStep: &step,
	}); err != nil {
		return fmt.Errorf("postgres: enable totp: %w", err)
	}
	if err := q.DeleteTOTPRecoveryCodes(ctx, uid); err != nil {
		return fmt.Errorf("postgres: clear old recovery codes: %w", err)
	}
	for _, h := range recoveryCodeHashes {
		if err := q.InsertTOTPRecoveryCode(ctx, sqlcgen.InsertTOTPRecoveryCodeParams{
			ID:        uuid.New(),
			UserID:    uid,
			CodeHash:  h,
			CreatedAt: timestamptz(now),
		}); err != nil {
			return fmt.Errorf("postgres: insert recovery code: %w", err)
		}
	}
	if err := writeAudit(ctx, q, domain.AuditEntry{
		Action:        domain.AuditTOTPEnabled,
		Actor:         actor,
		SubjectUserID: userID,
		OccurredAt:    now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit enable totp: %w", err)
	}
	return nil
}

func (s *Store) UpdateLastUsedStep(ctx context.Context, userID string, step int64, _ *int64, now time.Time, actor domain.AuditActor) (bool, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return false, fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("postgres: begin verify totp: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.queries.WithTx(tx)

	rows, err := q.UpdateTOTPLastUsedStep(ctx, sqlcgen.UpdateTOTPLastUsedStepParams{
		UserID:       uid,
		LastUsedStep: &step,
		UpdatedAt:    timestamptz(now),
	})
	if err != nil {
		return false, fmt.Errorf("postgres: update totp step: %w", err)
	}
	if rows == 0 {
		return false, nil
	}
	if err := writeAudit(ctx, q, domain.AuditEntry{
		Action:        domain.AuditTOTPVerified,
		Actor:         actor,
		SubjectUserID: userID,
		OccurredAt:    now,
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("postgres: commit verify totp: %w", err)
	}
	return true, nil
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time, actor domain.AuditActor) (bool, error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return false, fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("postgres: begin consume recovery code: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.queries.WithTx(tx)

	rows, err := q.ConsumeTOTPRecoveryCode(ctx, sqlcgen.ConsumeTOTPRecoveryCodeParams{
		UserID:   uid,
		CodeHash: codeHash,
		UsedAt:   pgtype.Timestamptz{Time: now.UTC(), Valid: true},
	})
	if err != nil {
		return false, fmt.Errorf("postgres: consume recovery code: %w", err)
	}
	if rows == 0 {
		return false, nil
	}
	if err := writeAudit(ctx, q, domain.AuditEntry{
		Action:        domain.AuditTOTPRecoveryUsed,
		Actor:         actor,
		SubjectUserID: userID,
		OccurredAt:    now,
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("postgres: commit consume recovery code: %w", err)
	}
	return true, nil
}

func (s *Store) Disable(ctx context.Context, userID string, now time.Time, actor domain.AuditActor) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: begin disable totp: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.queries.WithTx(tx)

	if err := q.DeleteTOTPRecoveryCodes(ctx, uid); err != nil {
		return fmt.Errorf("postgres: delete recovery codes: %w", err)
	}
	if err := q.DeleteTOTPCredential(ctx, uid); err != nil {
		return fmt.Errorf("postgres: delete totp credential: %w", err)
	}
	if err := writeAudit(ctx, q, domain.AuditEntry{
		Action:        domain.AuditTOTPDisabled,
		Actor:         actor,
		SubjectUserID: userID,
		OccurredAt:    now,
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit disable totp: %w", err)
	}
	return nil
}
