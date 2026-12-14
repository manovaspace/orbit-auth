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

var _ domain.OAuthServerStore = (*Store)(nil)

// FindClient looks up an active pre-registered OAuth client.
func (s *Store) FindClient(ctx context.Context, clientID string) (domain.OAuthClient, error) {
	row, err := s.queries.FindOAuthClient(ctx, clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	if err != nil {
		return domain.OAuthClient{}, err
	}
	secretHash := ""
	if row.ClientSecretHash != nil {
		secretHash = *row.ClientSecretHash
	}
	return domain.OAuthClient{
		ClientID:         row.ClientID,
		Name:             row.Name,
		RedirectURIs:     row.RedirectUris,
		ClientSecretHash: secretHash,
		IsPublic:         secretHash == "",
		Source:           "predefined",
	}, nil
}

// CreateCodeAndConnection persists a new OAuth connection and its initial
// single-use PKCE authorization code in one transaction, writing an audit row.
func (s *Store) CreateCodeAndConnection(ctx context.Context, conn domain.OAuthConnection, code domain.OAuthCode, by domain.AuditActor) error {
	connID, err := uuid.Parse(conn.ID)
	if err != nil {
		return fmt.Errorf("postgres: oauth connection id %q: %w", conn.ID, err)
	}
	codeID, err := uuid.Parse(code.ID)
	if err != nil {
		return fmt.Errorf("postgres: oauth code id %q: %w", code.ID, err)
	}
	userID, err := uuid.Parse(conn.UserID)
	if err != nil {
		return fmt.Errorf("postgres: user id %q: %w", conn.UserID, err)
	}
	orgID, err := uuid.Parse(conn.OrgID)
	if err != nil {
		return fmt.Errorf("postgres: org id %q: %w", conn.OrgID, err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := s.queries.WithTx(tx)

	createdAt := conn.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	if err := queries.InsertOAuthConnection(ctx, sqlcgen.InsertOAuthConnectionParams{
		ID:         connID,
		UserID:     userID,
		OrgID:      orgID,
		ClientID:   conn.ClientID,
		ClientName: conn.ClientName,
		Resource:   conn.Resource,
		Scopes:     conn.Scopes,
		CreatedAt:  timestamptz(createdAt),
	}); err != nil {
		return fmt.Errorf("postgres: insert oauth connection: %w", err)
	}
	if err := queries.InsertOAuthCode(ctx, sqlcgen.InsertOAuthCodeParams{
		ID:                  codeID,
		CodeHash:            code.CodeHash,
		ConnectionID:        connID,
		UserID:              userID,
		OrgID:               orgID,
		ClientID:            code.ClientID,
		RedirectUri:         code.RedirectURI,
		Resource:            code.Resource,
		Scopes:              code.Scopes,
		CodeChallenge:       code.CodeChallenge,
		CodeChallengeMethod: code.CodeChallengeMethod,
		ExpiresAt:           timestamptz(code.ExpiresAt),
	}); err != nil {
		return fmt.Errorf("postgres: insert oauth code: %w", err)
	}
	if err := writeAudit(ctx, queries, domain.AuditEntry{
		Action:        domain.AuditOAuthConnectionCreated,
		Actor:         by,
		OrgID:         conn.OrgID,
		SubjectUserID: conn.UserID,
		Details: map[string]any{
			"connection_id": conn.ID,
			"client_id":     conn.ClientID,
			"scopes":        conn.Scopes,
		},
		OccurredAt: createdAt,
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ConsumeCode atomically consumes a single-use, unexpired authorization code.
func (s *Store) ConsumeCode(ctx context.Context, codeHash string) (domain.OAuthCode, error) {
	row, err := s.queries.ConsumeOAuthCode(ctx, codeHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.OAuthCode{}, domain.ErrOAuthInvalidGrant
	}
	if err != nil {
		return domain.OAuthCode{}, err
	}
	var consumedAt *time.Time
	if row.ConsumedAt.Valid {
		t := row.ConsumedAt.Time
		consumedAt = &t
	}
	return domain.OAuthCode{
		ID:                  row.ID.String(),
		CodeHash:            row.CodeHash,
		ConnectionID:        row.ConnectionID.String(),
		UserID:              row.UserID.String(),
		OrgID:               row.OrgID.String(),
		ClientID:            row.ClientID,
		RedirectURI:         row.RedirectUri,
		Resource:            row.Resource,
		Scopes:              row.Scopes,
		CodeChallenge:       row.CodeChallenge,
		CodeChallengeMethod: row.CodeChallengeMethod,
		ExpiresAt:           row.ExpiresAt.Time,
		ConsumedAt:          consumedAt,
	}, nil
}

// GetConnection returns one OAuth connection by id.
func (s *Store) GetConnection(ctx context.Context, connectionID string) (domain.OAuthConnection, error) {
	id, err := uuid.Parse(connectionID)
	if err != nil {
		return domain.OAuthConnection{}, domain.ErrOAuthConnectionGone
	}
	row, err := s.queries.GetOAuthConnection(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.OAuthConnection{}, domain.ErrOAuthConnectionGone
	}
	if err != nil {
		return domain.OAuthConnection{}, err
	}
	return mapOAuthConnection(row), nil
}

// ListConnections returns active OAuth connections for orgID (filtered to userID when non-empty).
func (s *Store) ListConnections(ctx context.Context, orgID, userID string) ([]domain.OAuthConnection, error) {
	orgUUID, err := uuid.Parse(orgID)
	if err != nil {
		return nil, fmt.Errorf("postgres: org id %q: %w", orgID, err)
	}
	var userParam pgtype.UUID
	if userID != "" {
		parsedUser, err := uuid.Parse(userID)
		if err != nil {
			return nil, fmt.Errorf("postgres: user id %q: %w", userID, err)
		}
		userParam = pgtype.UUID{Bytes: parsedUser, Valid: true}
	}
	rows, err := s.queries.ListOAuthConnectionsByOrg(ctx, sqlcgen.ListOAuthConnectionsByOrgParams{
		OrgID:  orgUUID,
		UserID: userParam,
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.OAuthConnection, len(rows))
	for i, r := range rows {
		out[i] = mapOAuthConnection(r)
	}
	return out, nil
}

// RevokeConnection revokes one OAuth connection and all live refresh tokens bound to it.
func (s *Store) RevokeConnection(ctx context.Context, orgID, connectionID string, by domain.AuditActor, reason string) (bool, error) {
	orgUUID, err := uuid.Parse(orgID)
	if err != nil {
		return false, fmt.Errorf("postgres: org id %q: %w", orgID, err)
	}
	connUUID, err := uuid.Parse(connectionID)
	if err != nil {
		return false, domain.ErrOAuthConnectionGone
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := s.queries.WithTx(tx)

	existing, err := queries.GetOAuthConnection(ctx, connUUID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && existing.OrgID != orgUUID) {
		return false, domain.ErrOAuthConnectionGone
	}
	if err != nil {
		return false, err
	}

	var revokedBy pgtype.UUID
	if by.Kind == domain.AuditActorUser && by.ID != "" {
		if parsed, parseErr := uuid.Parse(by.ID); parseErr == nil {
			revokedBy = pgtype.UUID{Bytes: parsed, Valid: true}
		}
	}
	rows, err := queries.RevokeOAuthConnection(ctx, sqlcgen.RevokeOAuthConnectionParams{
		RevokedBy:     revokedBy,
		RevokedReason: reason,
		ID:            connUUID,
		OrgID:         orgUUID,
	})
	if err != nil {
		return false, err
	}
	if rows == 0 {
		return false, tx.Commit(ctx)
	}
	if _, err := queries.RevokeOAuthConnectionRefreshTokens(ctx, connUUID); err != nil {
		return false, fmt.Errorf("postgres: revoke oauth connection refresh tokens: %w", err)
	}
	if err := writeAudit(ctx, queries, domain.AuditEntry{
		Action:        domain.AuditOAuthConnectionRevoked,
		Actor:         by,
		OrgID:         orgID,
		SubjectUserID: existing.UserID.String(),
		Details: map[string]any{
			"connection_id": connectionID,
			"client_id":     existing.ClientID,
			"reason":        reason,
		},
		OccurredAt: time.Now().UTC(),
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// TouchConnectionUsed records the latest token activity timestamp on an active connection.
func (s *Store) TouchConnectionUsed(ctx context.Context, connectionID string, at time.Time) error {
	connUUID, err := uuid.Parse(connectionID)
	if err != nil {
		return nil
	}
	return s.queries.TouchOAuthConnectionUsed(ctx, sqlcgen.TouchOAuthConnectionUsedParams{
		LastUsedAt: timestamptz(at.UTC()),
		ID:         connUUID,
	})
}

// StoreOAuthRefreshToken persists a refresh token bound to an OAuth connection
// inside an account share-lock transaction.
func (s *Store) StoreOAuthRefreshToken(ctx context.Context, userID, orgID, familyID, connectionID, tokenHash string, expiresAt time.Time) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return fmt.Errorf("postgres: user id %q: %w", userID, err)
	}
	orgUUID, err := uuid.Parse(orgID)
	if err != nil {
		return fmt.Errorf("postgres: org id %q: %w", orgID, err)
	}
	connUUID, err := uuid.Parse(connectionID)
	if err != nil {
		return fmt.Errorf("postgres: connection id %q: %w", connectionID, err)
	}
	var famParam pgtype.UUID
	if familyID != "" {
		parsedFam, famErr := uuid.Parse(familyID)
		if famErr != nil {
			return fmt.Errorf("postgres: family id %q: %w", familyID, famErr)
		}
		famParam = pgtype.UUID{Bytes: parsedFam, Valid: true}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := s.queries.WithTx(tx)

	status, err := queries.LockUserForShare(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != domain.UserActive) {
		return domain.ErrAccountNotActive
	}
	if err != nil {
		return err
	}
	if err := queries.StoreOAuthRefreshToken(ctx, sqlcgen.StoreOAuthRefreshTokenParams{
		ID:                uuid.New(),
		UserID:            uid,
		OrgID:             pgtype.UUID{Bytes: orgUUID, Valid: true},
		TokenHash:         tokenHash,
		ExpiresAt:         timestamptz(expiresAt),
		FamilyID:          famParam,
		OauthConnectionID: connUUID,
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ConsumeOAuthRefreshToken atomically rotates a live OAuth refresh token only if
// its underlying OAuth connection has not been revoked.
func (s *Store) ConsumeOAuthRefreshToken(ctx context.Context, tokenHash string) (domain.RefreshGrant, string, error) {
	row, err := s.queries.ConsumeOAuthRefreshToken(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.RefreshGrant{}, "", domain.ErrRefreshTokenNotFound
	}
	if err != nil {
		return domain.RefreshGrant{}, "", err
	}
	return domain.RefreshGrant{
		UserID:   row.UserID,
		OrgID:    row.OrgID,
		FamilyID: row.FamilyID,
	}, row.ConnectionID, nil
}

// RevokeOAuthFamily revokes every live token of familyID and marks any linked
// OAuth connection revoked with reason.
func (s *Store) RevokeOAuthFamily(ctx context.Context, familyID, reason string) (int64, error) {
	famUUID, err := uuid.Parse(familyID)
	if err != nil {
		return 0, fmt.Errorf("postgres: family id %q: %w", familyID, err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := s.queries.WithTx(tx)

	revoked, err := queries.RevokeRefreshTokenFamily(ctx, famUUID)
	if err != nil {
		return 0, err
	}
	connID, err := queries.GetOAuthConnectionByFamily(ctx, famUUID)
	if err == nil && connID.Valid {
		if _, err := queries.RevokeOAuthConnectionByID(ctx, sqlcgen.RevokeOAuthConnectionByIDParams{
			RevokedReason: reason,
			ID:            connID.Bytes,
		}); err != nil {
			return 0, err
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return revoked, nil
}

func mapOAuthConnection(row sqlcgen.IdentityOauthConnection) domain.OAuthConnection {
	var lastUsed, revokedAt *time.Time
	if row.LastUsedAt.Valid {
		t := row.LastUsedAt.Time
		lastUsed = &t
	}
	if row.RevokedAt.Valid {
		t := row.RevokedAt.Time
		revokedAt = &t
	}
	revokedBy := ""
	if row.RevokedBy.Valid {
		revokedBy = uuid.UUID(row.RevokedBy.Bytes).String()
	}
	return domain.OAuthConnection{
		ID:            row.ID.String(),
		UserID:        row.UserID.String(),
		OrgID:         row.OrgID.String(),
		ClientID:      row.ClientID,
		ClientName:    row.ClientName,
		Resource:      row.Resource,
		Scopes:        row.Scopes,
		CreatedAt:     row.CreatedAt.Time,
		LastUsedAt:    lastUsed,
		RevokedAt:     revokedAt,
		RevokedBy:     revokedBy,
		RevokedReason: row.RevokedReason,
	}
}
