package application

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

// OAuthAuthCodeInput is the consent-approved request to issue an OAuth 2.1 PKCE
// authorization code bound to one organization and client.
type OAuthAuthCodeInput struct {
	CallerID            string
	OrgID               string
	ClientID            string
	RedirectURI         string
	Resource            string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
}

// OAuthAuthCodeResult returns the single-use authorization code and created
// delegated connection metadata.
type OAuthAuthCodeResult struct {
	Code         string
	ConnectionID string
	ClientName   string
	Scopes       []string
	ExpiresAt    time.Time
}

// OAuthTokenRequest represents a POST /oauth/token request for either
// authorization_code or refresh_token grant types.
type OAuthTokenRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	ClientID     string
	ClientSecret string
	CodeVerifier string
	RefreshToken string
	Resource     string
}

// OAuthConnectionStatus describes whether an OAuth connection and its user,
// organization, and membership remain active.
type OAuthConnectionStatus struct {
	Active        bool
	RevokedReason string
	UserID        string
	OrgID         string
	ClientID      string
	Resource      string
	Scopes        []string
}

// ResolveOAuthClient resolves a pre-registered or CIMD OAuth client, validates
// optional redirectURI membership, and normalizes the requested v1 scopes.
func (s *Service) ResolveOAuthClient(ctx context.Context, clientID, redirectURI string, scopes []string) (domain.OAuthClient, []string, error) {
	if s.oauthClients == nil {
		return domain.OAuthClient{}, nil, domain.ErrOAuthClientNotFound
	}
	client, err := s.oauthClients.ResolveClient(ctx, clientID)
	if err != nil {
		return domain.OAuthClient{}, nil, err
	}
	if trimmed := strings.TrimSpace(redirectURI); trimmed != "" && !client.AllowsRedirect(trimmed) {
		return domain.OAuthClient{}, nil, domain.ErrOAuthInvalidRedirect
	}
	cleanScopes, err := domain.ValidateOAuthScopes(scopes)
	if err != nil {
		return domain.OAuthClient{}, nil, err
	}
	return client, cleanScopes, nil
}

// CreateOAuthAuthorizationCode persists a new delegated OAuth connection and
// returns its single-use PKCE S256 authorization code after checking that the
// caller is an active member of a non-suspended organization.
func (s *Service) CreateOAuthAuthorizationCode(ctx context.Context, in OAuthAuthCodeInput) (OAuthAuthCodeResult, error) {
	if s.oauth == nil || s.oauthClients == nil || s.orgs == nil {
		return OAuthAuthCodeResult{}, fmt.Errorf("oauth service not configured")
	}
	in.CallerID = strings.TrimSpace(in.CallerID)
	in.OrgID = strings.TrimSpace(in.OrgID)
	in.ClientID = strings.TrimSpace(in.ClientID)
	in.RedirectURI = strings.TrimSpace(in.RedirectURI)
	if in.CallerID == "" || in.OrgID == "" {
		return OAuthAuthCodeResult{}, domain.ErrForbidden
	}
	if err := s.requireActiveUser(ctx, in.CallerID); err != nil {
		return OAuthAuthCodeResult{}, err
	}
	org, err := s.orgs.GetOrg(ctx, in.OrgID)
	if err != nil {
		return OAuthAuthCodeResult{}, err
	}
	if org.Status == domain.OrgStatusSuspended {
		return OAuthAuthCodeResult{}, domain.ErrOrgSuspended
	}
	active, err := s.IsActiveMember(ctx, in.OrgID, in.CallerID)
	if err != nil {
		return OAuthAuthCodeResult{}, err
	}
	if !active {
		return OAuthAuthCodeResult{}, domain.ErrNotMember
	}

	client, cleanScopes, err := s.ResolveOAuthClient(ctx, in.ClientID, in.RedirectURI, in.Scopes)
	if err != nil {
		return OAuthAuthCodeResult{}, err
	}
	if in.RedirectURI == "" || !client.AllowsRedirect(in.RedirectURI) {
		return OAuthAuthCodeResult{}, domain.ErrOAuthInvalidRedirect
	}
	resource, err := domain.ValidateOAuthResource(in.Resource)
	if err != nil {
		return OAuthAuthCodeResult{}, err
	}
	if err := domain.ValidateOAuthPKCEChallenge(in.CodeChallenge, in.CodeChallengeMethod); err != nil {
		return OAuthAuthCodeResult{}, err
	}

	rawCode, err := s.secrets.NewSecret()
	if err != nil {
		return OAuthAuthCodeResult{}, err
	}
	now := s.clock.Now()
	expiresAt := now.Add(domain.OAuthCodeTTL)
	connID := s.ids.NewID()
	codeID := s.ids.NewID()

	conn := domain.OAuthConnection{
		ID:         connID,
		UserID:     in.CallerID,
		OrgID:      in.OrgID,
		ClientID:   client.ClientID,
		ClientName: client.Name,
		Resource:   resource,
		Scopes:     cleanScopes,
		CreatedAt:  now,
	}
	code := domain.OAuthCode{
		ID:                  codeID,
		CodeHash:            domain.HashOAuthCode(rawCode),
		ConnectionID:        connID,
		UserID:              in.CallerID,
		OrgID:               in.OrgID,
		ClientID:            client.ClientID,
		RedirectURI:         in.RedirectURI,
		Resource:            resource,
		Scopes:              cleanScopes,
		CodeChallenge:       in.CodeChallenge,
		CodeChallengeMethod: in.CodeChallengeMethod,
		ExpiresAt:           expiresAt,
	}
	if err := s.oauth.CreateCodeAndConnection(ctx, conn, code, domain.UserAuditActor(in.CallerID)); err != nil {
		return OAuthAuthCodeResult{}, err
	}
	s.logger("oauth_connection_created", "connection_id", connID, "org_id", in.OrgID, "user_id", in.CallerID, "client_id", client.ClientID)
	return OAuthAuthCodeResult{
		Code:         rawCode,
		ConnectionID: connID,
		ClientName:   client.Name,
		Scopes:       cleanScopes,
		ExpiresAt:    expiresAt,
	}, nil
}

// ExchangeOAuthToken exchanges an authorization code or refresh token for an
// audience-restricted OAuth access token and rotating refresh token.
func (s *Service) ExchangeOAuthToken(ctx context.Context, req OAuthTokenRequest) (domain.OAuthTokenResult, error) {
	if s.oauth == nil || s.oauthClients == nil || s.orgs == nil {
		return domain.OAuthTokenResult{}, fmt.Errorf("oauth service not configured")
	}
	req.GrantType = strings.TrimSpace(req.GrantType)
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.RedirectURI = strings.TrimSpace(req.RedirectURI)
	if req.ClientID == "" {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidClient
	}

	client, err := s.oauthClients.ResolveClient(ctx, req.ClientID)
	if err != nil {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidClient
	}
	if !client.IsPublic {
		if req.ClientSecret == "" || !s.hasher.Compare(client.ClientSecretHash, req.ClientSecret) {
			return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidClient
		}
	}

	switch req.GrantType {
	case "authorization_code":
		return s.exchangeAuthorizationCode(ctx, client, req)
	case "refresh_token":
		return s.exchangeOAuthRefreshToken(ctx, client, req)
	default:
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
}

func (s *Service) exchangeAuthorizationCode(ctx context.Context, client domain.OAuthClient, req OAuthTokenRequest) (domain.OAuthTokenResult, error) {
	if req.Code == "" || req.RedirectURI == "" || req.CodeVerifier == "" {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	codeRec, err := s.oauth.ConsumeCode(ctx, domain.HashOAuthCode(req.Code))
	if err != nil {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	if codeRec.ClientID != client.ClientID || codeRec.RedirectURI != req.RedirectURI {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	if !domain.VerifyPKCES256(req.CodeVerifier, codeRec.CodeChallenge) {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	if strings.TrimSpace(req.Resource) != "" {
		res, resErr := domain.ValidateOAuthResource(req.Resource)
		if resErr != nil || res != codeRec.Resource {
			return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidResource
		}
	}
	conn, err := s.oauth.GetConnection(ctx, codeRec.ConnectionID)
	if err != nil || conn.RevokedAt != nil {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	if err := s.verifyOAuthGrantActive(ctx, codeRec.UserID, codeRec.OrgID); err != nil {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	return s.issueOAuthTokens(ctx, conn, "")
}

func (s *Service) exchangeOAuthRefreshToken(ctx context.Context, client domain.OAuthClient, req OAuthTokenRequest) (domain.OAuthTokenResult, error) {
	if strings.TrimSpace(req.RefreshToken) == "" {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	hash := domain.HashRefreshToken(req.RefreshToken)
	grant, connID, err := s.oauth.ConsumeOAuthRefreshToken(ctx, hash)
	if err != nil {
		s.detectOAuthRefreshReuse(ctx, hash)
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	conn, err := s.oauth.GetConnection(ctx, connID)
	if err != nil || conn.RevokedAt != nil || conn.ClientID != client.ClientID || conn.OrgID != grant.OrgID || conn.UserID != grant.UserID {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	if strings.TrimSpace(req.Resource) != "" {
		res, resErr := domain.ValidateOAuthResource(req.Resource)
		if resErr != nil || (conn.Resource != "" && res != conn.Resource) {
			return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidResource
		}
		if conn.Resource == "" {
			conn.Resource = res
		}
	}
	if err := s.verifyOAuthGrantActive(ctx, conn.UserID, conn.OrgID); err != nil {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	return s.issueOAuthTokens(ctx, conn, grant.FamilyID)
}

func (s *Service) verifyOAuthGrantActive(ctx context.Context, userID, orgID string) error {
	if err := s.requireActiveUser(ctx, userID); err != nil {
		return err
	}
	org, err := s.orgs.GetOrg(ctx, orgID)
	if err != nil {
		return err
	}
	if org.Status == domain.OrgStatusSuspended {
		return domain.ErrOrgSuspended
	}
	active, err := s.IsActiveMember(ctx, orgID, userID)
	if err != nil {
		return err
	}
	if !active {
		return domain.ErrNotMember
	}
	return nil
}

func (s *Service) issueOAuthTokens(ctx context.Context, conn domain.OAuthConnection, familyID string) (domain.OAuthTokenResult, error) {
	now := s.clock.Now()
	expiresAt := now.Add(domain.AccessTokenTTL)
	scope := strings.Join(conn.Scopes, " ")
	access, err := s.signer.SignOAuthAccessToken(conn.UserID, conn.OrgID, conn.ClientID, scope, conn.ID, conn.Resource, expiresAt)
	if err != nil {
		return domain.OAuthTokenResult{}, err
	}
	refresh := s.ids.NewID() + s.ids.NewID()
	if err := s.oauth.StoreOAuthRefreshToken(ctx, conn.UserID, conn.OrgID, familyID, conn.ID, domain.HashRefreshToken(refresh), now.Add(domain.RefreshTokenTTL)); err != nil {
		return domain.OAuthTokenResult{}, err
	}
	_ = s.oauth.TouchConnectionUsed(ctx, conn.ID, now)
	return domain.OAuthTokenResult{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
		ExpiresIn:    int64(domain.AccessTokenTTL.Seconds()),
		Scope:        scope,
		Resource:     conn.Resource,
		ConnectionID: conn.ID,
		ClientID:     conn.ClientID,
		OrgID:        conn.OrgID,
		UserID:       conn.UserID,
	}, nil
}

func (s *Service) detectOAuthRefreshReuse(ctx context.Context, hash string) {
	if s.refresh == nil || s.oauth == nil {
		return
	}
	rotated, err := s.refresh.FindRotated(ctx, hash)
	if err != nil {
		return
	}
	if s.clock.Now().Sub(rotated.RotatedAt) <= domain.RefreshReuseGrace {
		s.logger("oauth_refresh_token_race", "user_id", rotated.UserID, "family_id", rotated.FamilyID)
		return
	}
	revoked, err := s.oauth.RevokeOAuthFamily(ctx, rotated.FamilyID, "refresh_token_reuse_detected")
	if err != nil {
		s.logger("oauth_refresh_family_revoke_failed", "user_id", rotated.UserID, "family_id", rotated.FamilyID, "error", err)
		return
	}
	s.logger("oauth_refresh_token_reuse_detected", "user_id", rotated.UserID, "family_id", rotated.FamilyID, "revoked", revoked)
}

// RevokeOAuthToken revokes the OAuth refresh token and its underlying connection.
// Per RFC 7009 it is idempotent and succeeds when the token is unknown or already revoked.
func (s *Service) RevokeOAuthToken(ctx context.Context, token, clientID, clientSecret string) error {
	if s.oauth == nil || s.oauthClients == nil {
		return fmt.Errorf("oauth service not configured")
	}
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil
	}
	if clientID = strings.TrimSpace(clientID); clientID != "" {
		client, err := s.oauthClients.ResolveClient(ctx, clientID)
		if err != nil {
			return domain.ErrOAuthInvalidClient
		}
		if !client.IsPublic && (clientSecret == "" || !s.hasher.Compare(client.ClientSecretHash, clientSecret)) {
			return domain.ErrOAuthInvalidClient
		}
	}
	_, connID, err := s.oauth.ConsumeOAuthRefreshToken(ctx, domain.HashRefreshToken(trimmed))
	if errors.Is(err, domain.ErrRefreshTokenNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	conn, err := s.oauth.GetConnection(ctx, connID)
	if err != nil {
		if errors.Is(err, domain.ErrOAuthConnectionGone) {
			return nil
		}
		return err
	}
	if clientID != "" && conn.ClientID != clientID {
		return nil
	}
	_, err = s.oauth.RevokeConnection(ctx, conn.OrgID, conn.ID, domain.SystemAuditActor(), "oauth_token_revoked")
	if errors.Is(err, domain.ErrOAuthConnectionGone) {
		return nil
	}
	return err
}

// ListOAuthConnections returns active OAuth connections in orgID. Active
// members may always list their own connections; listing all org connections or
// another member's connections requires owner or admin membership.
func (s *Service) ListOAuthConnections(ctx context.Context, orgID, callerID, targetUserID string) ([]domain.OAuthConnection, error) {
	if s.oauth == nil || s.orgs == nil {
		return nil, fmt.Errorf("oauth service not configured")
	}
	orgID = strings.TrimSpace(orgID)
	callerID = strings.TrimSpace(callerID)
	targetUserID = strings.TrimSpace(targetUserID)
	if orgID == "" || callerID == "" {
		return nil, domain.ErrForbidden
	}
	if err := s.requireActiveUser(ctx, callerID); err != nil {
		return nil, err
	}
	caller, err := s.orgs.GetMembership(ctx, orgID, callerID)
	if err != nil {
		return nil, err
	}
	if caller.Status != domain.MembershipActive {
		return nil, domain.ErrForbidden
	}
	if targetUserID != callerID {
		if err := domain.AuthorizeMembershipAction(caller, domain.ActionListInvites, nil, ""); err != nil {
			return nil, err
		}
	}
	return s.oauth.ListConnections(ctx, orgID, targetUserID)
}

// RevokeOAuthConnection revokes one OAuth connection in orgID. A member may
// revoke their own connection; owners and admins follow membership hierarchy rules.
func (s *Service) RevokeOAuthConnection(ctx context.Context, orgID, callerID, connectionID, reason string) error {
	if s.oauth == nil || s.orgs == nil {
		return fmt.Errorf("oauth service not configured")
	}
	orgID = strings.TrimSpace(orgID)
	callerID = strings.TrimSpace(callerID)
	connectionID = strings.TrimSpace(connectionID)
	if orgID == "" || callerID == "" || connectionID == "" {
		return domain.ErrOAuthConnectionGone
	}
	if err := s.requireActiveUser(ctx, callerID); err != nil {
		return err
	}
	caller, err := s.orgs.GetMembership(ctx, orgID, callerID)
	if err != nil {
		return err
	}
	conn, err := s.oauth.GetConnection(ctx, connectionID)
	if err != nil {
		return err
	}
	if conn.OrgID != orgID {
		return domain.ErrOAuthConnectionGone
	}
	if conn.UserID != callerID {
		var targetPtr *domain.Membership
		target, mErr := s.orgs.GetMembership(ctx, orgID, conn.UserID)
		switch {
		case mErr == nil:
			targetPtr = &target
		case errors.Is(mErr, domain.ErrNotMember):
		default:
			return mErr
		}
		if err := domain.AuthorizeMembershipAction(caller, domain.ActionRemoveMember, targetPtr, ""); err != nil {
			return err
		}
	} else if caller.Status != domain.MembershipActive {
		return domain.ErrForbidden
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		if conn.UserID == callerID {
			reason = "user_revoked"
		} else {
			reason = "admin_revoked"
		}
	}
	_, err = s.oauth.RevokeConnection(ctx, orgID, connectionID, domain.UserAuditActor(callerID), reason)
	return err
}

// GetOAuthConnectionStatus checks whether connectionID and its backing account,
// organization, and membership are still active.
func (s *Service) GetOAuthConnectionStatus(ctx context.Context, connectionID string) (OAuthConnectionStatus, error) {
	if s.oauth == nil || s.orgs == nil {
		return OAuthConnectionStatus{}, fmt.Errorf("oauth service not configured")
	}
	conn, err := s.oauth.GetConnection(ctx, strings.TrimSpace(connectionID))
	if err != nil {
		if errors.Is(err, domain.ErrOAuthConnectionGone) {
			return OAuthConnectionStatus{Active: false, RevokedReason: "not_found"}, nil
		}
		return OAuthConnectionStatus{}, err
	}
	out := OAuthConnectionStatus{
		UserID:   conn.UserID,
		OrgID:    conn.OrgID,
		ClientID: conn.ClientID,
		Resource: conn.Resource,
		Scopes:   conn.Scopes,
	}
	if conn.RevokedAt != nil {
		out.RevokedReason = conn.RevokedReason
		if out.RevokedReason == "" {
			out.RevokedReason = "revoked"
		}
		return out, nil
	}
	if err := s.verifyOAuthGrantActive(ctx, conn.UserID, conn.OrgID); err != nil {
		out.RevokedReason = err.Error()
		return out, nil
	}
	out.Active = true
	return out, nil
}
