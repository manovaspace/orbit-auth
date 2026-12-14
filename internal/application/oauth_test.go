package application

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

type fakeOAuthUsers struct {
	users map[string]domain.User
}

func (f *fakeOAuthUsers) FindOrCreateByEmail(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrUserNotFound
}
func (f *fakeOAuthUsers) FindOrCreateByMobile(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrUserNotFound
}
func (f *fakeOAuthUsers) FindByEmail(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrUserNotFound
}
func (f *fakeOAuthUsers) FindByMobile(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrUserNotFound
}
func (f *fakeOAuthUsers) FindByUsername(context.Context, string) (domain.User, error) {
	return domain.User{}, domain.ErrUserNotFound
}

func (f *fakeOAuthUsers) FindByID(_ context.Context, id string) (domain.User, error) {
	u, ok := f.users[id]
	if !ok {
		return domain.User{}, domain.ErrUserNotFound
	}
	return u, nil
}

func (f *fakeOAuthUsers) UpdateLastLogin(context.Context, string) error     { return nil }
func (f *fakeOAuthUsers) SetUsername(context.Context, string, string) error { return nil }
func (f *fakeOAuthUsers) UpsertDemoUser(context.Context, string, string, string, string, string) error {
	return nil
}
func (f *fakeOAuthUsers) MarkMobileVerified(context.Context, string, time.Time) error { return nil }

type fakeOAuthOrgs struct {
	orgs        map[string]domain.Organization
	memberships map[string]domain.Membership // orgID|userID
}

func (f *fakeOAuthOrgs) CreateOrg(context.Context, domain.Organization, string) error { return nil }
func (f *fakeOAuthOrgs) GetOrg(_ context.Context, orgID string) (domain.Organization, error) {
	o, ok := f.orgs[orgID]
	if !ok {
		return domain.Organization{}, domain.ErrOrgNotFound
	}
	return o, nil
}
func (f *fakeOAuthOrgs) SlugAvailable(context.Context, string) (bool, error) { return true, nil }
func (f *fakeOAuthOrgs) SetOrgSlug(context.Context, string, string, domain.MembershipActor) error {
	return nil
}
func (f *fakeOAuthOrgs) SetOrgSlugByStaff(context.Context, string, string, domain.StaffActor) error {
	return nil
}
func (f *fakeOAuthOrgs) ResolveSlug(context.Context, string) (domain.Organization, error) {
	return domain.Organization{}, domain.ErrSlugNotFound
}
func (f *fakeOAuthOrgs) ListOrgsForUser(context.Context, string) ([]domain.Organization, error) {
	return nil, nil
}
func (f *fakeOAuthOrgs) ListMembers(context.Context, string) ([]domain.Membership, error) {
	return nil, nil
}
func (f *fakeOAuthOrgs) AddMember(context.Context, string, string, domain.MembershipStatus, domain.MembershipRole, domain.AuditActor) error {
	return nil
}
func (f *fakeOAuthOrgs) UpdateMemberStatus(context.Context, string, string, domain.MembershipStatus, domain.MembershipActor) error {
	return nil
}
func (f *fakeOAuthOrgs) UpdateMemberRole(context.Context, string, string, domain.MembershipRole, string) error {
	return nil
}
func (f *fakeOAuthOrgs) ListOrganizationsForStaff(context.Context, domain.StaffOrgListQuery) ([]domain.StaffOrgSummary, error) {
	return nil, nil
}
func (f *fakeOAuthOrgs) ProvisionedOrganization(context.Context, string) (domain.OrganizationProvision, bool, error) {
	return domain.OrganizationProvision{}, false, nil
}
func (f *fakeOAuthOrgs) ProvisionOrganization(context.Context, domain.Organization, domain.Invite, string, domain.StaffActor) (domain.OrganizationProvision, bool, error) {
	return domain.OrganizationProvision{}, false, nil
}
func (f *fakeOAuthOrgs) SuspendOrganization(context.Context, string, domain.StaffActor) error {
	return nil
}
func (f *fakeOAuthOrgs) ReactivateOrganization(context.Context, string, domain.StaffActor) error {
	return nil
}
func (f *fakeOAuthOrgs) RemoveMember(context.Context, string, string, domain.MembershipActor) error {
	return nil
}
func (f *fakeOAuthOrgs) GetMembership(_ context.Context, orgID, userID string) (domain.Membership, error) {
	m, ok := f.memberships[orgID+"|"+userID]
	if !ok {
		return domain.Membership{}, domain.ErrNotMember
	}
	return m, nil
}

type fakeOAuthRefresh struct {
	rotated map[string]domain.RotatedRefreshToken
}

func (f *fakeOAuthRefresh) Store(context.Context, string, string, string, string, time.Time) error {
	return nil
}
func (f *fakeOAuthRefresh) FindValid(context.Context, string) (string, string, error) {
	return "", "", domain.ErrRefreshTokenNotFound
}
func (f *fakeOAuthRefresh) Consume(context.Context, string, bool) (domain.RefreshGrant, error) {
	return domain.RefreshGrant{}, domain.ErrRefreshTokenNotFound
}
func (f *fakeOAuthRefresh) FindRotated(_ context.Context, hash string) (domain.RotatedRefreshToken, error) {
	r, ok := f.rotated[hash]
	if !ok {
		return domain.RotatedRefreshToken{}, domain.ErrRefreshTokenNotFound
	}
	return r, nil
}
func (f *fakeOAuthRefresh) RevokeFamily(context.Context, string) (int64, error) { return 0, nil }
func (f *fakeOAuthRefresh) Revoke(context.Context, string) error                { return nil }

type fakeOAuthClientResolver struct {
	clients map[string]domain.OAuthClient
}

func (f *fakeOAuthClientResolver) ResolveClient(_ context.Context, clientID string) (domain.OAuthClient, error) {
	c, ok := f.clients[clientID]
	if !ok {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	return c, nil
}

type fakeOAuthRefreshRow struct {
	userID       string
	orgID        string
	familyID     string
	connectionID string
	revoked      bool
}

type fakeOAuthServerStore struct {
	conns   map[string]domain.OAuthConnection
	codes   map[string]domain.OAuthCode
	tokens  map[string]fakeOAuthRefreshRow
	refresh *fakeOAuthRefresh
	now     time.Time
}

func newFakeOAuthServerStore(now time.Time, refresh *fakeOAuthRefresh) *fakeOAuthServerStore {
	return &fakeOAuthServerStore{
		conns:   make(map[string]domain.OAuthConnection),
		codes:   make(map[string]domain.OAuthCode),
		tokens:  make(map[string]fakeOAuthRefreshRow),
		refresh: refresh,
		now:     now,
	}
}

func (s *fakeOAuthServerStore) FindClient(context.Context, string) (domain.OAuthClient, error) {
	return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
}

func (s *fakeOAuthServerStore) CreateCodeAndConnection(_ context.Context, conn domain.OAuthConnection, code domain.OAuthCode, _ domain.AuditActor) error {
	s.conns[conn.ID] = conn
	s.codes[code.CodeHash] = code
	return nil
}

func (s *fakeOAuthServerStore) ConsumeCode(_ context.Context, codeHash string) (domain.OAuthCode, error) {
	c, ok := s.codes[codeHash]
	if !ok || c.ConsumedAt != nil || !c.ExpiresAt.After(s.now) {
		return domain.OAuthCode{}, domain.ErrOAuthInvalidGrant
	}
	t := s.now
	c.ConsumedAt = &t
	s.codes[codeHash] = c
	return c, nil
}

func (s *fakeOAuthServerStore) GetConnection(_ context.Context, connectionID string) (domain.OAuthConnection, error) {
	c, ok := s.conns[connectionID]
	if !ok {
		return domain.OAuthConnection{}, domain.ErrOAuthConnectionGone
	}
	return c, nil
}

func (s *fakeOAuthServerStore) ListConnections(_ context.Context, orgID, userID string) ([]domain.OAuthConnection, error) {
	var out []domain.OAuthConnection
	for _, c := range s.conns {
		if c.OrgID == orgID && c.RevokedAt == nil && (userID == "" || c.UserID == userID) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *fakeOAuthServerStore) RevokeConnection(_ context.Context, orgID, connectionID string, by domain.AuditActor, reason string) (bool, error) {
	c, ok := s.conns[connectionID]
	if !ok || c.OrgID != orgID {
		return false, domain.ErrOAuthConnectionGone
	}
	if c.RevokedAt != nil {
		return false, nil
	}
	t := s.now
	c.RevokedAt = &t
	c.RevokedBy = by.ID
	c.RevokedReason = reason
	s.conns[connectionID] = c
	for h, tok := range s.tokens {
		if tok.connectionID == connectionID {
			tok.revoked = true
			s.tokens[h] = tok
		}
	}
	return true, nil
}

func (s *fakeOAuthServerStore) TouchConnectionUsed(_ context.Context, connectionID string, at time.Time) error {
	if c, ok := s.conns[connectionID]; ok && c.RevokedAt == nil {
		t := at
		c.LastUsedAt = &t
		s.conns[connectionID] = c
	}
	return nil
}

func (s *fakeOAuthServerStore) StoreOAuthRefreshToken(_ context.Context, userID, orgID, familyID, connectionID, tokenHash string, _ time.Time) error {
	if familyID == "" {
		familyID = "fam-" + connectionID
	}
	s.tokens[tokenHash] = fakeOAuthRefreshRow{
		userID:       userID,
		orgID:        orgID,
		familyID:     familyID,
		connectionID: connectionID,
	}
	return nil
}

func (s *fakeOAuthServerStore) ConsumeOAuthRefreshToken(_ context.Context, tokenHash string) (domain.RefreshGrant, string, error) {
	row, ok := s.tokens[tokenHash]
	if !ok || row.revoked {
		return domain.RefreshGrant{}, "", domain.ErrRefreshTokenNotFound
	}
	if c, ok := s.conns[row.connectionID]; !ok || c.RevokedAt != nil {
		return domain.RefreshGrant{}, "", domain.ErrRefreshTokenNotFound
	}
	row.revoked = true
	s.tokens[tokenHash] = row
	s.refresh.rotated[tokenHash] = domain.RotatedRefreshToken{
		UserID:    row.userID,
		FamilyID:  row.familyID,
		RotatedAt: s.now,
	}
	return domain.RefreshGrant{UserID: row.userID, OrgID: row.orgID, FamilyID: row.familyID}, row.connectionID, nil
}

func (s *fakeOAuthServerStore) RevokeOAuthFamily(_ context.Context, familyID, reason string) (int64, error) {
	var count int64
	var connID string
	for h, tok := range s.tokens {
		if tok.familyID == familyID {
			connID = tok.connectionID
			if !tok.revoked {
				tok.revoked = true
				s.tokens[h] = tok
				count++
			}
		}
	}
	if connID != "" {
		if c, ok := s.conns[connID]; ok && c.RevokedAt == nil {
			t := s.now
			c.RevokedAt = &t
			c.RevokedReason = reason
			s.conns[connID] = c
		}
	}
	return count, nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func setupOAuthTestService(now time.Time) (*Service, *fakeOAuthServerStore, *fakeOAuthOrgs) {
	refresh := &fakeOAuthRefresh{rotated: make(map[string]domain.RotatedRefreshToken)}
	store := newFakeOAuthServerStore(now, refresh)
	orgs := &fakeOAuthOrgs{
		orgs: map[string]domain.Organization{
			"org-1": {ID: "org-1", Name: "Acme", Slug: "acme", Status: domain.OrgStatusActive},
			"org-s": {ID: "org-s", Name: "Suspended", Slug: "susp", Status: domain.OrgStatusSuspended},
		},
		memberships: map[string]domain.Membership{
			"org-1|user-owner":  {OrgID: "org-1", UserID: "user-owner", Status: domain.MembershipActive, Role: domain.RoleOwner},
			"org-1|user-admin":  {OrgID: "org-1", UserID: "user-admin", Status: domain.MembershipActive, Role: domain.RoleAdmin},
			"org-1|user-member": {OrgID: "org-1", UserID: "user-member", Status: domain.MembershipActive, Role: domain.RoleMember},
			"org-s|user-owner":  {OrgID: "org-s", UserID: "user-owner", Status: domain.MembershipActive, Role: domain.RoleOwner},
		},
	}
	users := &fakeOAuthUsers{
		users: map[string]domain.User{
			"user-owner":  {ID: "user-owner", Status: domain.UserActive},
			"user-admin":  {ID: "user-admin", Status: domain.UserActive},
			"user-member": {ID: "user-member", Status: domain.UserActive},
		},
	}
	secretHash, _ := (testHasher{}).Hash("top-secret")
	clients := &fakeOAuthClientResolver{
		clients: map[string]domain.OAuthClient{
			"chatgpt-mcp": {
				ClientID:     "chatgpt-mcp",
				Name:         "ChatGPT",
				RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
				IsPublic:     true,
				Source:       "predefined",
			},
			"confidential-app": {
				ClientID:         "confidential-app",
				Name:             "Confidential",
				RedirectURIs:     []string{"https://partner.example.com/callback"},
				ClientSecretHash: secretHash,
				IsPublic:         false,
				Source:           "predefined",
			},
		},
	}
	svc := NewService(Deps{
		Users:        users,
		Orgs:         orgs,
		Refresh:      refresh,
		OAuth:        store,
		OAuthClients: clients,
		Signer:       testSigner{},
		Hasher:       testHasher{},
		Clock:        fixedClock{at: now},
		IDs:          testUUIDs{},
		Secrets:      testSecrets{},
	})
	return svc, store, orgs
}

func TestOAuthAuthorizationCodeExchangeAndRefreshRotation(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	svc, store, _ := setupOAuthTestService(now)
	ctx := context.Background()

	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	challenge := pkceS256(verifier)

	codeRes, err := svc.CreateOAuthAuthorizationCode(ctx, OAuthAuthCodeInput{
		CallerID:            "user-member",
		OrgID:               "org-1",
		ClientID:            "chatgpt-mcp",
		RedirectURI:         "https://chatgpt.com/connector_platform_oauth_redirect",
		Resource:            "https://mcp.falak.demo.manova.space/mcp/",
		Scopes:              []string{"mcp:read"},
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode() error = %v", err)
	}
	if codeRes.Code == "" || codeRes.ConnectionID == "" {
		t.Fatalf("expected non-empty code and connection_id, got %+v", codeRes)
	}

	// Wrong PKCE verifier fails without returning tokens.
	_, err = svc.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "authorization_code",
		Code:         codeRes.Code,
		RedirectURI:  "https://chatgpt.com/connector_platform_oauth_redirect",
		ClientID:     "chatgpt-mcp",
		CodeVerifier: "wrong-verifier-wrong-verifier-wrong-verifier-1234567",
	})
	if !errors.Is(err, domain.ErrOAuthInvalidGrant) {
		t.Fatalf("wrong PKCE error = %v, want ErrOAuthInvalidGrant", err)
	}

	// Valid exchange cannot reuse already-consumed code above; mint another valid code.
	codeRes2, err := svc.CreateOAuthAuthorizationCode(ctx, OAuthAuthCodeInput{
		CallerID:            "user-member",
		OrgID:               "org-1",
		ClientID:            "chatgpt-mcp",
		RedirectURI:         "https://chatgpt.com/connector_platform_oauth_redirect",
		Resource:            "https://mcp.falak.demo.manova.space/mcp",
		Scopes:              []string{"mcp:read"},
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode(2) error = %v", err)
	}

	tok1, err := svc.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "authorization_code",
		Code:         codeRes2.Code,
		RedirectURI:  "https://chatgpt.com/connector_platform_oauth_redirect",
		ClientID:     "chatgpt-mcp",
		CodeVerifier: verifier,
		Resource:     "https://mcp.falak.demo.manova.space/mcp",
	})
	if err != nil {
		t.Fatalf("ExchangeOAuthToken() error = %v", err)
	}
	if tok1.Resource != "https://mcp.falak.demo.manova.space/mcp" || tok1.Scope != "mcp:read" {
		t.Fatalf("unexpected token result: %+v", tok1)
	}

	// Refresh rotation retains bound resource even when omitted by client.
	tok2, err := svc.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "chatgpt-mcp",
		RefreshToken: tok1.RefreshToken,
	})
	if err != nil {
		t.Fatalf("refresh ExchangeOAuthToken() error = %v", err)
	}
	if tok2.RefreshToken == tok1.RefreshToken {
		t.Fatal("expected rotated refresh token")
	}
	if tok2.Resource != "https://mcp.falak.demo.manova.space/mcp" {
		t.Fatalf("refreshed resource = %q, want mcp URI", tok2.Resource)
	}

	// Reusing tok1.RefreshToken past grace revokes family and connection.
	store.now = now.Add(domain.RefreshReuseGrace + time.Second)
	svc.clock = fixedClock{at: store.now}
	_, err = svc.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "chatgpt-mcp",
		RefreshToken: tok1.RefreshToken,
	})
	if !errors.Is(err, domain.ErrOAuthInvalidGrant) {
		t.Fatalf("reuse error = %v, want ErrOAuthInvalidGrant", err)
	}
	status, err := svc.GetOAuthConnectionStatus(ctx, tok1.ConnectionID)
	if err != nil {
		t.Fatalf("GetOAuthConnectionStatus() error = %v", err)
	}
	if status.Active {
		t.Fatal("expected connection to be revoked after refresh reuse detection")
	}
}

func TestOAuthConnectionManagementHierarchyAndGuards(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	svc, _, _ := setupOAuthTestService(now)
	ctx := context.Background()
	challenge := pkceS256("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")

	// Suspended org rejects code creation.
	_, err := svc.CreateOAuthAuthorizationCode(ctx, OAuthAuthCodeInput{
		CallerID:            "user-owner",
		OrgID:               "org-s",
		ClientID:            "chatgpt-mcp",
		RedirectURI:         "https://chatgpt.com/connector_platform_oauth_redirect",
		Resource:            "https://mcp.falak.demo.manova.space/mcp",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if !errors.Is(err, domain.ErrOrgSuspended) {
		t.Fatalf("suspended org error = %v, want ErrOrgSuspended", err)
	}

	// Create connections for owner and member in org-1.
	ownerConn, err := svc.CreateOAuthAuthorizationCode(ctx, OAuthAuthCodeInput{
		CallerID:            "user-owner",
		OrgID:               "org-1",
		ClientID:            "chatgpt-mcp",
		RedirectURI:         "https://chatgpt.com/connector_platform_oauth_redirect",
		Resource:            "https://mcp.falak.demo.manova.space/mcp",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("owner create error = %v", err)
	}
	memberConn, err := svc.CreateOAuthAuthorizationCode(ctx, OAuthAuthCodeInput{
		CallerID:            "user-member",
		OrgID:               "org-1",
		ClientID:            "chatgpt-mcp",
		RedirectURI:         "https://chatgpt.com/connector_platform_oauth_redirect",
		Resource:            "https://mcp.falak.demo.manova.space/mcp",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("member create error = %v", err)
	}

	// Member cannot list org-wide connections.
	if _, err := svc.ListOAuthConnections(ctx, "org-1", "user-member", ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("member org list error = %v, want ErrForbidden", err)
	}
	// Member can list self.
	mine, err := svc.ListOAuthConnections(ctx, "org-1", "user-member", "user-member")
	if err != nil || len(mine) != 1 {
		t.Fatalf("member self list = (%v, %v), want 1", mine, err)
	}
	// Admin cannot revoke owner's connection.
	if err := svc.RevokeOAuthConnection(ctx, "org-1", "user-admin", ownerConn.ConnectionID, "nope"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("admin revoke owner error = %v, want ErrForbidden", err)
	}
	// Admin can revoke member's connection.
	if err := svc.RevokeOAuthConnection(ctx, "org-1", "user-admin", memberConn.ConnectionID, "policy"); err != nil {
		t.Fatalf("admin revoke member error = %v", err)
	}
	// Owner can revoke own connection.
	if err := svc.RevokeOAuthConnection(ctx, "org-1", "user-owner", ownerConn.ConnectionID, ""); err != nil {
		t.Fatalf("owner revoke self error = %v", err)
	}
}

func TestOAuthConfidentialClientSecretRequired(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	svc, _, _ := setupOAuthTestService(now)
	ctx := context.Background()
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

	codeRes, err := svc.CreateOAuthAuthorizationCode(ctx, OAuthAuthCodeInput{
		CallerID:            "user-owner",
		OrgID:               "org-1",
		ClientID:            "confidential-app",
		RedirectURI:         "https://partner.example.com/callback",
		Resource:            "https://mcp.falak.demo.manova.space/mcp",
		CodeChallenge:       pkceS256(verifier),
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("create error = %v", err)
	}
	if _, err := svc.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "authorization_code",
		Code:         codeRes.Code,
		RedirectURI:  "https://partner.example.com/callback",
		ClientID:     "confidential-app",
		CodeVerifier: verifier,
	}); !errors.Is(err, domain.ErrOAuthInvalidClient) {
		t.Fatalf("missing secret error = %v, want ErrOAuthInvalidClient", err)
	}
	tok, err := svc.ExchangeOAuthToken(ctx, OAuthTokenRequest{
		GrantType:    "authorization_code",
		Code:         codeRes.Code,
		RedirectURI:  "https://partner.example.com/callback",
		ClientID:     "confidential-app",
		ClientSecret: "top-secret",
		CodeVerifier: verifier,
	})
	if err != nil || tok.AccessToken == "" {
		t.Fatalf("valid confidential exchange failed: (%+v, %v)", tok, err)
	}
}
