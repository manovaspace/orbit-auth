package grpc

import (
	"context"
	"testing"
	"time"

	authv1 "github.com/manovaspace/orbit-auth/api/auth/v1"
	"github.com/manovaspace/orbit-auth/internal/application"
	"github.com/manovaspace/orbit-auth/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeOAuthApp struct {
	createIn   application.OAuthAuthCodeInput
	revokeOrg  string
	revokeUser string
	revokeID   string
	revokeWhy  string
}

func (f *fakeOAuthApp) ResolveOAuthClient(_ context.Context, clientID, _ string, _ []string) (domain.OAuthClient, []string, error) {
	if clientID == "missing" {
		return domain.OAuthClient{}, nil, domain.ErrOAuthClientNotFound
	}
	return domain.OAuthClient{
		ClientID:     clientID,
		Name:         "ChatGPT",
		RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		IsPublic:     true,
		Source:       "predefined",
	}, []string{"mcp:read"}, nil
}

func (f *fakeOAuthApp) CreateOAuthAuthorizationCode(_ context.Context, in application.OAuthAuthCodeInput) (application.OAuthAuthCodeResult, error) {
	f.createIn = in
	return application.OAuthAuthCodeResult{
		Code:         "code-123",
		ConnectionID: "conn-123",
		ClientName:   "ChatGPT",
		Scopes:       []string{"mcp:read"},
		ExpiresAt:    time.Date(2026, 12, 14, 10, 10, 0, 0, time.UTC),
	}, nil
}

func (f *fakeOAuthApp) ExchangeOAuthToken(_ context.Context, req application.OAuthTokenRequest) (domain.OAuthTokenResult, error) {
	if req.GrantType == "invalid" {
		return domain.OAuthTokenResult{}, domain.ErrOAuthInvalidGrant
	}
	return domain.OAuthTokenResult{
		AccessToken:  "jwt-abc",
		RefreshToken: "ref-xyz",
		TokenType:    "Bearer",
		ExpiresIn:    900,
		Scope:        "mcp:read",
		Resource:     "https://mcp.falak.demo.manova.space/mcp",
		ConnectionID: "conn-123",
	}, nil
}

func (f *fakeOAuthApp) RevokeOAuthToken(context.Context, string, string, string) error {
	return nil
}

func (f *fakeOAuthApp) ListOAuthConnections(_ context.Context, orgID, _, userID string) ([]domain.OAuthConnection, error) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	return []domain.OAuthConnection{{
		ID:         "conn-123",
		UserID:     userID,
		OrgID:      orgID,
		ClientID:   "chatgpt-mcp",
		ClientName: "ChatGPT",
		Resource:   "https://mcp.falak.demo.manova.space/mcp",
		Scopes:     []string{"mcp:read"},
		CreatedAt:  now,
		LastUsedAt: &now,
	}}, nil
}

func (f *fakeOAuthApp) RevokeOAuthConnection(_ context.Context, orgID, callerID, connectionID, reason string) error {
	f.revokeOrg = orgID
	f.revokeUser = callerID
	f.revokeID = connectionID
	f.revokeWhy = reason
	return nil
}

func (f *fakeOAuthApp) GetOAuthConnectionStatus(_ context.Context, connectionID string) (application.OAuthConnectionStatus, error) {
	return application.OAuthConnectionStatus{
		Active:   connectionID == "conn-123",
		ClientID: "chatgpt-mcp",
		OrgID:    "org-1",
		UserID:   "user-1",
		Resource: "https://mcp.falak.demo.manova.space/mcp",
		Scopes:   []string{"mcp:read"},
	}, nil
}

func TestOAuthServerContracts(t *testing.T) {
	svc := &fakeOAuthApp{}
	srv := NewOAuth(svc)

	// Unauthenticated caller rejected for code creation.
	_, err := srv.CreateOAuthAuthorizationCode(context.Background(), &authv1.CreateOAuthAuthorizationCodeRequest{OrgId: "org-1"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code = %v, want Unauthenticated", status.Code(err))
	}

	authedCtx := withCallerID(context.Background(), "user-1")
	codeResp, err := srv.CreateOAuthAuthorizationCode(authedCtx, &authv1.CreateOAuthAuthorizationCodeRequest{
		OrgId:               "org-1",
		ClientId:            "chatgpt-mcp",
		RedirectUri:         "https://chatgpt.com/connector_platform_oauth_redirect",
		Resource:            "https://mcp.falak.demo.manova.space/mcp",
		Scopes:              []string{"mcp:read"},
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode error = %v", err)
	}
	if svc.createIn.CallerID != "user-1" || codeResp.GetConnectionId() != "conn-123" {
		t.Fatalf("unexpected caller/response: %q %+v", svc.createIn.CallerID, codeResp)
	}

	listResp, err := srv.ListOAuthConnections(authedCtx, &authv1.ListOAuthConnectionsRequest{OrgId: "org-1", UserId: "user-1"})
	if err != nil || len(listResp.GetConnections()) != 1 {
		t.Fatalf("ListOAuthConnections = (%+v, %v)", listResp, err)
	}

	if _, err := srv.RevokeOAuthConnection(authedCtx, &authv1.RevokeOAuthConnectionRequest{
		OrgId:        "org-1",
		ConnectionId: "conn-123",
		Reason:       "done",
	}); err != nil {
		t.Fatalf("RevokeOAuthConnection error = %v", err)
	}
	if svc.revokeUser != "user-1" || svc.revokeID != "conn-123" {
		t.Fatalf("unexpected revoke call: user=%q id=%q", svc.revokeUser, svc.revokeID)
	}

	st, err := srv.GetOAuthConnectionStatus(context.Background(), &authv1.GetOAuthConnectionStatusRequest{ConnectionId: "conn-123"})
	if err != nil || !st.GetActive() {
		t.Fatalf("GetOAuthConnectionStatus = (%+v, %v)", st, err)
	}
}
