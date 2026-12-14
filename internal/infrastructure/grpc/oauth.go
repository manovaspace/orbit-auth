package grpc

import (
	"context"
	"errors"
	"log/slog"
	"time"

	authv1 "github.com/manovaspace/orbit-auth/api/auth/v1"
	"github.com/manovaspace/orbit-auth/internal/application"
	"github.com/manovaspace/orbit-auth/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// OAuthService is the port the OAuthService gRPC adapter needs from application.
type OAuthService interface {
	ResolveOAuthClient(ctx context.Context, clientID, redirectURI string, scopes []string) (domain.OAuthClient, []string, error)
	CreateOAuthAuthorizationCode(ctx context.Context, in application.OAuthAuthCodeInput) (application.OAuthAuthCodeResult, error)
	ExchangeOAuthToken(ctx context.Context, req application.OAuthTokenRequest) (domain.OAuthTokenResult, error)
	RevokeOAuthToken(ctx context.Context, token, clientID, clientSecret string) error
	ListOAuthConnections(ctx context.Context, orgID, callerID, targetUserID string) ([]domain.OAuthConnection, error)
	RevokeOAuthConnection(ctx context.Context, orgID, callerID, connectionID, reason string) error
	GetOAuthConnectionStatus(ctx context.Context, connectionID string) (application.OAuthConnectionStatus, error)
}

// OAuthServer implements the auth.v1.OAuthService gRPC API.
type OAuthServer struct {
	authv1.UnimplementedOAuthServiceServer
	svc OAuthService
}

// NewOAuth returns an OAuthService gRPC server backed by svc.
func NewOAuth(svc OAuthService) *OAuthServer {
	return &OAuthServer{svc: svc}
}

func (s *OAuthServer) ResolveOAuthClient(ctx context.Context, req *authv1.ResolveOAuthClientRequest) (*authv1.ResolveOAuthClientResponse, error) {
	client, scopes, err := s.svc.ResolveOAuthClient(ctx, req.GetClientId(), req.GetRedirectUri(), req.GetScopes())
	if err != nil {
		return nil, oauthError(err)
	}
	return &authv1.ResolveOAuthClientResponse{
		ClientId:     client.ClientID,
		ClientName:   client.Name,
		RedirectUris: client.RedirectURIs,
		Scopes:       scopes,
		IsPublic:     client.IsPublic,
		Source:       client.Source,
	}, nil
}

func (s *OAuthServer) CreateOAuthAuthorizationCode(ctx context.Context, req *authv1.CreateOAuthAuthorizationCodeRequest) (*authv1.CreateOAuthAuthorizationCodeResponse, error) {
	callerID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	res, err := s.svc.CreateOAuthAuthorizationCode(ctx, application.OAuthAuthCodeInput{
		CallerID:            callerID,
		OrgID:               req.GetOrgId(),
		ClientID:            req.GetClientId(),
		RedirectURI:         req.GetRedirectUri(),
		Resource:            req.GetResource(),
		Scopes:              req.GetScopes(),
		CodeChallenge:       req.GetCodeChallenge(),
		CodeChallengeMethod: req.GetCodeChallengeMethod(),
	})
	if err != nil {
		return nil, oauthError(err)
	}
	return &authv1.CreateOAuthAuthorizationCodeResponse{
		Code:         res.Code,
		ConnectionId: res.ConnectionID,
		ClientName:   res.ClientName,
		Scopes:       res.Scopes,
		ExpiresAt:    res.ExpiresAt.Format(time.RFC3339),
	}, nil
}

func (s *OAuthServer) ExchangeOAuthToken(ctx context.Context, req *authv1.ExchangeOAuthTokenRequest) (*authv1.ExchangeOAuthTokenResponse, error) {
	res, err := s.svc.ExchangeOAuthToken(ctx, application.OAuthTokenRequest{
		GrantType:    req.GetGrantType(),
		Code:         req.GetCode(),
		RedirectURI:  req.GetRedirectUri(),
		ClientID:     req.GetClientId(),
		ClientSecret: req.GetClientSecret(),
		CodeVerifier: req.GetCodeVerifier(),
		RefreshToken: req.GetRefreshToken(),
		Resource:     req.GetResource(),
	})
	if err != nil {
		return nil, oauthError(err)
	}
	return &authv1.ExchangeOAuthTokenResponse{
		AccessToken:  res.AccessToken,
		RefreshToken: res.RefreshToken,
		TokenType:    res.TokenType,
		ExpiresIn:    res.ExpiresIn,
		Scope:        res.Scope,
		Resource:     res.Resource,
		ConnectionId: res.ConnectionID,
	}, nil
}

func (s *OAuthServer) RevokeOAuthToken(ctx context.Context, req *authv1.RevokeOAuthTokenRequest) (*authv1.RevokeOAuthTokenResponse, error) {
	if err := s.svc.RevokeOAuthToken(ctx, req.GetToken(), req.GetClientId(), req.GetClientSecret()); err != nil {
		return nil, oauthError(err)
	}
	return &authv1.RevokeOAuthTokenResponse{}, nil
}

func (s *OAuthServer) ListOAuthConnections(ctx context.Context, req *authv1.ListOAuthConnectionsRequest) (*authv1.ListOAuthConnectionsResponse, error) {
	callerID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	list, err := s.svc.ListOAuthConnections(ctx, req.GetOrgId(), callerID, req.GetUserId())
	if err != nil {
		return nil, oauthError(err)
	}
	out := make([]*authv1.OAuthConnection, 0, len(list))
	for _, conn := range list {
		item := &authv1.OAuthConnection{
			Id:         conn.ID,
			UserId:     conn.UserID,
			OrgId:      conn.OrgID,
			ClientId:   conn.ClientID,
			ClientName: conn.ClientName,
			Resource:   conn.Resource,
			Scopes:     conn.Scopes,
			CreatedAt:  conn.CreatedAt.Format(time.RFC3339),
		}
		if conn.LastUsedAt != nil {
			item.LastUsedAt = conn.LastUsedAt.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return &authv1.ListOAuthConnectionsResponse{Connections: out}, nil
}

func (s *OAuthServer) RevokeOAuthConnection(ctx context.Context, req *authv1.RevokeOAuthConnectionRequest) (*authv1.RevokeOAuthConnectionResponse, error) {
	callerID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.svc.RevokeOAuthConnection(ctx, req.GetOrgId(), callerID, req.GetConnectionId(), req.GetReason()); err != nil {
		return nil, oauthError(err)
	}
	return &authv1.RevokeOAuthConnectionResponse{}, nil
}

func (s *OAuthServer) GetOAuthConnectionStatus(ctx context.Context, req *authv1.GetOAuthConnectionStatusRequest) (*authv1.GetOAuthConnectionStatusResponse, error) {
	st, err := s.svc.GetOAuthConnectionStatus(ctx, req.GetConnectionId())
	if err != nil {
		return nil, oauthError(err)
	}
	return &authv1.GetOAuthConnectionStatusResponse{
		Active:        st.Active,
		RevokedReason: st.RevokedReason,
		UserId:        st.UserID,
		OrgId:         st.OrgID,
		ClientId:      st.ClientID,
		Resource:      st.Resource,
		Scopes:        st.Scopes,
	}, nil
}

func oauthError(err error) error {
	switch {
	case errors.Is(err, domain.ErrOAuthClientNotFound),
		errors.Is(err, domain.ErrOAuthConnectionGone):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, domain.ErrOAuthInvalidRedirect),
		errors.Is(err, domain.ErrOAuthInvalidScope),
		errors.Is(err, domain.ErrOAuthInvalidResource),
		errors.Is(err, domain.ErrOAuthInvalidChallenge):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, domain.ErrOAuthInvalidGrant),
		errors.Is(err, domain.ErrOAuthInvalidClient):
		return status.Error(codes.Unauthenticated, err.Error())
	case errors.Is(err, domain.ErrForbidden),
		errors.Is(err, domain.ErrAccountNotActive):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, domain.ErrOrgSuspended):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, domain.ErrOrgNotFound),
		errors.Is(err, domain.ErrNotMember),
		errors.Is(err, domain.ErrUserNotFound):
		return status.Error(codes.NotFound, "organization not found")
	default:
		slog.Error("oauth operation failed", "error", err)
		return status.Error(codes.Internal, "internal error")
	}
}
