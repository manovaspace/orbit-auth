package domain

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// OAuthScopeMCPRead grants v1 read-only MCP access (effective permissions
	// still come from the product IAM layer).
	OAuthScopeMCPRead = "mcp:read"
	// OAuthScopeMCPWrite grants controlled MCP write access (staging drafts
	// subject to org settings, role permissions, and max_amount limits).
	OAuthScopeMCPWrite = "mcp:write"
	// OAuthCodeChallengeS256 is the only supported PKCE code challenge method.
	OAuthCodeChallengeS256 = "S256"
	// OAuthCodeTTL is the lifetime of a single-use OAuth 2.1 authorization code.
	OAuthCodeTTL = 10 * time.Minute
)

var (
	ErrOAuthClientNotFound   = errors.New("oauth client not found")
	ErrOAuthInvalidRedirect  = errors.New("invalid oauth redirect_uri")
	ErrOAuthInvalidScope     = errors.New("invalid oauth scope")
	ErrOAuthInvalidResource  = errors.New("invalid oauth resource")
	ErrOAuthInvalidChallenge = errors.New("invalid oauth code_challenge")
	ErrOAuthInvalidGrant     = errors.New("invalid oauth grant")
	ErrOAuthInvalidClient    = errors.New("invalid oauth client")
	ErrOAuthConnectionGone   = errors.New("oauth connection not found")
)

// OAuthClient describes a pre-registered or CIMD-resolved OAuth 2.1 client.
type OAuthClient struct {
	ClientID         string
	Name             string
	RedirectURIs     []string
	ClientSecretHash string
	IsPublic         bool
	Source           string // "predefined" or "cimd"
}

// AllowsRedirect reports whether uri matches one of the client's registered
// redirect URIs with exact byte equality (OAuth 2.1 §2.3.1).
func (c OAuthClient) AllowsRedirect(uri string) bool {
	if uri == "" {
		return false
	}
	return slices.Contains(c.RedirectURIs, uri)
}

// OAuthConnection represents a user's active or revoked delegated connection
// for one OAuth client inside one organization.
type OAuthConnection struct {
	ID            string
	UserID        string
	OrgID         string
	ClientID      string
	ClientName    string
	Resource      string
	Scopes        []string
	CreatedAt     time.Time
	LastUsedAt    *time.Time
	RevokedAt     *time.Time
	RevokedBy     string
	RevokedReason string
}

// OAuthCode represents a single-use PKCE authorization code bound to a
// connection, redirect URI, RFC 8707 resource, and scope set.
type OAuthCode struct {
	ID                  string
	CodeHash            string
	ConnectionID        string
	UserID              string
	OrgID               string
	ClientID            string
	RedirectURI         string
	Resource            string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
	ExpiresAt           time.Time
	ConsumedAt          *time.Time
}

// OAuthTokenResult is returned by ExchangeOAuthToken.
type OAuthTokenResult struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int64
	Scope        string
	Resource     string
	ConnectionID string
	ClientID     string
	OrgID        string
	UserID       string
}

// HashOAuthCode returns the SHA-256 hex digest stored for an authorization code.
func HashOAuthCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// ValidateOAuthPKCEChallenge validates a raw RFC 7636 S256 challenge string
// (base64url unpadded 32-byte SHA-256 digest = 43 characters).
func ValidateOAuthPKCEChallenge(challenge, method string) error {
	if method != OAuthCodeChallengeS256 {
		return ErrOAuthInvalidChallenge
	}
	if len(challenge) != 43 {
		return ErrOAuthInvalidChallenge
	}
	if _, err := base64.RawURLEncoding.DecodeString(challenge); err != nil {
		return ErrOAuthInvalidChallenge
	}
	return nil
}

// VerifyPKCES256 verifies a PKCE code_verifier against the stored S256
// code_challenge in constant time (RFC 7636 §4.1, §4.6).
func VerifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		if !isPKCEUnreserved(verifier[i]) {
			return false
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func isPKCEUnreserved(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

// ValidateOAuthResource validates an RFC 8707 resource indicator URI.
// It requires an absolute HTTPS URI (or HTTP loopback for local dev) without
// fragment or userinfo.
func ValidateOAuthResource(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 512 {
		return "", ErrOAuthInvalidResource
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || parsed.Fragment != "" || parsed.User != nil {
		return "", ErrOAuthInvalidResource
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		host := strings.ToLower(parsed.Hostname())
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return "", ErrOAuthInvalidResource
		}
	default:
		return "", ErrOAuthInvalidResource
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

// ValidateOAuthScopes verifies every requested scope is supported by MCP.
func ValidateOAuthScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return []string{OAuthScopeMCPRead}, nil
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if trimmed != OAuthScopeMCPRead && trimmed != OAuthScopeMCPWrite {
			return nil, ErrOAuthInvalidScope
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, ErrOAuthInvalidScope
	}
	return out, nil
}

// OAuthClientResolver resolves an OAuth client from predefined configuration
// or CIMD metadata documents.
type OAuthClientResolver interface {
	ResolveClient(ctx context.Context, clientID string) (OAuthClient, error)
}

// OAuthServerStore persists OAuth 2.1 clients, connections, and authorization codes.
type OAuthServerStore interface {
	FindClient(ctx context.Context, clientID string) (OAuthClient, error)
	CreateCodeAndConnection(ctx context.Context, conn OAuthConnection, code OAuthCode, by AuditActor) error
	ConsumeCode(ctx context.Context, codeHash string) (OAuthCode, error)
	GetConnection(ctx context.Context, connectionID string) (OAuthConnection, error)
	ListConnections(ctx context.Context, orgID, userID string) ([]OAuthConnection, error)
	RevokeConnection(ctx context.Context, orgID, connectionID string, by AuditActor, reason string) (bool, error)
	TouchConnectionUsed(ctx context.Context, connectionID string, at time.Time) error
	StoreOAuthRefreshToken(ctx context.Context, userID, orgID, familyID, connectionID, tokenHash string, expiresAt time.Time) error
	ConsumeOAuthRefreshToken(ctx context.Context, tokenHash string) (grant RefreshGrant, connectionID string, err error)
	RevokeOAuthFamily(ctx context.Context, familyID, reason string) (int64, error)
}
