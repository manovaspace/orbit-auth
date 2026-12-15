package token

import (
	"crypto/rsa"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// StepUpAudience is the required aud claim for short-lived step-up tokens.
	StepUpAudience = "orbit-step-up"
)

// StepUpClaims contains the registered claims for a short-lived TOTP /
// recovery-code step-up verification token.
type StepUpClaims struct {
	jwt.RegisteredClaims
	AMR []string `json:"amr,omitempty"`
}

// SignStepUpToken signs a short-lived RS256 step-up token for subject with the
// given authentication method (e.g. "totp" or "recovery_code").
func SignStepUpToken(key *rsa.PrivateKey, keyID, subject, method string, expires time.Time) (string, error) {
	if key == nil {
		return "", fmt.Errorf("JWT private key is required")
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return "", fmt.Errorf("JWT key ID is required")
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", fmt.Errorf("JWT subject is required")
	}
	method = strings.TrimSpace(method)
	if method == "" {
		method = "totp"
	}
	claims := StepUpClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    Issuer,
			Subject:   subject,
			Audience:  jwt.ClaimStrings{StepUpAudience},
			ExpiresAt: jwt.NewNumericDate(expires),
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
		},
		AMR: []string{method},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = keyID
	return tok.SignedString(key)
}

// ParseStepUpToken verifies an RS256 step-up token against its kid in keys.
func ParseStepUpToken(raw string, keys KeySet) (*StepUpClaims, error) {
	unverified := &StepUpClaims{}
	parsedHeader, _, err := new(jwt.Parser).ParseUnverified(raw, unverified)
	if err != nil {
		return nil, err
	}
	if parsedHeader == nil {
		return nil, fmt.Errorf("invalid JWT step-up token")
	}
	keyID, ok := parsedHeader.Header["kid"].(string)
	if !ok || strings.TrimSpace(keyID) == "" {
		return nil, fmt.Errorf("JWT key ID is required")
	}
	key := keys[keyID]
	if key == nil {
		return nil, fmt.Errorf("unknown JWT key ID %q", keyID)
	}
	return parseStepUpWithKey(raw, key)
}

// ParseStepUpToken verifies a step-up token using the RemoteVerifier's cached JWKS.
func (v *RemoteVerifier) ParseStepUpToken(raw string) (*StepUpClaims, error) {
	unverified := &StepUpClaims{}
	parsedHeader, _, err := new(jwt.Parser).ParseUnverified(raw, unverified)
	if err != nil {
		return nil, err
	}
	if parsedHeader == nil {
		return nil, fmt.Errorf("invalid JWT step-up token")
	}
	keyID, ok := parsedHeader.Header["kid"].(string)
	if !ok || strings.TrimSpace(keyID) == "" {
		return nil, fmt.Errorf("JWT key ID is required")
	}
	v.mu.Lock()
	key := v.keys[keyID]
	now := time.Now()
	cacheExpired := now.After(v.expiresAt)
	unknownKey := key == nil
	canRefreshExpired := v.lastRefreshAttempt.IsZero() || now.Sub(v.lastRefreshAttempt) >= 15*time.Second
	canRefreshUnknown := v.lastUnknownRefresh.IsZero() || now.Sub(v.lastUnknownRefresh) >= 15*time.Second
	if (cacheExpired && canRefreshExpired) || (unknownKey && canRefreshUnknown) {
		v.lastRefreshAttempt = now
		if unknownKey {
			v.lastUnknownRefresh = now
		}
		refreshErr := v.refreshLocked()
		key = v.keys[keyID]
		if refreshErr != nil && (key == nil || now.Sub(v.fetchedAt) > v.maxStale) {
			v.mu.Unlock()
			return nil, refreshErr
		}
	}
	v.mu.Unlock()
	if key == nil {
		return nil, fmt.Errorf("unknown JWT key ID %q", keyID)
	}
	return parseStepUpWithKey(raw, key)
}

func parseStepUpWithKey(raw string, key *rsa.PublicKey) (*StepUpClaims, error) {
	claims := &StepUpClaims{}
	parsed, err := jwt.ParseWithClaims(raw, claims, func(parsed *jwt.Token) (any, error) {
		if parsed.Method != jwt.SigningMethodRS256 {
			return nil, fmt.Errorf("unexpected JWT signing algorithm")
		}
		return key, nil
	},
		jwt.WithValidMethods([]string{Algorithm}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithIssuer(Issuer),
		jwt.WithAudience(StepUpAudience),
	)
	if err != nil {
		return nil, err
	}
	if parsed == nil || !parsed.Valid {
		return nil, fmt.Errorf("invalid JWT step-up token")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, fmt.Errorf("JWT subject is required")
	}
	return claims, nil
}
