package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
)

func TestVerifyPKCES256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if err := ValidateOAuthPKCEChallenge(challenge, OAuthCodeChallengeS256); err != nil {
		t.Fatalf("ValidateOAuthPKCEChallenge failed: %v", err)
	}
	if !VerifyPKCES256(verifier, challenge) {
		t.Fatal("VerifyPKCES256 returned false for valid verifier")
	}
	if VerifyPKCES256(verifier+"x", challenge) {
		t.Fatal("VerifyPKCES256 accepted wrong verifier")
	}
	if VerifyPKCES256("short", challenge) {
		t.Fatal("VerifyPKCES256 accepted too-short verifier")
	}
	if err := ValidateOAuthPKCEChallenge(challenge, "plain"); !errors.Is(err, ErrOAuthInvalidChallenge) {
		t.Fatalf("plain method got %v, want ErrOAuthInvalidChallenge", err)
	}
}

func TestValidateOAuthResource(t *testing.T) {
	got, err := ValidateOAuthResource("https://mcp.falak.demo.manova.space/")
	if err != nil || got != "https://mcp.falak.demo.manova.space" {
		t.Fatalf("ValidateOAuthResource = %q, %v", got, err)
	}
	if _, err := ValidateOAuthResource("http://mcp.falak.demo.manova.space"); !errors.Is(err, ErrOAuthInvalidResource) {
		t.Fatalf("non-loopback http got %v, want ErrOAuthInvalidResource", err)
	}
	if _, err := ValidateOAuthResource("http://127.0.0.1:10113"); err != nil {
		t.Fatalf("loopback http failed: %v", err)
	}
	if _, err := ValidateOAuthResource("https://mcp.falak.demo.manova.space#frag"); !errors.Is(err, ErrOAuthInvalidResource) {
		t.Fatalf("fragment got %v, want ErrOAuthInvalidResource", err)
	}
}

func TestValidateOAuthScopes(t *testing.T) {
	scopes, err := ValidateOAuthScopes(nil)
	if err != nil || len(scopes) != 1 || scopes[0] != OAuthScopeMCPRead {
		t.Fatalf("empty scopes = %v, %v", scopes, err)
	}
	both, err := ValidateOAuthScopes([]string{"mcp:read", "mcp:write", "mcp:read"})
	if err != nil || len(both) != 2 || both[0] != OAuthScopeMCPRead || both[1] != OAuthScopeMCPWrite {
		t.Fatalf("both scopes = %v, %v", both, err)
	}
	if _, err := ValidateOAuthScopes([]string{"mcp:admin"}); !errors.Is(err, ErrOAuthInvalidScope) {
		t.Fatalf("mcp:admin got %v, want ErrOAuthInvalidScope", err)
	}
}
