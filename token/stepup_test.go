package token

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"
)

func TestSignAndParseStepUpToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keys := KeySet{"k1": &key.PublicKey}

	raw, err := SignStepUpToken(key, "k1", "user-123", "totp", time.Now().Add(5*time.Minute))
	if err != nil {
		t.Fatalf("SignStepUpToken: %v", err)
	}

	claims, err := ParseStepUpToken(raw, keys)
	if err != nil {
		t.Fatalf("ParseStepUpToken: %v", err)
	}
	if claims.Subject != "user-123" {
		t.Fatalf("subject = %q, want user-123", claims.Subject)
	}
	if len(claims.AMR) != 1 || claims.AMR[0] != "totp" {
		t.Fatalf("amr = %v, want [totp]", claims.AMR)
	}

	// An access token must NOT validate as a step-up token (audience mismatch).
	accessRaw, err := SignAccessToken(key, "k1", "user-123", time.Now().Add(15*time.Minute))
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	if _, err := ParseStepUpToken(accessRaw, keys); err == nil {
		t.Fatal("expected access token to be rejected by ParseStepUpToken")
	}
}
