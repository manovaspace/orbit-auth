package token

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func generateTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSignAndParseAccessToken(t *testing.T) {
	key := generateTestKey(t)
	wantSubject := "orbit-user-123"
	raw, err := SignAccessToken(key, "key-1", wantSubject, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	claims, err := ParseAccessToken(raw, KeySet{"key-1": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != Issuer || claims.Subject != wantSubject || claims.ExpiresAt == nil || claims.IssuedAt == nil {
		t.Fatalf("unexpected verified claims: %+v", claims.RegisteredClaims)
	}
}

func TestSignAndParseAccessTokenWithOrg(t *testing.T) {
	key := generateTestKey(t)
	orgID := uuid.NewString()
	raw, err := SignAccessTokenWithOrg(key, "key-1", "user-1", orgID, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	claims, err := ParseAccessToken(raw, KeySet{"key-1": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if claims.OrgID != orgID {
		t.Fatalf("org = %q, want %q", claims.OrgID, orgID)
	}
	parsed, ok := claims.OrganizationID()
	if !ok || parsed.String() != orgID {
		t.Fatalf("OrganizationID = %s, %v, want %s, true", parsed, ok, orgID)
	}
}

func TestAccessTokenWithoutOrgStillVerifies(t *testing.T) {
	key := generateTestKey(t)
	raw, err := SignAccessToken(key, "key-1", "user-1", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ParseAccessToken(raw, KeySet{"key-1": &key.PublicKey})
	if err != nil {
		t.Fatalf("token without org was rejected: %v", err)
	}
	if claims.OrgID != "" {
		t.Fatalf("org = %q, want empty", claims.OrgID)
	}
	if _, ok := claims.OrganizationID(); ok {
		t.Fatal("absent org claim parsed as present")
	}

	// A token minted before the claim existed carries only registered claims.
	old := jwt.NewWithClaims(jwt.SigningMethodRS256, AccessClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: Issuer, Subject: "old-user", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}})
	old.Header["kid"] = "key-1"
	oldRaw, err := old.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	oldClaims, err := ParseAccessToken(oldRaw, KeySet{"key-1": &key.PublicKey})
	if err != nil {
		t.Fatalf("old token was rejected: %v", err)
	}
	if oldClaims.Subject != "old-user" || oldClaims.OrgID != "" {
		t.Fatalf("old claims = %+v", oldClaims)
	}
}

func TestOrganizationIDRejectsMalformedClaim(t *testing.T) {
	for _, orgID := range []string{"", "   ", "not-a-uuid", "11111111-1111-1111-1111-11111111111z"} {
		claims := AccessClaims{OrgID: orgID}
		if _, ok := claims.OrganizationID(); ok {
			t.Fatalf("OrganizationID accepted %q", orgID)
		}
	}
	valid := uuid.NewString()
	claims := AccessClaims{OrgID: " " + valid + " "}
	parsed, ok := claims.OrganizationID()
	if !ok || parsed.String() != valid {
		t.Fatalf("OrganizationID = %s, %v, want %s, true", parsed, ok, valid)
	}
}

func TestSignAccessTokenWithOrgRejectsMalformedOrg(t *testing.T) {
	key := generateTestKey(t)
	if _, err := SignAccessTokenWithOrg(key, "key-1", "user-1", "not-a-uuid", time.Now().Add(time.Minute)); err == nil {
		t.Fatal("SignAccessTokenWithOrg accepted a malformed org")
	}
}

func TestParseAccessTokenFailsClosed(t *testing.T) {
	key := generateTestKey(t)
	valid, err := SignAccessToken(key, "key-1", "user-1", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	expired, err := SignAccessToken(key, "key-1", "user-1", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	missingKID := jwt.NewWithClaims(jwt.SigningMethodRS256, AccessClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: Issuer, Subject: "user-1", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}})
	missingKIDRaw, err := missingKID.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	wrongAlgorithm := jwt.NewWithClaims(jwt.SigningMethodHS256, AccessClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: Issuer, Subject: "user-1", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}})
	wrongAlgorithm.Header["kid"] = "key-1"
	wrongAlgorithmRaw, err := wrongAlgorithm.SignedString([]byte("not-an-rsa-key"))
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		raw  string
		keys KeySet
	}{
		{name: "expired token", raw: expired, keys: KeySet{"key-1": &key.PublicKey}},
		{name: "missing key ID", raw: missingKIDRaw, keys: KeySet{"key-1": &key.PublicKey}},
		{name: "unknown key ID", raw: valid, keys: KeySet{"other": &key.PublicKey}},
		{name: "wrong algorithm", raw: wrongAlgorithmRaw, keys: KeySet{"key-1": &key.PublicKey}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseAccessToken(test.raw, test.keys); err == nil {
				t.Fatal("ParseAccessToken() accepted an invalid token")
			}
		})
	}
}

func TestKeySetDocumentRoundTrip(t *testing.T) {
	key := generateTestKey(t)
	document := (KeySet{"key-1": &key.PublicKey}).Document()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var decoded JWKSet
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	keys, err := decoded.KeySet()
	if err != nil {
		t.Fatal(err)
	}
	if keys["key-1"].N.Cmp(key.N) != 0 || keys["key-1"].E != key.E {
		t.Fatal("JWKS round trip changed the RSA public key")
	}
}

func TestRemoteVerifierRefreshesForNewKeyID(t *testing.T) {
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	var activeDocument atomic.Value
	activeDocument.Store((KeySet{"old": &oldKey.PublicKey}).Document())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(activeDocument.Load())
	}))
	defer server.Close()

	verifier, err := NewRemoteVerifier(server.URL, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	activeDocument.Store((KeySet{"new": &newKey.PublicKey}).Document())
	raw, err := SignAccessToken(newKey, "new", "user-1", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.ParseAccessToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" {
		t.Fatalf("subject = %q, want user-1", claims.Subject)
	}
}

func TestPlainHTTPAllowed(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{host: "demo-gateway-1", want: true},
		{host: "gateway", want: true},
		{host: "Gateway-1", want: true},
		{host: "localhost", want: true},
		{host: "127.0.0.1", want: true},
		{host: "host.docker.internal", want: true},
		{host: "example.com", want: false},
		{host: "10.0.0.1", want: false},
		{host: "::1", want: false},
		{host: "2130706433", want: false},
		{host: "gateway.", want: false},
		{host: "-bad", want: false},
		{host: "a_b", want: false},
		{host: "", want: false},
	}
	for _, test := range tests {
		if got := plainHTTPAllowed(test.host); got != test.want {
			t.Errorf("plainHTTPAllowed(%q) = %v, want %v", test.host, got, test.want)
		}
	}
}

func TestSignAndParseAccessTokenWithOptions(t *testing.T) {
	key := generateTestKey(t)
	orgID := uuid.NewString()
	connID := uuid.NewString()
	raw, err := SignAccessTokenWithOptions(key, "key-1", "user-1", time.Now().Add(time.Minute), AccessTokenOptions{
		OrgID:        orgID,
		Audience:     []string{"https://mcp.falak.demo.manova.space"},
		ClientID:     "chatgpt",
		Scope:        "mcp:read",
		ConnectionID: connID,
		TokenID:      "tok-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := ParseAccessToken(raw, KeySet{"key-1": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if !claims.HasAudience("https://mcp.falak.demo.manova.space") || claims.HasAudience("https://api.falak.demo.manova.space") {
		t.Fatalf("unexpected audience claims: %v", claims.Audience)
	}
	if !claims.HasScope("mcp:read") || claims.HasScope("mcp:write") {
		t.Fatalf("unexpected scope claim: %q", claims.Scope)
	}
	if claims.ClientID != "chatgpt" || claims.ConnectionID != connID || claims.ID != "tok-1" || claims.OrgID != orgID {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}
