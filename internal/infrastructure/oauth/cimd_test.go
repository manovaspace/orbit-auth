package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

func TestResolvePredefinedAndCIMD(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cimdDocument{
			ClientID:     srv.URL + "/oauth/client.json",
			ClientName:   "ChatGPT",
			RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		})
	}))
	defer srv.Close()

	resolver := NewClientResolver([]ClientConfig{
		{
			ClientID:     "gemini",
			Name:         "Gemini",
			RedirectURIs: []string{"https://oauth-redirect.googleusercontent.com/r/abc"},
		},
	}, nil, true)
	// Inject test TLS client (bypasses loopback block intentionally for httptest only).
	resolver.HTTPClient = srv.Client()

	gotPredefined, err := resolver.ResolveClient(context.Background(), "gemini")
	if err != nil || gotPredefined.Name != "Gemini" || gotPredefined.Source != "predefined" {
		t.Fatalf("ResolveClient(gemini) = %+v, %v", gotPredefined, err)
	}

	cimdID := srv.URL + "/oauth/client.json"
	gotCIMD, err := resolver.ResolveClient(context.Background(), cimdID)
	if err != nil || gotCIMD.Name != "ChatGPT" || gotCIMD.Source != "cimd" {
		t.Fatalf("ResolveClient(CIMD) = %+v, %v", gotCIMD, err)
	}

	if _, err := resolver.ResolveClient(context.Background(), "http://insecure.example/client.json"); !errors.Is(err, domain.ErrOAuthClientNotFound) {
		t.Fatalf("http CIMD got %v, want ErrOAuthClientNotFound", err)
	}
	if _, err := resolver.ResolveClient(context.Background(), srv.URL+"/other.json"); !errors.Is(err, domain.ErrOAuthClientNotFound) {
		t.Fatalf("mismatched CIMD client_id got %v, want ErrOAuthClientNotFound", err)
	}
}

func TestResolveCIMDAuthMethods(t *testing.T) {
	var srv *httptest.Server
	docs := map[string]cimdDocument{}
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc, ok := docs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	// ChatGPT publishes private_key_jwt as primary and lists "none" as supported.
	docs["/chatgpt.json"] = cimdDocument{
		ClientID:                          srv.URL + "/chatgpt.json",
		ClientName:                        "ChatGPT",
		RedirectURIs:                      []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		TokenEndpointAuthMethod:           "private_key_jwt",
		TokenEndpointAuthMethodsSupported: []string{"none", "private_key_jwt"},
	}
	docs["/confidential.json"] = cimdDocument{
		ClientID:                srv.URL + "/confidential.json",
		ClientName:              "Confidential",
		RedirectURIs:            []string{"https://client.example/callback"},
		TokenEndpointAuthMethod: "private_key_jwt",
	}
	docs["/supported-confidential.json"] = cimdDocument{
		ClientID:                          srv.URL + "/supported-confidential.json",
		ClientName:                        "SupportedConfidential",
		RedirectURIs:                      []string{"https://client.example/callback"},
		TokenEndpointAuthMethodsSupported: []string{"private_key_jwt"},
	}

	resolver := NewClientResolver([]ClientConfig{
		{
			ClientID:     "chatgpt-mcp",
			ClientName:   "ChatGPT",
			RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"},
		},
	}, nil, true)
	resolver.HTTPClient = srv.Client()

	gotPredefined, err := resolver.ResolveClient(context.Background(), "chatgpt-mcp")
	if err != nil || gotPredefined.Name != "ChatGPT" {
		t.Fatalf("ResolveClient(chatgpt-mcp) = %+v, %v, want Name=ChatGPT", gotPredefined, err)
	}

	gotChatGPT, err := resolver.ResolveClient(context.Background(), srv.URL+"/chatgpt.json")
	if err != nil || gotChatGPT.Name != "ChatGPT" || gotChatGPT.Source != "cimd" || !gotChatGPT.IsPublic {
		t.Fatalf("ResolveClient(chatgpt CIMD) = %+v, %v", gotChatGPT, err)
	}

	if _, err := resolver.ResolveClient(context.Background(), srv.URL+"/confidential.json"); !errors.Is(err, domain.ErrOAuthClientNotFound) {
		t.Fatalf("confidential CIMD got %v, want ErrOAuthClientNotFound", err)
	}
	if _, err := resolver.ResolveClient(context.Background(), srv.URL+"/supported-confidential.json"); !errors.Is(err, domain.ErrOAuthClientNotFound) {
		t.Fatalf("supported-confidential CIMD got %v, want ErrOAuthClientNotFound", err)
	}
}

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "10.0.0.5", "172.18.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0"}
	for _, raw := range blocked {
		if !isBlockedAddr(netip.MustParseAddr(raw)) {
			t.Errorf("isBlockedAddr(%s) = false, want true", raw)
		}
	}
	if isBlockedAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Error("isBlockedAddr(1.1.1.1) = true, want false")
	}
}
