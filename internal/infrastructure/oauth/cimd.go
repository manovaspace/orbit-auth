// Package oauth resolves OAuth 2.1 clients from predefined configuration and
// Client ID Metadata Documents (CIMD) with SSRF protections.
package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

const (
	maxCIMDBodyBytes = 64 << 10
	cimdCacheTTL     = 5 * time.Minute
	cimdTimeout      = 5 * time.Second
)

// ClientConfig is one predefined OAuth client entry (typically parsed from
// AUTH_OAUTH_CLIENTS JSON in cmd/auth).
type ClientConfig struct {
	ClientID         string   `json:"client_id"`
	Name             string   `json:"name"`
	ClientName       string   `json:"client_name,omitempty"`
	RedirectURIs     []string `json:"redirect_uris"`
	ClientSecretHash string   `json:"client_secret_hash,omitempty"`
}

// ClientResolver resolves OAuth clients from:
// 1. static predefined configuration,
// 2. database oauth_clients store, and
// 3. HTTPS Client ID Metadata Documents (CIMD) when enabled.
type ClientResolver struct {
	Predefined map[string]domain.OAuthClient
	Store      domain.OAuthServerStore
	CIMD       bool
	HTTPClient *http.Client
	Now        func() time.Time

	mu    sync.Mutex
	cache map[string]cachedClient
}

type cachedClient struct {
	client    domain.OAuthClient
	expiresAt time.Time
}

type cimdDocument struct {
	ClientID                          string   `json:"client_id"`
	ClientName                        string   `json:"client_name"`
	RedirectURIs                      []string `json:"redirect_uris"`
	TokenEndpointAuthMethod           string   `json:"token_endpoint_auth_method"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// NewClientResolver builds a ClientResolver with SSRF-guarded HTTP defaults.
func NewClientResolver(predefined []ClientConfig, store domain.OAuthServerStore, enableCIMD bool) *ClientResolver {
	byID := make(map[string]domain.OAuthClient, len(predefined))
	for _, cfg := range predefined {
		id := strings.TrimSpace(cfg.ClientID)
		if id == "" {
			continue
		}
		name := strings.TrimSpace(cfg.Name)
		if name == "" {
			name = strings.TrimSpace(cfg.ClientName)
		}
		byID[id] = domain.OAuthClient{
			ClientID:         id,
			Name:             name,
			RedirectURIs:     append([]string(nil), cfg.RedirectURIs...),
			ClientSecretHash: strings.TrimSpace(cfg.ClientSecretHash),
			IsPublic:         strings.TrimSpace(cfg.ClientSecretHash) == "",
			Source:           "predefined",
		}
	}
	return &ClientResolver{
		Predefined: byID,
		Store:      store,
		CIMD:       enableCIMD,
		HTTPClient: newSafeCIMDClient(),
		Now:        time.Now,
		cache:      make(map[string]cachedClient),
	}
}

// ResolveClient returns the metadata of clientID or domain.ErrOAuthClientNotFound.
func (r *ClientResolver) ResolveClient(ctx context.Context, clientID string) (domain.OAuthClient, error) {
	trimmed := strings.TrimSpace(clientID)
	if trimmed == "" {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	if c, ok := r.Predefined[trimmed]; ok {
		return c, nil
	}
	if r.Store != nil {
		if c, err := r.Store.FindClient(ctx, trimmed); err == nil {
			return c, nil
		}
	}
	if !r.CIMD || !isHTTPSClientID(trimmed) {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	return r.fetchCIMD(ctx, trimmed)
}

func allowsPublicCIMDAuth(doc cimdDocument) bool {
	if doc.TokenEndpointAuthMethod == "none" || slices.Contains(doc.TokenEndpointAuthMethodsSupported, "none") {
		return true
	}
	return doc.TokenEndpointAuthMethod == "" && len(doc.TokenEndpointAuthMethodsSupported) == 0
}

func isHTTPSClientID(clientID string) bool {
	parsed, err := url.Parse(clientID)
	if err != nil || !parsed.IsAbs() {
		return false
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	if parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	// Per CIMD draft, client_id URL must have a non-empty path (not just "/").
	return parsed.Path != "" && parsed.Path != "/"
}

func (r *ClientResolver) fetchCIMD(ctx context.Context, clientURL string) (domain.OAuthClient, error) {
	now := r.now()
	r.mu.Lock()
	if cached, ok := r.cache[clientURL]; ok && now.Before(cached.expiresAt) {
		r.mu.Unlock()
		return cached.client, nil
	}
	r.mu.Unlock()

	httpClient := r.HTTPClient
	if httpClient == nil {
		httpClient = newSafeCIMDClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientURL, nil)
	if err != nil {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}

	var doc cimdDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCIMDBodyBytes)).Decode(&doc); err != nil {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	if doc.ClientID != clientURL || len(doc.RedirectURIs) == 0 {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	if !allowsPublicCIMDAuth(doc) {
		return domain.OAuthClient{}, domain.ErrOAuthClientNotFound
	}
	name := strings.TrimSpace(doc.ClientName)
	if name == "" {
		if parsed, parseErr := url.Parse(clientURL); parseErr == nil {
			name = parsed.Hostname()
		}
	}
	client := domain.OAuthClient{
		ClientID:     clientURL,
		Name:         name,
		RedirectURIs: doc.RedirectURIs,
		IsPublic:     true,
		Source:       "cimd",
	}

	r.mu.Lock()
	if r.cache == nil {
		r.cache = make(map[string]cachedClient)
	}
	r.cache[clientURL] = cachedClient{client: client, expiresAt: now.Add(cimdCacheTTL)}
	r.mu.Unlock()
	return client, nil
}

func (r *ClientResolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func newSafeCIMDClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: cimdTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return err
			}
			if isBlockedAddr(addr) {
				return fmt.Errorf("blocked non-public address %s", addr)
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: cimdTimeout,
		Transport: &http.Transport{
			DialContext: dialer.DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Refuse redirects on CIMD metadata fetches so client_id URL must be canonical.
			return http.ErrUseLastResponse
		},
	}
}

func isBlockedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}
