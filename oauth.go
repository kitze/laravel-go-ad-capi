package adcapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// GoogleAdsTokenCache caches OAuth2 access tokens exchanged via refresh_token
// with per-credential-set singleflight deduplication so concurrent conversion
// dispatches trigger at most one token refresh HTTP call.
type GoogleAdsTokenCache struct {
	mu            sync.Mutex
	entries       map[string]cachedGoogleToken
	inFlight      map[string]*tokenFlight
	tokenEndpoint string
	expirySkew    time.Duration
	now           func() time.Time
}

type cachedGoogleToken struct {
	accessToken string
	expiresAt   time.Time
}

type tokenFlight struct {
	done  chan struct{}
	token string
	err   error
}

// NewGoogleAdsTokenCache constructs a token cache pointing at tokenEndpoint
// (defaults to GoogleOAuthTokenEndpoint).
func NewGoogleAdsTokenCache(tokenEndpoint string) *GoogleAdsTokenCache {
	if strings.TrimSpace(tokenEndpoint) == "" {
		tokenEndpoint = GoogleOAuthTokenEndpoint
	}
	return &GoogleAdsTokenCache{
		entries:       make(map[string]cachedGoogleToken),
		inFlight:      make(map[string]*tokenFlight),
		tokenEndpoint: tokenEndpoint,
		expirySkew:    60 * time.Second,
		now:           time.Now,
	}
}

func (c *GoogleAdsTokenCache) nowTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func credentialCacheKey(clientID, clientSecret, refreshToken string) string {
	sum := sha256.Sum256([]byte(clientID + "\x00" + clientSecret + "\x00" + refreshToken))
	return hex.EncodeToString(sum[:])
}

// GetAccessToken returns a cached OAuth2 access token or performs a singleflight
// refresh_token exchange.
func (c *GoogleAdsTokenCache) GetAccessToken(ctx context.Context, clientID, clientSecret, refreshToken string, client *http.Client) (string, error) {
	key := credentialCacheKey(clientID, clientSecret, refreshToken)
	now := c.nowTime()

	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && now.Before(entry.expiresAt) {
		c.mu.Unlock()
		return entry.accessToken, nil
	}
	if flight, ok := c.inFlight[key]; ok {
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.token, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &tokenFlight{done: make(chan struct{})}
	c.inFlight[key] = flight
	c.mu.Unlock()

	tok, ttl, err := c.exchange(ctx, clientID, clientSecret, refreshToken, client)

	c.mu.Lock()
	if err == nil {
		skew := c.expirySkew
		if ttl/4 < skew {
			skew = ttl / 4
		}
		c.entries[key] = cachedGoogleToken{
			accessToken: tok,
			expiresAt:   c.nowTime().Add(ttl - skew),
		}
	}
	flight.token = tok
	flight.err = err
	close(flight.done)
	delete(c.inFlight, key)
	c.mu.Unlock()

	return tok, err
}

// Invalidate evicts a cached token for the given credential tuple.
func (c *GoogleAdsTokenCache) Invalidate(clientID, clientSecret, refreshToken string) {
	key := credentialCacheKey(clientID, clientSecret, refreshToken)
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

func (c *GoogleAdsTokenCache) exchange(ctx context.Context, clientID, clientSecret, refreshToken string, client *http.Client) (string, time.Duration, error) {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	form := url.Values{
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
		"grant_type":    {"refresh_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("adcapi: google oauth2 token refresh returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || strings.TrimSpace(parsed.AccessToken) == "" {
		return "", 0, fmt.Errorf("adcapi: google oauth2 response missing access_token")
	}
	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	return strings.TrimSpace(parsed.AccessToken), ttl, nil
}
