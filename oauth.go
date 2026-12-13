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

// GoogleOAuthError represents a structured failure during Google OAuth2 token exchange.
type GoogleOAuthError struct {
	StatusCode  int
	Code        string
	Description string
	Retryable   bool
	Err         error
}

func (e *GoogleOAuthError) Error() string {
	if e.Code != "" {
		if e.Description != "" {
			return fmt.Sprintf("adcapi: google oauth2 error %s (HTTP %d): %s", e.Code, e.StatusCode, e.Description)
		}
		return fmt.Sprintf("adcapi: google oauth2 error %s (HTTP %d)", e.Code, e.StatusCode)
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("adcapi: google oauth2 token refresh returned HTTP %d", e.StatusCode)
	}
	if e.Err != nil {
		return fmt.Sprintf("adcapi: google oauth2 token refresh failed: %v", e.Err)
	}
	return "adcapi: google oauth2 token refresh failed"
}

func (e *GoogleOAuthError) Unwrap() error { return e.Err }

func isPermanentOAuthCode(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "invalid_grant", "invalid_client", "unauthorized_client",
		"unsupported_grant_type", "invalid_scope", "access_denied", "invalid_request":
		return true
	default:
		return false
	}
}

// GetAccessToken returns a cached OAuth2 access token or performs a singleflight
// refresh_token exchange using an independently bounded exchange context so one
// caller's cancellation does not fail unrelated concurrent waiters.
func (c *GoogleAdsTokenCache) GetAccessToken(ctx context.Context, clientID, clientSecret, refreshToken string, client *http.Client) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	key := credentialCacheKey(clientID, clientSecret, refreshToken)
	now := c.nowTime()

	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]cachedGoogleToken)
	}
	if c.inFlight == nil {
		c.inFlight = make(map[string]*tokenFlight)
	}
	if entry, ok := c.entries[key]; ok && now.Before(entry.expiresAt) {
		c.mu.Unlock()
		return entry.accessToken, nil
	}
	flight, ok := c.inFlight[key]
	if !ok {
		flight = &tokenFlight{done: make(chan struct{})}
		c.inFlight[key] = flight
		go c.runFlight(key, flight, clientID, clientSecret, refreshToken, client)
	}
	c.mu.Unlock()

	select {
	case <-flight.done:
		return flight.token, flight.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (c *GoogleAdsTokenCache) runFlight(key string, flight *tokenFlight, clientID, clientSecret, refreshToken string, client *http.Client) {
	timeout := 15 * time.Second
	if client != nil && client.Timeout > 0 && client.Timeout < 30*time.Second {
		timeout = client.Timeout
	}
	exchangeCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tok, ttl, err := c.exchange(exchangeCtx, clientID, clientSecret, refreshToken, client)

	c.mu.Lock()
	if err == nil && ttl > 0 {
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
	delete(c.inFlight, key)
	close(flight.done)
	c.mu.Unlock()
}

// Invalidate evicts a cached token for the given credential tuple.
func (c *GoogleAdsTokenCache) Invalidate(clientID, clientSecret, refreshToken string) {
	key := credentialCacheKey(clientID, clientSecret, refreshToken)
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// InvalidateToken evicts the cached token for the given credential tuple only if
// it still matches rejectedToken, preventing races with a concurrent refresh.
func (c *GoogleAdsTokenCache) InvalidateToken(clientID, clientSecret, refreshToken, rejectedToken string) {
	key := credentialCacheKey(clientID, clientSecret, refreshToken)
	c.mu.Lock()
	if cur, ok := c.entries[key]; ok && cur.accessToken == rejectedToken {
		delete(c.entries, key)
	}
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
		return "", 0, &GoogleOAuthError{Retryable: false, Err: err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, &GoogleOAuthError{Retryable: true, Err: err}
	}
	defer resp.Body.Close()

	const maxOAuthBody = 1 << 20
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOAuthBody+1))
	if readErr != nil {
		return "", 0, &GoogleOAuthError{StatusCode: resp.StatusCode, Retryable: true, Err: fmt.Errorf("read response body: %w", readErr)}
	}
	if len(body) > maxOAuthBody {
		return "", 0, &GoogleOAuthError{StatusCode: resp.StatusCode, Retryable: false, Err: fmt.Errorf("response body exceeds %d bytes", maxOAuthBody)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &errBody)
		retryable := resp.StatusCode == http.StatusRequestTimeout ||
			resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode >= 500
		if isPermanentOAuthCode(errBody.Error) {
			retryable = false
		}
		return "", 0, &GoogleOAuthError{
			StatusCode:  resp.StatusCode,
			Code:        strings.TrimSpace(errBody.Error),
			Description: strings.TrimSpace(errBody.Description),
			Retryable:   retryable,
		}
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   *int64 `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || strings.TrimSpace(parsed.AccessToken) == "" {
		return "", 0, &GoogleOAuthError{StatusCode: resp.StatusCode, Retryable: false, Err: fmt.Errorf("google oauth2 response missing access_token")}
	}
	var ttl time.Duration
	if parsed.ExpiresIn == nil {
		ttl = time.Hour
	} else {
		secs := *parsed.ExpiresIn
		if secs <= 0 {
			return "", 0, &GoogleOAuthError{StatusCode: resp.StatusCode, Retryable: false, Err: fmt.Errorf("google oauth2 response has non-positive expires_in: %d", secs)}
		}
		const maxTTLSeconds = 24 * 3600
		if secs > maxTTLSeconds {
			secs = maxTTLSeconds
		}
		ttl = time.Duration(secs) * time.Second
	}
	return strings.TrimSpace(parsed.AccessToken), ttl, nil
}
