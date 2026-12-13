package adcapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"
)

// AuthConfig configures internal conversion endpoint authentication.
type AuthConfig struct {
	Secret           string
	TimestampHeaders []string // defaults to X-Ad-Capi-Timestamp and X-Kaching-Timestamp
	SignatureHeaders []string // defaults to X-Ad-Capi-Signature and X-Kaching-Signature
	ToleranceSeconds int64    // defaults to InternalAuthToleranceSeconds (300)
}

func defaultTimestampHeaders(custom []string) []string {
	if len(custom) > 0 {
		return custom
	}
	return []string{"X-Ad-Capi-Timestamp", "X-Kaching-Timestamp"}
}

func defaultSignatureHeaders(custom []string) []string {
	if len(custom) > 0 {
		return custom
	}
	return []string{"X-Ad-Capi-Signature", "X-Kaching-Signature"}
}

// SignInternalRequest computes the timestamp and hex HMAC-SHA256 signature for
// "<timestamp>.<rawBody>" using secret.
func SignInternalRequest(secret, rawBody string, unixSec int64) (timestamp, signature string) {
	ts := strconv.FormatInt(unixSec, 10)
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte(ts + "." + rawBody))
	return ts, hex.EncodeToString(mac.Sum(nil))
}

// VerifyInternalAuth verifies Authorization: Bearer <secret> OR timestamped
// HMAC-SHA256 signature headers (X-Ad-Capi-Timestamp/X-Ad-Capi-Signature or
// X-Kaching-Timestamp/X-Kaching-Signature).
func VerifyInternalAuth(headers http.Header, rawBody, secret string, now time.Time) (bool, int, string) {
	return VerifyInternalAuthWithConfig(headers, rawBody, AuthConfig{Secret: secret}, now)
}

// VerifyInternalAuthWithConfig verifies internal conversion auth using custom header
// names or replay tolerance settings.
func VerifyInternalAuthWithConfig(headers http.Header, rawBody string, cfg AuthConfig, now time.Time) (bool, int, string) {
	secret := strings.TrimSpace(cfg.Secret)
	if secret == "" {
		return false, http.StatusServiceUnavailable, "Internal ad conversions endpoint is not configured."
	}
	authHeader := strings.TrimSpace(headers.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		tok := strings.TrimSpace(authHeader[7:])
		if tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(secret)) == 1 {
			return true, http.StatusOK, ""
		}
	}

	var tsStr, sig string
	for _, h := range defaultTimestampHeaders(cfg.TimestampHeaders) {
		if v := strings.TrimSpace(headers.Get(h)); v != "" {
			tsStr = v
			break
		}
	}
	for _, h := range defaultSignatureHeaders(cfg.SignatureHeaders) {
		if v := strings.TrimSpace(headers.Get(h)); v != "" {
			sig = v
			break
		}
	}

	tol := cfg.ToleranceSeconds
	if tol <= 0 {
		tol = InternalAuthToleranceSeconds
	}
	if tsStr != "" && sig != "" {
		if parsedTs, err := strconv.ParseInt(tsStr, 10, 64); err == nil {
			if now.IsZero() {
				now = time.Now()
			}
			diff := now.Unix() - parsedTs
			if diff < 0 {
				diff = -diff
			}
			if diff <= tol {
				mac := hmac.New(sha256.New, []byte(secret))
				mac.Write([]byte(tsStr + "." + rawBody))
				expected := hex.EncodeToString(mac.Sum(nil))
				if subtle.ConstantTimeCompare([]byte(strings.ToLower(sig)), []byte(expected)) == 1 {
					return true, http.StatusOK, ""
				}
			}
		}
	}
	return false, http.StatusUnauthorized, "Unauthorized"
}

// DedupeStore deduplicates conversion events across retries and duplicate webhooks.
type DedupeStore interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// ReleasableDedupeStore is an optional DedupeStore extension that allows releasing
// a claimed key when enqueueing or dispatch fails transiently so retries succeed.
type ReleasableDedupeStore interface {
	DedupeStore
	Release(ctx context.Context, key string) error
}

// MemoryDedupeStore is a thread-safe in-memory DedupeStore with periodic expiry pruning.
// Its zero value is ready to use.
type MemoryDedupeStore struct {
	mu        sync.Mutex
	entries   map[string]time.Time
	nextPrune time.Time
	now       func() time.Time
}

// NewMemoryDedupeStore creates an empty MemoryDedupeStore.
func NewMemoryDedupeStore() *MemoryDedupeStore {
	return &MemoryDedupeStore{
		entries: make(map[string]time.Time),
		now:     time.Now,
	}
}

func (s *MemoryDedupeStore) nowTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Claim atomically reserves key for ttl. Returns true on first claim and false
// if key is still active.
func (s *MemoryDedupeStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := s.nowTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[string]time.Time)
	}
	if len(s.entries) > 1024 && !now.Before(s.nextPrune) {
		for k, exp := range s.entries {
			if !exp.After(now) {
				delete(s.entries, k)
			}
		}
		s.nextPrune = now.Add(time.Minute)
	}
	if exp, ok := s.entries[key]; ok && exp.After(now) {
		return false, nil
	}
	if ttl <= 0 {
		ttl = DefaultDedupeTTL
	}
	s.entries[key] = now.Add(ttl)
	return true, nil
}

// Release removes a previously claimed key so a retryable failure can be retried.
func (s *MemoryDedupeStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
	return nil
}

func buildDedupeKey(startupSlug, provider, eventName, eventID string) string {
	tuple, _ := json.Marshal([]string{startupSlug, provider, eventName, eventID})
	sum := sha256.Sum256(tuple)
	return "ad_capi:v2:" + hex.EncodeToString(sum[:])
}

// EnqueueFunc optionally hands a verified, deduplicated conversion event to a
// background queue instead of dispatching synchronously.
type EnqueueFunc func(ctx context.Context, ev ConversionEvent) error

// HandleInternalRequest verifies auth, parses a ConversionEvent JSON body,
// deduplicates via dedupe, and either enqueues via enqueueFn or dispatches synchronously.
func HandleInternalRequest(
	ctx context.Context,
	headers http.Header,
	rawBody string,
	secret string,
	dedupe DedupeStore,
	dispatcher *Dispatcher,
	enqueueFn EnqueueFunc,
) (int, map[string]any) {
	now := time.Now()
	if dispatcher != nil && dispatcher.Now != nil {
		now = dispatcher.Now()
	}
	ok, status, reason := VerifyInternalAuth(headers, rawBody, secret, now)
	if !ok {
		return status, map[string]any{"ok": false, "error": reason}
	}

	var parsed ConversionEvent
	if err := json.Unmarshal([]byte(rawBody), &parsed); err != nil {
		return http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid conversion event payload"}
	}
	if strings.TrimSpace(parsed.EventID) == "" || parsed.Amount <= 0 || strings.TrimSpace(parsed.Currency) == "" {
		return http.StatusBadRequest, map[string]any{"ok": false, "error": "eventId, positive amount, and currency are required"}
	}
	if strings.TrimSpace(parsed.EventName) == "" {
		parsed.EventName = "Purchase"
	}
	if strings.TrimSpace(parsed.Provider) == "" {
		parsed.Provider = "custom"
	}
	if parsed.StartupSlug == "" && parsed.Metadata != nil {
		parsed.StartupSlug = ExtractStartupSlugFromMetadata(parsed.Metadata)
	}
	eventUnix := ResolveEventUnixSeconds(parsed.EventTime, now)
	parsed.EventTime = eventUnix
	if parsed.Attribution == nil && parsed.Metadata != nil {
		parsed.Attribution = ExtractAttributionFromMetadata(parsed.Metadata, eventUnix)
	}

	canonicalStartup := NormalizeStartupSlug(parsed.StartupSlug)
	if dispatcher != nil {
		if dest := dispatcher.resolveDestination(parsed, nil); dest.StartupSlug != "" {
			canonicalStartup = dest.StartupSlug
		}
	}

	dedupeKey := buildDedupeKey(canonicalStartup, parsed.Provider, parsed.EventName, parsed.EventID)
	claimedDedupe := false
	if dedupe != nil {
		claimed, err := dedupe.Claim(ctx, dedupeKey, DefaultDedupeTTL)
		if err != nil {
			slog.Warn("adcapi: dedupe store error, continuing", "error", err)
		} else if !claimed {
			return http.StatusOK, map[string]any{
				"ok":        true,
				"duplicate": true,
				"eventId":   parsed.EventID,
			}
		} else {
			claimedDedupe = true
		}
	}

	releaseDedupe := func() {
		if !claimedDedupe || dedupe == nil {
			return
		}
		if rel, ok := dedupe.(ReleasableDedupeStore); ok {
			if err := rel.Release(ctx, dedupeKey); err != nil {
				slog.Warn("adcapi: failed to release dedupe claim", "error", err)
			}
		}
	}

	if enqueueFn != nil {
		if err := enqueueFn(ctx, parsed); err != nil {
			releaseDedupe()
			return http.StatusServiceUnavailable, map[string]any{
				"ok":        false,
				"retryable": true,
				"error":     "Failed to enqueue conversion event",
				"eventId":   parsed.EventID,
			}
		}
		return http.StatusAccepted, map[string]any{
			"ok":       true,
			"enqueued": true,
			"eventId":  parsed.EventID,
		}
	}

	if dispatcher == nil {
		releaseDedupe()
		return http.StatusServiceUnavailable, map[string]any{
			"ok":    false,
			"error": "Conversion dispatcher is not configured",
		}
	}
	report := dispatcher.Dispatch(ctx, parsed, nil)
	if report.HasRetryableFailure {
		releaseDedupe()
		return http.StatusBadGateway, map[string]any{
			"ok":        false,
			"retryable": true,
			"report":    report,
		}
	}
	if report.RoutingStatus == RoutingUnconfigured || report.RoutingStatus == RoutingInvalidConfig {
		releaseDedupe()
		return http.StatusServiceUnavailable, map[string]any{
			"ok":     false,
			"error":  fmt.Sprintf("Ad CAPI routing status: %s", report.RoutingStatus),
			"report": report,
		}
	}
	return http.StatusOK, map[string]any{
		"ok":     true,
		"report": report,
	}
}

// NewInternalHTTPHandler returns a net/http handler for POST /api/internal/ad-conversions.
func NewInternalHTTPHandler(secret string, dedupe DedupeStore, dispatcher *Dispatcher, enqueueFn EnqueueFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Method not allowed"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Could not read body"})
			return
		}
		status, resp := HandleInternalRequest(r.Context(), r.Header, string(raw), secret, dedupe, dispatcher, enqueueFn)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// NewInternalWebHandler returns a Laravel web.Handler for the internal conversion endpoint.
func NewInternalWebHandler(secret string, dedupe DedupeStore, dispatcher *Dispatcher, enqueueFn EnqueueFunc) web.Handler {
	return func(r *web.Request) *web.Response {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return web.JSON(map[string]any{"ok": false, "error": "Could not read body"}).WithStatus(http.StatusBadRequest)
		}
		status, resp := HandleInternalRequest(r.Context(), r.Header, string(raw), secret, dedupe, dispatcher, enqueueFn)
		return web.JSON(resp).WithStatus(status)
	}
}
