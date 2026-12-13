package adcapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

func roundCurrencyAmount(amount float64, currency string) float64 {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF":
		return math.Round(amount)
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return math.Round(amount*1000) / 1000
	default:
		return math.Round(amount*100) / 100
	}
}

// BuildMetaRequestBody constructs a Meta Conversions API v21+ request payload
// with SHA-256 PII normalization (em, ph, fn, ln, external_id) and fbc synthesis.
func BuildMetaRequestBody(event ConversionEvent, testEventCode string, now time.Time) map[string]any {
	ts := ResolveEventUnixSeconds(event.EventTime, now)
	userData := map[string]any{}
	if h := HashNormalizedEmail(event.Email); h != "" {
		userData["em"] = []string{h}
	}
	if h := HashNormalizedPhone(event.Phone); h != "" {
		userData["ph"] = []string{h}
	}
	if h := HashNormalizedIdentifier(event.FirstName); h != "" {
		userData["fn"] = []string{h}
	}
	if h := HashNormalizedIdentifier(event.LastName); h != "" {
		userData["ln"] = []string{h}
	}
	if h := HashNormalizedIdentifier(event.ExternalID); h != "" {
		userData["external_id"] = []string{h}
	}
	if event.Attribution != nil {
		if event.Attribution.FBP != "" {
			userData["fbp"] = event.Attribution.FBP
		}
		fbc := event.Attribution.FBC
		if fbc == "" && event.Attribution.FBCLID != "" {
			fbc = synthesizeFBC(event.Attribution.FBCLID, ts)
		}
		if fbc != "" {
			userData["fbc"] = fbc
		}
	}
	if event.ClientIPAddress != "" {
		userData["client_ip_address"] = event.ClientIPAddress
	}
	if event.ClientUserAgent != "" {
		userData["client_user_agent"] = event.ClientUserAgent
	}

	currency := strings.ToUpper(firstNonEmpty(event.Currency, "USD"))
	customData := map[string]any{
		"value":    roundCurrencyAmount(event.Amount, currency),
		"currency": currency,
		"order_id": event.EventID,
	}
	if cn := firstNonEmpty(event.ProjectName, event.ProductName); cn != "" {
		customData["content_name"] = cn
	}
	if event.ProductID != "" {
		customData["content_ids"] = []string{event.ProductID}
		customData["content_type"] = "product"
	}

	item := map[string]any{
		"event_name":    firstNonEmpty(event.EventName, "Purchase"),
		"event_time":    ts,
		"event_id":      event.EventID,
		"action_source": "website",
		"user_data":     userData,
		"custom_data":   customData,
	}
	if event.EventSourceURL != "" {
		item["event_source_url"] = event.EventSourceURL
	}
	body := map[string]any{"data": []any{item}}
	if tc := firstNonEmpty(event.TestEventCode, testEventCode); tc != "" {
		body["test_event_code"] = tc
	}
	return body
}

// BuildGoogleAdsRequestBody constructs a Google Ads uploadClickConversions payload.
// Returns nil when neither gclid nor a hashed user identifier (email/phone) is present.
func BuildGoogleAdsRequestBody(event ConversionEvent, customerID, conversionActionID string, now time.Time) map[string]any {
	var gclid string
	if event.Attribution != nil {
		gclid = strings.TrimSpace(event.Attribution.GCLID)
	}
	hashedEmail := HashGoogleAdsEmail(event.Email)
	hashedPhone := HashGoogleAdsPhone(event.Phone)
	if gclid == "" && hashedEmail == "" && hashedPhone == "" {
		return nil
	}
	cleanCID := strings.ReplaceAll(strings.TrimSpace(customerID), "-", "")
	ts := ResolveEventUnixSeconds(event.EventTime, now)
	dt := time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05+00:00")
	currency := strings.ToUpper(firstNonEmpty(event.Currency, "USD"))
	conv := map[string]any{
		"conversionAction":   fmt.Sprintf("customers/%s/conversionActions/%s", cleanCID, strings.TrimSpace(conversionActionID)),
		"conversionDateTime": dt,
		"conversionValue":    roundCurrencyAmount(event.Amount, currency),
		"currencyCode":       currency,
		"orderId":            event.EventID,
	}
	if gclid != "" {
		conv["gclid"] = gclid
	}
	var identifiers []map[string]any
	if hashedEmail != "" {
		identifiers = append(identifiers, map[string]any{"hashedEmail": hashedEmail})
	}
	if hashedPhone != "" {
		identifiers = append(identifiers, map[string]any{"hashedPhoneNumber": hashedPhone})
	}
	if len(identifiers) > 0 {
		conv["userIdentifiers"] = identifiers
	}
	return map[string]any{
		"conversions":    []any{conv},
		"partialFailure": true,
	}
}

// BuildTikTokRequestBody constructs a TikTok Events API v1.3 payload, mapping
// generic "Purchase" events to TikTok's standard "CompletePayment".
func BuildTikTokRequestBody(event ConversionEvent, pixelID, testEventCode string, now time.Time) map[string]any {
	ts := ResolveEventUnixSeconds(event.EventTime, now)
	evName := firstNonEmpty(event.EventName, "Purchase")
	if evName == "Purchase" {
		evName = "CompletePayment"
	}
	user := map[string]any{}
	if h := HashNormalizedEmail(event.Email); h != "" {
		user["email"] = h
	}
	if h := HashNormalizedPhone(event.Phone); h != "" {
		user["phone"] = h
	}
	if h := HashNormalizedIdentifier(event.ExternalID); h != "" {
		user["external_id"] = h
	}
	if event.Attribution != nil && event.Attribution.TTCLID != "" {
		user["ttclid"] = event.Attribution.TTCLID
	}
	if event.ClientIPAddress != "" {
		user["ip"] = event.ClientIPAddress
	}
	if event.ClientUserAgent != "" {
		user["user_agent"] = event.ClientUserAgent
	}
	currency := strings.ToUpper(firstNonEmpty(event.Currency, "USD"))
	props := map[string]any{
		"value":    roundCurrencyAmount(event.Amount, currency),
		"currency": currency,
		"order_id": event.EventID,
	}
	if event.ProductID != "" {
		props["content_id"] = event.ProductID
	}
	if cn := firstNonEmpty(event.ProjectName, event.ProductName); cn != "" {
		props["content_name"] = cn
	}
	item := map[string]any{
		"event":      evName,
		"event_time": ts,
		"event_id":   event.EventID,
		"user":       user,
		"properties": props,
	}
	if event.EventSourceURL != "" {
		item["page"] = map[string]any{"url": event.EventSourceURL}
	}
	body := map[string]any{
		"event_source":    "web",
		"event_source_id": pixelID,
		"data":            []any{item},
	}
	if tc := firstNonEmpty(event.TestEventCode, testEventCode); tc != "" {
		body["test_event_code"] = tc
	}
	return body
}

// Dispatcher routes conversion events to per-startup isolated Meta CAPI,
// Google Ads Conversion API, and TikTok Events API endpoints in parallel.
type Dispatcher struct {
	Env              map[string]string
	StartupConfig    *ParsedStartupConfig // optional pre-parsed config (overrides Env JSON parsing)
	HTTPClient       *http.Client
	GoogleTokenCache *GoogleAdsTokenCache
	MetaBaseURL      string // optional override (default https://graph.facebook.com)
	GoogleAdsBaseURL string // optional override (default https://googleads.googleapis.com)
	TikTokEndpoint   string // optional override (default https://business-api.tiktok.com/open_api/v1.3/event/track/)
	Now              func() time.Time

	defaultTokenCacheOnce sync.Once
	defaultTokenCache     *GoogleAdsTokenCache
}

func (d *Dispatcher) googleTokenCache() *GoogleAdsTokenCache {
	if d.GoogleTokenCache != nil {
		return d.GoogleTokenCache
	}
	d.defaultTokenCacheOnce.Do(func() {
		d.defaultTokenCache = NewGoogleAdsTokenCache("")
	})
	return d.defaultTokenCache
}

func (d *Dispatcher) resolveDestination(event ConversionEvent, explicitCfg *PlatformConfig) ResolvedDestination {
	if explicitCfg != nil {
		return ResolvedDestination{
			Status:      RoutingExplicitConfig,
			StartupSlug: NormalizeStartupSlug(event.StartupSlug),
			Config:      *explicitCfg,
		}
	}
	if d.StartupConfig != nil {
		allowFallback := strings.EqualFold(envLookup(d.Env, "AD_CAPI_ALLOW_GLOBAL_FALLBACK"), "true")
		return resolveFromParsed(event, d.StartupConfig, d.Env, allowFallback)
	}
	return ResolveDestination(event, d.Env)
}

func (d *Dispatcher) nowTime() time.Time {
	if d != nil && d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Dispatch resolves the startup destination (unless explicitCfg is supplied) and
// dispatches concurrently to Meta, Google Ads, and TikTok.
func (d *Dispatcher) Dispatch(ctx context.Context, event ConversionEvent, explicitCfg *PlatformConfig) DispatchReport {
	dest := d.resolveDestination(event, explicitCfg)

	client := d.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	now := d.nowTime()
	results := make([]PlatformResult, 3)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		results[0] = d.dispatchMeta(ctx, event, dest.Config, client, now)
	}()
	go func() {
		defer wg.Done()
		results[1] = d.dispatchGoogleAds(ctx, event, dest.Config, client, now)
	}()
	go func() {
		defer wg.Done()
		results[2] = d.dispatchTikTok(ctx, event, dest.Config, client, now)
	}()
	wg.Wait()

	retryable := false
	for _, r := range results {
		if r.Status == "failed" && r.Retryable {
			retryable = true
		}
	}

	return DispatchReport{
		EventID:             event.EventID,
		Provider:            event.Provider,
		StartupSlug:         dest.StartupSlug,
		RoutingStatus:       dest.Status,
		Results:             results,
		HasRetryableFailure: retryable,
	}
}

func (d *Dispatcher) postJSON(ctx context.Context, platform, endpoint string, headers map[string]string, body any, client *http.Client) PlatformResult {
	b, err := json.Marshal(body)
	if err != nil {
		return PlatformResult{Platform: platform, Status: "failed", Error: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return PlatformResult{Platform: platform, Status: "failed", Error: err.Error()}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return PlatformResult{Platform: platform, Status: "failed", Retryable: true, Error: err.Error()}
	}
	defer resp.Body.Close()
	const maxRespBody = 256 << 10
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRespBody+1))
	if readErr != nil {
		return PlatformResult{
			Platform:   platform,
			Status:     "failed",
			HTTPStatus: resp.StatusCode,
			Retryable:  true,
			Error:      fmt.Sprintf("read response body: %v", readErr),
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if len(respBody) > maxRespBody {
			return PlatformResult{
				Platform:   platform,
				Status:     "failed",
				HTTPStatus: resp.StatusCode,
				Retryable:  false,
				Error:      "response body exceeds size limit",
			}
		}
		return validatePlatformResponse(platform, resp.StatusCode, respBody)
	}
	retryable := resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return PlatformResult{
		Platform:   platform,
		Status:     "failed",
		HTTPStatus: resp.StatusCode,
		Retryable:  retryable,
		Error:      fmt.Sprintf("HTTP %d", resp.StatusCode),
	}
}

func validatePlatformResponse(platform string, statusCode int, body []byte) PlatformResult {
	switch platform {
	case "meta":
		var parsed struct {
			EventsReceived *int            `json:"events_received"`
			Error          json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: fmt.Sprintf("malformed meta response: %v", err)}
		}
		if len(bytes.TrimSpace(parsed.Error)) > 0 && string(bytes.TrimSpace(parsed.Error)) != "null" {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: "meta returned application error"}
		}
		if parsed.EventsReceived == nil || *parsed.EventsReceived < 1 {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: "meta did not acknowledge received event"}
		}
		return PlatformResult{Platform: platform, Status: "sent", HTTPStatus: statusCode}

	case "google_ads":
		var parsed struct {
			PartialFailureError *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"partialFailureError"`
			Results []json.RawMessage `json:"results"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: fmt.Sprintf("malformed google_ads response: %v", err)}
		}
		if parsed.PartialFailureError != nil {
			// gRPC status codes: 4=DEADLINE_EXCEEDED, 8=RESOURCE_EXHAUSTED, 10=ABORTED, 13=INTERNAL, 14=UNAVAILABLE.
			code := parsed.PartialFailureError.Code
			retryable := code == 4 || code == 8 || code == 10 || code == 13 || code == 14
			msg := strings.TrimSpace(parsed.PartialFailureError.Message)
			if msg == "" {
				msg = fmt.Sprintf("google_ads partialFailureError code %d", code)
			}
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Retryable: retryable, Error: msg}
		}
		if len(parsed.Results) < 1 {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: "google_ads returned empty conversion results"}
		}
		return PlatformResult{Platform: platform, Status: "sent", HTTPStatus: statusCode}

	case "tiktok":
		var parsed struct {
			Code    *int   `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: fmt.Sprintf("malformed tiktok response: %v", err)}
		}
		if parsed.Code == nil {
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Error: "tiktok response missing code"}
		}
		if *parsed.Code != 0 {
			// TikTok 40100 (rate limit) and 5xxxx (server errors) are transient.
			retryable := *parsed.Code == 40100 || *parsed.Code >= 50000
			msg := strings.TrimSpace(parsed.Message)
			if msg == "" {
				msg = fmt.Sprintf("tiktok error code %d", *parsed.Code)
			}
			return PlatformResult{Platform: platform, Status: "failed", HTTPStatus: statusCode, Retryable: retryable, Error: msg}
		}
		return PlatformResult{Platform: platform, Status: "sent", HTTPStatus: statusCode}

	default:
		return PlatformResult{Platform: platform, Status: "sent", HTTPStatus: statusCode}
	}
}

func (d *Dispatcher) dispatchMeta(ctx context.Context, event ConversionEvent, cfg PlatformConfig, client *http.Client, now time.Time) PlatformResult {
	if cfg.MetaPixelID == "" || cfg.MetaAccessToken == "" {
		return PlatformResult{Platform: "meta", Status: "skipped_unconfigured"}
	}
	base := firstNonEmpty(d.MetaBaseURL, DefaultMetaBaseURL)
	ver := firstNonEmpty(cfg.MetaAPIVersion, DefaultMetaAPIVersion)
	endpoint := fmt.Sprintf(
		"%s/%s/%s/events?access_token=%s",
		strings.TrimRight(base, "/"),
		url.PathEscape(ver),
		url.PathEscape(cfg.MetaPixelID),
		url.QueryEscape(cfg.MetaAccessToken),
	)
	body := BuildMetaRequestBody(event, cfg.MetaTestEventCode, now)
	return d.postJSON(ctx, "meta", endpoint, map[string]string{"Content-Type": "application/json"}, body, client)
}

func (d *Dispatcher) dispatchGoogleAds(ctx context.Context, event ConversionEvent, cfg PlatformConfig, client *http.Client, now time.Time) PlatformResult {
	if cfg.GoogleAdsCustomerID == "" || cfg.GoogleAdsConversionActionID == "" || cfg.GoogleAdsDeveloperToken == "" {
		return PlatformResult{Platform: "google_ads", Status: "skipped_unconfigured"}
	}
	hasOAuth := cfg.GoogleAdsClientID != "" && cfg.GoogleAdsClientSecret != "" && cfg.GoogleAdsRefreshToken != ""
	if cfg.GoogleAdsAccessToken == "" && !hasOAuth {
		return PlatformResult{Platform: "google_ads", Status: "skipped_unconfigured"}
	}
	body := BuildGoogleAdsRequestBody(event, cfg.GoogleAdsCustomerID, cfg.GoogleAdsConversionActionID, now)
	if body == nil {
		return PlatformResult{Platform: "google_ads", Status: "skipped_no_identifier"}
	}

	var (
		cache     *GoogleAdsTokenCache
		usedOAuth bool
		bearer    = cfg.GoogleAdsAccessToken
	)
	fetchToken := func() (string, *PlatformResult) {
		if bearer != "" {
			return bearer, nil
		}
		cache = d.googleTokenCache()
		usedOAuth = true
		tok, err := cache.GetAccessToken(ctx, cfg.GoogleAdsClientID, cfg.GoogleAdsClientSecret, cfg.GoogleAdsRefreshToken, client)
		if err != nil {
			retryable := true
			var oauthErr *GoogleOAuthError
			if errors.As(err, &oauthErr) {
				retryable = oauthErr.Retryable
			}
			return "", &PlatformResult{Platform: "google_ads", Status: "failed", Retryable: retryable, Error: err.Error()}
		}
		return tok, nil
	}

	tok, failRes := fetchToken()
	if failRes != nil {
		return *failRes
	}

	base := firstNonEmpty(d.GoogleAdsBaseURL, DefaultGoogleAdsBaseURL)
	ver := firstNonEmpty(cfg.GoogleAdsAPIVersion, DefaultGoogleAdsAPIVersion)
	cleanCID := strings.ReplaceAll(cfg.GoogleAdsCustomerID, "-", "")
	endpoint := fmt.Sprintf("%s/%s/customers/%s:uploadClickConversions", strings.TrimRight(base, "/"), url.PathEscape(ver), url.PathEscape(cleanCID))
	makeHeaders := func(accessToken string) map[string]string {
		headers := map[string]string{
			"Content-Type":    "application/json",
			"Authorization":   "Bearer " + accessToken,
			"developer-token": cfg.GoogleAdsDeveloperToken,
		}
		if cfg.GoogleAdsLoginCustomerID != "" {
			headers["login-customer-id"] = strings.ReplaceAll(cfg.GoogleAdsLoginCustomerID, "-", "")
		}
		return headers
	}

	res := d.postJSON(ctx, "google_ads", endpoint, makeHeaders(tok), body, client)
	if usedOAuth && res.HTTPStatus == http.StatusUnauthorized {
		cache.InvalidateToken(cfg.GoogleAdsClientID, cfg.GoogleAdsClientSecret, cfg.GoogleAdsRefreshToken, tok)
		bearer = ""
		refreshed, refreshFail := fetchToken()
		if refreshFail != nil {
			return *refreshFail
		}
		res = d.postJSON(ctx, "google_ads", endpoint, makeHeaders(refreshed), body, client)
	}
	return res
}

func (d *Dispatcher) dispatchTikTok(ctx context.Context, event ConversionEvent, cfg PlatformConfig, client *http.Client, now time.Time) PlatformResult {
	if cfg.TikTokPixelID == "" || cfg.TikTokAccessToken == "" {
		return PlatformResult{Platform: "tiktok", Status: "skipped_unconfigured"}
	}
	endpoint := firstNonEmpty(d.TikTokEndpoint, DefaultTikTokEndpoint)
	body := BuildTikTokRequestBody(event, cfg.TikTokPixelID, cfg.TikTokTestEventCode, now)
	return d.postJSON(ctx, "tiktok", endpoint, map[string]string{
		"Content-Type": "application/json",
		"Access-Token": cfg.TikTokAccessToken,
	}, body, client)
}
