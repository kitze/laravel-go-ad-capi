package adcapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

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
			fbc = fmt.Sprintf("fb.1.%d.%s", ts, event.Attribution.FBCLID)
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

	customData := map[string]any{
		"value":    math.Round(event.Amount*100) / 100,
		"currency": strings.ToUpper(firstNonEmpty(event.Currency, "USD")),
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
	hashedEmail := HashNormalizedEmail(event.Email)
	hashedPhone := HashNormalizedPhone(event.Phone)
	if gclid == "" && hashedEmail == "" && hashedPhone == "" {
		return nil
	}
	cleanCID := strings.ReplaceAll(strings.TrimSpace(customerID), "-", "")
	ts := ResolveEventUnixSeconds(event.EventTime, now)
	dt := time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05+00:00")
	conv := map[string]any{
		"conversionAction":   fmt.Sprintf("customers/%s/conversionActions/%s", cleanCID, strings.TrimSpace(conversionActionID)),
		"conversionDateTime": dt,
		"conversionValue":    math.Round(event.Amount*100) / 100,
		"currencyCode":       strings.ToUpper(firstNonEmpty(event.Currency, "USD")),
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
	props := map[string]any{
		"value":    math.Round(event.Amount*100) / 100,
		"currency": strings.ToUpper(firstNonEmpty(event.Currency, "USD")),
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
	var dest ResolvedDestination
	if explicitCfg != nil {
		dest = ResolvedDestination{
			Status:      RoutingExplicitConfig,
			StartupSlug: NormalizeStartupSlug(event.StartupSlug),
			Config:      *explicitCfg,
		}
	} else if d.StartupConfig != nil {
		allowFallback := strings.EqualFold(envLookup(d.Env, "AD_CAPI_ALLOW_GLOBAL_FALLBACK"), "true")
		dest = resolveFromParsed(event, d.StartupConfig, d.Env, allowFallback)
	} else {
		dest = ResolveDestination(event, d.Env)
	}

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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return PlatformResult{Platform: platform, Status: "sent", HTTPStatus: resp.StatusCode}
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
	bearer := cfg.GoogleAdsAccessToken
	if bearer == "" && cfg.GoogleAdsClientID != "" && cfg.GoogleAdsClientSecret != "" && cfg.GoogleAdsRefreshToken != "" {
		cache := d.GoogleTokenCache
		if cache == nil {
			cache = NewGoogleAdsTokenCache("")
		}
		tok, err := cache.GetAccessToken(ctx, cfg.GoogleAdsClientID, cfg.GoogleAdsClientSecret, cfg.GoogleAdsRefreshToken, client)
		if err != nil {
			return PlatformResult{Platform: "google_ads", Status: "failed", Retryable: true, Error: err.Error()}
		}
		bearer = tok
	}
	if bearer == "" {
		return PlatformResult{Platform: "google_ads", Status: "skipped_unconfigured"}
	}
	body := BuildGoogleAdsRequestBody(event, cfg.GoogleAdsCustomerID, cfg.GoogleAdsConversionActionID, now)
	if body == nil {
		return PlatformResult{Platform: "google_ads", Status: "skipped_no_identifier"}
	}
	base := firstNonEmpty(d.GoogleAdsBaseURL, DefaultGoogleAdsBaseURL)
	cleanCID := strings.ReplaceAll(cfg.GoogleAdsCustomerID, "-", "")
	endpoint := fmt.Sprintf("%s/%s/customers/%s:uploadClickConversions", strings.TrimRight(base, "/"), DefaultGoogleAdsAPIVersion, url.PathEscape(cleanCID))
	headers := map[string]string{
		"Content-Type":    "application/json",
		"Authorization":   "Bearer " + bearer,
		"developer-token": cfg.GoogleAdsDeveloperToken,
	}
	if cfg.GoogleAdsLoginCustomerID != "" {
		headers["login-customer-id"] = strings.ReplaceAll(cfg.GoogleAdsLoginCustomerID, "-", "")
	}
	return d.postJSON(ctx, "google_ads", endpoint, headers, body, client)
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
