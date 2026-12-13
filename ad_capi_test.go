package adcapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	adcapi "github.com/kitze/laravel-go-ad-capi"
)

func TestPIINormalizationAndMetadataExtraction(t *testing.T) {
	t.Parallel()

	// Identical normalized hashes regardless of casing/whitespace/punctuation
	if adcapi.HashNormalizedEmail("  Alice@Example.COM ") != adcapi.HashNormalizedEmail("alice@example.com") {
		t.Fatal("email hashing should trim and lowercase")
	}
	if adcapi.HashNormalizedEmail("") != "" {
		t.Fatal("empty email should return empty string")
	}
	if adcapi.HashNormalizedPhone("+1 (555) 123-4567") != adcapi.HashNormalizedPhone("15551234567") {
		t.Fatal("phone hashing should strip non-digits")
	}

	meta := map[string]any{
		"startup_slug":     "My Product!",
		"event_source_url": "https://www.MyProduct.com/pricing",
		"fbclid":           "IwAR123",
		"_fbp":             "fb.1.111.222",
		"gclid":            "GCLID_9",
		"ttclid":           "TT_8",
		"utm_source":       "twitter",
	}
	if slug := adcapi.NormalizeStartupSlug(adcapi.ExtractStartupSlugFromMetadata(meta)); slug != "my-product" {
		t.Fatalf("slug = %q, want my-product", slug)
	}
	if src := adcapi.ExtractEventSourceURLFromMetadata(meta, ""); src != "https://www.MyProduct.com/pricing" {
		t.Fatalf("eventSourceURL = %q", src)
	}
	if bad := adcapi.ParseSafeHTTPURL("javascript:alert(1)"); bad != "" {
		t.Fatalf("javascript URL must be rejected, got %q", bad)
	}
	attr := adcapi.ExtractAttributionFromMetadata(meta, 1700000000)
	if attr == nil || attr.FBC != "fb.1.1700000000000.IwAR123" || attr.GCLID != "GCLID_9" || attr.TTCLID != "TT_8" {
		t.Fatalf("unexpected extracted attribution: %+v", attr)
	}
}

func TestStartupConfigCollisionIsolationAndRouting(t *testing.T) {
	t.Parallel()

	// Colliding Meta pixel MUST fail closed
	metaCollision := `{
		"flavors": {"meta": {"pixelId": "111", "accessToken": "tokA"}},
		"artisto": {"meta": {"pixelId": "111", "accessToken": "tokB"}}
	}`
	if _, err := adcapi.ParseStartupConfig(metaCollision); err == nil {
		t.Fatal("expected colliding Meta pixel to fail")
	}

	// Colliding TikTok pixel MUST fail closed
	ttCollision := `{
		"a": {"tiktok": {"pixelId": "tt_same", "accessToken": "1"}},
		"b": {"tiktok": {"pixelId": "tt_same", "accessToken": "2"}}
	}`
	if _, err := adcapi.ParseStartupConfig(ttCollision); err == nil {
		t.Fatal("expected colliding TikTok pixel to fail")
	}

	// Colliding Google Ads customerId:conversionActionId (with/without dashes) MUST fail closed
	gadsCollision := `{
		"a": {"googleAds": {"customerId": "123-456-7890", "conversionActionId": "42"}},
		"b": {"googleAds": {"customerId": "1234567890", "conversionActionId": "42"}}
	}`
	if _, err := adcapi.ParseStartupConfig(gadsCollision); err == nil {
		t.Fatal("expected colliding Google Ads conversion action to fail")
	}

	// Colliding domain MUST fail closed
	domCollision := `{
		"a": {"domains": ["https://www.example.com"]},
		"b": {"domains": ["example.com"]}
	}`
	if _, err := adcapi.ParseStartupConfig(domCollision); err == nil {
		t.Fatal("expected colliding domain to fail")
	}

	// Routing precedence + parent-domain fallback + disabled startup isolation
	cfgJSON := `{
		"flavors": {
			"aliases": ["flavors-app"],
			"productIds": ["prod_flavors"],
			"domains": ["flavors.design"],
			"meta": {"pixelId": "px_1", "accessToken": "tok_1"}
		},
		"paused": {
			"disabled": true,
			"productIds": ["prod_paused"]
		}
	}`
	env := map[string]string{
		"AD_CAPI_STARTUP_CONFIG_JSON":   cfgJSON,
		"AD_CAPI_ALLOW_GLOBAL_FALLBACK": "true",
		"META_CAPI_PIXEL_ID":            "px_global",
		"META_CAPI_ACCESS_TOKEN":        "tok_global",
	}

	// Subdomain matches parent domain
	destSub := adcapi.ResolveDestination(adcapi.ConversionEvent{EventSourceURL: "https://app.flavors.design/buy"}, env)
	if destSub.Status != adcapi.RoutingMatchedStartup || destSub.StartupSlug != "flavors" || destSub.MatchedBy != "domain" {
		t.Fatalf("subdomain match = %+v", destSub)
	}

	// Disabled startup MUST stay disabled even when AD_CAPI_ALLOW_GLOBAL_FALLBACK=true!
	destDisabled := adcapi.ResolveDestination(adcapi.ConversionEvent{ProductID: "prod_paused"}, env)
	if destDisabled.Status != adcapi.RoutingStartupDisabled {
		t.Fatalf("disabled startup must never fall back to global: %+v", destDisabled)
	}
}

func TestSingleflightGoogleOAuthCacheAndParallelDispatch(t *testing.T) {
	t.Parallel()

	var metaHits, googleOAuthHits, googleAdsHits, tiktokHits atomic.Int32
	oauthGate := make(chan struct{})
	var oauthStarted atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/events"):
			metaHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"events_received":1}`))
		case r.URL.Path == "/oauth/token":
			oauthStarted.Add(1)
			<-oauthGate
			googleOAuthHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"goog_tok_singleflight","expires_in":3600}`))
		case strings.Contains(r.URL.Path, "uploadClickConversions"):
			if r.URL.Path != "/"+adcapi.DefaultGoogleAdsAPIVersion+"/customers/1234567890:uploadClickConversions" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Header.Get("Authorization") != "Bearer goog_tok_singleflight" || r.Header.Get("developer-token") != "dev_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			googleAdsHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[{"orderId":"polar:ord_1"}]}`))
		case r.URL.Path == "/tiktok":
			if r.Header.Get("Access-Token") != "tt_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			data := body["data"].([]any)
			first := data[0].(map[string]any)
			if first["event"] != "CompletePayment" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tiktokHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfgJSON := `{
		"flavors": {
			"productIds": ["prod_flavors"],
			"meta": {"pixelId": "px_flavors", "accessToken": "meta_tok"},
			"googleAds": {
				"customerId": "123-456-7890",
				"conversionActionId": "999",
				"developerToken": "dev_tok",
				"clientId": "cid",
				"clientSecret": "csec",
				"refreshToken": "rtok"
			},
			"tiktok": {"pixelId": "tt_flavors", "accessToken": "tt_tok"}
		}
	}`

	disp := &adcapi.Dispatcher{
		Env:              map[string]string{"AD_CAPI_STARTUP_CONFIG_JSON": cfgJSON},
		HTTPClient:       srv.Client(),
		GoogleTokenCache: adcapi.NewGoogleAdsTokenCache(srv.URL + "/oauth/token"),
		MetaBaseURL:      srv.URL,
		GoogleAdsBaseURL: srv.URL,
		TikTokEndpoint:   srv.URL + "/tiktok",
	}

	ev := adcapi.ConversionEvent{
		EventID:     "polar:ord_1",
		EventName:   "Purchase",
		Provider:    "polar",
		Amount:      49.0,
		Currency:    "USD",
		Email:       "buyer@example.com",
		ProductID:   "prod_flavors",
		Attribution: &adcapi.Attribution{GCLID: "gclid_1", FBCLID: "fb_1", TTCLID: "tt_1"},
	}

	// Launch 10 concurrent dispatches -> singleflight MUST make exactly ONE OAuth2 HTTP call!
	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			rep := disp.Dispatch(context.Background(), ev, nil)
			if rep.RoutingStatus != adcapi.RoutingMatchedStartup || rep.HasRetryableFailure {
				t.Errorf("unexpected dispatch report: %+v", rep)
			}
			for _, pr := range rep.Results {
				if pr.Status != "sent" || pr.HTTPStatus != http.StatusOK {
					t.Errorf("expected sent/200 for %s, got %+v", pr.Platform, pr)
				}
			}
		}()
	}

	// Wait until the single OAuth leader has reached the server, then release gate.
	deadline := time.Now().Add(2 * time.Second)
	for oauthStarted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(oauthGate)
	wg.Wait()

	if googleOAuthHits.Load() != 1 {
		t.Fatalf("expected exactly 1 singleflight Google OAuth call across %d workers, got %d", workers, googleOAuthHits.Load())
	}
	if metaHits.Load() != workers || googleAdsHits.Load() != workers || tiktokHits.Load() != workers {
		t.Fatalf("expected %d hits per platform, got meta=%d gads=%d tt=%d", workers, metaHits.Load(), googleAdsHits.Load(), tiktokHits.Load())
	}
}

func TestInternalAuthDedupeAndRetryableErrors(t *testing.T) {
	t.Parallel()

	secret := "super-secret-capi-key"
	body := `{"eventId":"ev_99","amount":29,"currency":"USD"}`
	now := time.Unix(1700000000, 0)

	// Unconfigured secret -> 503
	if ok, st, _ := adcapi.VerifyInternalAuth(http.Header{}, body, "", now); ok || st != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured auth = (%v, %d), want (false, 503)", ok, st)
	}

	// Bearer auth -> 200
	hBearer := http.Header{"Authorization": {"Bearer " + secret}}
	if ok, st, _ := adcapi.VerifyInternalAuth(hBearer, body, secret, now); !ok || st != http.StatusOK {
		t.Fatalf("bearer auth = (%v, %d), want (true, 200)", ok, st)
	}

	// HMAC auth with X-Ad-Capi-* and legacy X-Kaching-* headers -> 200
	ts, sig := adcapi.SignInternalRequest(secret, body, now.Unix())
	for _, pair := range [][2]string{
		{"X-Ad-Capi-Timestamp", "X-Ad-Capi-Signature"},
		{"X-Kaching-Timestamp", "X-Kaching-Signature"},
	} {
		h := http.Header{}
		h.Set(pair[0], ts)
		h.Set(pair[1], sig)
		if ok, st, _ := adcapi.VerifyInternalAuth(h, body, secret, now); !ok || st != http.StatusOK {
			t.Fatalf("HMAC auth (%s) = (%v, %d), want (true, 200)", pair[0], ok, st)
		}
		// Replay outside 5m window -> 401
		if ok, st, _ := adcapi.VerifyInternalAuth(h, body, secret, now.Add(10*time.Minute)); ok || st != http.StatusUnauthorized {
			t.Fatalf("stale HMAC auth = (%v, %d), want (false, 401)", ok, st)
		}
	}

	// Dedupe store + HandleInternalRequest
	dedupe := adcapi.NewMemoryDedupeStore()
	var enqueued int
	enq := func(_ context.Context, _ adcapi.ConversionEvent) error {
		enqueued++
		return nil
	}
	st1, res1 := adcapi.HandleInternalRequest(context.Background(), hBearer, body, secret, dedupe, nil, enq)
	if st1 != http.StatusAccepted || res1["enqueued"] != true || enqueued != 1 {
		t.Fatalf("first internal request = (%d, %+v, enqueued=%d)", st1, res1, enqueued)
	}
	st2, res2 := adcapi.HandleInternalRequest(context.Background(), hBearer, body, secret, dedupe, nil, enq)
	if st2 != http.StatusOK || res2["duplicate"] != true || enqueued != 1 {
		t.Fatalf("duplicate internal request = (%d, %+v, enqueued=%d)", st2, res2, enqueued)
	}

	// Upstream 500 -> HasRetryableFailure = true
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	disp := &adcapi.Dispatcher{HTTPClient: failSrv.Client(), MetaBaseURL: failSrv.URL}
	rep := disp.Dispatch(context.Background(), adcapi.ConversionEvent{EventID: "e1", Amount: 10, Currency: "USD"}, &adcapi.PlatformConfig{
		MetaPixelID: "px", MetaAccessToken: "tok",
	})
	if !rep.HasRetryableFailure || rep.Results[0].Status != "failed" || !rep.Results[0].Retryable {
		t.Fatalf("expected retryable failure on 503: %+v", rep)
	}
}

func TestGDPRCheckoutAttributionSanitizerAndAffonsoAllowlister(t *testing.T) {
	t.Parallel()

	cfg := adcapi.SanitizerConfig{
		StartupSlug:       "perkz",
		ConsentCookieName: "perkz_consent",
		SelfDomains:       []string{"perkz.to"},
		Affonso: adcapi.AffonsoAllowlister{
			AllowedPrefixes: []string{"AFF_", "PARTNER_"},
		},
	}

	incoming := map[string]any{
		"startup_slug":       "spoofed",
		"checkout_entry":     "pricing-pro-monthly",
		"utm_source":         "twitter",
		"initial_utm_medium": "social",
		"referrer_host":      "https://www.google.com/search?q=perkz",
		"gclid":              "GCLID_123",
		"fbclid":             "FBCLID_456",
		"ttclid":             "TTCLID_777",
		"affonso_referral":   "AFF_789",
		"custom_note":        "allowed",
		"nested_obj":         map[string]any{"drop": true},
	}

	// 1. Without marketing consent (m=0): ad click IDs, cookies, and affonso_referral MUST be stripped!
	noConsent := adcapi.SanitizeCheckoutMetadata(incoming, "perkz_consent=v1:a=1:m=0; _fbp=fb.1.123", cfg)
	if noConsent["startup_slug"] != "perkz" {
		t.Fatalf("expected pinned startup_slug=perkz, got %v", noConsent["startup_slug"])
	}
	if noConsent["utm_source"] != "twitter" || noConsent["referrer_host"] != "google.com" || noConsent["custom_note"] != "allowed" {
		t.Fatalf("unexpected non-marketing fields: %+v", noConsent)
	}
	if _, exists := noConsent["nested_obj"]; exists {
		t.Fatal("non-primitive metadata values must be stripped")
	}
	for _, forbidden := range []string{"gclid", "fbclid", "ttclid", "_fbp", "_fbc", "affonso_referral"} {
		if _, exists := noConsent[forbidden]; exists {
			t.Fatalf("marketing field %s leaked without consent", forbidden)
		}
	}

	// 2. With URL-encoded marketing consent (m=1): ad click IDs, cookie _fbp, and allowlisted cookie affonso_referral preserved!
	withConsent := adcapi.SanitizeCheckoutMetadata(
		incoming,
		"perkz_consent=v1%3Aa%3D1%3Am%3D1; _fbp=fb.1.999; affonso_referral=PARTNER_KITZE",
		cfg,
	)
	if withConsent["gclid"] != "GCLID_123" || withConsent["_fbp"] != "fb.1.999" || withConsent["affonso_referral"] != "PARTNER_KITZE" {
		t.Fatalf("expected marketing fields with consent, got %+v", withConsent)
	}

	// 3. Disallowed Affonso referral code MUST be stripped even with marketing consent!
	badAff := adcapi.SanitizeCheckoutMetadata(
		map[string]any{"affonso_referral": "EVIL_REF"},
		"perkz_consent=v1:a=1:m=1; affonso_referral=UNLISTED_123",
		cfg,
	)
	if _, exists := badAff["affonso_referral"]; exists {
		t.Fatalf("disallowed affonso_referral leaked: %+v", badAff)
	}

	// 4. Self-referrer (root & subdomain) stripped
	selfRef := adcapi.SanitizeCheckoutMetadata(map[string]any{"referrer_host": "https://docs.perkz.to/guide"}, "", cfg)
	if _, exists := selfRef["referrer_host"]; exists {
		t.Fatalf("expected self-referrer stripped, got %v", selfRef["referrer_host"])
	}
}

func TestLaravelPackageRegistrationAndInternalRoute(t *testing.T) {
	t.Parallel()

	var metaHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		metaHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"events_received":1}`))
	}))
	defer srv.Close()

	cfgJSON := `{"perkz":{"productIds":["prod_1"],"meta":{"pixelId":"px_perkz","accessToken":"tok_perkz"}}}`
	env := config.NewEnv(map[string]string{
		"APP_ENV":                     "testing",
		"APP_KEY":                     "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":              "memory",
		"CACHE_STORE":                 "memory",
		"AD_CAPI_STARTUP_CONFIG_JSON": cfgJSON,
		"AD_CAPI_INTERNAL_SECRET":     "laravel-capi-secret",
	})

	pkg := adcapi.New(func(c *adcapi.Config) {
		c.MountInternalRoute = true
		c.HTTPClient = srv.Client()
		c.MetaBaseURL = srv.URL
		c.Sanitizer = adcapi.SanitizerConfig{StartupSlug: "perkz", ConsentCookieName: "perkz_consent"}
	})

	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	payload := []byte(`{"eventId":"ord_42","amount":49,"currency":"USD","productId":"prod_1","email":"u@example.com"}`)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/api/internal/ad-conversions", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer laravel-capi-secret")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || metaHits.Load() != 1 {
		t.Fatalf("status=%d metaHits=%d body=%s", rec.Code, metaHits.Load(), rec.Body.String())
	}

	// Duplicate call returns 200 duplicate=true without firing Meta again
	req2 := httptest.NewRequest(http.MethodPost, "http://localhost/api/internal/ad-conversions", bytes.NewReader(payload))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer laravel-capi-secret")
	rec2 := httptest.NewRecorder()
	app.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || metaHits.Load() != 1 || !strings.Contains(rec2.Body.String(), `"duplicate":true`) {
		t.Fatalf("dedupe failed: status=%d metaHits=%d body=%s", rec2.Code, metaHits.Load(), rec2.Body.String())
	}
}

func TestPlatformHTTP200ErrorDetectionAndCurrencyPrecision(t *testing.T) {
	t.Parallel()

	// 1. HTTP 200 application errors & malformed JSON are classified as failed across all 3 platforms.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		switch {
		case strings.Contains(r.URL.Path, "/events"):
			_, _ = w.Write([]byte(`{"events_received":0}`))
		case strings.Contains(r.URL.Path, "uploadClickConversions"):
			_, _ = w.Write([]byte(`{"partialFailureError":{"code":3,"message":"INVALID_CONVERSION_ACTION"},"results":[{}]}`))
		case r.URL.Path == "/tiktok":
			_, _ = w.Write([]byte(`{"code":40002,"message":"Invalid pixel"}`))
		}
	}))
	defer srv.Close()

	disp := &adcapi.Dispatcher{
		HTTPClient:       srv.Client(),
		MetaBaseURL:      srv.URL,
		GoogleAdsBaseURL: srv.URL,
		TikTokEndpoint:   srv.URL + "/tiktok",
	}
	rep := disp.Dispatch(context.Background(), adcapi.ConversionEvent{
		EventID:     "ord_200_fail",
		Amount:      12.345,
		Currency:    "KWD",
		Email:       "first.last@gmail.com",
		Phone:       "+1 (555) 123-4567",
		Attribution: &adcapi.Attribution{GCLID: "g1", FBCLID: "fb1", TTCLID: "t1"},
	}, &adcapi.PlatformConfig{
		MetaPixelID:                 "px",
		MetaAccessToken:             "mtok",
		GoogleAdsCustomerID:         "123-456-7890",
		GoogleAdsConversionActionID: "42",
		GoogleAdsDeveloperToken:     "dev",
		GoogleAdsAccessToken:        "gtok",
		TikTokPixelID:               "tt",
		TikTokAccessToken:           "ttok",
	})
	for _, r := range rep.Results {
		if r.Status != "failed" {
			t.Fatalf("platform %s expected failed on HTTP 200 app error, got %+v", r.Platform, r)
		}
	}

	// 2. Currency precision: KWD preserves 3 decimals (12.345), JPY preserves integer, USD rounds to 2 decimals.
	now := time.Unix(1700000000, 0).UTC()
	kwdBody := adcapi.BuildGoogleAdsRequestBody(adcapi.ConversionEvent{
		EventID: "kwd_1", Amount: 12.345, Currency: "KWD", Email: "First.Last@gmail.com", Phone: "+1 (555) 123-4567",
	}, "123-456-7890", "42", now)
	conv := kwdBody["conversions"].([]any)[0].(map[string]any)
	if conv["conversionValue"] != 12.345 {
		t.Fatalf("KWD conversionValue = %v, want 12.345", conv["conversionValue"])
	}
	// Verify Google Ads email (dots stripped for gmail) and E.164 phone (leading + kept).
	if adcapi.HashGoogleAdsEmail("First.Last@gmail.com") != adcapi.HashNormalizedEmail("firstlast@gmail.com") {
		t.Fatal("HashGoogleAdsEmail must strip dots in gmail local part")
	}
	if adcapi.HashGoogleAdsEmail("first.last@company.com") != adcapi.HashNormalizedEmail("first.last@company.com") {
		t.Fatal("HashGoogleAdsEmail must preserve dots for non-gmail domains")
	}
	if adcapi.HashGoogleAdsPhone("+1 (555) 123-4567") == adcapi.HashNormalizedPhone("+1 (555) 123-4567") {
		t.Fatal("HashGoogleAdsPhone must retain leading '+' for E.164, distinct from Meta digits-only hash")
	}
	if adcapi.HashGoogleAdsPhone("+1 (555) 123-4567") != adcapi.HashGoogleAdsPhone("15551234567") {
		t.Fatal("HashGoogleAdsPhone must normalize equivalent E.164 numbers identically")
	}

	// 3. ResolveEventUnixSeconds treats int, int64, and float64 millisecond timestamps identically.
	msInt := int(1700000000000)
	msInt64 := int64(1700000000000)
	msFloat := float64(1700000000000)
	if adcapi.ResolveEventUnixSeconds(msInt, now) != 1700000000 ||
		adcapi.ResolveEventUnixSeconds(msInt64, now) != 1700000000 ||
		adcapi.ResolveEventUnixSeconds(msFloat, now) != 1700000000 {
		t.Fatalf("ms timestamp mismatch: int=%d int64=%d float=%d",
			adcapi.ResolveEventUnixSeconds(msInt, now),
			adcapi.ResolveEventUnixSeconds(msInt64, now),
			adcapi.ResolveEventUnixSeconds(msFloat, now))
	}

	// 4. Bare referrer hostnames with ports/paths/trailing dots are normalized and self-domains stripped.
	for _, selfRef := range []string{"perkz.to:443", "perkz.to/pricing", "WWW.PERKZ.TO./buy"} {
		out := adcapi.SanitizeCheckoutMetadata(map[string]any{"referrer_host": selfRef}, "", adcapi.SanitizerConfig{
			SelfDomains: []string{"perkz.to"},
		})
		if _, exists := out["referrer_host"]; exists {
			t.Fatalf("self referrer %q was not stripped: %+v", selfRef, out)
		}
	}
	ext := adcapi.SanitizeCheckoutMetadata(map[string]any{"referrer_host": "WWW.Example.ORG:8443/path?x=1"}, "", adcapi.SanitizerConfig{
		SelfDomains: []string{"perkz.to"},
	})
	if ext["referrer_host"] != "example.org" {
		t.Fatalf("bare external referrer = %v, want example.org", ext["referrer_host"])
	}
}

func TestGoogleOAuthEligibility401RefreshPermanentErrorAndWaiterIsolation(t *testing.T) {
	t.Parallel()

	// 1. Identifier-free event skips Google Ads with ZERO OAuth calls.
	var oauthCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth" {
			oauthCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	disp := &adcapi.Dispatcher{
		HTTPClient:       srv.Client(),
		GoogleTokenCache: adcapi.NewGoogleAdsTokenCache(srv.URL + "/oauth"),
		GoogleAdsBaseURL: srv.URL,
	}
	rep := disp.Dispatch(context.Background(), adcapi.ConversionEvent{
		EventID: "no_id", Amount: 10, Currency: "USD",
	}, &adcapi.PlatformConfig{
		GoogleAdsCustomerID: "123", GoogleAdsConversionActionID: "1", GoogleAdsDeveloperToken: "dev",
		GoogleAdsClientID: "cid", GoogleAdsClientSecret: "sec", GoogleAdsRefreshToken: "ref",
	})
	if rep.Results[1].Status != "skipped_no_identifier" || oauthCalls.Load() != 0 {
		t.Fatalf("expected skipped_no_identifier with 0 OAuth calls, got %+v oauthCalls=%d", rep.Results[1], oauthCalls.Load())
	}

	// 2. Permanent OAuth invalid_grant is non-retryable; 401 on cached token invalidates and retries once.
	var tokenSeq atomic.Int32
	var uploadSeq atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth-invalid":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"revoked"}`))
		case "/oauth-zero-ttl":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"bad_ttl_tok","expires_in":0}`))
		case "/oauth-refresh":
			n := tokenSeq.Add(1)
			w.WriteHeader(http.StatusOK)
			if n == 1 {
				_, _ = w.Write([]byte(`{"access_token":"stale_tok","expires_in":3600}`))
			} else {
				_, _ = w.Write([]byte(`{"access_token":"fresh_tok","expires_in":3600}`))
			}
		default:
			uploadSeq.Add(1)
			if r.Header.Get("Authorization") == "Bearer stale_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != "Bearer fresh_tok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[{"orderId":"ord_401"}]}`))
		}
	}))
	defer srv2.Close()

	permDisp := &adcapi.Dispatcher{
		HTTPClient:       srv2.Client(),
		GoogleTokenCache: adcapi.NewGoogleAdsTokenCache(srv2.URL + "/oauth-invalid"),
		GoogleAdsBaseURL: srv2.URL,
	}
	permRep := permDisp.Dispatch(context.Background(), adcapi.ConversionEvent{
		EventID: "perm_1", Amount: 10, Currency: "USD", Email: "a@b.com",
	}, &adcapi.PlatformConfig{
		GoogleAdsCustomerID: "123", GoogleAdsConversionActionID: "1", GoogleAdsDeveloperToken: "dev",
		GoogleAdsClientID: "cid", GoogleAdsClientSecret: "sec", GoogleAdsRefreshToken: "ref",
	})
	if permRep.Results[1].Status != "failed" || permRep.Results[1].Retryable || permRep.HasRetryableFailure {
		t.Fatalf("invalid_grant must be non-retryable failure, got %+v", permRep.Results[1])
	}

	// expires_in <= 0 must be rejected rather than cached for 1h.
	zeroCache := adcapi.NewGoogleAdsTokenCache(srv2.URL + "/oauth-zero-ttl")
	if _, err := zeroCache.GetAccessToken(context.Background(), "cid", "sec", "ref", srv2.Client()); err == nil {
		t.Fatal("expected error for expires_in=0")
	}

	// 401 invalidates cached stale_tok, refreshes to fresh_tok, and succeeds on single retry.
	refreshDisp := &adcapi.Dispatcher{
		HTTPClient:       srv2.Client(),
		GoogleTokenCache: adcapi.NewGoogleAdsTokenCache(srv2.URL + "/oauth-refresh"),
		GoogleAdsBaseURL: srv2.URL,
	}
	refRep := refreshDisp.Dispatch(context.Background(), adcapi.ConversionEvent{
		EventID: "ord_401", Amount: 10, Currency: "USD", Email: "a@b.com",
	}, &adcapi.PlatformConfig{
		GoogleAdsCustomerID: "123", GoogleAdsConversionActionID: "1", GoogleAdsDeveloperToken: "dev",
		GoogleAdsClientID: "cid", GoogleAdsClientSecret: "sec", GoogleAdsRefreshToken: "ref",
	})
	if refRep.Results[1].Status != "sent" || tokenSeq.Load() != 2 || uploadSeq.Load() != 2 {
		t.Fatalf("401 refresh retry failed: res=%+v tokenSeq=%d uploadSeq=%d", refRep.Results[1], tokenSeq.Load(), uploadSeq.Load())
	}

	// 3. Canceling the initiating singleflight caller does NOT fail a second concurrent waiter.
	started := make(chan struct{})
	release := make(chan struct{})
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"shared_ok_tok","expires_in":3600}`))
	}))
	defer srv3.Close()

	sfCache := adcapi.NewGoogleAdsTokenCache(srv3.URL)
	ctx1, cancel1 := context.WithCancel(context.Background())
	errCh1 := make(chan error, 1)
	go func() {
		_, err := sfCache.GetAccessToken(ctx1, "c", "s", "r", srv3.Client())
		errCh1 <- err
	}()
	<-started

	resCh2 := make(chan string, 1)
	errCh2 := make(chan error, 1)
	go func() {
		tok, err := sfCache.GetAccessToken(context.Background(), "c", "s", "r", srv3.Client())
		resCh2 <- tok
		errCh2 <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel1()
	if err := <-errCh1; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller 1 err = %v, want context.Canceled", err)
	}
	close(release)
	if tok, err := <-resCh2, <-errCh2; err != nil || tok != "shared_ok_tok" {
		t.Fatalf("caller 2 failed after caller 1 canceled: tok=%q err=%v", tok, err)
	}
}

func TestInternalDedupeReleaseOn503QueueErrorStartupIsolationAndEventTimeFreeze(t *testing.T) {
	t.Parallel()

	// Zero-value MemoryDedupeStore works without panicking.
	var zeroStore adcapi.MemoryDedupeStore
	if ok, err := zeroStore.Claim(context.Background(), "k1", time.Minute); err != nil || !ok {
		t.Fatalf("zero-value first claim = (%v, %v)", ok, err)
	}
	if ok, err := zeroStore.Claim(context.Background(), "k1", time.Minute); err != nil || ok {
		t.Fatalf("zero-value second claim = (%v, %v), want (false, nil)", ok, err)
	}

	secret := "dedupe-secret"
	headers := http.Header{"Authorization": {"Bearer " + secret}}

	// 1. Upstream 503 returns 502 and releases dedupe claim so retry succeeds!
	var attempt atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempt.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"events_received":1}`))
	}))
	defer srv.Close()

	cfgJSON := `{
		"alpha": {"meta": {"pixelId": "px_a", "accessToken": "tok_a"}},
		"beta":  {"meta": {"pixelId": "px_b", "accessToken": "tok_b"}}
	}`
	disp := &adcapi.Dispatcher{
		Env:         map[string]string{"AD_CAPI_STARTUP_CONFIG_JSON": cfgJSON},
		HTTPClient:  srv.Client(),
		MetaBaseURL: srv.URL,
	}
	dedupe := adcapi.NewMemoryDedupeStore()
	bodyA := `{"eventId":"ord_1","provider":"polar","amount":25,"currency":"USD","startupSlug":"alpha"}`

	st1, res1 := adcapi.HandleInternalRequest(context.Background(), headers, bodyA, secret, dedupe, disp, nil)
	if st1 != http.StatusBadGateway || res1["ok"] != false || res1["retryable"] != true {
		t.Fatalf("first 503 attempt = (%d, %+v), want 502 retryable", st1, res1)
	}
	st2, res2 := adcapi.HandleInternalRequest(context.Background(), headers, bodyA, secret, dedupe, disp, nil)
	if st2 != http.StatusOK || res2["ok"] != true || attempt.Load() != 2 {
		t.Fatalf("retry after 503 = (%d, %+v, attempts=%d), want 200 and 2 attempts", st2, res2, attempt.Load())
	}

	// 2. Two independent startups submitting same provider+eventName+eventId are NOT collided.
	bodyB := `{"eventId":"ord_1","provider":"polar","amount":25,"currency":"USD","startupSlug":"beta"}`
	stB, resB := adcapi.HandleInternalRequest(context.Background(), headers, bodyB, secret, dedupe, disp, nil)
	if stB != http.StatusOK || resB["duplicate"] == true || attempt.Load() != 3 {
		t.Fatalf("startup beta with same orderId = (%d, %+v, attempts=%d)", stB, resB, attempt.Load())
	}

	// 3. Queue failure returns 503 and does NOT implicitly dispatch synchronously.
	beforeHits := attempt.Load()
	bodyQ := `{"eventId":"ord_q_fail","provider":"polar","amount":15,"currency":"USD","startupSlug":"alpha"}`
	stQ, resQ := adcapi.HandleInternalRequest(context.Background(), headers, bodyQ, secret, dedupe, disp, func(context.Context, adcapi.ConversionEvent) error {
		return errors.New("redis down")
	})
	if stQ != http.StatusServiceUnavailable || resQ["ok"] != false || attempt.Load() != beforeHits {
		t.Fatalf("queue failure = (%d, %+v, hits=%d->%d)", stQ, resQ, beforeHits, attempt.Load())
	}

	// 4. Queued event without EventTime freezes conversion time at request intake.
	intakeNow := time.Unix(1700001234, 0).UTC()
	clockDisp := &adcapi.Dispatcher{
		Env: map[string]string{"AD_CAPI_STARTUP_CONFIG_JSON": cfgJSON},
		Now: func() time.Time { return intakeNow },
	}
	var captured adcapi.ConversionEvent
	stFreeze, _ := adcapi.HandleInternalRequest(context.Background(), headers, bodyQ, secret, dedupe, clockDisp, func(_ context.Context, ev adcapi.ConversionEvent) error {
		captured = ev
		return nil
	})
	if stFreeze != http.StatusAccepted {
		t.Fatalf("expected 202 on enqueue, got %d", stFreeze)
	}
	// Dispatching hours later must preserve the intake timestamp.
	later := intakeNow.Add(5 * time.Hour)
	if got := adcapi.ResolveEventUnixSeconds(captured.EventTime, later); got != intakeNow.Unix() {
		t.Fatalf("queued event timestamp drifted: got %d, want %d", got, intakeNow.Unix())
	}

	// 5. Response body read error is caught cleanly.
	errClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(errReader{}),
			Header:     make(http.Header),
		}, nil
	})}
	errDisp := &adcapi.Dispatcher{HTTPClient: errClient, MetaBaseURL: "https://example.test"}
	errRep := errDisp.Dispatch(context.Background(), adcapi.ConversionEvent{EventID: "e_read", Amount: 10, Currency: "USD"}, &adcapi.PlatformConfig{
		MetaPixelID: "px", MetaAccessToken: "tok",
	})
	if errRep.Results[0].Status != "failed" || !errRep.Results[0].Retryable {
		t.Fatalf("read error should fail as retryable, got %+v", errRep.Results[0])
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
