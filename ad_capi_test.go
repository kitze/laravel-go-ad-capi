package adcapi_test

import (
	"bytes"
	"context"
	"encoding/json"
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
	if attr == nil || attr.FBC != "fb.1.1700000000.IwAR123" || attr.GCLID != "GCLID_9" || attr.TTCLID != "TT_8" {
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
			if r.Header.Get("Authorization") != "Bearer goog_tok_singleflight" || r.Header.Get("developer-token") != "dev_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			googleAdsHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":[]}`))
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
