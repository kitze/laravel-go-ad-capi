package adcapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

var envKeys = []string{
	"AD_CAPI_STARTUP_CONFIG_JSON",
	"AD_CAPI_ALLOW_GLOBAL_FALLBACK",
	"META_CAPI_PIXEL_ID",
	"META_CAPI_ACCESS_TOKEN",
	"META_CAPI_API_VERSION",
	"META_CAPI_TEST_EVENT_CODE",
	"GOOGLE_ADS_CUSTOMER_ID",
	"GOOGLE_ADS_CONVERSION_ACTION_ID",
	"GOOGLE_ADS_DEVELOPER_TOKEN",
	"GOOGLE_ADS_LOGIN_CUSTOMER_ID",
	"GOOGLE_ADS_API_VERSION",
	"GOOGLE_ADS_CLIENT_ID",
	"GOOGLE_ADS_CLIENT_SECRET",
	"GOOGLE_ADS_REFRESH_TOKEN",
	"GOOGLE_ADS_ACCESS_TOKEN",
	"TIKTOK_PIXEL_ID",
	"TIKTOK_ACCESS_TOKEN",
	"TIKTOK_TEST_EVENT_CODE",
}

// Config configures the Laravel for Go Ad CAPI package.
type Config struct {
	// Env maps AD_CAPI_* / META_CAPI_* / GOOGLE_ADS_* / TIKTOK_* settings.
	// Populated automatically from Laravel's app.Env() during Register.
	Env map[string]string
	// InternalSecret authenticates POST requests to InternalPath
	// (env: AD_CAPI_INTERNAL_SECRET or KACHING_INTERNAL_AD_CONVERSIONS_SECRET).
	InternalSecret string
	// InternalPath is the API route path when MountInternalRoute is true
	// (default: "/internal/ad-conversions", mounted under /api).
	InternalPath string
	// MountInternalRoute mounts POST /api<InternalPath> when true.
	MountInternalRoute bool
	// DedupeStore overrides the default MemoryDedupeStore.
	DedupeStore DedupeStore
	// Enqueue optionally enqueues verified conversion events instead of synchronous dispatch.
	Enqueue EnqueueFunc
	// HTTPClient overrides the default HTTP client used for ad network API calls.
	HTTPClient *http.Client
	// GoogleTokenCache overrides the default singleflight OAuth2 token cache.
	GoogleTokenCache *GoogleAdsTokenCache
	// MetaBaseURL, GoogleAdsBaseURL, TikTokEndpoint optionally override upstream URLs (useful in tests).
	MetaBaseURL      string
	GoogleAdsBaseURL string
	TikTokEndpoint   string
	// Sanitizer configures GDPR consent-gated checkout attribution metadata sanitization.
	Sanitizer SanitizerConfig
	// Affonso holds client-safe Affonso env values populated from NEXT_PUBLIC_AFFONSO_*.
	Affonso AffonsoEnvConfig
}

// Package integrates the Ad CAPI dispatcher, dedupe store, attribution sanitizer,
// and optional internal conversion route into a Laravel for Go application.
type Package struct {
	configure  []func(*Config)
	cfg        Config
	dispatcher *Dispatcher
	dedupe     DedupeStore
}

// New creates a new Ad CAPI Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register validates startup isolation config, registers *Package and *Dispatcher
// into Laravel's service container, and optionally mounts the internal route.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	envMap := make(map[string]string, len(envKeys))
	for _, k := range envKeys {
		if v := strings.TrimSpace(env.String(k, "")); v != "" {
			envMap[k] = v
		}
	}

	cfg := Config{
		Env: envMap,
		InternalSecret: firstNonEmpty(
			env.String("AD_CAPI_INTERNAL_SECRET", ""),
			env.String("KACHING_INTERNAL_AD_CONVERSIONS_SECRET", ""),
		),
		InternalPath: DefaultInternalPath,
		Sanitizer: SanitizerConfig{
			ConsentCookieName: DefaultConsentCookieName,
			AffonsoCookieName: DefaultAffonsoCookieName,
		},
		Affonso: AffonsoEnvConfig{
			ID:             env.String("NEXT_PUBLIC_AFFONSO_ID", ""),
			ProgramID:      env.String("NEXT_PUBLIC_AFFONSO_PROGRAM_ID", ""),
			PortalURL:      env.String("NEXT_PUBLIC_AFFONSO_PORTAL_URL", ""),
			CookieDuration: env.String("NEXT_PUBLIC_AFFONSO_COOKIE_DURATION", ""),
		},
	}

	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	var parsedStartup *ParsedStartupConfig
	if rawJSON := envLookup(cfg.Env, "AD_CAPI_STARTUP_CONFIG_JSON"); rawJSON != "" {
		parsed, err := ParseStartupConfig(rawJSON)
		if err != nil {
			return fmt.Errorf("adcapi: invalid startup config: %w", err)
		}
		parsedStartup = parsed
	}

	tokenCache := cfg.GoogleTokenCache
	if tokenCache == nil {
		tokenCache = NewGoogleAdsTokenCache("")
	}
	dedupe := cfg.DedupeStore
	if dedupe == nil {
		dedupe = NewMemoryDedupeStore()
	}

	p.cfg = cfg
	p.dedupe = dedupe
	p.dispatcher = &Dispatcher{
		Env:              cfg.Env,
		StartupConfig:    parsedStartup,
		HTTPClient:       cfg.HTTPClient,
		GoogleTokenCache: tokenCache,
		MetaBaseURL:      cfg.MetaBaseURL,
		GoogleAdsBaseURL: cfg.GoogleAdsBaseURL,
		TikTokEndpoint:   cfg.TikTokEndpoint,
	}

	app.Services(p)
	app.Services(p.dispatcher)

	if cfg.MountInternalRoute {
		path := strings.TrimSpace(cfg.InternalPath)
		if path == "" {
			path = DefaultInternalPath
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		handler := p.InternalHandler()
		app.API(func(route *routing.Router, _ *config.Config) {
			route.Post(path, handler).Name("adcapi.internal")
		})
	}
	return nil
}

// Dispatcher returns the configured *Dispatcher.
func (p *Package) Dispatcher() *Dispatcher { return p.dispatcher }

// DedupeStore returns the active DedupeStore.
func (p *Package) DedupeStore() DedupeStore { return p.dedupe }

// Config returns the active Config.
func (p *Package) Config() Config { return p.cfg }

// SanitizeCheckoutMetadata applies the package's configured GDPR attribution sanitizer.
func (p *Package) SanitizeCheckoutMetadata(incoming map[string]any, cookieHeader string) map[string]any {
	return SanitizeCheckoutMetadata(incoming, cookieHeader, p.cfg.Sanitizer)
}

// InternalHandler returns a Laravel web.Handler for receiving authenticated
// internal conversion events.
func (p *Package) InternalHandler() web.Handler {
	return NewInternalWebHandler(p.cfg.InternalSecret, p.dedupe, p.dispatcher, p.cfg.Enqueue)
}

// From returns the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// DispatcherFrom returns the registered *Dispatcher from ctx.
func DispatcherFrom(ctx context.Context) *Dispatcher {
	return laravel.ServicesOf[*Dispatcher](ctx)
}
