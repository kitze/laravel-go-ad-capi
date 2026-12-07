# laravel-go-ad-capi

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-ad-capi.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-ad-capi)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Per-startup isolated server-side conversion dispatcher (Meta CAPI, Google Ads Conversion API with singleflight OAuth2 token cache, TikTok Events API), internal Bearer/HMAC auth & dedupe store, and GDPR consent-gated `proj:adkit` checkout attribution sanitizer + Affonso referral allowlister for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-ad-capi
```

## Key Features

- **Strict per-startup isolation:** `ParseStartupConfig` validates `AD_CAPI_STARTUP_CONFIG_JSON` and fails closed on any colliding startup slug, alias, product ID, domain, Meta pixel ID, TikTok pixel ID, or Google Ads `(customerId, conversionActionId)`. Disabled startups never fall back to global credentials.
- **Parallel multi-platform CAPI dispatch:** Dispatches simultaneously to Meta Conversions API (with SHA-256 PII normalization for email/phone/name/external_id and `fbc` synthesis), Google Ads Offline Click Conversions (with singleflight OAuth2 refresh token caching), and TikTok Events API (`Purchase` -> `CompletePayment`).
- **Internal endpoint auth & deduplication:** Constant-time Bearer token OR timestamped HMAC-SHA256 (`<ts>.<body>`) verification with replay-window enforcement, plus a pluggable `DedupeStore` (`MemoryDedupeStore` included).
- **GDPR consent-gated checkout attribution sanitizer (`proj:adkit`):** Pins `startup_slug` server-side, cleans UTM & external referrer fields, and strictly strips ad click IDs (`gclid`, `fbclid`, `ttclid`, `msclkid`, `rdt_cid`), ad cookies (`_fbp`, `_fbc`), and `affonso_referral` unless marketing consent (`m=1`) is explicitly granted in the consent cookie.
- **Affonso referral allowlister:** Syntax-checks and optionally restricts affiliate referral codes by exact code, prefix, or custom validator.
- **Laravel for Go integration:** Drop-in `adcapi.New(...)` package registering `*adcapi.Dispatcher` and optionally mounting `POST /api/internal/ad-conversions`.

## Quick Start

### Server-Side Conversion Dispatch

```go
disp := &adcapi.Dispatcher{
	Env: map[string]string{
		"AD_CAPI_STARTUP_CONFIG_JSON": `{
			"flavors": {
				"productIds": ["prod_123"],
				"domains": ["flavors.design"],
				"meta": {"pixelId": "123456789", "accessToken": "EAA..."},
				"tiktok": {"pixelId": "TT_PIXEL", "accessToken": "tt_..."}
			}
		}`,
	},
}

report := disp.Dispatch(ctx, adcapi.ConversionEvent{
	EventID:     "polar:ord_1",
	EventName:   "Purchase",
	Provider:    "polar",
	Amount:      49.00,
	Currency:    "USD",
	Email:       "buyer@example.com",
	ProductID:   "prod_123",
	Attribution: &adcapi.Attribution{GCLID: "gclid_abc", FBCLID: "fb_xyz"},
}, nil)
```

### GDPR Consent-Gated Checkout Attribution Sanitizer

```go
meta := adcapi.SanitizeCheckoutMetadata(incomingMeta, r.Header.Get("Cookie"), adcapi.SanitizerConfig{
	StartupSlug:       "perkz",
	ConsentCookieName: "perkz_consent",
	SelfDomains:       []string{"perkz.to"},
	Affonso: adcapi.AffonsoAllowlister{
		AllowedPrefixes: []string{"AFF_", "PARTNER_"},
	},
})
```

### Laravel for Go Integration

```go
package bootstrap

import (
	adcapi "github.com/kitze/laravel-go-ad-capi"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			adcapi.New(func(cfg *adcapi.Config) {
				cfg.MountInternalRoute = true
				cfg.Sanitizer = adcapi.SanitizerConfig{
					StartupSlug:       "perkz",
					ConsentCookieName: "perkz_consent",
					SelfDomains:       []string{"perkz.to"},
				}
			}),
		},
	}
}

// Retrieve inside any handler:
// disp := adcapi.DispatcherFrom(r.Context())
```

## API Overview

| Area | Exports |
| --- | --- |
| Routing & Isolation | `ParseStartupConfig`, `ResolveDestination`, `GlobalConfigFromEnv`, `StartupEntry`, `ParsedStartupConfig`, `RoutingStatus` |
| Dispatch & Payloads | `Dispatcher`, `ConversionEvent`, `Attribution`, `PlatformConfig`, `DispatchReport`, `BuildMetaRequestBody`, `BuildGoogleAdsRequestBody`, `BuildTikTokRequestBody` |
| OAuth2 Token Cache | `GoogleAdsTokenCache`, `NewGoogleAdsTokenCache` |
| Internal Auth & Dedupe | `SignInternalRequest`, `VerifyInternalAuth`, `VerifyInternalAuthWithConfig`, `DedupeStore`, `MemoryDedupeStore`, `HandleInternalRequest`, `NewInternalHTTPHandler`, `NewInternalWebHandler` |
| GDPR Attribution & Affonso | `ParseConsentCookie`, `IsMarketingConsentGranted`, `SanitizeCheckoutMetadata`, `SanitizerConfig`, `AffonsoAllowlister`, `AffonsoEnvConfig` |
| PII & Normalization | `HashNormalizedEmail`, `HashNormalizedPhone`, `HashNormalizedIdentifier`, `NormalizeStartupSlug`, `NormalizeDomainHost`, `ExtractAttributionFromMetadata` |
| Laravel Package | `New`, `Package`, `Config`, `From`, `DispatcherFrom` |

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
