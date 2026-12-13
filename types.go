// Package adcapi provides a per-startup isolated server-side conversion
// dispatcher (Meta CAPI, Google Ads Conversion API with singleflight OAuth2
// token caching, and TikTok Events API), internal Bearer/HMAC auth and
// deduplication, GDPR consent-gated checkout attribution metadata sanitization
// with Affonso referral allowlisting, and Laravel for Go package integration.
package adcapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultMetaAPIVersion        = "v21.0"
	DefaultGoogleAdsAPIVersion   = "v20"
	GoogleOAuthTokenEndpoint     = "https://oauth2.googleapis.com/token"
	DefaultMetaBaseURL           = "https://graph.facebook.com"
	DefaultGoogleAdsBaseURL      = "https://googleads.googleapis.com"
	DefaultTikTokEndpoint        = "https://business-api.tiktok.com/open_api/v1.3/event/track/"
	InternalAuthToleranceSeconds = 5 * 60
	DefaultDedupeTTL             = 7 * 24 * time.Hour
	DefaultInternalPath          = "/internal/ad-conversions"
)

// RoutingStatus identifies how a conversion event was matched to an ad account.
type RoutingStatus string

const (
	RoutingMatchedStartup  RoutingStatus = "matched_startup"
	RoutingGlobalFallback  RoutingStatus = "global_fallback"
	RoutingExplicitConfig  RoutingStatus = "explicit_config"
	RoutingUnconfigured    RoutingStatus = "unconfigured"
	RoutingInvalidConfig   RoutingStatus = "invalid_config"
	RoutingUnmappedStartup RoutingStatus = "unmapped_startup"
	RoutingStartupDisabled RoutingStatus = "startup_disabled"
)

// Attribution holds ad click IDs, browser cookies, and UTM campaign fields.
type Attribution struct {
	FBP         string `json:"fbp,omitempty"`
	FBC         string `json:"fbc,omitempty"`
	FBCLID      string `json:"fbclid,omitempty"`
	GCLID       string `json:"gclid,omitempty"`
	TTCLID      string `json:"ttclid,omitempty"`
	MSCLKID     string `json:"msclkid,omitempty"`
	RDTCID      string `json:"rdt_cid,omitempty"`
	UTMSource   string `json:"utm_source,omitempty"`
	UTMMedium   string `json:"utm_medium,omitempty"`
	UTMCampaign string `json:"utm_campaign,omitempty"`
	UTMContent  string `json:"utm_content,omitempty"`
	UTMTerm     string `json:"utm_term,omitempty"`
}

// ConversionEvent is a provider-agnostic server-side conversion event.
type ConversionEvent struct {
	EventID         string         `json:"eventId"`
	EventName       string         `json:"eventName"`
	Provider        string         `json:"provider"`
	Amount          float64        `json:"amount"`
	Currency        string         `json:"currency"`
	EventTime       any            `json:"eventTime,omitempty"`
	Email           string         `json:"email,omitempty"`
	Phone           string         `json:"phone,omitempty"`
	FirstName       string         `json:"firstName,omitempty"`
	LastName        string         `json:"lastName,omitempty"`
	ExternalID      string         `json:"externalId,omitempty"`
	StartupSlug     string         `json:"startupSlug,omitempty"`
	ProductID       string         `json:"productId,omitempty"`
	ProductName     string         `json:"productName,omitempty"`
	ProjectName     string         `json:"projectName,omitempty"`
	EventSourceURL  string         `json:"eventSourceUrl,omitempty"`
	ClientIPAddress string         `json:"clientIpAddress,omitempty"`
	ClientUserAgent string         `json:"clientUserAgent,omitempty"`
	TestEventCode   string         `json:"testEventCode,omitempty"`
	Attribution     *Attribution   `json:"attribution,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

// PlatformConfig holds credentials for Meta CAPI, Google Ads, and TikTok Events API.
type PlatformConfig struct {
	MetaPixelID                 string
	MetaAccessToken             string
	MetaAPIVersion              string
	MetaTestEventCode           string
	GoogleAdsCustomerID         string
	GoogleAdsConversionActionID string
	GoogleAdsDeveloperToken     string
	GoogleAdsLoginCustomerID    string
	GoogleAdsAPIVersion         string
	GoogleAdsClientID           string
	GoogleAdsClientSecret       string
	GoogleAdsRefreshToken       string
	GoogleAdsAccessToken        string
	TikTokPixelID               string
	TikTokAccessToken           string
	TikTokTestEventCode         string
}

// StartupMetaConfig configures Meta CAPI for a single startup.
type StartupMetaConfig struct {
	PixelID       string `json:"pixelId"`
	AccessToken   string `json:"accessToken"`
	APIVersion    string `json:"apiVersion,omitempty"`
	TestEventCode string `json:"testEventCode,omitempty"`
}

// StartupGoogleAdsConfig configures Google Ads Offline Click Conversions for a single startup.
type StartupGoogleAdsConfig struct {
	CustomerID         string `json:"customerId"`
	ConversionActionID string `json:"conversionActionId"`
	DeveloperToken     string `json:"developerToken,omitempty"`
	LoginCustomerID    string `json:"loginCustomerId,omitempty"`
	APIVersion         string `json:"apiVersion,omitempty"`
	ClientID           string `json:"clientId,omitempty"`
	ClientSecret       string `json:"clientSecret,omitempty"`
	RefreshToken       string `json:"refreshToken,omitempty"`
	AccessToken        string `json:"accessToken,omitempty"`
}

// StartupTikTokConfig configures TikTok Events API for a single startup.
type StartupTikTokConfig struct {
	PixelID       string `json:"pixelId"`
	AccessToken   string `json:"accessToken"`
	TestEventCode string `json:"testEventCode,omitempty"`
}

// StartupEntry defines isolated ad routing and credentials for a single startup.
type StartupEntry struct {
	Disabled   bool                    `json:"disabled,omitempty"`
	Aliases    []string                `json:"aliases,omitempty"`
	ProductIDs []string                `json:"productIds,omitempty"`
	Domains    []string                `json:"domains,omitempty"`
	Meta       *StartupMetaConfig      `json:"meta,omitempty"`
	GoogleAds  *StartupGoogleAdsConfig `json:"googleAds,omitempty"`
	TikTok     *StartupTikTokConfig    `json:"tiktok,omitempty"`
}

// ParsedStartupConfig holds collision-verified lookup indexes for multi-startup routing.
type ParsedStartupConfig struct {
	Map            map[string]StartupEntry
	AliasIndex     map[string]string
	ProductIDIndex map[string]string
	DomainIndex    map[string]string
}

// ResolvedDestination is the output of ResolveDestination.
type ResolvedDestination struct {
	Status      RoutingStatus
	StartupSlug string
	MatchedBy   string
	Config      PlatformConfig
	Reason      string
}

// PlatformResult records the outcome of dispatching to one ad network.
type PlatformResult struct {
	Platform   string `json:"platform"` // meta | google_ads | tiktok
	Status     string `json:"status"`   // sent | skipped_unconfigured | skipped_no_identifier | failed
	HTTPStatus int    `json:"httpStatus,omitempty"`
	Retryable  bool   `json:"retryable,omitempty"`
	Error      string `json:"error,omitempty"`
}

// DispatchReport aggregates parallel dispatch outcomes across all platforms.
type DispatchReport struct {
	EventID             string           `json:"eventId"`
	Provider            string           `json:"provider"`
	StartupSlug         string           `json:"startupSlug,omitempty"`
	RoutingStatus       RoutingStatus    `json:"routingStatus"`
	Results             []PlatformResult `json:"results"`
	HasRetryableFailure bool             `json:"hasRetryableFailure"`
}

var (
	nonSlugRE  = regexp.MustCompile(`[^a-z0-9]+`)
	nonDigitRE = regexp.MustCompile(`[^0-9]+`)
)

// NormalizeStartupSlug normalizes a startup slug or alias to lowercase hyphenated ASCII.
func NormalizeStartupSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = nonSlugRE.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

// NormalizeDomainHost extracts a lowercase hostname without a leading "www." or trailing DNS dot.
func NormalizeDomainHost(raw string) string {
	t := strings.TrimSpace(strings.ToLower(raw))
	if t == "" {
		return ""
	}
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return strings.TrimPrefix(host, "www.")
}

// HashNormalizedEmail trims, lowercases, and SHA-256 hex-hashes an email address
// per Meta CAPI and TikTok Events API rules.
func HashNormalizedEmail(email string) string {
	norm := strings.ToLower(strings.TrimSpace(email))
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// HashGoogleAdsEmail normalizes an email address per Google Ads Enhanced Conversions
// rules (lowercase, trim, and strip dots from the local part of gmail.com/googlemail.com
// addresses) before SHA-256 hex hashing.
func HashGoogleAdsEmail(email string) string {
	norm := strings.ToLower(strings.TrimSpace(email))
	if norm == "" {
		return ""
	}
	if at := strings.LastIndexByte(norm, '@'); at > 0 {
		local := norm[:at]
		domain := norm[at+1:]
		if domain == "gmail.com" || domain == "googlemail.com" {
			local = strings.ReplaceAll(local, ".", "")
			norm = local + "@" + domain
		}
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// HashNormalizedPhone strips non-digits and SHA-256 hex-hashes a phone number
// per Meta CAPI PII normalization guidelines.
func HashNormalizedPhone(phone string) string {
	digits := nonDigitRE.ReplaceAllString(strings.TrimSpace(phone), "")
	if digits == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(digits))
	return hex.EncodeToString(sum[:])
}

// HashGoogleAdsPhone normalizes a phone number to E.164 format (leading "+" followed by
// 7-15 digits) per Google Ads Enhanced Conversions rules before SHA-256 hex hashing.
func HashGoogleAdsPhone(phone string) string {
	trimmed := strings.TrimSpace(phone)
	if trimmed == "" {
		return ""
	}
	digits := nonDigitRE.ReplaceAllString(trimmed, "")
	if len(digits) < 7 || len(digits) > 15 {
		return ""
	}
	e164 := "+" + digits
	sum := sha256.Sum256([]byte(e164))
	return hex.EncodeToString(sum[:])
}

// HashNormalizedIdentifier trims, lowercases, and SHA-256 hex-hashes a generic
// user identifier (external_id, first/last name).
func HashNormalizedIdentifier(val string) string {
	norm := strings.ToLower(strings.TrimSpace(val))
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// ParseSafeHTTPURL validates that raw is an http or https URL with a non-empty host.
func ParseSafeHTTPURL(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	u, err := url.Parse(t)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return u.String()
}

// ExtractStartupSlugFromMetadata reads a startup/project slug from common metadata keys.
func ExtractStartupSlugFromMetadata(meta map[string]any) string {
	if meta == nil {
		return ""
	}
	for _, k := range []string{"startupSlug", "startup_slug", "project_slug", "projectSlug", "project_key", "projectKey"} {
		if v := asStr(meta[k]); v != "" {
			return v
		}
	}
	return ""
}

// ExtractEventSourceURLFromMetadata reads an HTTP(S) event source URL from metadata
// or falls back to https://<fallbackDomain>.
func ExtractEventSourceURLFromMetadata(meta map[string]any, fallbackDomain string) string {
	if meta != nil {
		for _, k := range []string{"event_source_url", "eventSourceUrl", "source_url"} {
			if u := ParseSafeHTTPURL(asStr(meta[k])); u != "" {
				return u
			}
		}
	}
	if strings.TrimSpace(fallbackDomain) != "" {
		return ParseSafeHTTPURL("https://" + strings.TrimSpace(fallbackDomain))
	}
	return ""
}

// ExtractAttributionFromMetadata extracts ad click IDs, browser cookies, and UTM
// fields from checkout/order metadata, synthesizing fbc from fbclid when absent.
func ExtractAttributionFromMetadata(meta map[string]any, eventUnixSec int64) *Attribution {
	if meta == nil {
		return nil
	}
	pick := func(maxLen int, keys ...string) string {
		for _, k := range keys {
			if v := asStr(meta[k]); v != "" {
				if len(v) > maxLen {
					return v[:maxLen]
				}
				return v
			}
		}
		return ""
	}
	attr := &Attribution{
		FBP:         pick(256, "fbp", "_fbp"),
		FBCLID:      pick(256, "fbclid", "fb_clid"),
		GCLID:       pick(256, "gclid", "g_clid"),
		TTCLID:      pick(256, "ttclid", "tt_clid"),
		MSCLKID:     pick(256, "msclkid", "ms_clkid"),
		RDTCID:      pick(256, "rdt_cid", "rdtcid"),
		UTMSource:   pick(180, "utm_source", "utmSource"),
		UTMMedium:   pick(180, "utm_medium", "utmMedium"),
		UTMCampaign: pick(180, "utm_campaign", "utmCampaign"),
		UTMContent:  pick(180, "utm_content", "utmContent"),
		UTMTerm:     pick(180, "utm_term", "utmTerm"),
	}
	if fbc := pick(256, "fbc", "_fbc"); fbc != "" {
		attr.FBC = fbc
	} else if attr.FBCLID != "" {
		attr.FBC = synthesizeFBC(attr.FBCLID, eventUnixSec)
	}
	return attr
}

// synthesizeFBC builds Meta's `fb.1.<creation_time_ms>.<fbclid>` value from fbclid
// and a Unix timestamp (seconds or milliseconds).
func synthesizeFBC(fbclid string, eventUnix int64) string {
	ts := eventUnix
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	} else if ts <= 1e12 {
		ts *= 1000
	}
	v := fmt.Sprintf("fb.1.%d.%s", ts, fbclid)
	if len(v) > 256 {
		v = v[:256]
	}
	return v
}

func normalizeUnixSeconds(v int64) int64 {
	if v > 1e12 {
		return v / 1000
	}
	return v
}

// ResolveEventUnixSeconds coerces eventTime (time.Time, Unix seconds/ms, or RFC3339 string)
// into Unix seconds, falling back to now.
func ResolveEventUnixSeconds(eventTime any, now time.Time) int64 {
	if now.IsZero() {
		now = time.Now()
	}
	switch t := eventTime.(type) {
	case time.Time:
		if !t.IsZero() {
			return t.Unix()
		}
	case *time.Time:
		if t != nil && !t.IsZero() {
			return t.Unix()
		}
	case float64:
		if !math.IsNaN(t) && !math.IsInf(t, 0) && t > 0 {
			if t > 1e12 {
				return int64(t / 1000)
			}
			return int64(t)
		}
	case int64:
		if t > 0 {
			return normalizeUnixSeconds(t)
		}
	case int:
		if t > 0 {
			return normalizeUnixSeconds(int64(t))
		}
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if parsed, err := time.Parse(layout, strings.TrimSpace(t)); err == nil {
				return parsed.Unix()
			}
		}
	}
	return now.Unix()
}

func asStr(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
