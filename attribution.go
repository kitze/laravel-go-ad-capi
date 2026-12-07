package adcapi

import (
	"net/url"
	"regexp"
	"strings"
)

const (
	// DefaultConsentCookieName is the default proj:adkit GDPR consent cookie name.
	DefaultConsentCookieName = "adkit_consent"
	// DefaultAffonsoCookieName is the default Affonso affiliate referral cookie name.
	DefaultAffonsoCookieName = "affonso_referral"
)

var (
	utmKeys       = []string{"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"}
	adClickIDKeys = []string{"gclid", "fbclid", "ttclid", "msclkid", "rdt_cid"}
	adCookieKeys  = []string{"_fbp", "_fbc"}

	reservedMetaKeys = map[string]bool{
		"startup_slug":         true,
		"checkout_entry":       true,
		"referrer_host":        true,
		"utm_source":           true,
		"utm_medium":           true,
		"utm_campaign":         true,
		"utm_term":             true,
		"utm_content":          true,
		"initial_utm_source":   true,
		"initial_utm_medium":   true,
		"initial_utm_campaign": true,
		"initial_utm_term":     true,
		"initial_utm_content":  true,
		"gclid":                true,
		"fbclid":               true,
		"ttclid":               true,
		"msclkid":              true,
		"rdt_cid":              true,
		"_fbp":                 true,
		"_fbc":                 true,
		"affonso_referral":     true,
	}

	consentValueRe  = regexp.MustCompile(`^v1:a=([01]):m=([01])$`)
	checkoutEntryRe = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,120}$`)
	clickIDValueRe  = regexp.MustCompile(`^[a-zA-Z0-9._:/=-]{1,256}$`)
)

// ConsentState represents a parsed proj:adkit GDPR consent cookie (`v1:a=<0|1>:m=<0|1>`).
type ConsentState struct {
	Version   string `json:"version,omitempty"`
	Analytics bool   `json:"analytics"`
	Marketing bool   `json:"marketing"`
	Valid     bool   `json:"valid"`
}

// ParseConsentCookie parses a proj:adkit consent cookie from an HTTP Cookie header
// (handling both raw and URL-encoded `v1%3Aa%3D1%3Am%3D1` cookie values).
func ParseConsentCookie(cookieHeader, cookieName string) ConsentState {
	if strings.TrimSpace(cookieName) == "" {
		cookieName = DefaultConsentCookieName
	}
	raw := readRawCookie(cookieHeader, cookieName)
	if raw == "" {
		return ConsentState{}
	}
	if unesc, err := url.QueryUnescape(raw); err == nil {
		raw = unesc
	}
	m := consentValueRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 3 {
		return ConsentState{}
	}
	return ConsentState{
		Version:   "v1",
		Analytics: m[1] == "1",
		Marketing: m[2] == "1",
		Valid:     true,
	}
}

// IsMarketingConsentGranted reports whether the proj:adkit cookie grants marketing consent (m=1).
func IsMarketingConsentGranted(cookieHeader, cookieName string) bool {
	return ParseConsentCookie(cookieHeader, cookieName).Marketing
}

// AffonsoAllowlister validates and optionally restricts Affonso referral codes.
type AffonsoAllowlister struct {
	// AllowedCodes explicitly allows listed referral codes (exact match, case-insensitive).
	// When both AllowedCodes and AllowedPrefixes are empty (and Validator is nil),
	// any syntactically clean Affonso referral code passes.
	AllowedCodes []string
	// AllowedPrefixes permits referral codes starting with any listed prefix (case-insensitive).
	AllowedPrefixes []string
	// Validator optionally supplies custom allowlist logic.
	Validator func(code string) bool
}

// Validate cleans and checks a candidate Affonso referral code against syntax
// constraints and configured allowlists. Returns "" if rejected.
func (a AffonsoAllowlister) Validate(raw any) string {
	code := cleanClickID(raw)
	if code == "" {
		return ""
	}
	if a.Validator != nil && !a.Validator(code) {
		return ""
	}
	if len(a.AllowedCodes) == 0 && len(a.AllowedPrefixes) == 0 {
		return code
	}
	lower := strings.ToLower(code)
	for _, allowed := range a.AllowedCodes {
		if strings.ToLower(strings.TrimSpace(allowed)) == lower {
			return code
		}
	}
	for _, prefix := range a.AllowedPrefixes {
		p := strings.ToLower(strings.TrimSpace(prefix))
		if p != "" && strings.HasPrefix(lower, p) {
			return code
		}
	}
	return ""
}

// AffonsoEnvConfig holds client-safe Affonso integration settings suitable for
// exposing to frontend apps via window/page props.
type AffonsoEnvConfig struct {
	ID             string `json:"NEXT_PUBLIC_AFFONSO_ID,omitempty"`
	ProgramID      string `json:"NEXT_PUBLIC_AFFONSO_PROGRAM_ID,omitempty"`
	PortalURL      string `json:"NEXT_PUBLIC_AFFONSO_PORTAL_URL,omitempty"`
	CookieDuration string `json:"NEXT_PUBLIC_AFFONSO_COOKIE_DURATION,omitempty"`
}

// PublicEnvMap returns non-empty NEXT_PUBLIC_AFFONSO_* variables for template injection.
func (c AffonsoEnvConfig) PublicEnvMap() map[string]string {
	out := make(map[string]string)
	if v := strings.TrimSpace(c.ID); v != "" {
		out["NEXT_PUBLIC_AFFONSO_ID"] = v
	}
	if v := strings.TrimSpace(c.ProgramID); v != "" {
		out["NEXT_PUBLIC_AFFONSO_PROGRAM_ID"] = v
	}
	if v := ParseSafeHTTPURL(c.PortalURL); v != "" {
		out["NEXT_PUBLIC_AFFONSO_PORTAL_URL"] = v
	}
	if v := strings.TrimSpace(c.CookieDuration); v != "" {
		out["NEXT_PUBLIC_AFFONSO_COOKIE_DURATION"] = v
	}
	return out
}

// SanitizerConfig configures GDPR consent-gated checkout attribution metadata sanitization.
type SanitizerConfig struct {
	// StartupSlug is pinned server-side as "startup_slug" (never client-spoofable).
	StartupSlug string
	// ConsentCookieName is the proj:adkit cookie name (default: "adkit_consent").
	ConsentCookieName string
	// AffonsoCookieName is the referral cookie name (default: "affonso_referral").
	AffonsoCookieName string
	// SelfDomains lists first-party hosts (e.g. "perkz.to") stripped from referrer_host.
	// Subdomains of listed hosts and "localhost" are stripped automatically.
	SelfDomains []string
	// Affonso optionally restricts which Affonso referral codes are forwarded.
	Affonso AffonsoAllowlister
	// CustomKeyAllowlist, when non-empty, restricts non-reserved custom metadata keys
	// strictly to the listed names. When nil/empty, all non-reserved primitive values pass.
	CustomKeyAllowlist []string
}

// SanitizeCheckoutMetadata cleans client-supplied checkout metadata and enforces
// GDPR marketing consent gating per proj:adkit:
//   - Pins startup_slug server-side (preventing cross-startup spoofing).
//   - Allows non-marketing UTM fields, checkout_entry, external referrer_host, and safe custom keys.
//   - Strips ad click IDs (gclid, fbclid, ttclid, msclkid, rdt_cid), ad cookies (_fbp, _fbc),
//     and affonso_referral unless the consent cookie explicitly grants marketing consent (m=1).
//   - Prefers server-visible HTTP cookies over client body values for _fbp, _fbc, and affonso_referral.
func SanitizeCheckoutMetadata(incoming map[string]any, cookieHeader string, cfg SanitizerConfig) map[string]any {
	out := make(map[string]any)

	var customAllowed map[string]bool
	if len(cfg.CustomKeyAllowlist) > 0 {
		customAllowed = make(map[string]bool, len(cfg.CustomKeyAllowlist))
		for _, k := range cfg.CustomKeyAllowlist {
			customAllowed[k] = true
		}
	}

	for k, v := range incoming {
		if reservedMetaKeys[k] {
			continue
		}
		if customAllowed != nil && !customAllowed[k] {
			continue
		}
		switch v.(type) {
		case string, float64, int, int64, bool:
			out[k] = v
		}
	}

	if slug := NormalizeStartupSlug(cfg.StartupSlug); slug != "" {
		out["startup_slug"] = slug
	}

	if incoming != nil {
		if entry := cleanCheckoutEntry(incoming["checkout_entry"]); entry != "" {
			out["checkout_entry"] = entry
		}
		for _, k := range utmKeys {
			if val := cleanAttrValue(incoming[k]); val != "" {
				out[k] = val
			}
			initKey := "initial_" + k
			if val := cleanAttrValue(incoming[initKey]); val != "" {
				out[initKey] = val
			}
		}
		if ref := extractExternalReferrerHost(cleanAttrValue(incoming["referrer_host"]), cfg.SelfDomains); ref != "" {
			out["referrer_host"] = ref
		}
	}

	consentCookie := strings.TrimSpace(cfg.ConsentCookieName)
	if consentCookie == "" {
		consentCookie = DefaultConsentCookieName
	}
	affonsoCookie := strings.TrimSpace(cfg.AffonsoCookieName)
	if affonsoCookie == "" {
		affonsoCookie = DefaultAffonsoCookieName
	}

	if cookieHeader != "" && IsMarketingConsentGranted(cookieHeader, consentCookie) {
		if incoming != nil {
			for _, k := range adClickIDKeys {
				if id := cleanClickID(incoming[k]); id != "" {
					out[k] = id
				}
			}
		}
		for _, k := range adCookieKeys {
			if id := cleanClickID(readRawCookie(cookieHeader, k)); id != "" {
				out[k] = id
			} else if incoming != nil {
				if id := cleanClickID(incoming[k]); id != "" {
					out[k] = id
				}
			}
		}
		if ref := cfg.Affonso.Validate(readRawCookie(cookieHeader, affonsoCookie)); ref != "" {
			out["affonso_referral"] = ref
		} else if incoming != nil {
			if ref := cfg.Affonso.Validate(incoming["affonso_referral"]); ref != "" {
				out["affonso_referral"] = ref
			}
		}
	}

	return out
}

func readRawCookie(cookieHeader, name string) string {
	prefix := name + "="
	for _, part := range strings.Split(cookieHeader, ";") {
		trimmed := strings.TrimSpace(part)
		if strings.HasPrefix(trimmed, prefix) {
			return trimmed[len(prefix):]
		}
	}
	return ""
}

func cleanAttrValue(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 200 {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func cleanClickID(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if !clickIDValueRe.MatchString(s) {
		return ""
	}
	return s
}

func cleanCheckoutEntry(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if !checkoutEntryRe.MatchString(s) {
		return ""
	}
	return s
}

func extractExternalReferrerHost(raw string, selfDomains []string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	host := s
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		} else {
			return ""
		}
	}
	host = strings.ToLower(strings.TrimPrefix(host, "www."))
	if host == "" || host == "localhost" || len(host) > 120 {
		return ""
	}
	for _, self := range selfDomains {
		normSelf := NormalizeDomainHost(self)
		if normSelf == "" {
			continue
		}
		if host == normSelf || strings.HasSuffix(host, "."+normSelf) {
			return ""
		}
	}
	return host
}
