package adcapi

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ParseStartupConfig parses and validates AD_CAPI_STARTUP_CONFIG_JSON with strict
// cross-startup isolation. Any colliding slug, alias, productId, domain, Meta pixel,
// TikTok pixel, or Google Ads (customerId, conversionActionId) pair fails closed.
func ParseStartupConfig(rawJSON string) (*ParsedStartupConfig, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return nil, fmt.Errorf("adcapi: AD_CAPI_STARTUP_CONFIG_JSON is empty")
	}
	var rawMap map[string]StartupEntry
	if err := json.Unmarshal([]byte(trimmed), &rawMap); err != nil {
		return nil, fmt.Errorf("adcapi: AD_CAPI_STARTUP_CONFIG_JSON is not valid JSON: %w", err)
	}
	if len(rawMap) == 0 {
		return nil, fmt.Errorf("adcapi: AD_CAPI_STARTUP_CONFIG_JSON contains no startups")
	}

	out := &ParsedStartupConfig{
		Map:            make(map[string]StartupEntry, len(rawMap)),
		AliasIndex:     make(map[string]string),
		ProductIDIndex: make(map[string]string),
		DomainIndex:    make(map[string]string),
	}
	metaOwners := map[string]string{}
	tiktokOwners := map[string]string{}
	googleOwners := map[string]string{}

	claim := func(idx map[string]string, key, slug, label string) error {
		if existing, exists := idx[key]; exists && existing != slug {
			return fmt.Errorf("adcapi: colliding %s %q across startups %q and %q", label, key, existing, slug)
		}
		idx[key] = slug
		return nil
	}

	for rawSlug, entry := range rawMap {
		slug := NormalizeStartupSlug(rawSlug)
		if slug == "" {
			return nil, fmt.Errorf("adcapi: AD_CAPI_STARTUP_CONFIG_JSON contains an empty startup slug")
		}
		if _, dup := out.Map[slug]; dup {
			return nil, fmt.Errorf("adcapi: duplicate normalized startup slug %q", slug)
		}
		out.Map[slug] = entry

		if err := claim(out.AliasIndex, slug, slug, "slug/alias"); err != nil {
			return nil, err
		}
		for _, a := range entry.Aliases {
			if norm := NormalizeStartupSlug(a); norm != "" {
				if err := claim(out.AliasIndex, norm, slug, "alias"); err != nil {
					return nil, err
				}
			}
		}
		for _, pid := range entry.ProductIDs {
			pid = strings.TrimSpace(pid)
			if pid != "" {
				if err := claim(out.ProductIDIndex, pid, slug, "productId"); err != nil {
					return nil, err
				}
			}
		}
		for _, dom := range entry.Domains {
			host := NormalizeDomainHost(dom)
			if host == "" {
				return nil, fmt.Errorf("adcapi: invalid domain entry %q in startup %q", dom, slug)
			}
			if err := claim(out.DomainIndex, host, slug, "domain"); err != nil {
				return nil, err
			}
		}
		if entry.Meta != nil && strings.TrimSpace(entry.Meta.PixelID) != "" {
			if err := claim(metaOwners, strings.TrimSpace(entry.Meta.PixelID), slug, "Meta pixel"); err != nil {
				return nil, err
			}
		}
		if entry.TikTok != nil && strings.TrimSpace(entry.TikTok.PixelID) != "" {
			if err := claim(tiktokOwners, strings.TrimSpace(entry.TikTok.PixelID), slug, "TikTok pixel"); err != nil {
				return nil, err
			}
		}
		if entry.GoogleAds != nil && strings.TrimSpace(entry.GoogleAds.CustomerID) != "" {
			key := strings.ReplaceAll(strings.TrimSpace(entry.GoogleAds.CustomerID), "-", "") + ":" + strings.TrimSpace(entry.GoogleAds.ConversionActionID)
			if err := claim(googleOwners, key, slug, "Google Ads conversion action"); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func envLookup(env map[string]string, key string) string {
	if env == nil {
		return ""
	}
	return strings.TrimSpace(env[key])
}

// GlobalConfigFromEnv reads fallback single-tenant ad credentials from env.
func GlobalConfigFromEnv(env map[string]string) PlatformConfig {
	return PlatformConfig{
		MetaPixelID:                 envLookup(env, "META_CAPI_PIXEL_ID"),
		MetaAccessToken:             envLookup(env, "META_CAPI_ACCESS_TOKEN"),
		MetaAPIVersion:              firstNonEmpty(envLookup(env, "META_CAPI_API_VERSION"), DefaultMetaAPIVersion),
		MetaTestEventCode:           envLookup(env, "META_CAPI_TEST_EVENT_CODE"),
		GoogleAdsCustomerID:         envLookup(env, "GOOGLE_ADS_CUSTOMER_ID"),
		GoogleAdsConversionActionID: envLookup(env, "GOOGLE_ADS_CONVERSION_ACTION_ID"),
		GoogleAdsDeveloperToken:     envLookup(env, "GOOGLE_ADS_DEVELOPER_TOKEN"),
		GoogleAdsLoginCustomerID:    envLookup(env, "GOOGLE_ADS_LOGIN_CUSTOMER_ID"),
		GoogleAdsAPIVersion:         firstNonEmpty(envLookup(env, "GOOGLE_ADS_API_VERSION"), DefaultGoogleAdsAPIVersion),
		GoogleAdsClientID:           envLookup(env, "GOOGLE_ADS_CLIENT_ID"),
		GoogleAdsClientSecret:       envLookup(env, "GOOGLE_ADS_CLIENT_SECRET"),
		GoogleAdsRefreshToken:       envLookup(env, "GOOGLE_ADS_REFRESH_TOKEN"),
		GoogleAdsAccessToken:        envLookup(env, "GOOGLE_ADS_ACCESS_TOKEN"),
		TikTokPixelID:               envLookup(env, "TIKTOK_PIXEL_ID"),
		TikTokAccessToken:           envLookup(env, "TIKTOK_ACCESS_TOKEN"),
		TikTokTestEventCode:         envLookup(env, "TIKTOK_TEST_EVENT_CODE"),
	}
}

// ResolveDestination resolves which startup's isolated ad credentials should
// receive event. Resolution order: explicit startupSlug -> productId ->
// projectName -> eventSourceUrl domain (including parent domain) -> productName.
// Unmapped or disabled startups fail closed unless AD_CAPI_ALLOW_GLOBAL_FALLBACK=true
// (disabled startups NEVER fall back to global).
func ResolveDestination(event ConversionEvent, env map[string]string) ResolvedDestination {
	rawConfig := envLookup(env, "AD_CAPI_STARTUP_CONFIG_JSON")
	allowFallback := strings.EqualFold(envLookup(env, "AD_CAPI_ALLOW_GLOBAL_FALLBACK"), "true")
	explicitSlug := NormalizeStartupSlug(event.StartupSlug)

	if rawConfig == "" {
		if allowFallback {
			return ResolvedDestination{
				Status:      RoutingGlobalFallback,
				StartupSlug: explicitSlug,
				MatchedBy:   "global_fallback",
				Config:      GlobalConfigFromEnv(env),
			}
		}
		return ResolvedDestination{
			Status:      RoutingUnconfigured,
			StartupSlug: explicitSlug,
			Reason:      "AD_CAPI_STARTUP_CONFIG_JSON is not configured",
		}
	}

	parsed, err := ParseStartupConfig(rawConfig)
	if err != nil {
		return ResolvedDestination{
			Status:      RoutingInvalidConfig,
			StartupSlug: explicitSlug,
			Reason:      err.Error(),
		}
	}
	return resolveFromParsed(event, parsed, env, allowFallback)
}

func resolveFromParsed(event ConversionEvent, parsed *ParsedStartupConfig, env map[string]string, allowFallback bool) ResolvedDestination {
	explicitSlug := NormalizeStartupSlug(event.StartupSlug)
	matchedSlug, matchedBy := "", ""

	if explicitSlug != "" {
		owner, ok := parsed.AliasIndex[explicitSlug]
		if !ok {
			if allowFallback {
				return ResolvedDestination{
					Status:      RoutingGlobalFallback,
					StartupSlug: explicitSlug,
					MatchedBy:   "global_fallback",
					Config:      GlobalConfigFromEnv(env),
				}
			}
			return ResolvedDestination{
				Status:      RoutingUnmappedStartup,
				StartupSlug: explicitSlug,
				Reason:      fmt.Sprintf("Startup %q is not configured", explicitSlug),
			}
		}
		matchedSlug, matchedBy = owner, "startupSlug"
	} else {
		if pid := strings.TrimSpace(event.ProductID); pid != "" {
			if owner, ok := parsed.ProductIDIndex[pid]; ok {
				matchedSlug, matchedBy = owner, "productId"
			}
		}
		if matchedSlug == "" && event.ProjectName != "" {
			if norm := NormalizeStartupSlug(event.ProjectName); norm != "" {
				if owner, ok := parsed.AliasIndex[norm]; ok {
					matchedSlug, matchedBy = owner, "projectName"
				}
			}
		}
		if matchedSlug == "" && event.EventSourceURL != "" {
			if host := NormalizeDomainHost(event.EventSourceURL); host != "" {
				if owner, ok := parsed.DomainIndex[host]; ok {
					matchedSlug, matchedBy = owner, "domain"
				} else {
					parts := strings.Split(host, ".")
					for i := 1; i < len(parts)-1; i++ {
						if owner, ok := parsed.DomainIndex[strings.Join(parts[i:], ".")]; ok {
							matchedSlug, matchedBy = owner, "domain"
							break
						}
					}
				}
			}
		}
		if matchedSlug == "" && event.ProductName != "" {
			if norm := NormalizeStartupSlug(event.ProductName); norm != "" {
				if owner, ok := parsed.AliasIndex[norm]; ok {
					matchedSlug, matchedBy = owner, "productName"
				}
			}
		}
	}

	if matchedSlug == "" {
		if allowFallback {
			return ResolvedDestination{
				Status:    RoutingGlobalFallback,
				MatchedBy: "global_fallback",
				Config:    GlobalConfigFromEnv(env),
			}
		}
		return ResolvedDestination{
			Status: RoutingUnmappedStartup,
			Reason: "Conversion event did not match any configured startup route",
		}
	}

	entry := parsed.Map[matchedSlug]
	if entry.Disabled {
		return ResolvedDestination{
			Status:      RoutingStartupDisabled,
			StartupSlug: matchedSlug,
			MatchedBy:   matchedBy,
			Reason:      fmt.Sprintf("Ad CAPI is disabled for startup %q", matchedSlug),
		}
	}

	cfg := PlatformConfig{}
	if entry.Meta != nil {
		cfg.MetaPixelID = strings.TrimSpace(entry.Meta.PixelID)
		cfg.MetaAccessToken = strings.TrimSpace(entry.Meta.AccessToken)
		cfg.MetaAPIVersion = firstNonEmpty(entry.Meta.APIVersion, envLookup(env, "META_CAPI_API_VERSION"), DefaultMetaAPIVersion)
		cfg.MetaTestEventCode = firstNonEmpty(entry.Meta.TestEventCode, envLookup(env, "META_CAPI_TEST_EVENT_CODE"))
	}
	if entry.GoogleAds != nil {
		cfg.GoogleAdsCustomerID = strings.TrimSpace(entry.GoogleAds.CustomerID)
		cfg.GoogleAdsConversionActionID = strings.TrimSpace(entry.GoogleAds.ConversionActionID)
		cfg.GoogleAdsDeveloperToken = firstNonEmpty(entry.GoogleAds.DeveloperToken, envLookup(env, "GOOGLE_ADS_DEVELOPER_TOKEN"))
		cfg.GoogleAdsLoginCustomerID = firstNonEmpty(entry.GoogleAds.LoginCustomerID, envLookup(env, "GOOGLE_ADS_LOGIN_CUSTOMER_ID"))
		cfg.GoogleAdsAPIVersion = firstNonEmpty(entry.GoogleAds.APIVersion, envLookup(env, "GOOGLE_ADS_API_VERSION"), DefaultGoogleAdsAPIVersion)
		hasStartupAuth := entry.GoogleAds.ClientID != "" || entry.GoogleAds.ClientSecret != "" || entry.GoogleAds.RefreshToken != "" || entry.GoogleAds.AccessToken != ""
		if hasStartupAuth {
			cfg.GoogleAdsClientID = strings.TrimSpace(entry.GoogleAds.ClientID)
			cfg.GoogleAdsClientSecret = strings.TrimSpace(entry.GoogleAds.ClientSecret)
			cfg.GoogleAdsRefreshToken = strings.TrimSpace(entry.GoogleAds.RefreshToken)
			cfg.GoogleAdsAccessToken = strings.TrimSpace(entry.GoogleAds.AccessToken)
		} else {
			cfg.GoogleAdsClientID = envLookup(env, "GOOGLE_ADS_CLIENT_ID")
			cfg.GoogleAdsClientSecret = envLookup(env, "GOOGLE_ADS_CLIENT_SECRET")
			cfg.GoogleAdsRefreshToken = envLookup(env, "GOOGLE_ADS_REFRESH_TOKEN")
			cfg.GoogleAdsAccessToken = envLookup(env, "GOOGLE_ADS_ACCESS_TOKEN")
		}
	}
	if entry.TikTok != nil {
		cfg.TikTokPixelID = strings.TrimSpace(entry.TikTok.PixelID)
		cfg.TikTokAccessToken = strings.TrimSpace(entry.TikTok.AccessToken)
		cfg.TikTokTestEventCode = firstNonEmpty(entry.TikTok.TestEventCode, envLookup(env, "TIKTOK_TEST_EVENT_CODE"))
	}

	return ResolvedDestination{
		Status:      RoutingMatchedStartup,
		StartupSlug: matchedSlug,
		MatchedBy:   matchedBy,
		Config:      cfg,
	}
}
