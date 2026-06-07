package egress

import (
	"net/url"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	cornhubauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
	"github.com/H1d3rOne/CornHub/v7/sdk/proxyutil"
)

var defaultProviderAllowedHosts = []string{
	"api.anthropic.com",
	"api.openai.com",
	"auth.openai.com",
	"chatgpt.com",
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"*-aiplatform.googleapis.com",
	"us-central1-aiplatform.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.sandbox.googleapis.com",
	"oauth2.googleapis.com",
	"www.googleapis.com",
	"api.x.ai",
	"auth.x.ai",
	"api.kimi.com",
	"auth.kimi.com",
}

// ProviderEvalOptions builds egress policy inputs for provider HTTP and
// websocket calls from runtime credential and gateway configuration.
func ProviderEvalOptions(cfg *config.Config, auth *cornhubauth.Auth, targetKind string) EvalOptions {
	opts := EvalOptions{
		Mode:               modeFromConfig(cfg),
		TargetKind:         targetKind,
		ProviderID:         providerIDFromAuth(auth),
		CredentialID:       credentialIDFromAuth(auth),
		AllowedHosts:       ProviderAllowedHosts(cfg, auth),
		AllowedSchemes:     allowedSchemesFromConfig(cfg, targetKind),
		DenyPrivateNetwork: cfg != nil && cfg.Security.Egress.DenyPrivateNetwork,
		DenyMetadata:       cfg != nil && cfg.Security.Egress.DenyMetadata,
		DenyUnregistered:   cfg != nil && cfg.Security.Egress.DenyUnregistered,
	}
	proxyURL, proxyRef, viaProxy := ProviderProxyInfo(cfg, auth)
	opts.ProxyURL = proxyURL
	opts.ProxyRef = proxyRef
	opts.ViaProxy = viaProxy
	return opts
}

// ProviderAllowedHosts returns the effective provider host allowlist, including
// operator policy, credential-bound base URLs, configured providers, and built-in
// first-party provider hosts.
func ProviderAllowedHosts(cfg *config.Config, auth *cornhubauth.Auth) []string {
	hosts := make([]string, 0, 16)
	if cfg != nil {
		hosts = append(hosts, cfg.Security.Egress.AllowedHosts...)
	}
	if auth != nil && auth.Attributes != nil {
		hosts = appendHostFromURL(hosts, auth.Attributes["base_url"])
	}
	if cfg != nil {
		for i := range cfg.GeminiKey {
			hosts = appendHostFromURL(hosts, cfg.GeminiKey[i].BaseURL)
		}
		for i := range cfg.CodexKey {
			hosts = appendHostFromURL(hosts, cfg.CodexKey[i].BaseURL)
		}
		for i := range cfg.ClaudeKey {
			hosts = appendHostFromURL(hosts, cfg.ClaudeKey[i].BaseURL)
		}
		for i := range cfg.OpenAICompatibility {
			hosts = appendHostFromURL(hosts, cfg.OpenAICompatibility[i].BaseURL)
		}
		for i := range cfg.Providers {
			hosts = appendHostFromURL(hosts, cfg.Providers[i].BaseURL)
		}
		for i := range cfg.VertexCompatAPIKey {
			hosts = appendHostFromURL(hosts, cfg.VertexCompatAPIKey[i].BaseURL)
		}
	}
	hosts = append(hosts, defaultProviderAllowedHosts...)
	return uniqueNonEmptyStrings(hosts)
}

// ProviderProxyInfo returns the selected proxy target facts without exposing
// proxy credentials. Invalid or direct settings are not treated as proxy egress.
func ProviderProxyInfo(cfg *config.Config, auth *cornhubauth.Auth) (proxyURL, proxyRef string, viaProxy bool) {
	raw, source := providerProxySetting(cfg, auth)
	if raw == "" {
		return "", "", false
	}
	setting, errParse := proxyutil.Parse(raw)
	if errParse != nil || setting.Mode != proxyutil.ModeProxy {
		return "", "", false
	}
	return raw, source, true
}

func providerProxySetting(cfg *config.Config, auth *cornhubauth.Auth) (string, string) {
	if auth != nil {
		if raw := strings.TrimSpace(auth.ProxyURL); raw != "" {
			return raw, proxyRefFor("auth", raw)
		}
	}
	if cfg != nil {
		if raw := strings.TrimSpace(cfg.ProxyURL); raw != "" {
			return raw, proxyRefFor("config", raw)
		}
	}
	return "", ""
}

func proxyRefFor(source, raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(raw), "pool:") {
		return "proxy_" + redact.Fingerprint(raw)
	}
	if source == "" {
		source = "configured"
	}
	return source + "_proxy"
}

func modeFromConfig(cfg *config.Config) Mode {
	if cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.Security.Mode), string(ModeEnforce)) {
		return ModeEnforce
	}
	return ModeMonitor
}

func allowedSchemesFromConfig(cfg *config.Config, targetKind string) []string {
	if cfg != nil && len(cfg.Security.Egress.AllowedSchemes) > 0 {
		return uniqueNonEmptyStrings(cfg.Security.Egress.AllowedSchemes)
	}
	if targetKind == TargetKindProviderWebSocket {
		return []string{"wss"}
	}
	return nil
}

func providerIDFromAuth(auth *cornhubauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Attributes != nil {
		if providerKey := strings.TrimSpace(auth.Attributes["provider_key"]); providerKey != "" {
			return strings.ToLower(providerKey)
		}
		if compatName := strings.TrimSpace(auth.Attributes["compat_name"]); compatName != "" {
			return strings.ToLower(compatName)
		}
	}
	return strings.ToLower(strings.TrimSpace(auth.Provider))
}

func credentialIDFromAuth(auth *cornhubauth.Auth) string {
	if auth == nil {
		return ""
	}
	if value := strings.TrimSpace(auth.Index); value != "" {
		return value
	}
	if value := strings.TrimSpace(auth.ID); value != "" {
		return value
	}
	if auth.Attributes != nil {
		if apiKey := strings.TrimSpace(auth.Attributes["api_key"]); apiKey != "" {
			return redact.Fingerprint(apiKey)
		}
		if baseURL := strings.TrimSpace(auth.Attributes["base_url"]); baseURL != "" {
			return redact.Fingerprint(baseURL)
		}
	}
	return ""
}

func appendHostFromURL(hosts []string, raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return hosts
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
		return append(hosts, parsed.Hostname())
	}
	if !strings.Contains(raw, "://") {
		if parsed, err := url.Parse("https://" + raw); err == nil && parsed.Hostname() != "" {
			return append(hosts, parsed.Hostname())
		}
	}
	return hosts
}

func uniqueNonEmptyStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
