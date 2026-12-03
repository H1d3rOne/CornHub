package configaccess

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	sdkaccess "github.com/H1d3rOne/CornHub/v7/sdk/access"
	sdkconfig "github.com/H1d3rOne/CornHub/v7/sdk/config"
)

// Register ensures the config-access provider is available to the access manager.
func Register(cfg *sdkconfig.SDKConfig) {
	if cfg == nil {
		sdkaccess.UnregisterProvider(sdkaccess.AccessProviderTypeConfigAPIKey)
		return
	}

	registerCredentials(collectSDKCredentials(cfg))
}

// RegisterFullConfig registers downstream access keys and provider route keys.
func RegisterFullConfig(cfg *sdkconfig.Config) {
	if cfg == nil {
		sdkaccess.UnregisterProvider(sdkaccess.AccessProviderTypeConfigAPIKey)
		return
	}

	registerCredentials(collectFullConfigCredentials(cfg))
}

func registerCredentials(credentials []accessCredential) {
	if len(credentials) == 0 {
		sdkaccess.UnregisterProvider(sdkaccess.AccessProviderTypeConfigAPIKey)
		return
	}
	sdkaccess.RegisterProvider(
		sdkaccess.AccessProviderTypeConfigAPIKey,
		newProviderWithCredentials(sdkaccess.DefaultAccessProviderName, credentials),
	)
}

type routeCredential struct {
	pinnedAuthID string
	providerType string
	providerName string
}

type accessCredential struct {
	key string
	routeCredential
}

type provider struct {
	name string
	keys map[string]routeCredential
}

func newProvider(name string, keys []string) *provider {
	credentials := make([]accessCredential, 0, len(keys))
	for _, key := range keys {
		credentials = append(credentials, accessCredential{key: key})
	}
	return newProviderWithCredentials(name, credentials)
}

func newProviderWithCredentials(name string, credentials []accessCredential) *provider {
	providerName := strings.TrimSpace(name)
	if providerName == "" {
		providerName = sdkaccess.DefaultAccessProviderName
	}
	keySet := make(map[string]routeCredential, len(credentials))
	for _, credential := range credentials {
		key := strings.TrimSpace(credential.key)
		if key == "" {
			continue
		}
		keySet[key] = credential.routeCredential
	}
	return &provider{name: providerName, keys: keySet}
}

func (p *provider) Identifier() string {
	if p == nil || p.name == "" {
		return sdkaccess.DefaultAccessProviderName
	}
	return p.name
}

func (p *provider) Authenticate(_ context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if p == nil {
		return nil, sdkaccess.NewNotHandledError()
	}
	if len(p.keys) == 0 {
		return nil, sdkaccess.NewNotHandledError()
	}
	authHeader := r.Header.Get("Authorization")
	authHeaderGoogle := r.Header.Get("X-Goog-Api-Key")
	authHeaderAnthropic := r.Header.Get("X-Api-Key")
	queryKey := ""
	queryAuthToken := ""
	if r.URL != nil {
		queryKey = r.URL.Query().Get("key")
		queryAuthToken = r.URL.Query().Get("auth_token")
	}
	if authHeader == "" && authHeaderGoogle == "" && authHeaderAnthropic == "" && queryKey == "" && queryAuthToken == "" {
		return nil, sdkaccess.NewNoCredentialsError()
	}

	apiKey := extractBearerToken(authHeader)

	candidates := []struct {
		value  string
		source string
	}{
		{apiKey, "authorization"},
		{authHeaderGoogle, "x-goog-api-key"},
		{authHeaderAnthropic, "x-api-key"},
		{queryKey, "query-key"},
		{queryAuthToken, "query-auth-token"},
	}

	for _, candidate := range candidates {
		if candidate.value == "" {
			continue
		}
		if credential, ok := p.keys[candidate.value]; ok {
			metadata := map[string]string{
				"source": candidate.source,
			}
			if credential.pinnedAuthID != "" {
				metadata["pinned_auth_id"] = credential.pinnedAuthID
				metadata["provider_route"] = "true"
				if credential.providerType != "" {
					metadata["provider_type"] = credential.providerType
				}
				if credential.providerName != "" {
					metadata["provider_name"] = credential.providerName
				}
			}
			return &sdkaccess.Result{
				Provider:  p.Identifier(),
				Principal: candidate.value,
				Metadata:  metadata,
			}, nil
		}
	}

	return nil, sdkaccess.NewInvalidCredentialError()
}

func collectSDKCredentials(cfg *sdkconfig.SDKConfig) []accessCredential {
	if cfg == nil {
		return nil
	}
	keys := normalizeKeys(cfg.APIKeys)
	credentials := make([]accessCredential, 0, len(keys))
	for _, key := range keys {
		credentials = append(credentials, accessCredential{key: key})
	}
	return credentials
}

func collectFullConfigCredentials(cfg *sdkconfig.Config) []accessCredential {
	if cfg == nil {
		return nil
	}
	credentials := collectSDKCredentials(&cfg.SDKConfig)
	idGen := newStableIDGenerator()
	addRoute := func(key, pinnedAuthID, providerType, providerName string) {
		key = strings.TrimSpace(key)
		if key == "" || pinnedAuthID == "" {
			return
		}
		credentials = append(credentials, accessCredential{
			key: key,
			routeCredential: routeCredential{
				pinnedAuthID: pinnedAuthID,
				providerType: strings.TrimSpace(providerType),
				providerName: strings.TrimSpace(providerName),
			},
		})
	}

	for i := range cfg.GeminiKey {
		entry := cfg.GeminiKey[i]
		key := strings.TrimSpace(entry.APIKey)
		base := strings.TrimSpace(entry.BaseURL)
		id, _ := idGen.Next("gemini:apikey", key, base)
		addRoute(key, id, "gemini", "gemini")
	}
	for i := range cfg.ClaudeKey {
		entry := cfg.ClaudeKey[i]
		key := strings.TrimSpace(entry.APIKey)
		base := strings.TrimSpace(entry.BaseURL)
		id, _ := idGen.Next("claude:apikey", key, base)
		addRoute(key, id, "claude", "claude")
	}
	for i := range cfg.CodexKey {
		entry := cfg.CodexKey[i]
		key := strings.TrimSpace(entry.APIKey)
		id, _ := idGen.Next("codex:apikey", key, entry.BaseURL)
		addRoute(key, id, "codex", "codex")
	}
	addCompatibleRoutes := func(providers []sdkconfig.OpenAICompatibility, idKindPrefix, providerType string) {
		for _, compat := range providers {
			if compat.Disabled {
				continue
			}
			providerName := strings.ToLower(strings.TrimSpace(compat.Name))
			if providerName == "" {
				providerName = idKindPrefix
			}
			base := strings.TrimSpace(compat.BaseURL)
			idKind := fmt.Sprintf("%s:%s", idKindPrefix, providerName)
			for i := range compat.APIKeyEntries {
				entry := compat.APIKeyEntries[i]
				key := strings.TrimSpace(entry.APIKey)
				proxyURL := strings.TrimSpace(entry.ProxyURL)
				id, _ := idGen.Next(idKind, key, base, proxyURL)
				addRoute(key, id, providerType, providerName)
			}
		}
	}
	addCompatibleRoutes(cfg.OpenAICompatibleProviders(), "openai-compatibility", "openai-compatible")
	addCompatibleRoutes(cfg.AnthropicCompatibleProviders(), "anthropic-compatibility", "anthropic-compatible")
	for i := range cfg.VertexCompatAPIKey {
		entry := cfg.VertexCompatAPIKey[i]
		key := strings.TrimSpace(entry.APIKey)
		base := strings.TrimSpace(entry.BaseURL)
		proxyURL := strings.TrimSpace(entry.ProxyURL)
		id, _ := idGen.Next("vertex:apikey", key, base, proxyURL)
		addRoute(key, id, "vertex", "vertex")
	}

	return credentials
}

type stableIDGenerator struct {
	counters map[string]int
}

func newStableIDGenerator() *stableIDGenerator {
	return &stableIDGenerator{counters: make(map[string]int)}
}

func (g *stableIDGenerator) Next(kind string, parts ...string) (string, string) {
	if g == nil {
		return kind + ":000000000000", "000000000000"
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(kind))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		_, _ = hasher.Write([]byte{0})
		_, _ = hasher.Write([]byte(trimmed))
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if len(digest) < 12 {
		digest = fmt.Sprintf("%012s", digest)
	}
	short := digest[:12]
	key := kind + ":" + short
	index := g.counters[key]
	g.counters[key] = index + 1
	if index > 0 {
		short = fmt.Sprintf("%s-%d", short, index)
	}
	return fmt.Sprintf("%s:%s", kind, short), short
}

func extractBearerToken(header string) string {
	if header == "" {
		return ""
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 {
		return header
	}
	if strings.ToLower(parts[0]) != "bearer" {
		return header
	}
	return strings.TrimSpace(parts[1])
}

func normalizeKeys(keys []string) []string {
	if len(keys) == 0 {
		return nil
	}
	normalized := make([]string, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey == "" {
			continue
		}
		if _, exists := seen[trimmedKey]; exists {
			continue
		}
		seen[trimmedKey] = struct{}{}
		normalized = append(normalized, trimmedKey)
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
}
