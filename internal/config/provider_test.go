package config

import "testing"

func TestSanitizeProviders(t *testing.T) {
	cfg := &Config{
		Providers: []Provider{
			{
				Name:     " openrouter ",
				Type:     "openai",
				BaseURL:  " https://openrouter.ai/api/v1 ",
				APIKey:   " provider-key ",
				ProxyURL: " http://proxy.local ",
				Prefix:   " team-a/ ",
				Headers:  map[string]string{" X-Custom ": " value "},
				Models: []ProviderModel{
					{Name: " anthropic/claude-sonnet-4 ", Alias: " sonnet "},
					{},
				},
			},
			{
				Name:    "missing-base",
				Type:    ProviderProtocolOpenAICompatible,
				BaseURL: "",
				APIKey:  "key",
			},
			{
				Name:    "unsupported",
				Type:    "claude-native",
				BaseURL: "https://example.com",
				APIKey:  "key",
			},
			{
				Name:    "multi",
				Type:    "openai_compatibility",
				BaseURL: "https://multi.example",
				APIKeyEntries: []ProviderAPIKey{
					{APIKey: " key-1 ", ProxyURL: " direct "},
					{APIKey: "  "},
					{APIKey: " key-2 "},
				},
			},
		},
	}

	cfg.SanitizeProviders()

	if len(cfg.Providers) != 2 {
		t.Fatalf("expected 2 valid providers, got %d", len(cfg.Providers))
	}

	first := cfg.Providers[0]
	if first.Name != "openrouter" {
		t.Fatalf("expected trimmed name, got %q", first.Name)
	}
	if first.Type != ProviderProtocolOpenAICompatible {
		t.Fatalf("expected normalized type, got %q", first.Type)
	}
	if first.BaseURL != "https://openrouter.ai/api/v1" {
		t.Fatalf("expected trimmed base url, got %q", first.BaseURL)
	}
	if len(first.APIKeyEntries) != 1 || first.APIKeyEntries[0].APIKey != "provider-key" || first.APIKeyEntries[0].ProxyURL != "http://proxy.local" {
		t.Fatalf("expected api-key to be migrated to one entry, got %#v", first.APIKeyEntries)
	}
	if first.Prefix != "team-a" {
		t.Fatalf("expected normalized prefix, got %q", first.Prefix)
	}
	if first.Headers["X-Custom"] != "value" {
		t.Fatalf("expected normalized header, got %#v", first.Headers)
	}
	if len(first.Models) != 1 || first.Models[0].Name != "anthropic/claude-sonnet-4" || first.Models[0].Alias != "sonnet" {
		t.Fatalf("expected normalized model list, got %#v", first.Models)
	}

	second := cfg.Providers[1]
	if second.Name != "multi" {
		t.Fatalf("expected second provider multi, got %q", second.Name)
	}
	if len(second.APIKeyEntries) != 2 {
		t.Fatalf("expected blank api key entry to be dropped, got %#v", second.APIKeyEntries)
	}
	if second.APIKeyEntries[0].ProxyURL != "direct" {
		t.Fatalf("expected trimmed proxy url, got %q", second.APIKeyEntries[0].ProxyURL)
	}
}

func TestOpenAICompatibleProvidersIncludesLegacyAndGeneric(t *testing.T) {
	cfg := &Config{
		OpenAICompatibility: []OpenAICompatibility{
			{Name: "legacy", BaseURL: "https://legacy.example"},
		},
		Providers: []Provider{
			{
				Name:    "openrouter",
				Type:    ProviderProtocolOpenAICompatible,
				BaseURL: "https://openrouter.ai/api/v1",
				APIKeyEntries: []ProviderAPIKey{
					{APIKey: "provider-key"},
				},
				Headers: map[string]string{"HTTP-Referer": "https://example.com"},
				Models: []ProviderModel{
					{Name: "anthropic/claude-sonnet-4", Alias: "claude-sonnet-4"},
				},
			},
			{
				Name:     "disabled",
				Type:     ProviderProtocolOpenAICompatible,
				BaseURL:  "https://disabled.example",
				Disabled: true,
				APIKey:   "ignored",
			},
			{
				Name:     "single-key",
				BaseURL:  "https://single.example/v1",
				APIKey:   " single-provider-key ",
				ProxyURL: " direct ",
			},
		},
	}

	compat := cfg.OpenAICompatibleProviders()
	if len(compat) != 3 {
		t.Fatalf("expected legacy and two enabled generic providers, got %d", len(compat))
	}
	if compat[0].Name != "legacy" {
		t.Fatalf("expected legacy provider first, got %q", compat[0].Name)
	}
	generic := compat[1]
	if generic.Name != "openrouter" {
		t.Fatalf("expected generic provider name, got %q", generic.Name)
	}
	if generic.BaseURL != "https://openrouter.ai/api/v1" {
		t.Fatalf("unexpected generic base url: %q", generic.BaseURL)
	}
	if len(generic.APIKeyEntries) != 1 || generic.APIKeyEntries[0].APIKey != "provider-key" {
		t.Fatalf("unexpected generic api key entries: %#v", generic.APIKeyEntries)
	}
	if generic.Headers["HTTP-Referer"] != "https://example.com" {
		t.Fatalf("expected headers to be propagated, got %#v", generic.Headers)
	}
	if len(generic.Models) != 1 || generic.Models[0].Alias != "claude-sonnet-4" {
		t.Fatalf("expected models to be propagated, got %#v", generic.Models)
	}

	single := compat[2]
	if single.Name != "single-key" {
		t.Fatalf("expected single-key provider, got %q", single.Name)
	}
	if len(single.APIKeyEntries) != 1 || single.APIKeyEntries[0].APIKey != "single-provider-key" {
		t.Fatalf("expected api-key fallback to be propagated, got %#v", single.APIKeyEntries)
	}
	if single.APIKeyEntries[0].ProxyURL != "direct" {
		t.Fatalf("expected proxy-url fallback to be propagated, got %q", single.APIKeyEntries[0].ProxyURL)
	}
}
