package config

import (
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/registry"
)

const (
	ProviderProtocolOpenAICompatible    = "openai-compatible"
	ProviderProtocolAnthropicCompatible = "anthropic-compatible"
)

// Provider defines a config-driven upstream provider using the unified
// compatibility format shared by OpenAI-compatible and Anthropic-compatible
// upstream APIs.
type Provider struct {
	Name    string `yaml:"name" json:"name"`
	Type    string `yaml:"type,omitempty" json:"type,omitempty"`
	BaseURL string `yaml:"base-url" json:"base-url"`

	APIKey        string           `yaml:"api-key,omitempty" json:"api-key,omitempty"`
	APIKeyEntries []ProviderAPIKey `yaml:"api-key-entries,omitempty" json:"api-key-entries,omitempty"`

	Priority       int               `yaml:"priority,omitempty" json:"priority,omitempty"`
	Disabled       bool              `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	Prefix         string            `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	ProxyURL       string            `yaml:"proxy-url,omitempty" json:"proxy-url,omitempty"`
	Headers        map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	DisableCooling bool              `yaml:"disable-cooling,omitempty" json:"disable-cooling,omitempty"`
	Models         []ProviderModel   `yaml:"models" json:"models"`
}

// ProviderAPIKey configures one credential for a generic provider.
type ProviderAPIKey struct {
	APIKey   string `yaml:"api-key" json:"api-key"`
	ProxyURL string `yaml:"proxy-url,omitempty" json:"proxy-url,omitempty"`
}

// ProviderModel maps a client-facing alias to an upstream model name.
type ProviderModel struct {
	Name     string                    `yaml:"name" json:"name"`
	Alias    string                    `yaml:"alias" json:"alias"`
	Image    bool                      `yaml:"image,omitempty" json:"image,omitempty"`
	Thinking *registry.ThinkingSupport `yaml:"thinking,omitempty" json:"thinking,omitempty"`
}

func (m ProviderModel) GetName() string  { return m.Name }
func (m ProviderModel) GetAlias() string { return m.Alias }

// SanitizeProviders normalizes generic provider definitions and drops entries
// that cannot produce an actionable upstream configuration.
func (cfg *Config) SanitizeProviders() {
	if cfg == nil || len(cfg.Providers) == 0 {
		return
	}
	out := make([]Provider, 0, len(cfg.Providers))
	for i := range cfg.Providers {
		entry := cfg.Providers[i]
		entry.Name = strings.TrimSpace(entry.Name)
		entry.Type = normalizeProviderType(entry.Type)
		entry.Prefix = normalizeModelPrefix(entry.Prefix)
		entry.BaseURL = strings.TrimSpace(entry.BaseURL)
		entry.APIKey = strings.TrimSpace(entry.APIKey)
		entry.ProxyURL = strings.TrimSpace(entry.ProxyURL)
		entry.Headers = NormalizeHeaders(entry.Headers)
		entry.APIKeyEntries = normalizeProviderAPIKeys(entry.APIKeyEntries)
		if entry.APIKey != "" && len(entry.APIKeyEntries) == 0 {
			entry.APIKeyEntries = []ProviderAPIKey{{
				APIKey:   entry.APIKey,
				ProxyURL: entry.ProxyURL,
			}}
		}
		if entry.Name == "" || entry.BaseURL == "" || !providerTypeIsSupported(entry.Type) {
			continue
		}
		entry.Models = normalizeProviderModels(entry.Models)
		out = append(out, entry)
	}
	cfg.Providers = out
}

func normalizeProviderType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "openai", "openai-compatible", "openai_compatible", "openai-compatibility", "openai_compatibility":
		return ProviderProtocolOpenAICompatible
	case "anthropic", "anthropic-compatible", "anthropic_compatible", "claude", "claude-compatible", "claude_compatible":
		return ProviderProtocolAnthropicCompatible
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func providerTypeIsOpenAICompatible(value string) bool {
	return normalizeProviderType(value) == ProviderProtocolOpenAICompatible
}

func providerTypeIsAnthropicCompatible(value string) bool {
	return normalizeProviderType(value) == ProviderProtocolAnthropicCompatible
}

func providerTypeIsSupported(value string) bool {
	switch normalizeProviderType(value) {
	case ProviderProtocolOpenAICompatible, ProviderProtocolAnthropicCompatible:
		return true
	default:
		return false
	}
}

func normalizeProviderAPIKeys(entries []ProviderAPIKey) []ProviderAPIKey {
	if len(entries) == 0 {
		return nil
	}
	out := entries[:0]
	for i := range entries {
		entry := entries[i]
		entry.APIKey = strings.TrimSpace(entry.APIKey)
		entry.ProxyURL = strings.TrimSpace(entry.ProxyURL)
		if entry.APIKey == "" {
			continue
		}
		out = append(out, entry)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeProviderModels(models []ProviderModel) []ProviderModel {
	if len(models) == 0 {
		return nil
	}
	out := models[:0]
	for i := range models {
		model := models[i]
		model.Name = strings.TrimSpace(model.Name)
		model.Alias = strings.TrimSpace(model.Alias)
		if model.Name == "" && model.Alias == "" {
			continue
		}
		out = append(out, model)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// OpenAICompatibleProviders returns both the legacy openai-compatibility entries
// and the generic providers that use an OpenAI-compatible upstream protocol.
func (cfg *Config) OpenAICompatibleProviders() []OpenAICompatibility {
	if cfg == nil {
		return nil
	}
	out := make([]OpenAICompatibility, 0, len(cfg.OpenAICompatibility)+len(cfg.Providers))
	out = append(out, cfg.OpenAICompatibility...)
	for i := range cfg.Providers {
		if compat, ok := cfg.Providers[i].compatibleConfig(ProviderProtocolOpenAICompatible); ok {
			out = append(out, compat)
		}
	}
	return out
}

// AnthropicCompatibleProviders returns generic providers that use an
// Anthropic-compatible upstream protocol while keeping the same unified provider
// config shape used by OpenAI-compatible providers.
func (cfg *Config) AnthropicCompatibleProviders() []OpenAICompatibility {
	if cfg == nil {
		return nil
	}
	out := make([]OpenAICompatibility, 0, len(cfg.Providers))
	for i := range cfg.Providers {
		if compat, ok := cfg.Providers[i].compatibleConfig(ProviderProtocolAnthropicCompatible); ok {
			out = append(out, compat)
		}
	}
	return out
}

func (p Provider) openAICompatibility() (OpenAICompatibility, bool) {
	return p.compatibleConfig(ProviderProtocolOpenAICompatible)
}

func (p Provider) compatibleConfig(protocol string) (OpenAICompatibility, bool) {
	protocol = normalizeProviderType(protocol)
	if protocol == "" {
		protocol = ProviderProtocolOpenAICompatible
	}
	if p.Disabled || normalizeProviderType(p.Type) != protocol {
		return OpenAICompatibility{}, false
	}
	name := strings.TrimSpace(p.Name)
	baseURL := strings.TrimSpace(p.BaseURL)
	if name == "" || baseURL == "" {
		return OpenAICompatibility{}, false
	}
	entries := make([]OpenAICompatibilityAPIKey, 0, len(p.APIKeyEntries))
	apiKeyEntries := p.APIKeyEntries
	if len(apiKeyEntries) == 0 && strings.TrimSpace(p.APIKey) != "" {
		apiKeyEntries = []ProviderAPIKey{{
			APIKey:   p.APIKey,
			ProxyURL: p.ProxyURL,
		}}
	}
	for i := range apiKeyEntries {
		key := strings.TrimSpace(apiKeyEntries[i].APIKey)
		if key == "" {
			continue
		}
		entries = append(entries, OpenAICompatibilityAPIKey{
			APIKey:   key,
			ProxyURL: strings.TrimSpace(apiKeyEntries[i].ProxyURL),
		})
	}
	models := make([]OpenAICompatibilityModel, 0, len(p.Models))
	for i := range p.Models {
		model := p.Models[i]
		models = append(models, OpenAICompatibilityModel{
			Name:     strings.TrimSpace(model.Name),
			Alias:    strings.TrimSpace(model.Alias),
			Image:    model.Image,
			Thinking: model.Thinking,
		})
	}
	return OpenAICompatibility{
		Name:           name,
		Priority:       p.Priority,
		Disabled:       p.Disabled,
		Prefix:         p.Prefix,
		BaseURL:        baseURL,
		APIKeyEntries:  entries,
		Models:         models,
		Headers:        p.Headers,
		DisableCooling: p.DisableCooling,
	}, true
}
