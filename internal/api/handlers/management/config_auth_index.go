package management

import (
	"fmt"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/watcher/synthesizer"
)

type geminiKeyWithAuthIndex struct {
	config.GeminiKey
	APIKeyFingerprint string `json:"api-key-fingerprint,omitempty"`
	AuthIndex         string `json:"auth-index,omitempty"`
}

type claudeKeyWithAuthIndex struct {
	config.ClaudeKey
	APIKeyFingerprint string `json:"api-key-fingerprint,omitempty"`
	AuthIndex         string `json:"auth-index,omitempty"`
}

type codexKeyWithAuthIndex struct {
	config.CodexKey
	APIKeyFingerprint string `json:"api-key-fingerprint,omitempty"`
	AuthIndex         string `json:"auth-index,omitempty"`
}

type vertexCompatKeyWithAuthIndex struct {
	config.VertexCompatKey
	APIKeyFingerprint string `json:"api-key-fingerprint,omitempty"`
	AuthIndex         string `json:"auth-index,omitempty"`
}

type openAICompatibilityAPIKeyWithAuthIndex struct {
	config.OpenAICompatibilityAPIKey
	APIKeyFingerprint string `json:"api-key-fingerprint,omitempty"`
	AuthIndex         string `json:"auth-index,omitempty"`
}

type openAICompatibilityWithAuthIndex struct {
	Name          string                                   `json:"name"`
	Priority      int                                      `json:"priority,omitempty"`
	Disabled      bool                                     `json:"disabled"`
	Prefix        string                                   `json:"prefix,omitempty"`
	BaseURL       string                                   `json:"base-url"`
	APIKeyEntries []openAICompatibilityAPIKeyWithAuthIndex `json:"api-key-entries,omitempty"`
	Models        []config.OpenAICompatibilityModel        `json:"models,omitempty"`
	Headers       map[string]string                        `json:"headers,omitempty"`
	AuthIndex     string                                   `json:"auth-index,omitempty"`
}

type providerAPIKeyWithAuthIndex struct {
	config.ProviderAPIKey
	APIKeyFingerprint string `json:"api-key-fingerprint,omitempty"`
	AuthIndex         string `json:"auth-index,omitempty"`
}

type providerWithAuthIndex struct {
	Name              string                        `json:"name"`
	Type              string                        `json:"type,omitempty"`
	BaseURL           string                        `json:"base-url"`
	APIKey            string                        `json:"api-key,omitempty"`
	APIKeyFingerprint string                        `json:"api-key-fingerprint,omitempty"`
	APIKeyEntries     []providerAPIKeyWithAuthIndex `json:"api-key-entries,omitempty"`
	Priority          int                           `json:"priority,omitempty"`
	Disabled          bool                          `json:"disabled,omitempty"`
	Prefix            string                        `json:"prefix,omitempty"`
	ProxyURL          string                        `json:"proxy-url,omitempty"`
	Headers           map[string]string             `json:"headers,omitempty"`
	DisableCooling    bool                          `json:"disable-cooling,omitempty"`
	Models            []config.ProviderModel        `json:"models,omitempty"`
	AuthIndex         string                        `json:"auth-index,omitempty"`
}

func (h *Handler) liveAuthIndexByID() map[string]string {
	out := map[string]string{}
	if h == nil {
		return out
	}
	h.mu.Lock()
	manager := h.authManager
	h.mu.Unlock()
	if manager == nil {
		return out
	}
	// authManager.List() returns clones, so EnsureIndex only affects these copies.
	for _, auth := range manager.List() {
		if auth == nil {
			continue
		}
		id := strings.TrimSpace(auth.ID)
		if id == "" {
			continue
		}
		idx := strings.TrimSpace(auth.Index)
		if idx == "" {
			idx = auth.EnsureIndex()
		}
		if idx == "" {
			continue
		}
		out[id] = idx
	}
	return out
}

func (h *Handler) geminiKeysWithAuthIndex() []geminiKeyWithAuthIndex {
	if h == nil {
		return nil
	}
	liveIndexByID := h.liveAuthIndexByID()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return nil
	}

	idGen := synthesizer.NewStableIDGenerator()
	out := make([]geminiKeyWithAuthIndex, len(h.cfg.GeminiKey))
	for i := range h.cfg.GeminiKey {
		entry := h.cfg.GeminiKey[i]
		rawAPIKey := entry.APIKey
		authIndex := ""
		if key := strings.TrimSpace(entry.APIKey); key != "" {
			id, _ := idGen.Next("gemini:apikey", key, entry.BaseURL)
			authIndex = liveIndexByID[id]
		}
		entry.APIKey = redactedSecret(entry.APIKey)
		entry.BaseURL = redact.URLQuery(entry.BaseURL)
		entry.ProxyURL = redact.URLQuery(entry.ProxyURL)
		entry.Headers = redact.HeaderMap(entry.Headers)
		out[i] = geminiKeyWithAuthIndex{
			GeminiKey:         entry,
			APIKeyFingerprint: secretFingerprint(rawAPIKey),
			AuthIndex:         authIndex,
		}
	}
	return out
}

func (h *Handler) claudeKeysWithAuthIndex() []claudeKeyWithAuthIndex {
	if h == nil {
		return nil
	}
	liveIndexByID := h.liveAuthIndexByID()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return nil
	}

	idGen := synthesizer.NewStableIDGenerator()
	out := make([]claudeKeyWithAuthIndex, len(h.cfg.ClaudeKey))
	for i := range h.cfg.ClaudeKey {
		entry := h.cfg.ClaudeKey[i]
		rawAPIKey := entry.APIKey
		authIndex := ""
		if key := strings.TrimSpace(entry.APIKey); key != "" {
			id, _ := idGen.Next("claude:apikey", key, entry.BaseURL)
			authIndex = liveIndexByID[id]
		}
		entry.APIKey = redactedSecret(entry.APIKey)
		entry.BaseURL = redact.URLQuery(entry.BaseURL)
		entry.ProxyURL = redact.URLQuery(entry.ProxyURL)
		entry.Headers = redact.HeaderMap(entry.Headers)
		out[i] = claudeKeyWithAuthIndex{
			ClaudeKey:         entry,
			APIKeyFingerprint: secretFingerprint(rawAPIKey),
			AuthIndex:         authIndex,
		}
	}
	return out
}

func (h *Handler) codexKeysWithAuthIndex() []codexKeyWithAuthIndex {
	if h == nil {
		return nil
	}
	liveIndexByID := h.liveAuthIndexByID()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return nil
	}

	idGen := synthesizer.NewStableIDGenerator()
	out := make([]codexKeyWithAuthIndex, len(h.cfg.CodexKey))
	for i := range h.cfg.CodexKey {
		entry := h.cfg.CodexKey[i]
		rawAPIKey := entry.APIKey
		authIndex := ""
		if key := strings.TrimSpace(entry.APIKey); key != "" {
			id, _ := idGen.Next("codex:apikey", key, entry.BaseURL)
			authIndex = liveIndexByID[id]
		}
		entry.APIKey = redactedSecret(entry.APIKey)
		entry.BaseURL = redact.URLQuery(entry.BaseURL)
		entry.ProxyURL = redact.URLQuery(entry.ProxyURL)
		entry.Headers = redact.HeaderMap(entry.Headers)
		out[i] = codexKeyWithAuthIndex{
			CodexKey:          entry,
			APIKeyFingerprint: secretFingerprint(rawAPIKey),
			AuthIndex:         authIndex,
		}
	}
	return out
}

func (h *Handler) vertexCompatKeysWithAuthIndex() []vertexCompatKeyWithAuthIndex {
	if h == nil {
		return nil
	}
	liveIndexByID := h.liveAuthIndexByID()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return nil
	}

	idGen := synthesizer.NewStableIDGenerator()
	out := make([]vertexCompatKeyWithAuthIndex, len(h.cfg.VertexCompatAPIKey))
	for i := range h.cfg.VertexCompatAPIKey {
		entry := h.cfg.VertexCompatAPIKey[i]
		rawAPIKey := entry.APIKey
		id, _ := idGen.Next("vertex:apikey", entry.APIKey, entry.BaseURL, entry.ProxyURL)
		authIndex := liveIndexByID[id]
		entry.APIKey = redactedSecret(entry.APIKey)
		entry.BaseURL = redact.URLQuery(entry.BaseURL)
		entry.ProxyURL = redact.URLQuery(entry.ProxyURL)
		entry.Headers = redact.HeaderMap(entry.Headers)
		out[i] = vertexCompatKeyWithAuthIndex{
			VertexCompatKey:   entry,
			APIKeyFingerprint: secretFingerprint(rawAPIKey),
			AuthIndex:         authIndex,
		}
	}
	return out
}

func (h *Handler) openAICompatibilityWithAuthIndex() []openAICompatibilityWithAuthIndex {
	if h == nil {
		return nil
	}
	liveIndexByID := h.liveAuthIndexByID()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return nil
	}

	normalized := normalizedOpenAICompatibilityEntries(h.cfg.OpenAICompatibility)
	out := make([]openAICompatibilityWithAuthIndex, len(normalized))
	idGen := synthesizer.NewStableIDGenerator()
	for i := range normalized {
		entry := normalized[i]
		providerName := strings.ToLower(strings.TrimSpace(entry.Name))
		if providerName == "" {
			providerName = "openai-compatibility"
		}
		idKind := fmt.Sprintf("openai-compatibility:%s", providerName)

		response := openAICompatibilityWithAuthIndex{
			Name:      entry.Name,
			Priority:  entry.Priority,
			Disabled:  entry.Disabled,
			Prefix:    entry.Prefix,
			BaseURL:   redact.URLQuery(entry.BaseURL),
			Models:    entry.Models,
			Headers:   redact.HeaderMap(entry.Headers),
			AuthIndex: "",
		}
		if len(entry.APIKeyEntries) == 0 {
			id, _ := idGen.Next(idKind, entry.BaseURL)
			response.AuthIndex = liveIndexByID[id]
		} else {
			response.APIKeyEntries = make([]openAICompatibilityAPIKeyWithAuthIndex, len(entry.APIKeyEntries))
			for j := range entry.APIKeyEntries {
				apiKeyEntry := entry.APIKeyEntries[j]
				id, _ := idGen.Next(idKind, apiKeyEntry.APIKey, entry.BaseURL, apiKeyEntry.ProxyURL)
				rawAPIKey := apiKeyEntry.APIKey
				apiKeyEntry.APIKey = redactedSecret(apiKeyEntry.APIKey)
				apiKeyEntry.ProxyURL = redact.URLQuery(apiKeyEntry.ProxyURL)
				response.APIKeyEntries[j] = openAICompatibilityAPIKeyWithAuthIndex{
					OpenAICompatibilityAPIKey: apiKeyEntry,
					APIKeyFingerprint:         secretFingerprint(rawAPIKey),
					AuthIndex:                 liveIndexByID[id],
				}
			}
		}
		out[i] = response
	}
	return out
}

func (h *Handler) providersWithAuthIndex() []providerWithAuthIndex {
	if h == nil {
		return nil
	}
	liveIndexByID := h.liveAuthIndexByID()

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil {
		return nil
	}

	normalized := normalizedProviderEntries(h.cfg.Providers)
	out := make([]providerWithAuthIndex, len(normalized))
	idGen := synthesizer.NewStableIDGenerator()
	for i := range normalized {
		entry := normalized[i]
		providerName := strings.ToLower(strings.TrimSpace(entry.Name))
		if providerName == "" {
			providerName = "openai-compatibility"
		}
		idKind := fmt.Sprintf("openai-compatibility:%s", providerName)

		response := providerWithAuthIndex{
			Name:              entry.Name,
			Type:              entry.Type,
			BaseURL:           redact.URLQuery(entry.BaseURL),
			APIKey:            redactedSecret(entry.APIKey),
			APIKeyFingerprint: secretFingerprint(entry.APIKey),
			Priority:          entry.Priority,
			Disabled:          entry.Disabled,
			Prefix:            entry.Prefix,
			ProxyURL:          redact.URLQuery(entry.ProxyURL),
			Headers:           redact.HeaderMap(entry.Headers),
			DisableCooling:    entry.DisableCooling,
			Models:            entry.Models,
			AuthIndex:         "",
		}
		if len(entry.APIKeyEntries) == 0 {
			id, _ := idGen.Next(idKind, entry.BaseURL)
			response.AuthIndex = liveIndexByID[id]
		} else {
			response.APIKeyEntries = make([]providerAPIKeyWithAuthIndex, len(entry.APIKeyEntries))
			for j := range entry.APIKeyEntries {
				apiKeyEntry := entry.APIKeyEntries[j]
				id, _ := idGen.Next(idKind, apiKeyEntry.APIKey, entry.BaseURL, apiKeyEntry.ProxyURL)
				rawAPIKey := apiKeyEntry.APIKey
				apiKeyEntry.APIKey = redactedSecret(apiKeyEntry.APIKey)
				apiKeyEntry.ProxyURL = redact.URLQuery(apiKeyEntry.ProxyURL)
				response.APIKeyEntries[j] = providerAPIKeyWithAuthIndex{
					ProviderAPIKey:    apiKeyEntry,
					APIKeyFingerprint: secretFingerprint(rawAPIKey),
					AuthIndex:         liveIndexByID[id],
				}
			}
		}
		out[i] = response
	}
	return out
}
