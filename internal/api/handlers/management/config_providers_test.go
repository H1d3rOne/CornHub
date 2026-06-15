package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/gin-gonic/gin"
)

func TestPutProvidersSanitizesEntries(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg:            &config.Config{},
		configFilePath: writeTestConfigFile(t),
	}

	body := `[
		{
			"name": " openrouter ",
			"type": "openai",
			"base-url": " https://openrouter.ai/api/v1 ",
			"api-key": " sk-or-v1-test ",
			"proxy-url": " direct ",
			"headers": {" HTTP-Referer ": " https://example.com "},
			"models": [{"name": " anthropic/claude-sonnet-4 ", "alias": " sonnet "}]
		},
		{
			"name": "invalid",
			"type": "native",
			"base-url": "https://invalid.example",
			"api-key": "ignored"
		}
	]`
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/providers", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")

	h.PutProviders(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := len(h.cfg.Providers); got != 1 {
		t.Fatalf("providers len = %d, want 1", got)
	}
	entry := h.cfg.Providers[0]
	if entry.Name != "openrouter" || entry.Type != config.ProviderProtocolOpenAICompatible || entry.BaseURL != "https://openrouter.ai/api/v1" {
		t.Fatalf("provider not sanitized: %#v", entry)
	}
	if len(entry.APIKeyEntries) != 1 || entry.APIKeyEntries[0].APIKey != "sk-or-v1-test" || entry.APIKeyEntries[0].ProxyURL != "direct" {
		t.Fatalf("api key entries not normalized: %#v", entry.APIKeyEntries)
	}
	if entry.Headers["HTTP-Referer"] != "https://example.com" {
		t.Fatalf("headers not normalized: %#v", entry.Headers)
	}
	if len(entry.Models) != 1 || entry.Models[0].Name != "anthropic/claude-sonnet-4" || entry.Models[0].Alias != "sonnet" {
		t.Fatalf("models not normalized: %#v", entry.Models)
	}
}

func TestPatchProvidersUpdatesEntry(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			Providers: []config.Provider{
				{
					Name:    "openrouter",
					Type:    config.ProviderProtocolOpenAICompatible,
					BaseURL: "https://openrouter.ai/api/v1",
					APIKey:  "old-key",
				},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	body := `{
		"name": "openrouter",
		"value": {
			"base-url": "https://new.example/v1",
			"api-key-entries": [{"api-key": "new-key"}],
			"disable-cooling": true,
			"models": [{"name": "upstream-model", "alias": "client-model"}]
		}
	}`
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPatch, "/v0/management/providers", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")

	h.PatchProviders(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := len(h.cfg.Providers); got != 1 {
		t.Fatalf("providers len = %d, want 1", got)
	}
	entry := h.cfg.Providers[0]
	if entry.BaseURL != "https://new.example/v1" {
		t.Fatalf("base-url = %q, want updated value", entry.BaseURL)
	}
	if len(entry.APIKeyEntries) != 1 || entry.APIKeyEntries[0].APIKey != "new-key" {
		t.Fatalf("unexpected api-key-entries: %#v", entry.APIKeyEntries)
	}
	if !entry.DisableCooling {
		t.Fatal("expected disable-cooling to be updated")
	}
	if len(entry.Models) != 1 || entry.Models[0].Alias != "client-model" {
		t.Fatalf("unexpected models: %#v", entry.Models)
	}
}

func TestGetProvidersIncludesDisableCooling(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			Providers: []config.Provider{
				{
					Name:           "openrouter",
					Type:           config.ProviderProtocolOpenAICompatible,
					BaseURL:        "https://openrouter.ai/api/v1",
					APIKey:         "key",
					DisableCooling: true,
				},
			},
		},
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/providers", nil)

	h.GetProviders(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"disable-cooling":true`) {
		t.Fatalf("expected disable-cooling in response, got %s", rec.Body.String())
	}
}

func TestGetProvidersReturnsAPIKeysAndSanitizesOtherCredentials(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			Providers: []config.Provider{
				{
					Name:     "openrouter",
					Type:     config.ProviderProtocolOpenAICompatible,
					BaseURL:  "https://openrouter.ai/api/v1?api_key=query-secret",
					APIKey:   "provider-secret",
					ProxyURL: "http://user:proxy-secret@proxy.example.test:8080",
					Headers:  map[string]string{"Authorization": "Bearer header-secret"},
					APIKeyEntries: []config.ProviderAPIKey{
						{APIKey: "entry-secret", ProxyURL: "http://user:entry-proxy-secret@proxy.example.test:8080"},
					},
				},
			},
		},
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/providers", nil)

	h.GetProviders(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	bodyText := rec.Body.String()
	for _, leaked := range []string{"query-secret", "proxy-secret", "entry-proxy-secret", "header-secret"} {
		if strings.Contains(bodyText, leaked) {
			t.Fatalf("providers response leaked %q: %s", leaked, bodyText)
		}
	}
	var payload struct {
		Providers []providerWithAuthIndex `json:"providers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.Providers) != 1 {
		t.Fatalf("providers len = %d, want 1", len(payload.Providers))
	}
	entry := payload.Providers[0]
	if entry.APIKey != "provider-secret" || entry.APIKeyFingerprint != secretFingerprint("provider-secret") {
		t.Fatalf("top-level key response mismatch: %+v", entry)
	}
	if len(entry.APIKeyEntries) != 1 || entry.APIKeyEntries[0].APIKey != "entry-secret" || entry.APIKeyEntries[0].APIKeyFingerprint != secretFingerprint("entry-secret") {
		t.Fatalf("api-key-entries response mismatch: %+v", entry.APIKeyEntries)
	}
}

func TestProviderKeyEndpointsReturnRawAPIKeys(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			OpenAICompatibility: []config.OpenAICompatibility{
				{
					Name:    "openai-compatible",
					BaseURL: "https://openai.example.test/v1",
					APIKeyEntries: []config.OpenAICompatibilityAPIKey{
						{APIKey: "openai-entry-secret", ProxyURL: "direct"},
					},
				},
			},
			GeminiKey: []config.GeminiKey{
				{APIKey: "gemini-secret", BaseURL: "https://gemini.example.test"},
			},
			ClaudeKey: []config.ClaudeKey{
				{APIKey: "claude-secret", BaseURL: "https://claude.example.test"},
			},
			CodexKey: []config.CodexKey{
				{APIKey: "codex-secret", BaseURL: "https://codex.example.test"},
			},
			VertexCompatAPIKey: []config.VertexCompatKey{
				{APIKey: "vertex-secret", BaseURL: "https://vertex.example.test"},
			},
			Providers: []config.Provider{
				{
					Name:    "generic",
					Type:    config.ProviderProtocolOpenAICompatible,
					BaseURL: "https://generic.example.test/v1",
					APIKey:  "generic-top-level-secret",
					APIKeyEntries: []config.ProviderAPIKey{
						{APIKey: "generic-entry-secret", ProxyURL: "direct"},
					},
				},
			},
		},
	}

	cases := []struct {
		name string
		call func(*gin.Context)
		want []string
	}{
		{name: "openai compatibility", call: h.GetOpenAICompat, want: []string{"openai-entry-secret"}},
		{name: "gemini", call: h.GetGeminiKeys, want: []string{"gemini-secret"}},
		{name: "claude", call: h.GetClaudeKeys, want: []string{"claude-secret"}},
		{name: "codex", call: h.GetCodexKeys, want: []string{"codex-secret"}},
		{name: "vertex", call: h.GetVertexCompatKeys, want: []string{"vertex-secret"}},
		{name: "generic providers", call: h.GetProviders, want: []string{"generic-top-level-secret", "generic-entry-secret"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/provider-key-endpoint", nil)

			tc.call(c)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
			}
			bodyText := rec.Body.String()
			for _, want := range tc.want {
				if !strings.Contains(bodyText, want) {
					t.Fatalf("response missing raw key %q: %s", want, bodyText)
				}
			}
			if strings.Contains(bodyText, "[REDACTED]") {
				t.Fatalf("response still contains redaction mask: %s", bodyText)
			}
		})
	}
}

func TestPutProvidersPreservesRedactedExistingSecrets(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			Providers: []config.Provider{
				{
					Name:    "openrouter",
					Type:    config.ProviderProtocolOpenAICompatible,
					BaseURL: "https://openrouter.ai/api/v1",
					APIKey:  "provider-secret",
					APIKeyEntries: []config.ProviderAPIKey{
						{APIKey: "entry-secret", ProxyURL: "direct"},
					},
					Models: []config.ProviderModel{{Name: "upstream", Alias: "client"}},
				},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	body := `[
		{
			"name":"openrouter",
			"type":"openai-compatible",
			"base-url":"https://openrouter.ai/api/v1",
			"api-key":"[REDACTED]",
			"api-key-entries":[{"api-key":"[REDACTED]","proxy-url":"direct"}],
			"models":[{"name":"upstream","alias":"client"}]
		}
	]`
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/providers", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")

	h.PutProviders(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(h.cfg.Providers) != 1 {
		t.Fatalf("providers len = %d, want 1", len(h.cfg.Providers))
	}
	entry := h.cfg.Providers[0]
	if entry.APIKey != "provider-secret" {
		t.Fatalf("api-key = %q, want preserved top-level secret", entry.APIKey)
	}
	if len(entry.APIKeyEntries) != 1 || entry.APIKeyEntries[0].APIKey != "entry-secret" {
		t.Fatalf("api-key-entries = %#v, want preserved entry secret", entry.APIKeyEntries)
	}
}

func TestDeleteProvidersDeletesByName(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			Providers: []config.Provider{
				{Name: "openrouter", Type: config.ProviderProtocolOpenAICompatible, BaseURL: "https://openrouter.ai/api/v1", APIKey: "key"},
				{Name: "other", Type: config.ProviderProtocolOpenAICompatible, BaseURL: "https://other.example/v1", APIKey: "key"},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/providers?name=openrouter", nil)

	h.DeleteProviders(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := len(h.cfg.Providers); got != 1 {
		t.Fatalf("providers len = %d, want 1", got)
	}
	if h.cfg.Providers[0].Name != "other" {
		t.Fatalf("remaining provider = %q, want other", h.cfg.Providers[0].Name)
	}
}
