package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestPutProvidersSanitizesEntries(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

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
	gin.SetMode(gin.TestMode)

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
	gin.SetMode(gin.TestMode)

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

func TestDeleteProvidersDeletesByName(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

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
