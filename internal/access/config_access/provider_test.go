package configaccess

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	sdkaccess "github.com/H1d3rOne/CornHub/v7/sdk/access"
	sdkconfig "github.com/H1d3rOne/CornHub/v7/sdk/config"
)

func TestAuthenticateTopLevelKeyDoesNotPinAuth(t *testing.T) {
	cfg := &sdkconfig.Config{}
	cfg.APIKeys = []string{"sk-downstream"}
	provider := newProviderWithCredentials(sdkaccess.DefaultAccessProviderName, collectFullConfigCredentials(cfg))

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer sk-downstream")
	result, authErr := provider.Authenticate(context.Background(), req)
	if authErr != nil {
		t.Fatalf("Authenticate returned error: %v", authErr)
	}
	if result == nil {
		t.Fatal("Authenticate returned nil result")
	}
	if got := result.Metadata["pinned_auth_id"]; got != "" {
		t.Fatalf("pinned_auth_id = %q, want empty for top-level key", got)
	}
	if got := result.Metadata["provider_route"]; got != "" {
		t.Fatalf("provider_route = %q, want empty for top-level key", got)
	}
}

func TestAuthenticateOpenAIProviderKeyPinsAuth(t *testing.T) {
	cfg := &sdkconfig.Config{}
	cfg.OpenAICompatibility = []sdkconfig.OpenAICompatibility{{
		Name:    "Moonshot",
		BaseURL: "https://moon.example/v1",
		APIKeyEntries: []sdkconfig.OpenAICompatibilityAPIKey{{
			APIKey:   "sk-provider",
			ProxyURL: "pool:moon",
		}},
	}}
	provider := newProviderWithCredentials(sdkaccess.DefaultAccessProviderName, collectFullConfigCredentials(cfg))

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer sk-provider")
	result, authErr := provider.Authenticate(context.Background(), req)
	if authErr != nil {
		t.Fatalf("Authenticate returned error: %v", authErr)
	}
	wantID, _ := newStableIDGenerator().Next("openai-compatibility:moonshot", "sk-provider", "https://moon.example/v1", "pool:moon")
	if got := result.Metadata["pinned_auth_id"]; got != wantID {
		t.Fatalf("pinned_auth_id = %q, want %q", got, wantID)
	}
	if got := result.Metadata["provider_route"]; got != "true" {
		t.Fatalf("provider_route = %q, want true", got)
	}
	if got := result.Metadata["provider_type"]; got != "openai-compatible" {
		t.Fatalf("provider_type = %q, want openai-compatible", got)
	}
	if got := result.Metadata["provider_name"]; got != "moonshot" {
		t.Fatalf("provider_name = %q, want moonshot", got)
	}
}

func TestAuthenticateClaudeProviderKeyPinsAuth(t *testing.T) {
	cfg := &sdkconfig.Config{}
	cfg.ClaudeKey = []sdkconfig.ClaudeKey{{
		APIKey:  "sk-ant",
		BaseURL: "https://anthropic.example",
	}}
	provider := newProviderWithCredentials(sdkaccess.DefaultAccessProviderName, collectFullConfigCredentials(cfg))

	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("X-Api-Key", "sk-ant")
	result, authErr := provider.Authenticate(context.Background(), req)
	if authErr != nil {
		t.Fatalf("Authenticate returned error: %v", authErr)
	}
	wantID, _ := newStableIDGenerator().Next("claude:apikey", "sk-ant", "https://anthropic.example")
	if got := result.Metadata["pinned_auth_id"]; got != wantID {
		t.Fatalf("pinned_auth_id = %q, want %q", got, wantID)
	}
	if got := result.Metadata["provider_type"]; got != "claude" {
		t.Fatalf("provider_type = %q, want claude", got)
	}
}
