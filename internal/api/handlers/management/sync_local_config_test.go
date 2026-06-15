package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/pelletier/go-toml/v2"
)

func TestGetLocalConfigStatusCodex(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/local-config-status?target=codex", nil)

	h := &Handler{}
	h.GetLocalConfigStatus(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var body localConfigStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	wantPath := filepath.Join(home, ".codex", "config.toml")
	if body.Target != "codex" || body.Exists || body.Path != wantPath {
		t.Fatalf("unexpected status: %#v, want missing %s", body, wantPath)
	}
}

func TestSyncLocalConfigCodexFailsWhenConfigMissing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/sync-local-config", strings.NewReader(`{"target":"codex","base_url":"https://example.test","api_key":"sk-test"}`))
	c.Request.Header.Set("Content-Type", "application/json")

	h := &Handler{}
	h.SyncLocalConfig(c)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusNotFound, rec.Body.String())
	}
}

func TestSyncLocalConfigCodexRouteWritesGatewayProviderKeyAndModel(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatalf("mkdir codex dir: %v", err)
	}
	configPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model_provider = "Other"`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/sync-local-config", strings.NewReader(`{"target":"codex","base_url":"http://127.0.0.1:8000/backend-api/codex","api_key":"sk-provider","model":"gpt-route","name":"route-provider"}`))
	c.Request.Header.Set("Content-Type", "application/json")

	h := &Handler{}
	h.SyncLocalConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg map[string]any
	if err := toml.Unmarshal(configData, &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if got := cfg["model"]; got != "gpt-route" {
		t.Fatalf("model = %q, want gpt-route", got)
	}
	if got := cfg["model_provider"]; got != "OpenAI" {
		t.Fatalf("model_provider = %q, want OpenAI", got)
	}
	modelProviders, ok := cfg["model_providers"].(map[string]any)
	if !ok {
		t.Fatalf("model_providers missing or wrong type: %#v", cfg["model_providers"])
	}
	openAI, ok := modelProviders["OpenAI"].(map[string]any)
	if !ok {
		t.Fatalf("OpenAI provider missing or wrong type: %#v", modelProviders["OpenAI"])
	}
	if got := openAI["base_url"]; got != "http://127.0.0.1:8000/backend-api/codex" {
		t.Fatalf("base_url = %q, want gateway", got)
	}
	if got := openAI["name"]; got != "route-provider" {
		t.Fatalf("name = %q, want route-provider", got)
	}
	authData, err := os.ReadFile(filepath.Join(codexDir, "auth.json"))
	if err != nil {
		t.Fatalf("read auth: %v", err)
	}
	var auth map[string]string
	if err := json.Unmarshal(authData, &auth); err != nil {
		t.Fatalf("decode auth: %v", err)
	}
	if got := auth["OPENAI_API_KEY"]; got != "sk-provider" {
		t.Fatalf("OPENAI_API_KEY = %q, want sk-provider", got)
	}
}

func TestSyncLocalConfigCodexRouteBaseOnlyPreservesKeyAndModel(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatalf("mkdir codex dir: %v", err)
	}
	configPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`model = "existing-model"
model_provider = "OpenAI"

[model_providers.OpenAI]
base_url = "https://upstream.example/v1"
wire_api = "responses"
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "auth.json"), []byte(`{"OPENAI_API_KEY":"sk-existing"}`), 0o600); err != nil {
		t.Fatalf("write auth: %v", err)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/sync-local-config", strings.NewReader(`{"target":"codex","base_url":"http://127.0.0.1:8000/backend-api/codex"}`))
	c.Request.Header.Set("Content-Type", "application/json")

	h := &Handler{}
	h.SyncLocalConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg map[string]any
	if err := toml.Unmarshal(configData, &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if got := cfg["model"]; got != "existing-model" {
		t.Fatalf("model = %q, want existing-model", got)
	}
	modelProviders, ok := cfg["model_providers"].(map[string]any)
	if !ok {
		t.Fatalf("model_providers missing or wrong type: %#v", cfg["model_providers"])
	}
	openAI, ok := modelProviders["OpenAI"].(map[string]any)
	if !ok {
		t.Fatalf("OpenAI provider missing or wrong type: %#v", modelProviders["OpenAI"])
	}
	if got := openAI["base_url"]; got != "http://127.0.0.1:8000/backend-api/codex" {
		t.Fatalf("base_url = %q, want gateway", got)
	}
	authData, err := os.ReadFile(filepath.Join(codexDir, "auth.json"))
	if err != nil {
		t.Fatalf("read auth: %v", err)
	}
	var auth map[string]string
	if err := json.Unmarshal(authData, &auth); err != nil {
		t.Fatalf("decode auth: %v", err)
	}
	if got := auth["OPENAI_API_KEY"]; got != "sk-existing" {
		t.Fatalf("OPENAI_API_KEY = %q, want sk-existing", got)
	}
}

func TestSyncLocalConfigClaudeRouteWritesGatewayProviderKeyAndModel(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claude dir: %v", err)
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"env":{"KEEP":"1"}}`), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/sync-local-config", strings.NewReader(`{"target":"claude-code","base_url":"http://127.0.0.1:8000/v1","api_key":"sk-ant-provider","model":"claude-route"}`))
	c.Request.Header.Set("Content-Type", "application/json")

	h := &Handler{}
	h.SyncLocalConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	settingsData, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var settings map[string]any
	if err := json.Unmarshal(settingsData, &settings); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	env, ok := settings["env"].(map[string]any)
	if !ok {
		t.Fatalf("env missing or wrong type: %#v", settings["env"])
	}
	if got := env["ANTHROPIC_BASE_URL"]; got != "http://127.0.0.1:8000/v1" {
		t.Fatalf("ANTHROPIC_BASE_URL = %q, want gateway", got)
	}
	if got := env["ANTHROPIC_AUTH_TOKEN"]; got != "sk-ant-provider" {
		t.Fatalf("ANTHROPIC_AUTH_TOKEN = %q, want provider key", got)
	}
	if got := env["KEEP"]; got != "1" {
		t.Fatalf("KEEP = %q, want preserved", got)
	}
	if got := settings["model"]; got != "claude-route" {
		t.Fatalf("model = %q, want claude-route", got)
	}
}

func TestSyncLocalConfigClaudeRouteBaseOnlyPreservesTokenAndModel(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claude dir: %v", err)
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"model":"existing-claude","env":{"ANTHROPIC_AUTH_TOKEN":"sk-existing","KEEP":"1"}}`), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v0/management/sync-local-config", strings.NewReader(`{"target":"claude-code","base_url":"http://127.0.0.1:8000/v1"}`))
	c.Request.Header.Set("Content-Type", "application/json")

	h := &Handler{}
	h.SyncLocalConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	settingsData, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var settings map[string]any
	if err := json.Unmarshal(settingsData, &settings); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	env, ok := settings["env"].(map[string]any)
	if !ok {
		t.Fatalf("env missing or wrong type: %#v", settings["env"])
	}
	if got := env["ANTHROPIC_BASE_URL"]; got != "http://127.0.0.1:8000/v1" {
		t.Fatalf("ANTHROPIC_BASE_URL = %q, want gateway", got)
	}
	if got := env["ANTHROPIC_AUTH_TOKEN"]; got != "sk-existing" {
		t.Fatalf("ANTHROPIC_AUTH_TOKEN = %q, want sk-existing", got)
	}
	if got := settings["model"]; got != "existing-claude" {
		t.Fatalf("model = %q, want existing-claude", got)
	}
}
