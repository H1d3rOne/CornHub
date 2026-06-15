package management

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

func writeTestConfigFile(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if errWrite := os.WriteFile(path, []byte("{}\n"), 0o600); errWrite != nil {
		t.Fatalf("failed to write test config: %v", errWrite)
	}
	return path
}

func TestPutConfigUpdatesAllowlistedSettingsAndPersistsYAML(t *testing.T) {

	configPath := writeTestConfigFile(t)
	h := &Handler{
		cfg: &config.Config{
			Port:             8900,
			RequestRetry:     1,
			MaxRetryInterval: 10,
			Routing:          config.RoutingConfig{Strategy: "round-robin"},
			RemoteManagement: config.RemoteManagement{SecretKey: "keep-secret"},
		},
		configFilePath: configPath,
	}

	body := []byte(`{
		"host":"127.0.0.1",
		"port":8911,
		"debug":true,
		"request-retry":3,
		"routing":{"strategy":"fill-first","session-affinity":true,"session-affinity-ttl":"2h"},
		"remote-management":{"allow-remote":true,"disable-control-panel":true,"panel-github-repository":"https://example.com/panel"}
	}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", bytes.NewReader(body))

	h.PutConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if h.cfg.Host != "127.0.0.1" || h.cfg.Port != 8911 || !h.cfg.Debug {
		t.Fatalf("basic settings not applied: %+v", h.cfg)
	}
	if h.cfg.RequestRetry != 3 || h.cfg.Routing.Strategy != "fill-first" || !h.cfg.Routing.SessionAffinity || h.cfg.Routing.SessionAffinityTTL != "2h" {
		t.Fatalf("routing/retry settings not applied: %+v", h.cfg.Routing)
	}
	if !h.cfg.RemoteManagement.AllowRemote || !h.cfg.RemoteManagement.DisableControlPanel {
		t.Fatalf("remote management settings not applied: %+v", h.cfg.RemoteManagement)
	}
	if h.cfg.RemoteManagement.SecretKey != "keep-secret" {
		t.Fatalf("secret-key changed to %q", h.cfg.RemoteManagement.SecretKey)
	}
	data, errRead := os.ReadFile(configPath)
	if errRead != nil {
		t.Fatalf("read config: %v", errRead)
	}
	yamlOut := string(data)
	for _, want := range []string{"host: 127.0.0.1", "port: 8911", "debug: true", "request-retry: 3", "strategy: fill-first", "allow-remote: true"} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("persisted yaml missing %q:\n%s", want, yamlOut)
		}
	}
}

func TestPutConfigUpdatesProxyPoolAndPersistsYAML(t *testing.T) {

	configPath := writeTestConfigFile(t)
	h := &Handler{
		cfg: &config.Config{
			Routing: config.RoutingConfig{Strategy: "round-robin"},
		},
		configFilePath: configPath,
	}

	body := []byte(`{"proxy-pool":[{"name":"local","url":"127.0.0.1:7890","enabled":false,"description":"local proxy"}]}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", bytes.NewReader(body))

	h.PutConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(h.cfg.ProxyPool) != 1 {
		t.Fatalf("proxy pool length = %d, want 1", len(h.cfg.ProxyPool))
	}
	entry := h.cfg.ProxyPool[0]
	if entry.Name != "local" || entry.URL != "http://127.0.0.1:7890" || entry.IsEnabled() || entry.Description != "local proxy" {
		t.Fatalf("proxy pool entry not normalized/applied: %+v", entry)
	}
	if resolved, ok := h.cfg.ResolveProxyURL("pool:local"); ok || resolved != "pool:local" {
		t.Fatalf("disabled proxy pool entry resolved unexpectedly: resolved=%q ok=%v", resolved, ok)
	}
	data, errRead := os.ReadFile(configPath)
	if errRead != nil {
		t.Fatalf("read config: %v", errRead)
	}
	yamlOut := string(data)
	for _, want := range []string{"proxy-pool:", "name: local", "url: http://127.0.0.1:7890", "enabled: false", "description: local proxy"} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("persisted yaml missing %q:\n%s", want, yamlOut)
		}
	}
}

func TestProxyPoolResolveSkipsDisabledEntries(t *testing.T) {
	enabled := true
	disabled := false
	cfg := &config.Config{ProxyPool: []config.ProxyPoolEntry{
		{Name: "on", URL: "http://127.0.0.1:7890", Enabled: &enabled},
		{Name: "off", URL: "http://127.0.0.1:7891", Enabled: &disabled},
	}}
	cfg.SanitizeProxyPool()
	if resolved, ok := cfg.ResolveProxyURL("pool:on"); !ok || resolved != "http://127.0.0.1:7890" {
		t.Fatalf("enabled proxy did not resolve: resolved=%q ok=%v", resolved, ok)
	}
	if resolved, ok := cfg.ResolveProxyURL("pool:off"); ok || resolved != "pool:off" {
		t.Fatalf("disabled proxy resolved unexpectedly: resolved=%q ok=%v", resolved, ok)
	}
}

func TestProxyPoolTestEndpointUsesConfiguredProxy(t *testing.T) {
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Scheme != "http" || r.URL.Host != "example.test" {
			t.Fatalf("proxy received URL = %s, want http://example.test/...", r.URL.String())
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxyServer.Close()

	h := &Handler{cfg: &config.Config{ProxyPool: []config.ProxyPoolEntry{{Name: "local", URL: proxyServer.URL}}}}
	router := gin.New()
	router.POST("/proxy-pool/test", h.TestProxyPool)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/proxy-pool/test", strings.NewReader(`{"name":"local","test_url":"http://example.test/ping"}`)))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK         bool   `json:"ok"`
		StatusCode int    `json:"status_code"`
		Proxy      string `json:"proxy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !body.OK || body.StatusCode != http.StatusNoContent || body.Proxy == "" {
		t.Fatalf("unexpected proxy test response: %s", rec.Body.String())
	}
}

func TestPutConfigRejectsUnsupportedAndSecretFields(t *testing.T) {

	h := &Handler{
		cfg: &config.Config{
			RemoteManagement: config.RemoteManagement{SecretKey: "keep-secret"},
		},
		configFilePath: writeTestConfigFile(t),
	}

	tests := []struct {
		name string
		body string
	}{
		{name: "unsupported root", body: `{"gemini-api-key":[]}`},
		{name: "secret key", body: `{"remote-management":{"secret-key":"leak"}}`},
		{name: "security secret surface", body: `{"security":{"shadow-replay":{"routes":[{"route":"direct_provider","base-url":"https://replay.example.test","headers":{"Authorization":"Bearer leak"}}]}}}`},
		{name: "invalid port", body: `{"port":70000}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", strings.NewReader(tt.body))

			h.PutConfig(c)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if h.cfg.RemoteManagement.SecretKey != "keep-secret" {
				t.Fatalf("secret-key changed to %q", h.cfg.RemoteManagement.SecretKey)
			}
		})
	}
}

func TestGetConfigOmitsRemoteManagementSecretKey(t *testing.T) {

	h := &Handler{
		cfg: &config.Config{
			RemoteManagement: config.RemoteManagement{
				AllowRemote: true,
				SecretKey:   "keep-secret",
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/config", nil)

	h.GetConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body map[string]any
	if errDecode := json.Unmarshal(rec.Body.Bytes(), &body); errDecode != nil {
		t.Fatalf("decode response: %v", errDecode)
	}
	remote, ok := body["remote-management"].(map[string]any)
	if !ok {
		t.Fatalf("remote-management missing or invalid: %#v", body["remote-management"])
	}
	if _, ok = remote["secret-key"]; ok {
		t.Fatalf("remote-management secret-key exposed: %s", rec.Body.String())
	}
	if got := remote["allow-remote"]; got != true {
		t.Fatalf("allow-remote = %#v, want true", got)
	}
}

func TestGetConfigRedactsConfiguredSecrets(t *testing.T) {
	h := &Handler{
		cfg: &config.Config{
			SDKConfig: config.SDKConfig{APIKeys: []string{"sk-client-secret"}},
			GeminiKey: []config.GeminiKey{
				{
					APIKey:   "gemini-secret",
					BaseURL:  "https://gemini.example.test/v1?key=query-secret",
					ProxyURL: "http://user:proxy-secret@proxy.example.test:8080",
					Headers:  map[string]string{"Authorization": "Bearer header-secret", "X-Safe": "safe"},
				},
			},
			Providers: []config.Provider{
				{
					Name:    "openrouter",
					Type:    config.ProviderProtocolOpenAICompatible,
					BaseURL: "https://provider.example.test/v1",
					APIKey:  "provider-secret",
					Headers: map[string]string{"X-API-Key": "header-api-secret"},
				},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/config", nil)

	h.GetConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	bodyText := rec.Body.String()
	for _, leaked := range []string{"sk-client-secret", "gemini-secret", "query-secret", "proxy-secret", "header-secret", "provider-secret", "header-api-secret"} {
		if strings.Contains(bodyText, leaked) {
			t.Fatalf("config response leaked %q: %s", leaked, bodyText)
		}
	}
	if !strings.Contains(bodyText, redact.Mask) {
		t.Fatalf("expected redaction mask in response: %s", bodyText)
	}
}

func TestPutConfigUpdatesSecurityManagementSettings(t *testing.T) {
	configPath := writeTestConfigFile(t)
	h := &Handler{
		cfg:            &config.Config{},
		configFilePath: configPath,
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", strings.NewReader(`{
		"security":{
			"management":{
				"api-call-mode":"scoped",
				"api-call-max-response-bytes":12345,
				"allow-raw-config-export":true
			}
		}
	}`))

	h.PutConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	management := h.cfg.Security.Management
	if management.APICallMode != "scoped" || management.APICallMaxResponseBytes != 12345 || !management.AllowRawConfigExport {
		t.Fatalf("management settings not applied: %+v", management)
	}
}

func TestGetConfigYAMLBlocksRawExportInEnforceMode(t *testing.T) {
	configPath := writeTestConfigFile(t)
	rawConfig := []byte("security:\n  mode: enforce\napi-keys:\n  - sk-yaml-secret\n")
	if errWrite := os.WriteFile(configPath, rawConfig, 0o600); errWrite != nil {
		t.Fatalf("write raw config: %v", errWrite)
	}
	h := &Handler{
		cfg: &config.Config{
			Security: config.SecurityConfig{
				Mode: "enforce",
			},
		},
		configFilePath: configPath,
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/config.yaml", nil)

	h.GetConfigYAML(c)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sk-yaml-secret") {
		t.Fatalf("raw config leaked in denied response: %s", rec.Body.String())
	}

	h.cfg.Security.Management.AllowRawConfigExport = true
	recAllowed := httptest.NewRecorder()
	cAllowed, _ := gin.CreateTestContext(recAllowed)
	cAllowed.Request = httptest.NewRequest(http.MethodGet, "/v0/management/config.yaml", nil)

	h.GetConfigYAML(cAllowed)

	if recAllowed.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", recAllowed.Code, http.StatusOK, recAllowed.Body.String())
	}
	if !strings.Contains(recAllowed.Body.String(), "sk-yaml-secret") {
		t.Fatalf("expected raw config when explicitly allowed, got: %s", recAllowed.Body.String())
	}
}

func TestPutConfigUpdatesSecurityHostProbeAndPreservesShadowReplayHeaders(t *testing.T) {
	configPath := writeTestConfigFile(t)
	h := &Handler{
		cfg: &config.Config{
			Security: config.SecurityConfig{
				ShadowReplay: config.SecurityShadowReplayConfig{
					Enabled: true,
					Routes: []config.SecurityShadowReplayRouteConfig{
						{
							Route:   "direct_provider",
							BaseURL: "https://replay.example.test",
							Headers: map[string]string{
								"Authorization": "Bearer route-secret",
							},
						},
					},
				},
			},
		},
		configFilePath: configPath,
	}

	body := []byte(`{
		"security":{
			"host-probe":{
				"enabled":true,
				"interval-seconds":15,
				"command-timeout-seconds":4,
				"deny-private-network":true,
				"deny-metadata":true,
				"deny-unregistered":true,
				"allowed-hosts":["Example.COM"," api.example.test "],
				"allowed-processes":["CornHub","curl"],
				"high-risk-processes":["Curl","Python3"],
				"inspect-process-args":true,
				"alert-sound":true,
				"alert-sound-cooldown-seconds":45,
				"max-events":128,
				"dedupe-seconds":900
			}
		}
	}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", bytes.NewReader(body))

	h.PutConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	probe := h.cfg.Security.HostProbe
	if !probe.Enabled || !probe.InspectProcessArgs || !probe.AlertSound {
		t.Fatalf("host probe toggles not applied: %+v", probe)
	}
	if probe.IntervalSeconds != 15 || probe.CommandTimeoutSeconds != 4 || probe.AlertSoundCooldownSeconds != 45 || probe.MaxEvents != 128 || probe.DedupeSeconds != 900 {
		t.Fatalf("host probe numeric settings not applied: %+v", probe)
	}
	if !probe.DenyPrivateNetwork || !probe.DenyMetadata || !probe.DenyUnregistered {
		t.Fatalf("host probe egress controls not applied: %+v", probe)
	}
	if got := strings.Join(probe.AllowedHosts, ","); got != "example.com,api.example.test" {
		t.Fatalf("allowed hosts = %q, want normalized list", got)
	}
	if got := strings.Join(probe.AllowedProcesses, ","); got != "cornhub,curl" {
		t.Fatalf("allowed processes = %q, want normalized list", got)
	}
	if got := strings.Join(probe.HighRiskProcesses, ","); got != "curl,python3" {
		t.Fatalf("high-risk processes = %q, want normalized list", got)
	}
	if got := h.cfg.Security.ShadowReplay.Routes[0].Headers["Authorization"]; got != "Bearer route-secret" {
		t.Fatalf("shadow replay route header = %q, want original secret", got)
	}

	data, errRead := os.ReadFile(configPath)
	if errRead != nil {
		t.Fatalf("read config: %v", errRead)
	}
	yamlOut := string(data)
	for _, want := range []string{"security:", "host-probe:", "enabled: true", "interval-seconds: 15", "alert-sound: true", "dedupe-seconds: 900"} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("persisted yaml missing %q:\n%s", want, yamlOut)
		}
	}
	if !strings.Contains(yamlOut, "Bearer route-secret") {
		t.Fatalf("persisted yaml should preserve shadow replay route header:\n%s", yamlOut)
	}
}

func TestGetConfigRedactsShadowReplayRouteHeaders(t *testing.T) {
	h := &Handler{
		cfg: &config.Config{
			Security: config.SecurityConfig{
				ShadowReplay: config.SecurityShadowReplayConfig{
					Enabled: true,
					Routes: []config.SecurityShadowReplayRouteConfig{
						{
							Route:    "direct_provider",
							BaseURL:  "https://replay.example.test",
							Headers:  map[string]string{"Authorization": "Bearer route-secret", "X-Provider-Tenant": "tenant-secret"},
							Provider: "direct",
						},
					},
				},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/config", nil)

	h.GetConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	bodyText := rec.Body.String()
	for _, leaked := range []string{"route-secret", "tenant-secret"} {
		if strings.Contains(bodyText, leaked) {
			t.Fatalf("shadow replay route header leaked %q: %s", leaked, bodyText)
		}
	}
	var body map[string]any
	if errDecode := json.Unmarshal(rec.Body.Bytes(), &body); errDecode != nil {
		t.Fatalf("decode response: %v", errDecode)
	}
	security := body["security"].(map[string]any)
	shadowReplay := security["shadow-replay"].(map[string]any)
	routes := shadowReplay["routes"].([]any)
	route := routes[0].(map[string]any)
	headers := route["headers"].(map[string]any)
	for name, value := range headers {
		if value != redact.Mask {
			t.Fatalf("header %s = %#v, want %q", name, value, redact.Mask)
		}
	}
}

func TestPutConfigPreservesShadowReplayRouteHeadersOnUnrelatedPatch(t *testing.T) {
	configPath := writeTestConfigFile(t)
	h := &Handler{
		cfg: &config.Config{
			Security: config.SecurityConfig{
				ShadowReplay: config.SecurityShadowReplayConfig{
					Enabled: true,
					Routes: []config.SecurityShadowReplayRouteConfig{
						{
							Route:   "direct_provider",
							BaseURL: "https://replay.example.test",
							Headers: map[string]string{
								"Authorization": "Bearer route-secret",
							},
						},
					},
				},
			},
		},
		configFilePath: configPath,
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", bytes.NewReader([]byte(`{"debug":true}`)))

	h.PutConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !h.cfg.Debug {
		t.Fatalf("debug patch was not applied")
	}
	if got := h.cfg.Security.ShadowReplay.Routes[0].Headers["Authorization"]; got != "Bearer route-secret" {
		t.Fatalf("shadow replay route header = %q, want original secret", got)
	}
}

func TestPutConfigPreservesShadowReplayRuntimeConfigOnUnrelatedPatch(t *testing.T) {
	configPath := writeTestConfigFile(t)
	resultPath := filepath.Join(t.TempDir(), provenance.DefaultShadowReplayResultsFileName)
	mgr := traffic.NewManager()
	h := &Handler{
		cfg: &config.Config{
			Security: config.SecurityConfig{
				Mode: "enforce",
				ShadowReplay: config.SecurityShadowReplayConfig{
					Enabled:         true,
					CaptureEvidence: true,
					PersistResults:  true,
					ResultPath:      resultPath,
					Routes: []config.SecurityShadowReplayRouteConfig{
						{
							Route:   "direct_provider",
							BaseURL: "https://replay.example.test",
							Headers: map[string]string{"Authorization": "Bearer route-secret"},
						},
					},
				},
			},
		},
		configFilePath: configPath,
		traffic:        mgr,
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/config", bytes.NewReader([]byte(`{"debug":true}`)))

	h.PutConfig(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !mgr.ShadowReplayEvidenceCaptureEnabled() {
		t.Fatalf("shadow replay evidence capture should remain enabled after unrelated config patch")
	}
	if mgr.ShadowReplayResultStore() == nil {
		t.Fatalf("shadow replay result store should remain configured after unrelated config patch")
	}
	if mgr.SecurityMode() != "enforce" {
		t.Fatalf("security mode = %q, want enforce", mgr.SecurityMode())
	}
}

func TestDeleteGeminiKey_RequiresBaseURLWhenAPIKeyDuplicated(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			GeminiKey: []config.GeminiKey{
				{APIKey: "shared-key", BaseURL: "https://a.example.com"},
				{APIKey: "shared-key", BaseURL: "https://b.example.com"},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/gemini-api-key?api-key=shared-key", nil)

	h.DeleteGeminiKey(c)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
	if got := len(h.cfg.GeminiKey); got != 2 {
		t.Fatalf("gemini keys len = %d, want 2", got)
	}
}

func TestDeleteGeminiKey_DeletesOnlyMatchingBaseURL(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			GeminiKey: []config.GeminiKey{
				{APIKey: "shared-key", BaseURL: "https://a.example.com"},
				{APIKey: "shared-key", BaseURL: "https://b.example.com"},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/gemini-api-key?api-key=shared-key&base-url=https://a.example.com", nil)

	h.DeleteGeminiKey(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := len(h.cfg.GeminiKey); got != 1 {
		t.Fatalf("gemini keys len = %d, want 1", got)
	}
	if got := h.cfg.GeminiKey[0].BaseURL; got != "https://b.example.com" {
		t.Fatalf("remaining base-url = %q, want %q", got, "https://b.example.com")
	}
}

func TestDeleteClaudeKey_DeletesEmptyBaseURLWhenExplicitlyProvided(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			ClaudeKey: []config.ClaudeKey{
				{APIKey: "shared-key", BaseURL: ""},
				{APIKey: "shared-key", BaseURL: "https://claude.example.com"},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/claude-api-key?api-key=shared-key&base-url=", nil)

	h.DeleteClaudeKey(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := len(h.cfg.ClaudeKey); got != 1 {
		t.Fatalf("claude keys len = %d, want 1", got)
	}
	if got := h.cfg.ClaudeKey[0].BaseURL; got != "https://claude.example.com" {
		t.Fatalf("remaining base-url = %q, want %q", got, "https://claude.example.com")
	}
}

func TestDeleteVertexCompatKey_DeletesOnlyMatchingBaseURL(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			VertexCompatAPIKey: []config.VertexCompatKey{
				{APIKey: "shared-key", BaseURL: "https://a.example.com"},
				{APIKey: "shared-key", BaseURL: "https://b.example.com"},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/vertex-api-key?api-key=shared-key&base-url=https://b.example.com", nil)

	h.DeleteVertexCompatKey(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := len(h.cfg.VertexCompatAPIKey); got != 1 {
		t.Fatalf("vertex keys len = %d, want 1", got)
	}
	if got := h.cfg.VertexCompatAPIKey[0].BaseURL; got != "https://a.example.com" {
		t.Fatalf("remaining base-url = %q, want %q", got, "https://a.example.com")
	}
}

func TestDeleteCodexKey_RequiresBaseURLWhenAPIKeyDuplicated(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			CodexKey: []config.CodexKey{
				{APIKey: "shared-key", BaseURL: "https://a.example.com"},
				{APIKey: "shared-key", BaseURL: "https://b.example.com"},
			},
		},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodDelete, "/v0/management/codex-api-key?api-key=shared-key", nil)

	h.DeleteCodexKey(c)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
	if got := len(h.cfg.CodexKey); got != 2 {
		t.Fatalf("codex keys len = %d, want 2", got)
	}
}
