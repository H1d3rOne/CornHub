package egress

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	cornhubauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
)

type providerEgressCoverageRow struct {
	name       string
	url        string
	targetKind string
	options    func(*config.Config) EvalOptions
}

func TestProviderEgressCoverageMatrixAllowlistsGatewayOutboundProviderHosts(t *testing.T) {
	cfg := strictCoverageConfig()
	rows := []providerEgressCoverageRow{
		{
			name:       "openai compatible provider via shared HTTP helper",
			url:        "https://compat.example.test/v1/chat/completions",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "openai-compatible", "compat-credential", "https://compat.example.test", "compat")
			},
		},
		{
			name:       "generic OpenAI compatible provider via shared HTTP helper",
			url:        "https://generic.example.test/v1/chat/completions",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "openai-compatible", "generic-credential", "https://generic.example.test", "generic")
			},
		},
		{
			name:       "Gemini Google API via shared HTTP helper",
			url:        "https://generativelanguage.googleapis.com/v1beta/models/gemini:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "gemini", "gemini-credential", "", "")
			},
		},
		{
			name:       "Gemini custom base URL via shared HTTP helper",
			url:        "https://gemini-custom.example.test/v1beta/models/gemini:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "gemini", "gemini-custom-credential", "https://gemini-custom.example.test", "")
			},
		},
		{
			name:       "Gemini CLI provider via shared HTTP helper",
			url:        "https://cloudcode-pa.googleapis.com/v1internal:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "gemini-cli", "gemini-cli-credential", "", "")
			},
		},
		{
			name:       "Gemini Vertex global endpoint via shared HTTP helper",
			url:        "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/google/models/gemini:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "gemini-vertex", "vertex-credential", "", "")
			},
		},
		{
			name:       "Gemini Vertex regional endpoint via wildcard allowlist",
			url:        "https://europe-west4-aiplatform.googleapis.com/v1/projects/p/locations/europe-west4/publishers/google/models/gemini:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "gemini-vertex", "vertex-regional-credential", "", "")
			},
		},
		{
			name:       "Vertex-compatible custom base URL via shared HTTP helper",
			url:        "https://vertex-compat.example.test/v1/publishers/google/models/gemini:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "vertex-compatible", "vertex-compat-credential", "https://vertex-compat.example.test", "")
			},
		},
		{
			name:       "Claude API via uTLS helper",
			url:        "https://api.anthropic.com/v1/messages",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "claude", "claude-credential", "", "")
			},
		},
		{
			name:       "Claude custom base URL via uTLS helper fallback",
			url:        "https://claude-custom.example.test/v1/messages",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "claude", "claude-custom-credential", "https://claude-custom.example.test", "")
			},
		},
		{
			name:       "Codex ChatGPT backend via shared HTTP helper",
			url:        "https://chatgpt.com/backend-api/codex/responses",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "codex", "codex-credential", "", "")
			},
		},
		{
			name:       "Codex OpenAI API via shared HTTP helper",
			url:        "https://api.openai.com/v1/responses",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "codex", "codex-openai-credential", "", "")
			},
		},
		{
			name:       "Codex custom base URL via shared HTTP helper",
			url:        "https://codex-custom.example.test/v1/responses",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "codex", "codex-custom-credential", "https://codex-custom.example.test", "")
			},
		},
		{
			name:       "Codex websocket pre-dial PDP evaluation",
			url:        "wss://chatgpt.com/backend-api/codex/responses",
			targetKind: TargetKindProviderWebSocket,
			options: func(cfg *config.Config) EvalOptions {
				opts := providerCoverageOptionsForKind(cfg, "codex", "codex-websocket-credential", "", "", TargetKindProviderWebSocket)
				opts.AllowedSchemes = []string{"wss"}
				return opts
			},
		},
		{
			name:       "Kimi API via shared HTTP helper",
			url:        "https://api.kimi.com/coding/v1/chat/completions",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "kimi", "kimi-credential", "", "")
			},
		},
		{
			name:       "xAI API via shared HTTP helper",
			url:        "https://api.x.ai/v1/chat/completions",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "xai", "xai-credential", "", "")
			},
		},
		{
			name:       "Antigravity Cloud Code API via shared HTTP helper",
			url:        "https://cloudcode-pa.googleapis.com/v1internal:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "antigravity", "antigravity-credential", "", "")
			},
		},
		{
			name:       "Antigravity daily Cloud Code API via shared HTTP helper",
			url:        "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "antigravity", "antigravity-daily-credential", "", "")
			},
		},
		{
			name:       "Antigravity auth refresh via shared HTTP helper",
			url:        "https://oauth2.googleapis.com/token",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return providerCoverageOptions(cfg, "antigravity", "antigravity-refresh-credential", "", "")
			},
		},
		{
			name:       "Codex OAuth token client via auth egress wrapper",
			url:        "https://auth.openai.com/oauth/token",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return authCoverageOptions(cfg, "codex_auth")
			},
		},
		{
			name:       "Claude OAuth token client via auth egress wrapper",
			url:        "https://api.anthropic.com/v1/oauth/token",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return authCoverageOptions(cfg, "claude_auth")
			},
		},
		{
			name:       "xAI OAuth token client via auth egress wrapper",
			url:        "https://auth.x.ai/oauth/token",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return authCoverageOptions(cfg, "xai_auth")
			},
		},
		{
			name:       "Kimi OAuth token client via auth egress wrapper",
			url:        "https://auth.kimi.com/api/oauth/token",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return authCoverageOptions(cfg, "kimi_auth")
			},
		},
		{
			name:       "Antigravity OAuth token client via auth egress wrapper",
			url:        "https://oauth2.googleapis.com/token",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				return authCoverageOptions(cfg, "antigravity_auth")
			},
		},
		{
			name:       "Antigravity version helper egress wrapper",
			url:        "https://antigravity-auto-updater-974169037036.us-central1.run.app/releases/latest",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				opts := ProviderEvalOptions(cfg, nil, TargetKindProviderCall)
				opts.ProviderID = "antigravity_version"
				opts.AllowedHosts = append(opts.AllowedHosts, "antigravity-auto-updater-974169037036.us-central1.run.app")
				return opts
			},
		},
		{
			name:       "Amp reverse proxy transport wrapper",
			url:        "https://amp-upstream.example.test/v1/messages",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				opts := ProviderEvalOptions(cfg, nil, TargetKindProviderCall)
				opts.ProviderID = "amp"
				opts.AllowedHosts = append(opts.AllowedHosts, "amp-upstream.example.test")
				return opts
			},
		},
		{
			name:       "Shadow replay HTTP executor transport wrapper",
			url:        "https://replay-direct.example.test/v1/chat/completions",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				opts := ProviderEvalOptions(cfg, nil, TargetKindProviderCall)
				opts.ProviderID = "shadow_replay"
				opts.AllowedHosts = append(opts.AllowedHosts, "replay-direct.example.test")
				return opts
			},
		},
		{
			name:       "Gemini CLI endpoint fallback wrapper",
			url:        "https://cloudcode-pa.googleapis.com/v1internal:generateContent",
			targetKind: TargetKindProviderCall,
			options: func(cfg *config.Config) EvalOptions {
				opts := ProviderEvalOptions(cfg, nil, TargetKindProviderCall)
				opts.ProviderID = "gemini_cli_endpoint"
				opts.AllowedHosts = append(opts.AllowedHosts, "cloudcode-pa.googleapis.com")
				return opts
			},
		},
		{
			name:       "Management latest-release helper wrapper",
			url:        "https://api.github.com/repos/H1d3rOne/CornHub/releases/latest",
			targetKind: TargetKindManagementAPICall,
			options: func(cfg *config.Config) EvalOptions {
				return managementCoverageOptions("management_latest_release", "api.github.com")
			},
		},
		{
			name:       "Scoped management api-call preflight and redirect evaluation",
			url:        "https://api.scoped.example.test/v1/status",
			targetKind: TargetKindManagementAPICall,
			options: func(cfg *config.Config) EvalOptions {
				return managementCoverageOptions("management_api_call", "api.scoped.example.test")
			},
		},
	}

	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			opts := row.options(cfg)
			if strings.TrimSpace(opts.ProviderID) == "" {
				t.Fatal("coverage row must carry a provider/support path id")
			}
			if opts.TargetKind != row.targetKind {
				t.Fatalf("target kind = %q, want %q", opts.TargetKind, row.targetKind)
			}
			target, decision, errEvaluate := Evaluate(row.url, opts)
			if errEvaluate != nil {
				t.Fatalf("Evaluate returned error: %v", errEvaluate)
			}
			if decision.IsDeny() || !decision.Allowed {
				t.Fatalf("expected allowlisted egress target, got decision=%#v target=%#v allowed_hosts=%#v", decision, target, opts.AllowedHosts)
			}
			if target.TargetKind != row.targetKind {
				t.Fatalf("target kind = %q, want %q", target.TargetKind, row.targetKind)
			}
			if target.ProviderID != opts.ProviderID {
				t.Fatalf("target provider id = %q, want %q", target.ProviderID, opts.ProviderID)
			}
			if target.AllowlistRule == "" {
				t.Fatalf("expected allowlist rule for host %q in %#v", target.Host, opts.AllowedHosts)
			}
			if matchedHostRule(target.Host, opts.AllowedHosts) == "" {
				t.Fatalf("host %q is not covered by effective allowlist %#v", target.Host, opts.AllowedHosts)
			}
		})
	}
}

func TestProviderEvalOptionsCarriesProviderCredentialAndProxyMetadata(t *testing.T) {
	cfg := strictCoverageConfig()
	cfg.ProxyURL = "http://config-proxy.example.test:8080"
	auth := &cornhubauth.Auth{
		Provider: "openai-compatible",
		ID:       "cred-id",
		Index:    "idx-1",
		ProxyURL: "http://127.0.0.1:8080",
		Attributes: map[string]string{
			"provider_key": "compat-provider",
			"base_url":     "https://compat.example.test",
		},
	}

	opts := ProviderEvalOptions(cfg, auth, TargetKindProviderCall)
	if opts.ProviderID != "compat-provider" {
		t.Fatalf("provider id = %q, want compat-provider", opts.ProviderID)
	}
	if opts.CredentialID != "idx-1" {
		t.Fatalf("credential id = %q, want idx-1", opts.CredentialID)
	}
	if !opts.ViaProxy || opts.ProxyURL != auth.ProxyURL || opts.ProxyRef != "auth_proxy" {
		t.Fatalf("proxy metadata not preserved: %#v", opts)
	}
	if matchedHostRule("compat.example.test", opts.AllowedHosts) == "" {
		t.Fatalf("credential base_url host not allowlisted: %#v", opts.AllowedHosts)
	}
}

func TestProviderEgressSourceContractsCoverOutboundPaths(t *testing.T) {
	contracts := []struct {
		path    string
		require []string
		forbid  []string
	}{
		{
			path: "internal/runtime/executor/helps/proxy_helpers.go",
			require: []string{
				"func NewProxyAwareHTTPClient",
				"return egress.WrapRoundTripper(base, egress.ProviderEvalOptions(cfg, auth, targetKind))",
			},
		},
		{
			path: "internal/runtime/executor/helps/utls_client.go",
			require: []string{
				"func NewUtlsHTTPClient",
				"Transport: wrapProviderEgressTransport(&fallbackRoundTripper{",
			},
		},
		{
			path: "internal/auth/authegress/http_client.go",
			require: []string{
				"func WrapClient",
				"client.Transport = egress.WrapRoundTripper(client.Transport, opts)",
			},
		},
		{
			path: "internal/runtime/executor/codex_websockets_executor.go",
			require: []string{
				"egress.ProviderEvalOptions(e.cfg, auth, egress.TargetKindProviderWebSocket)",
				"egress.EvaluateWithPDP(ctx, wsURL, options",
			},
		},
		{
			path: "internal/api/modules/amp/proxy.go",
			require: []string{
				"proxy.Transport = egress.WrapRoundTripper(proxy.Transport, ampProxyEgressOptions(cfg, upstreamURL))",
				"opts.ProviderID = \"amp\"",
			},
		},
		{
			path: "internal/api/server.go",
			require: []string{
				"Transport:       egress.WrapRoundTripper(nil, shadowReplayEgressOptions(cfg, routes))",
				"opts.ProviderID = \"shadow_replay\"",
			},
		},
		{
			path: "internal/api/handlers/management/config_basic.go",
			require: []string{
				"managementShadowReplayEgressOptions",
				"latestReleaseEgressOptions",
				"egress.WrapRoundTripper",
				"ProviderID:     \"management_latest_release\"",
			},
		},
		{
			path: "cmd/server/main.go",
			require: []string{
				"func newAntigravityVersionHTTPClient",
				"client.Transport = egress.WrapRoundTripper(client.Transport, antigravityVersionEgressOptions(cfg))",
				"opts.ProviderID = \"antigravity_version\"",
			},
		},
		{
			path: "sdk/api/handlers/gemini/gemini-cli_handlers.go",
			require: []string{
				"geminiCLIEndpointEgressOptions",
				"httpClient.Transport = egress.WrapRoundTripper(httpClient.Transport, h.geminiCLIEndpointEgressOptions())",
				"opts.ProviderID = \"gemini_cli_endpoint\"",
			},
		},
		{
			path: "internal/api/handlers/management/api_tools.go",
			require: []string{
				"func (h *Handler) evaluateAPICallSecurity",
				"TargetKind:            egress.TargetKindManagementAPICall",
				"target, decision, err := egress.Evaluate(rawURL, options)",
				"CheckRedirect: func(req *http.Request, via []*http.Request) error {",
			},
		},
		{
			path: "internal/runtime/executor/aistudio_executor.go",
			require: []string{
				"e.relay.NonStream",
				"e.relay.Stream",
			},
			forbid: []string{
				"httpClient.Do(",
			},
		},
	}

	root := repoRootFromCaller(t)
	for _, contract := range contracts {
		contract := contract
		t.Run(contract.path, func(t *testing.T) {
			content := readRepoFile(t, root, contract.path)
			for _, required := range contract.require {
				if !strings.Contains(content, required) {
					t.Fatalf("%s missing required egress contract fragment %q", contract.path, required)
				}
			}
			for _, forbidden := range contract.forbid {
				if strings.Contains(content, forbidden) {
					t.Fatalf("%s contains forbidden direct-provider egress fragment %q", contract.path, forbidden)
				}
			}
		})
	}
}

func TestProviderExecutorsUseEgressAwareHTTPHelpers(t *testing.T) {
	contracts := []struct {
		path    string
		helper  string
		doCount int
	}{
		{path: "internal/runtime/executor/openai_compat_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/gemini_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/gemini_cli_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/gemini_vertex_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/claude_executor.go", helper: "helps.NewUtlsHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/codex_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/codex_openai_images.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/kimi_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/xai_executor.go", helper: "helps.NewProxyAwareHTTPClient", doCount: 1},
		{path: "internal/runtime/executor/antigravity_executor.go", helper: "newAntigravityHTTPClient", doCount: 1},
	}

	root := repoRootFromCaller(t)
	for _, contract := range contracts {
		contract := contract
		t.Run(contract.path, func(t *testing.T) {
			content := readRepoFile(t, root, contract.path)
			if !strings.Contains(content, contract.helper) {
				t.Fatalf("%s does not use %s", contract.path, contract.helper)
			}
			if got := strings.Count(content, ".Do("); got < contract.doCount {
				t.Fatalf("%s expected at least %d outbound Do call(s), got %d", contract.path, contract.doCount, got)
			}
			if strings.Contains(content, "http.DefaultClient.Do") || strings.Contains(content, "http.Get(") || strings.Contains(content, "http.Post(") {
				t.Fatalf("%s contains direct http package egress bypass", contract.path)
			}
		})
	}

	antigravity := readRepoFile(t, root, "internal/runtime/executor/antigravity_executor.go")
	if !strings.Contains(antigravity, "helps.NewProxyAwareHTTPClient(ctx, cfg, auth, timeout)") {
		t.Fatal("Antigravity HTTP client must delegate to the shared proxy-aware egress helper")
	}
}

func strictCoverageConfig() *config.Config {
	return &config.Config{
		Security: config.SecurityConfig{
			Mode: "enforce",
			Egress: config.SecurityEgressConfig{
				DenyPrivateNetwork: true,
				DenyMetadata:       true,
				DenyUnregistered:   true,
				AllowedSchemes:     []string{"https"},
			},
		},
		GeminiKey: []config.GeminiKey{{
			BaseURL: "https://gemini-custom.example.test",
		}},
		CodexKey: []config.CodexKey{{
			BaseURL: "https://codex-custom.example.test",
		}},
		ClaudeKey: []config.ClaudeKey{{
			BaseURL: "https://claude-custom.example.test",
		}},
		OpenAICompatibility: []config.OpenAICompatibility{{
			Name:    "compat",
			BaseURL: "https://compat.example.test",
		}},
		Providers: []config.Provider{{
			Name:    "generic",
			BaseURL: "https://generic.example.test",
			APIKey:  "k",
		}},
		VertexCompatAPIKey: []config.VertexCompatKey{{
			BaseURL: "https://vertex-compat.example.test",
		}},
	}
}

func providerCoverageOptions(cfg *config.Config, provider, credentialID, baseURL, providerKey string) EvalOptions {
	return providerCoverageOptionsForKind(cfg, provider, credentialID, baseURL, providerKey, TargetKindProviderCall)
}

func providerCoverageOptionsForKind(cfg *config.Config, provider, credentialID, baseURL, providerKey, targetKind string) EvalOptions {
	auth := &cornhubauth.Auth{
		Provider: provider,
		ID:       credentialID,
		Index:    credentialID,
	}
	if baseURL != "" || providerKey != "" {
		auth.Attributes = map[string]string{}
		if baseURL != "" {
			auth.Attributes["base_url"] = baseURL
		}
		if providerKey != "" {
			auth.Attributes["provider_key"] = providerKey
		}
	}
	return ProviderEvalOptions(cfg, auth, targetKind)
}

func authCoverageOptions(cfg *config.Config, providerID string) EvalOptions {
	opts := ProviderEvalOptions(cfg, nil, TargetKindProviderCall)
	opts.ProviderID = providerID
	return opts
}

func managementCoverageOptions(providerID, host string) EvalOptions {
	return EvalOptions{
		Mode:                  ModeEnforce,
		TargetKind:            TargetKindManagementAPICall,
		ProviderID:            providerID,
		AllowedHosts:          []string{host},
		AllowedSchemes:        []string{"https"},
		DenyPrivateNetwork:    true,
		DenyMetadata:          true,
		DenyUnregistered:      true,
		TokenDestinationBound: true,
	}
}

func repoRootFromCaller(t *testing.T) string {
	t.Helper()
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(filename), "..", "..", ".."))
}

func readRepoFile(t *testing.T, root, path string) string {
	t.Helper()
	content, errRead := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if errRead != nil {
		t.Fatalf("read %s: %v", path, errRead)
	}
	return string(content)
}
