package traffic

import "testing"

func TestIsProviderTrafficPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "empty", path: "", want: false},
		{name: "root", path: "/", want: false},
		{name: "admin page", path: "/admin", want: false},
		{name: "management page", path: "/management", want: false},
		{name: "management html", path: "/management.html", want: false},
		{name: "management api", path: "/v0/management/traffic", want: false},
		{name: "health", path: "/healthz", want: false},
		{name: "keep alive", path: "/keep-alive", want: false},
		{name: "local api", path: "/api/logs", want: false},
		{name: "api provider", path: "/api/provider/openai/v1/chat/completions", want: true},
		{name: "api provider exact", path: "/api/provider", want: false},
		{name: "api provider prefix collision", path: "/api/providerx", want: false},
		{name: "openai chat", path: "/v1/chat/completions", want: true},
		{name: "openai completions", path: "/v1/completions", want: true},
		{name: "openai images", path: "/v1/images/generations", want: true},
		{name: "openai videos retrieve", path: "/v1/videos/req_123", want: true},
		{name: "claude messages", path: "/v1/messages", want: true},
		{name: "claude count tokens", path: "/v1/messages/count_tokens", want: true},
		{name: "openai responses", path: "/v1/responses", want: true},
		{name: "openai responses compact", path: "/v1/responses/compact", want: true},
		{name: "model list is gateway metadata", path: "/v1/models", want: false},
		{name: "gemini model list is gateway metadata", path: "/v1beta/models", want: false},
		{name: "gemini generate", path: "/v1beta/models/gemini-pro:generateContent?alt=sse", want: true},
		{name: "codex direct", path: "/backend-api/codex/responses", want: true},
		{name: "gemini cli", path: "/v1internal:generateContent", want: true},
		{name: "no leading slash", path: "v1/chat/completions", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsProviderTrafficPath(tc.path); got != tc.want {
				t.Fatalf("IsProviderTrafficPath(%q) = %t, want %t", tc.path, got, tc.want)
			}
		})
	}
}

func TestIsProviderTrafficEntry(t *testing.T) {
	tests := []struct {
		name  string
		entry *Entry
		want  bool
	}{
		{name: "nil", entry: nil, want: false},
		{
			name:  "gateway path with upstream-looking evidence",
			entry: &Entry{Path: "/v0/management/traffic", Provider: "openai", UpstreamRespBodyHash: "sha256:abc"},
			want:  false,
		},
		{
			name:  "provider path without upstream evidence",
			entry: &Entry{Path: "/v1/chat/completions", RespBody: `{"error":"local auth failed"}`},
			want:  false,
		},
		{
			name:  "provider binding",
			entry: &Entry{Path: "/v1/chat/completions", Provider: "openai"},
			want:  true,
		},
		{
			name:  "upstream headers",
			entry: &Entry{Path: "/v1/messages", UpstreamRespHeaders: map[string][]string{"Anthropic-Request-Id": {"req_123"}}},
			want:  true,
		},
		{
			name:  "upstream body digest",
			entry: &Entry{Path: "/v1/responses", UpstreamRespBodyHash: "sha256:abc"},
			want:  true,
		},
		{
			name:  "upstream raw body digest",
			entry: &Entry{Path: "/v1beta/models/gemini-pro:generateContent", UpstreamRawRespBodyHash: "sha256:def"},
			want:  true,
		},
		{
			name:  "provenance binding",
			entry: &Entry{Path: "/backend-api/codex/responses", Provenance: &Provenance{ProviderBindingID: "codex:auth:abc"}},
			want:  true,
		},
		{
			name:  "provenance resolved model",
			entry: &Entry{Path: "/v1/chat/completions", Provenance: &Provenance{ResolvedModel: "gpt-4.1"}},
			want:  true,
		},
		{
			name:  "provenance provider request id",
			entry: &Entry{Path: "/v1/chat/completions", Provenance: &Provenance{ProviderRequestID: "req_123"}},
			want:  true,
		},
		{
			name:  "requested model only is local request metadata",
			entry: &Entry{Path: "/v1/chat/completions", Provenance: &Provenance{RequestedModel: "gpt-4.1"}},
			want:  false,
		},
		{
			name:  "final gateway response only is not upstream evidence",
			entry: &Entry{Path: "/v1/chat/completions", RespBody: `{"error":"local config failed"}`, RespBodyHash: "sha256:local"},
			want:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsProviderTrafficEntry(tc.entry); got != tc.want {
				t.Fatalf("IsProviderTrafficEntry(%#v) = %t, want %t", tc.entry, got, tc.want)
			}
		})
	}
}
