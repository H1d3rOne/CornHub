package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	_ "github.com/H1d3rOne/CornHub/v7/internal/translator"
	cornhubauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
	cornhubexecutor "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/executor"
	sdktranslator "github.com/H1d3rOne/CornHub/v7/sdk/translator"
	"github.com/tidwall/gjson"
)

func TestApplyWebSearchEnabledGateForMimoResponsesTool(t *testing.T) {
	payload := []byte(`{"model":"mimo-v2.5-pro","tools":[{"type":"web_search"}],"webSearchEnabled":false}`)
	out := applyWebSearchEnabledGate(payload, "mimo模型", "mimo-v2.5-pro")
	if !gjson.GetBytes(out, "webSearchEnabled").Bool() {
		t.Fatalf("webSearchEnabled = false, want true: %s", string(out))
	}
	if gjson.GetBytes(out, "tools").Exists() {
		t.Fatalf("Mimo web_search tools should be stripped: %s", string(out))
	}
}

func TestApplyWebSearchEnabledGateSkipsUnrelatedProvider(t *testing.T) {
	payload := []byte(`{"model":"gpt-5.4","tools":[{"type":"web_search"}]}`)
	out := applyWebSearchEnabledGate(payload, "openai", "gpt-5.4")
	if gjson.GetBytes(out, "webSearchEnabled").Exists() {
		t.Fatalf("webSearchEnabled should not be added for unrelated providers: %s", string(out))
	}
}

func TestApplyWebSearchEnabledGateHonorsOriginalClientGate(t *testing.T) {
	payload := []byte(`{"model":"gpt-5.4","tools":[{"type":"web_search"}]}`)
	original := []byte(`{"model":"gpt-5.4","input":"hi","webSearchEnabled":false,"tools":[{"type":"web_search_preview"}]}`)
	out := applyWebSearchEnabledGate(payload, "openai-compatible", "gpt-5.4", original)
	if !gjson.GetBytes(out, "webSearchEnabled").Bool() {
		t.Fatalf("webSearchEnabled = false, want true from original client gate: %s", string(out))
	}
	if !gjson.GetBytes(out, "tools.0.webSearchEnabled").Bool() {
		t.Fatalf("tools.0.webSearchEnabled = false, want true: %s", string(out))
	}
}

func TestApplyWebSearchEnabledGateFindsNestedWebSearchTool(t *testing.T) {
	payload := []byte(`{"model":"mimo-v2.5-pro","request":{"tools":[{"type":"web_search_preview_2025_03_11"}]}}`)
	out := applyWebSearchEnabledGate(payload, "mimo模型", "mimo-v2.5-pro")
	if !gjson.GetBytes(out, "webSearchEnabled").Bool() {
		t.Fatalf("webSearchEnabled = false, want true for nested web search: %s", string(out))
	}
	if gjson.GetBytes(out, "request.tools").Exists() {
		t.Fatalf("nested Mimo web_search tools should be stripped: %s", string(out))
	}
}

func TestApplyWebSearchEnabledGateStripsMimoToolChoice(t *testing.T) {
	payload := []byte(`{"model":"mimo-v2.5-pro","tools":[{"type":"web_search"},{"type":"function","function":{"name":"lookup"}}],"tool_choice":{"type":"web_search"}}`)
	out := applyWebSearchEnabledGate(payload, "mimo模型", "mimo-v2.5-pro")
	if got := gjson.GetBytes(out, "tools.#").Int(); got != 1 {
		t.Fatalf("tools length = %d, want 1: %s", got, string(out))
	}
	if got := gjson.GetBytes(out, "tools.0.type").String(); got != "function" {
		t.Fatalf("tools.0.type = %q, want function: %s", got, string(out))
	}
	if gjson.GetBytes(out, "tool_choice").Exists() {
		t.Fatalf("Mimo web_search tool_choice should be stripped: %s", string(out))
	}
}

func TestOpenAICompatExecutorMimoResponsesWebSearchEnablesGate(t *testing.T) {
	var gotPath string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var errRead error
		gotBody, errRead = io.ReadAll(r.Body)
		if errRead != nil {
			t.Fatalf("read body: %v", errRead)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl_1","object":"chat.completion","created":1773896263,"model":"mimo-v2.5-pro","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()

	executor := NewOpenAICompatExecutor("openai-compatibility", &config.Config{})
	auth := &cornhubauth.Auth{
		Provider: "openai-compatibility",
		Label:    "mimo模型",
		Attributes: map[string]string{
			"base_url":    server.URL + "/v1",
			"api_key":     "test",
			"compat_name": "mimo模型",
		},
	}
	payload := []byte(`{"model":"mimo-v2.5-pro","input":"search before answering","tools":[{"type":"web_search"}]}`)
	_, err := executor.Execute(context.Background(), auth, cornhubexecutor.Request{
		Model:   "mimo-v2.5-pro",
		Payload: payload,
	}, cornhubexecutor.Options{
		SourceFormat: sdktranslator.FormatOpenAIResponse,
		Stream:       false,
	})
	if err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q, want /v1/chat/completions", gotPath)
	}
	if gjson.GetBytes(gotBody, "tools").Exists() {
		t.Fatalf("Mimo web_search tools should be stripped: %s", string(gotBody))
	}
	if !gjson.GetBytes(gotBody, "webSearchEnabled").Bool() {
		t.Fatalf("webSearchEnabled = false, want true: %s", string(gotBody))
	}
}
