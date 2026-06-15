package traffic

import (
	"strings"
	"testing"
)

func TestExtractModelAndTokensOpenAIChatUsage(t *testing.T) {
	model, tokens := ExtractModelAndTokens(
		`{"model":"request-model"}`,
		`{"model":"response-model","usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}`,
		nil,
	)
	if model != "response-model" {
		t.Fatalf("model = %q, want response-model", model)
	}
	if tokens.InputTokens != 12 || tokens.OutputTokens != 8 || tokens.TotalTokens != 20 {
		t.Fatalf("tokens = %#v, want 12/8/20", tokens)
	}
}

func TestExtractModelAndTokensGeminiUsage(t *testing.T) {
	_, tokens := ExtractModelAndTokens(
		`{"model":"gemini-test"}`,
		`{"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":5,"totalTokenCount":8}}`,
		nil,
	)
	if tokens.InputTokens != 3 || tokens.OutputTokens != 5 || tokens.TotalTokens != 8 {
		t.Fatalf("tokens = %#v, want 3/5/8", tokens)
	}
}

func TestExtractModelAndTokensSSEUsage(t *testing.T) {
	_, tokens := ExtractModelAndTokens(
		`{"model":"request-model"}`,
		"data: {\"usage\":{\"input_tokens\":4,\"output_tokens\":6,\"total_tokens\":10}}\n\ndata: [DONE]\n",
		nil,
	)
	if tokens.InputTokens != 4 || tokens.OutputTokens != 6 || tokens.TotalTokens != 10 {
		t.Fatalf("tokens = %#v, want 4/6/10", tokens)
	}
}

func TestExtractModelAndTokensCamelCaseUsage(t *testing.T) {
	_, tokens := ExtractModelAndTokens(
		`{"model":"request-model"}`,
		`{"response":{"usage":{"inputTokens":13,"outputTokens":21,"reasoningTokens":5}}}`,
		nil,
	)
	if tokens.InputTokens != 13 || tokens.OutputTokens != 21 || tokens.TotalTokens != 39 {
		t.Fatalf("tokens = %#v, want 13/21/39", tokens)
	}
}

func TestExtractModelAndTokensResponseGeminiSnakeUsage(t *testing.T) {
	_, tokens := ExtractModelAndTokens(
		`{"model":"request-model"}`,
		`{"response":{"usage_metadata":{"prompt_token_count":7,"candidates_token_count":9,"thoughts_token_count":4}}}`,
		nil,
	)
	if tokens.InputTokens != 7 || tokens.OutputTokens != 9 || tokens.TotalTokens != 20 {
		t.Fatalf("tokens = %#v, want 7/9/20", tokens)
	}
}

func TestExtractModelAndTokensConcatenatedSSEUsage(t *testing.T) {
	body := `data: {"choices":[{"delta":{"content":"token text has data: inside"}}]}data: {"usage":{"prompt_tokens":15,"completion_tokens":6,"total_tokens":21}}data: [DONE]`
	_, tokens := ExtractModelAndTokens(`{"model":"request-model"}`, body, nil)
	if tokens.InputTokens != 15 || tokens.OutputTokens != 6 || tokens.TotalTokens != 21 {
		t.Fatalf("tokens = %#v, want 15/6/21", tokens)
	}
}

func TestExtractModelAndTokensAnthropicStreamingUsage(t *testing.T) {
	body := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"model":"claude-test","usage":{"input_tokens":17,"cache_creation_input_tokens":3,"cache_read_input_tokens":5,"output_tokens":1}}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","usage":{"output_tokens":9}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
	}, "\n")
	model, tokens := ExtractModelAndTokens(`{"model":"request-model"}`, body, nil)
	if model != "claude-test" {
		t.Fatalf("model = %q, want claude-test", model)
	}
	if tokens.InputTokens != 17 || tokens.OutputTokens != 9 || tokens.TotalTokens != 34 {
		t.Fatalf("tokens = %#v, want 17/9/34", tokens)
	}
}
