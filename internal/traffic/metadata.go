package traffic

import (
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
)

// ExtractModelAndTokens returns management-safe model and token metadata from
// the gateway-processed request/response bodies plus provenance hints.
func ExtractModelAndTokens(requestBody string, responseBody string, prov *Provenance) (string, TokenUsage) {
	model := firstNonEmpty(
		provenanceResolvedModel(prov),
		jsonModel(responseBody),
		jsonModel(requestBody),
		provenanceRequestedModel(prov),
	)
	return model, jsonTokens(responseBody)
}

// IsZero reports whether no token fields are populated.
func (u TokenUsage) IsZero() bool {
	return u.InputTokens == 0 && u.OutputTokens == 0 && u.TotalTokens == 0
}

func provenanceResolvedModel(prov *Provenance) string {
	if prov == nil {
		return ""
	}
	return strings.TrimSpace(prov.ResolvedModel)
}

func provenanceRequestedModel(prov *Provenance) string {
	if prov == nil {
		return ""
	}
	return strings.TrimSpace(prov.RequestedModel)
}

func jsonModel(body string) string {
	for _, candidate := range jsonCandidates(body) {
		for _, path := range []string{
			"model",
			"response.model",
			"message.model",
			"response.message.model",
			"modelVersion",
			"model_version",
		} {
			if value := strings.TrimSpace(gjson.Get(candidate, path).String()); value != "" {
				return value
			}
		}
	}
	return ""
}

func jsonTokens(body string) TokenUsage {
	var usage TokenUsage
	var reasoningTokens int64
	var cacheTokens int64
	for _, candidate := range jsonCandidates(body) {
		reasoningTokens = maxInt64(reasoningTokens, firstJSONInt(candidate,
			"usage.reasoning_tokens",
			"usage.reasoningTokens",
			"usage.reasoning_token_count",
			"usage.reasoningTokenCount",
			"message.usage.reasoning_tokens",
			"message.usage.reasoningTokens",
			"message.usage.reasoning_token_count",
			"message.usage.reasoningTokenCount",
			"usage.completion_tokens_details.reasoning_tokens",
			"usage.output_tokens_details.reasoning_tokens",
			"usage.outputTokensDetails.reasoningTokens",
			"response.usage.reasoning_tokens",
			"response.usage.reasoningTokens",
			"response.usage.reasoning_token_count",
			"response.usage.reasoningTokenCount",
			"response.message.usage.reasoning_tokens",
			"response.message.usage.reasoningTokens",
			"response.message.usage.reasoning_token_count",
			"response.message.usage.reasoningTokenCount",
			"response.usage.completion_tokens_details.reasoning_tokens",
			"response.usage.output_tokens_details.reasoning_tokens",
			"response.usage.outputTokensDetails.reasoningTokens",
			"usageMetadata.thoughtsTokenCount",
			"usage_metadata.thoughtsTokenCount",
			"usage_metadata.thoughts_token_count",
			"response.usageMetadata.thoughtsTokenCount",
			"response.usage_metadata.thoughtsTokenCount",
			"response.usage_metadata.thoughts_token_count",
		))
		cacheTokens = maxInt64(cacheTokens, firstJSONInt(candidate,
			"usage.cache_creation_input_tokens",
			"usage.cacheCreationInputTokens",
			"message.usage.cache_creation_input_tokens",
			"message.usage.cacheCreationInputTokens",
			"response.usage.cache_creation_input_tokens",
			"response.usage.cacheCreationInputTokens",
			"response.message.usage.cache_creation_input_tokens",
			"response.message.usage.cacheCreationInputTokens",
		)+firstJSONInt(candidate,
			"usage.cache_read_input_tokens",
			"usage.cacheReadInputTokens",
			"message.usage.cache_read_input_tokens",
			"message.usage.cacheReadInputTokens",
			"response.usage.cache_read_input_tokens",
			"response.usage.cacheReadInputTokens",
			"response.message.usage.cache_read_input_tokens",
			"response.message.usage.cacheReadInputTokens",
		))
		usage.InputTokens = maxInt64(usage.InputTokens, firstJSONInt(candidate,
			"usage.input_tokens",
			"usage.prompt_tokens",
			"usage.inputTokens",
			"usage.promptTokens",
			"usage.input_token_count",
			"usage.prompt_token_count",
			"usage.inputTokenCount",
			"usage.promptTokenCount",
			"message.usage.input_tokens",
			"message.usage.prompt_tokens",
			"message.usage.inputTokens",
			"message.usage.promptTokens",
			"message.usage.input_token_count",
			"message.usage.prompt_token_count",
			"message.usage.inputTokenCount",
			"message.usage.promptTokenCount",
			"response.usage.input_tokens",
			"response.usage.prompt_tokens",
			"response.usage.inputTokens",
			"response.usage.promptTokens",
			"response.usage.input_token_count",
			"response.usage.prompt_token_count",
			"response.usage.inputTokenCount",
			"response.usage.promptTokenCount",
			"response.message.usage.input_tokens",
			"response.message.usage.prompt_tokens",
			"response.message.usage.inputTokens",
			"response.message.usage.promptTokens",
			"response.message.usage.input_token_count",
			"response.message.usage.prompt_token_count",
			"response.message.usage.inputTokenCount",
			"response.message.usage.promptTokenCount",
			"usageMetadata.promptTokenCount",
			"usage_metadata.promptTokenCount",
			"usage_metadata.prompt_token_count",
			"response.usageMetadata.promptTokenCount",
			"response.usage_metadata.promptTokenCount",
			"response.usage_metadata.prompt_token_count",
		))
		usage.OutputTokens = maxInt64(usage.OutputTokens, firstJSONInt(candidate,
			"usage.output_tokens",
			"usage.completion_tokens",
			"usage.generated_tokens",
			"usage.outputTokens",
			"usage.completionTokens",
			"usage.generatedTokens",
			"usage.output_token_count",
			"usage.completion_token_count",
			"usage.outputTokenCount",
			"usage.completionTokenCount",
			"message.usage.output_tokens",
			"message.usage.completion_tokens",
			"message.usage.generated_tokens",
			"message.usage.outputTokens",
			"message.usage.completionTokens",
			"message.usage.generatedTokens",
			"message.usage.output_token_count",
			"message.usage.completion_token_count",
			"message.usage.outputTokenCount",
			"message.usage.completionTokenCount",
			"response.usage.output_tokens",
			"response.usage.completion_tokens",
			"response.usage.generated_tokens",
			"response.usage.outputTokens",
			"response.usage.completionTokens",
			"response.usage.generatedTokens",
			"response.usage.output_token_count",
			"response.usage.completion_token_count",
			"response.usage.outputTokenCount",
			"response.usage.completionTokenCount",
			"response.message.usage.output_tokens",
			"response.message.usage.completion_tokens",
			"response.message.usage.generated_tokens",
			"response.message.usage.outputTokens",
			"response.message.usage.completionTokens",
			"response.message.usage.generatedTokens",
			"response.message.usage.output_token_count",
			"response.message.usage.completion_token_count",
			"response.message.usage.outputTokenCount",
			"response.message.usage.completionTokenCount",
			"usageMetadata.candidatesTokenCount",
			"usage_metadata.candidatesTokenCount",
			"usage_metadata.candidates_token_count",
			"response.usageMetadata.candidatesTokenCount",
			"response.usage_metadata.candidatesTokenCount",
			"response.usage_metadata.candidates_token_count",
		))
		usage.TotalTokens = maxInt64(usage.TotalTokens, firstJSONInt(candidate,
			"usage.total_tokens",
			"usage.totalTokens",
			"usage.total_token_count",
			"usage.totalTokenCount",
			"usage.token_count",
			"usage.tokenCount",
			"usage.tokens",
			"message.usage.total_tokens",
			"message.usage.totalTokens",
			"message.usage.total_token_count",
			"message.usage.totalTokenCount",
			"message.usage.token_count",
			"message.usage.tokenCount",
			"message.usage.tokens",
			"response.usage.total_tokens",
			"response.usage.totalTokens",
			"response.usage.total_token_count",
			"response.usage.totalTokenCount",
			"response.usage.token_count",
			"response.usage.tokenCount",
			"response.usage.tokens",
			"response.message.usage.total_tokens",
			"response.message.usage.totalTokens",
			"response.message.usage.total_token_count",
			"response.message.usage.totalTokenCount",
			"response.message.usage.token_count",
			"response.message.usage.tokenCount",
			"response.message.usage.tokens",
			"usageMetadata.totalTokenCount",
			"usage_metadata.totalTokenCount",
			"usage_metadata.total_token_count",
			"response.usageMetadata.totalTokenCount",
			"response.usage_metadata.totalTokenCount",
			"response.usage_metadata.total_token_count",
		))
	}
	if usage.TotalTokens == 0 && (usage.InputTokens > 0 || usage.OutputTokens > 0 || reasoningTokens > 0 || cacheTokens > 0) {
		usage.TotalTokens = usage.InputTokens + usage.OutputTokens + reasoningTokens + cacheTokens
	}
	return usage
}

func firstJSONInt(body string, paths ...string) int64 {
	for _, path := range paths {
		value := gjson.Get(body, path)
		if value.Exists() {
			return value.Int()
		}
	}
	return 0
}

func maxInt64(a int64, b int64) int64 {
	if b > a {
		return b
	}
	return a
}

func jsonCandidates(body string) []string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	out := make([]string, 0, 4)
	appendValid := func(payload string) {
		payload = strings.TrimSpace(payload)
		if payload == "" || payload == "[DONE]" || !gjson.Valid(payload) {
			return
		}
		out = append(out, payload)
	}
	appendValid(trimmed)
	payloads := sseDataJSONPayloads(trimmed)
	for i := len(payloads) - 1; i >= 0; i-- {
		appendValid(payloads[i])
	}
	return out
}

func sseDataJSONPayloads(body string) []string {
	if !strings.Contains(body, "data:") {
		return nil
	}
	out := make([]string, 0, 4)
	for searchStart := 0; searchStart < len(body); {
		rel := strings.Index(body[searchStart:], "data:")
		if rel < 0 {
			break
		}
		start := searchStart + rel + len("data:")
		for start < len(body) && (body[start] == ' ' || body[start] == '\t') {
			start++
		}
		if sseDoneMarkerAt(body, start) {
			searchStart = start + len("[DONE]")
			continue
		}
		if payload, next, ok := firstJSONValue(body, start); ok {
			out = append(out, payload)
			searchStart = next
			continue
		}
		end := len(body)
		if lineEnd := strings.IndexAny(body[start:], "\r\n"); lineEnd >= 0 {
			end = start + lineEnd
		}
		fallback := strings.TrimSpace(body[start:end])
		if fallback != "" && fallback != "[DONE]" {
			out = append(out, fallback)
		}
		if end > start {
			searchStart = end
		} else {
			searchStart = start + 1
		}
	}
	return out
}

func sseDoneMarkerAt(body string, start int) bool {
	if start >= len(body) {
		return false
	}
	end := len(body)
	if lineEnd := strings.IndexAny(body[start:], "\r\n"); lineEnd >= 0 {
		end = start + lineEnd
	}
	return strings.TrimSpace(body[start:end]) == "[DONE]"
}

func firstJSONValue(body string, start int) (string, int, bool) {
	if start >= len(body) {
		return "", start, false
	}
	dec := json.NewDecoder(strings.NewReader(body[start:]))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return "", start, false
	}
	payload := strings.TrimSpace(string(raw))
	if payload == "" {
		return "", start, false
	}
	return payload, start + int(dec.InputOffset()), true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
