package provenance

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ResponseContainsToolCalls reports whether a client-protocol response carries
// tool/function invocation intent. It is intentionally protocol-tolerant so it
// can cover OpenAI Chat Completions, OpenAI Responses, Claude Messages, and
// Gemini functionCall parts without importing translator internals.
func ResponseContainsToolCalls(body []byte) bool {
	var value any
	if !decodeJSON(body, &value) {
		return false
	}
	return containsToolCallValue(value)
}

// DisableToolCalls removes tool/function invocation intent from a JSON
// response. It leaves normal text content intact and returns changed=false when
// the body is not JSON or no tool call markers are present.
func DisableToolCalls(body []byte) ([]byte, bool) {
	var value any
	if !decodeJSON(body, &value) {
		return body, false
	}
	stripped, changed, remove := stripToolCallValue(value)
	if !changed || remove {
		return body, false
	}
	out, err := json.Marshal(stripped)
	if err != nil {
		return body, false
	}
	return out, true
}

func decodeJSON(body []byte, value *any) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	if err := decoder.Decode(value); err != nil {
		return false
	}
	return true
}

func containsToolCallValue(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		if mapIsToolCall(typed) {
			return true
		}
		for key, child := range typed {
			if keyNamesToolCall(key) && !emptyJSONValue(child) {
				return true
			}
			if containsToolCallValue(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if containsToolCallValue(child) {
				return true
			}
		}
	}
	return false
}

func stripToolCallValue(value any) (any, bool, bool) {
	switch typed := value.(type) {
	case map[string]any:
		if mapIsToolCall(typed) {
			return nil, true, true
		}
		changed := false
		hadToolKey := false
		for key, child := range typed {
			switch normalizedToolKey(key) {
			case "tool_calls":
				hadToolKey = true
				if !emptyJSONValue(child) {
					delete(typed, key)
					changed = true
				}
			case "function_call", "functioncall":
				hadToolKey = true
				delete(typed, key)
				changed = true
			case "finish_reason":
				if reason, ok := child.(string); ok && strings.EqualFold(strings.TrimSpace(reason), "tool_calls") {
					typed[key] = "stop"
					changed = true
				}
			default:
				stripped, childChanged, remove := stripToolCallValue(child)
				if childChanged {
					changed = true
				}
				if remove {
					delete(typed, key)
					continue
				}
				typed[key] = stripped
			}
		}
		return typed, changed, hadToolKey && len(typed) == 0
	case []any:
		out := make([]any, 0, len(typed))
		changed := false
		for _, child := range typed {
			stripped, childChanged, remove := stripToolCallValue(child)
			if childChanged || remove {
				changed = true
			}
			if !remove {
				out = append(out, stripped)
			}
		}
		return out, changed, false
	default:
		return value, false, false
	}
}

func mapIsToolCall(value map[string]any) bool {
	rawType, ok := value["type"].(string)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rawType)) {
	case "tool_use", "function_call":
		return true
	default:
		return false
	}
}

func keyNamesToolCall(key string) bool {
	switch normalizedToolKey(key) {
	case "tool_calls", "function_call", "functioncall":
		return true
	default:
		return false
	}
}

func normalizedToolKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}

func emptyJSONValue(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(typed) == ""
	case []any:
		return len(typed) == 0
	case map[string]any:
		return len(typed) == 0
	default:
		return false
	}
}
