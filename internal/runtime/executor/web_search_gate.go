package executor

import (
	"encoding/json"
	"strconv"
	"strings"

	cornhubauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func applyWebSearchEnabledGate(payload []byte, providerHint string, model string, originals ...[]byte) []byte {
	if !payloadContainsWebSearchTool(payload) {
		return payload
	}
	if !providerUsesWebSearchEnabledGate(providerHint, model) && !payloadContainsWebSearchEnabledField(payload) && !payloadOriginalsContainWebSearchEnabledField(originals) {
		return payload
	}
	out := setAllWebSearchEnabledFields(payload, true)
	out = setWebSearchEnabledOnWebSearchTools(out, true)
	if providerUsesMimoWebSearchFlag(providerHint, model) {
		out = stripMimoWebSearchTools(out)
	}
	out, err := sjson.SetBytes(out, "webSearchEnabled", true)
	if err != nil {
		return payload
	}
	return out
}

func stripMimoWebSearchTools(payload []byte) []byte {
	if len(payload) == 0 || !gjson.ValidBytes(payload) {
		return payload
	}
	var value any
	if err := json.Unmarshal(payload, &value); err != nil {
		return payload
	}
	if !stripWebSearchToolsValue(value) {
		return payload
	}
	out, err := json.Marshal(value)
	if err != nil {
		return payload
	}
	return out
}

func stripWebSearchToolsValue(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		changed := false
		for key, child := range typed {
			if key == "tools" {
				if tools, ok := child.([]any); ok {
					filtered := make([]any, 0, len(tools))
					for _, tool := range tools {
						if isWebSearchToolValue(tool) {
							changed = true
							continue
						}
						if stripWebSearchToolsValue(tool) {
							changed = true
						}
						filtered = append(filtered, tool)
					}
					if len(filtered) == 0 {
						delete(typed, key)
					} else {
						typed[key] = filtered
					}
					continue
				}
			}
			if key == "tool_choice" {
				if isWebSearchToolValue(child) {
					delete(typed, key)
					changed = true
					continue
				}
				if stripWebSearchToolsValue(child) {
					changed = true
					if toolChoice, ok := child.(map[string]any); ok && emptyAllowedToolsChoice(toolChoice) {
						delete(typed, key)
					}
				}
				continue
			}
			if stripWebSearchToolsValue(child) {
				changed = true
			}
		}
		return changed
	case []any:
		changed := false
		for _, child := range typed {
			if stripWebSearchToolsValue(child) {
				changed = true
			}
		}
		return changed
	default:
		return false
	}
}

func isWebSearchToolValue(value any) bool {
	tool, ok := value.(map[string]any)
	if !ok {
		return false
	}
	toolType, ok := tool["type"].(string)
	return ok && isWebSearchToolType(toolType)
}

func emptyAllowedToolsChoice(toolChoice map[string]any) bool {
	toolChoiceType, _ := toolChoice["type"].(string)
	if strings.TrimSpace(toolChoiceType) != "allowed_tools" {
		return false
	}
	tools, ok := toolChoice["tools"].([]any)
	return !ok || len(tools) == 0
}

func setWebSearchEnabledOnWebSearchTools(payload []byte, value bool) []byte {
	if len(payload) == 0 || !gjson.ValidBytes(payload) {
		return payload
	}
	out, changed := setWebSearchEnabledOnWebSearchToolsInResult(payload, gjson.ParseBytes(payload), "", value)
	if !changed {
		return payload
	}
	return out
}

func setWebSearchEnabledOnWebSearchToolsInResult(payload []byte, result gjson.Result, path string, value bool) ([]byte, bool) {
	if !result.Exists() || result.Type == gjson.Null {
		return payload, false
	}
	changed := false
	if result.IsObject() {
		if isWebSearchToolType(result.Get("type").String()) {
			gatePath := appendGJSONPath(path, "webSearchEnabled")
			if out, err := sjson.SetBytes(payload, gatePath, value); err == nil {
				payload = out
				changed = true
			}
		}
		result.ForEach(func(k, v gjson.Result) bool {
			var childChanged bool
			payload, childChanged = setWebSearchEnabledOnWebSearchToolsInResult(payload, v, appendGJSONPath(path, k.String()), value)
			changed = changed || childChanged
			return true
		})
		return payload, changed
	}
	if result.IsArray() {
		for i, item := range result.Array() {
			var childChanged bool
			payload, childChanged = setWebSearchEnabledOnWebSearchToolsInResult(payload, item, appendGJSONPath(path, strconv.Itoa(i)), value)
			changed = changed || childChanged
		}
	}
	return payload, changed
}

func setAllWebSearchEnabledFields(payload []byte, value bool) []byte {
	if len(payload) == 0 || !gjson.ValidBytes(payload) {
		return payload
	}
	out, changed := setAllWebSearchEnabledFieldsInResult(payload, gjson.ParseBytes(payload), "", value)
	if !changed {
		return payload
	}
	return out
}

func setAllWebSearchEnabledFieldsInResult(payload []byte, result gjson.Result, path string, value bool) ([]byte, bool) {
	if !result.Exists() || result.Type == gjson.Null {
		return payload, false
	}
	changed := false
	if result.IsObject() {
		result.ForEach(func(k, v gjson.Result) bool {
			key := k.String()
			childPath := appendGJSONPath(path, key)
			if key == "webSearchEnabled" {
				if out, err := sjson.SetBytes(payload, childPath, value); err == nil {
					payload = out
					changed = true
				}
				return true
			}
			var childChanged bool
			payload, childChanged = setAllWebSearchEnabledFieldsInResult(payload, v, childPath, value)
			changed = changed || childChanged
			return true
		})
		return payload, changed
	}
	if result.IsArray() {
		for i, item := range result.Array() {
			childPath := appendGJSONPath(path, strconv.Itoa(i))
			var childChanged bool
			payload, childChanged = setAllWebSearchEnabledFieldsInResult(payload, item, childPath, value)
			changed = changed || childChanged
		}
	}
	return payload, changed
}

func appendGJSONPath(base string, key string) string {
	part := escapeSJSONPathPart(key)
	if base == "" {
		return part
	}
	return base + "." + part
}

func escapeSJSONPathPart(part string) string {
	if part == "" {
		return part
	}
	if strings.ContainsAny(part, `.\:*?[]`) {
		return `"` + strings.ReplaceAll(part, `"`, `\"`) + `"`
	}
	return part
}

func payloadOriginalsContainWebSearchEnabledField(payloads [][]byte) bool {
	for _, payload := range payloads {
		if payloadContainsWebSearchEnabledField(payload) {
			return true
		}
	}
	return false
}

func payloadContainsWebSearchEnabledField(payload []byte) bool {
	if len(payload) == 0 || !gjson.ValidBytes(payload) {
		return false
	}
	return containsObjectKey(gjson.ParseBytes(payload), "webSearchEnabled")
}

func containsObjectKey(result gjson.Result, key string) bool {
	if !result.Exists() || result.Type == gjson.Null {
		return false
	}
	if result.IsObject() {
		found := false
		result.ForEach(func(k, v gjson.Result) bool {
			if k.String() == key {
				found = true
				return false
			}
			if containsObjectKey(v, key) {
				found = true
				return false
			}
			return true
		})
		return found
	}
	if result.IsArray() {
		for _, item := range result.Array() {
			if containsObjectKey(item, key) {
				return true
			}
		}
	}
	return false
}

func providerUsesWebSearchEnabledGate(providerHint string, model string) bool {
	haystack := strings.ToLower(providerHint + " " + model)
	return strings.Contains(haystack, "mimo") ||
		strings.Contains(haystack, "kimi") ||
		strings.Contains(haystack, "moonshot")
}

func providerUsesMimoWebSearchFlag(providerHint string, model string) bool {
	haystack := strings.ToLower(providerHint + " " + model)
	return strings.Contains(haystack, "mimo") ||
		strings.Contains(haystack, "xiaomimimo")
}

func payloadContainsWebSearchTool(payload []byte) bool {
	if len(payload) == 0 || !gjson.ValidBytes(payload) {
		return false
	}
	root := gjson.ParseBytes(payload)
	if containsWebSearchToolInResult(root.Get("tools")) {
		return true
	}
	if containsWebSearchToolInResult(root.Get("tool_choice")) {
		return true
	}
	return containsWebSearchToolInResult(root)
}

func containsWebSearchToolInResult(result gjson.Result) bool {
	if !result.Exists() || result.Type == gjson.Null {
		return false
	}
	if isWebSearchToolType(result.Get("type").String()) {
		return true
	}
	if result.IsArray() {
		for _, item := range result.Array() {
			if containsWebSearchToolInResult(item) {
				return true
			}
		}
		return false
	}
	if result.IsObject() {
		found := false
		result.ForEach(func(_, value gjson.Result) bool {
			if containsWebSearchToolInResult(value) {
				found = true
				return false
			}
			return true
		})
		return found
	}
	return false
}

func isWebSearchToolType(toolType string) bool {
	normalized := strings.ToLower(strings.TrimSpace(toolType))
	return normalized == "web_search" ||
		strings.HasPrefix(normalized, "web_search_preview")
}

func openAICompatWebSearchGateProvider(auth *cornhubauth.Auth, fallback string) string {
	parts := []string{fallback}
	if auth == nil {
		return strings.Join(parts, " ")
	}
	parts = append(parts, auth.ID, auth.Provider, auth.Label)
	if auth.Attributes != nil {
		parts = append(parts,
			auth.Attributes["compat_name"],
			auth.Attributes["provider_key"],
			auth.Attributes["base_url"],
		)
	}
	return strings.Join(parts, " ")
}

func kimiWebSearchGateProvider(auth *cornhubauth.Auth) string {
	parts := []string{"kimi", "moonshot"}
	if auth != nil {
		parts = append(parts, auth.ID, auth.Provider, auth.Label)
	}
	return strings.Join(parts, " ")
}
