package management

import (
	"encoding/json"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/redisqueue"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

func secretFingerprint(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || isRedactedSecret(value) {
		return ""
	}
	return redact.Fingerprint(value)
}

func redactedSecret(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return redact.Mask
}

func isRedactedSecret(value string) bool {
	return strings.TrimSpace(value) == redact.Mask
}

func preserveRedactedSecret(value, current string) string {
	if isRedactedSecret(value) {
		return current
	}
	return strings.TrimSpace(value)
}

func redactedSecretList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	for i := range values {
		out[i] = redactedSecret(values[i])
	}
	return out
}

func secretFingerprints(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if fp := secretFingerprint(value); fp != "" {
			out = append(out, fp)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func preserveRedactedSecretList(values, current []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := append([]string(nil), values...)
	for i := range out {
		if i < len(current) {
			out[i] = preserveRedactedSecret(out[i], current[i])
		} else {
			out[i] = strings.TrimSpace(out[i])
		}
	}
	return out
}

func redactGenericConfigSecrets(value any, keyPath ...string) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, nested := range v {
			out[key] = redactGenericConfigSecrets(nested, append(keyPath, key)...)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactGenericConfigSecrets(item, keyPath...)
		}
		return out
	case string:
		return redactStringForConfigKey(v, keyPath)
	case []string:
		if configKeyIsSecret(keyPath) {
			return redactedSecretList(v)
		}
		return append([]string(nil), v...)
	default:
		return value
	}
}

func redactStringForConfigKey(value string, keyPath []string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	if configKeyIsHeaderValue(keyPath) {
		if redact.HeaderNameSensitive(lastConfigKey(keyPath)) {
			return redact.Mask
		}
		return value
	}
	if configKeyIsSecret(keyPath) {
		return redact.Mask
	}
	if configKeyIsURL(keyPath) {
		return redact.URLQuery(value)
	}
	return value
}

func configKeyIsHeaderValue(keyPath []string) bool {
	return len(keyPath) >= 2 && strings.EqualFold(keyPath[len(keyPath)-2], "headers")
}

func configKeyIsSecret(keyPath []string) bool {
	key := normalizedConfigKey(lastConfigKey(keyPath))
	switch key {
	case "api-key", "api-keys", "apikey", "token", "secret", "secret-key", "password", "client-secret", "upstream-api-key", "upstream-api-keys", "private-key":
		return true
	default:
		return redact.HeaderNameSensitive(key) || redact.QueryNameSensitive(key)
	}
}

func configKeyIsURL(keyPath []string) bool {
	key := normalizedConfigKey(lastConfigKey(keyPath))
	return key == "proxy-url" || key == "url" || key == "base-url" || strings.HasSuffix(key, "-url")
}

func lastConfigKey(keyPath []string) string {
	if len(keyPath) == 0 {
		return ""
	}
	return keyPath[len(keyPath)-1]
}

func normalizedConfigKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, "_", "-")
	return value
}

func redactedUsageStatsSnapshot(snapshot redisqueue.UsageStatsSnapshot) redisqueue.UsageStatsSnapshot {
	redactProviderKeyBuckets(snapshot.ByProviderKey)
	redactProviderKeyBuckets(snapshot.Total.ByProviderKey)
	redactProviderKeyBuckets(snapshot.Today.ByProviderKey)
	return snapshot
}

func redactProviderKeyBuckets(buckets []redisqueue.UsageStatsProviderKeyBucket) {
	for i := range buckets {
		buckets[i].Key = secretFingerprint(buckets[i].Key)
	}
}

func redactedUsageQueueBytes(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return []byte(redact.Text(string(data)))
	}
	redactUsageQueueObject(obj)
	out, err := json.Marshal(obj)
	if err != nil {
		return []byte(redact.Text(string(data)))
	}
	return out
}

func redactUsageQueueObject(obj map[string]any) {
	for key, value := range obj {
		if configKeyIsSecret([]string{key}) || strings.EqualFold(key, "source") {
			if s, ok := value.(string); ok {
				obj[key] = secretFingerprint(s)
			} else {
				obj[key] = redact.Mask
			}
			continue
		}
		switch nested := value.(type) {
		case map[string]any:
			redactUsageQueueObject(nested)
		case []any:
			for _, item := range nested {
				if child, ok := item.(map[string]any); ok {
					redactUsageQueueObject(child)
				}
			}
		}
	}
}

func preserveGeminiKeySecrets(entries []config.GeminiKey, current []config.GeminiKey) {
	for i := range entries {
		if i < len(current) {
			entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, current[i].APIKey)
			continue
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, "")
	}
}

func preserveClaudeKeySecrets(entries []config.ClaudeKey, current []config.ClaudeKey) {
	for i := range entries {
		if i < len(current) {
			entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, current[i].APIKey)
			continue
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, "")
	}
}

func preserveCodexKeySecrets(entries []config.CodexKey, current []config.CodexKey) {
	for i := range entries {
		if i < len(current) {
			entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, current[i].APIKey)
			continue
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, "")
	}
}

func preserveVertexCompatKeySecrets(entries []config.VertexCompatKey, current []config.VertexCompatKey) {
	for i := range entries {
		if i < len(current) {
			entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, current[i].APIKey)
			continue
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, "")
	}
}

func preserveOpenAICompatibilitySecrets(entries []config.OpenAICompatibility, current []config.OpenAICompatibility) {
	for i := range entries {
		var currentKeys []config.OpenAICompatibilityAPIKey
		if i < len(current) {
			currentKeys = current[i].APIKeyEntries
		}
		for j := range entries[i].APIKeyEntries {
			if j < len(currentKeys) {
				entries[i].APIKeyEntries[j].APIKey = preserveRedactedSecret(entries[i].APIKeyEntries[j].APIKey, currentKeys[j].APIKey)
				continue
			}
			entries[i].APIKeyEntries[j].APIKey = preserveRedactedSecret(entries[i].APIKeyEntries[j].APIKey, "")
		}
	}
}

func preserveProviderSecrets(entries []config.Provider, current []config.Provider) {
	for i := range entries {
		var currentEntry config.Provider
		if i < len(current) {
			currentEntry = current[i]
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, currentEntry.APIKey)
		for j := range entries[i].APIKeyEntries {
			if j < len(currentEntry.APIKeyEntries) {
				entries[i].APIKeyEntries[j].APIKey = preserveRedactedSecret(entries[i].APIKeyEntries[j].APIKey, currentEntry.APIKeyEntries[j].APIKey)
				continue
			}
			entries[i].APIKeyEntries[j].APIKey = preserveRedactedSecret(entries[i].APIKeyEntries[j].APIKey, "")
		}
	}
}

func preserveOpenAICompatibilityPatchSecrets(entries []config.OpenAICompatibilityAPIKey, current []config.OpenAICompatibilityAPIKey) {
	for i := range entries {
		if i < len(current) {
			entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, current[i].APIKey)
			continue
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, "")
	}
}

func preserveProviderPatchSecrets(entries []config.ProviderAPIKey, current []config.ProviderAPIKey) {
	for i := range entries {
		if i < len(current) {
			entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, current[i].APIKey)
			continue
		}
		entries[i].APIKey = preserveRedactedSecret(entries[i].APIKey, "")
	}
}

func redactedAmpCode(value config.AmpCode) config.AmpCode {
	value.UpstreamAPIKey = redactedSecret(value.UpstreamAPIKey)
	value.UpstreamAPIKeys = redactedAmpUpstreamAPIKeys(value.UpstreamAPIKeys)
	return value
}

func redactedAmpUpstreamAPIKeys(entries []config.AmpUpstreamAPIKeyEntry) []config.AmpUpstreamAPIKeyEntry {
	if len(entries) == 0 {
		return nil
	}
	out := make([]config.AmpUpstreamAPIKeyEntry, len(entries))
	for i := range entries {
		out[i] = entries[i]
		out[i].UpstreamAPIKey = redactedSecret(entries[i].UpstreamAPIKey)
		out[i].APIKeys = redactedSecretList(entries[i].APIKeys)
	}
	return out
}

func preserveAmpUpstreamAPIKeyEntries(entries, current []config.AmpUpstreamAPIKeyEntry) []config.AmpUpstreamAPIKeyEntry {
	if len(entries) == 0 {
		return nil
	}
	out := append([]config.AmpUpstreamAPIKeyEntry(nil), entries...)
	for i := range out {
		if i >= len(current) {
			continue
		}
		out[i].UpstreamAPIKey = preserveRedactedSecret(out[i].UpstreamAPIKey, current[i].UpstreamAPIKey)
		out[i].APIKeys = preserveRedactedSecretList(out[i].APIKeys, current[i].APIKeys)
	}
	return out
}
