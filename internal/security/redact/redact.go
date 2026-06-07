package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const Mask = "[REDACTED]"

var sensitiveHeaderNames = map[string]struct{}{
	"authorization":       {},
	"x-api-key":           {},
	"x-goog-api-key":      {},
	"x-management-key":    {},
	"cookie":              {},
	"set-cookie":          {},
	"proxy-authorization": {},
}

var sensitiveQueryNames = map[string]struct{}{
	"key":          {},
	"auth-token":   {},
	"auth_token":   {},
	"api-key":      {},
	"api_key":      {},
	"apikey":       {},
	"access-token": {},
	"access_token": {},
	"id-token":     {},
	"id_token":     {},
	"token":        {},
	"secret":       {},
	"password":     {},
}

var secretKeyValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)("(?:key|api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|token|client[_-]?secret|authorization|secret|password|passwd|cookie|private[_-]?key)"\s*:\s*)("[^"]*"|[^\s,}]+)`),
	regexp.MustCompile(`(?i)((?:^|[?&\s])(?:key|api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|token|client[_-]?secret|authorization|secret|password|passwd|cookie|private[_-]?key)\s*[:=]\s*)("[^"]*"|[^\s,}]+)`),
}

var secretWholePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`(?i)\bsk-[A-Za-z0-9._-]+`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// HeaderNameSensitive reports whether a header should be redacted by default.
func HeaderNameSensitive(name string) bool {
	key := canonicalName(name)
	if key == "" {
		return false
	}
	if _, ok := sensitiveHeaderNames[key]; ok {
		return true
	}
	return containsSensitiveToken(key)
}

// QueryNameSensitive reports whether a query parameter should be redacted by default.
func QueryNameSensitive(name string) bool {
	key := canonicalName(strings.TrimSuffix(strings.TrimSpace(name), "[]"))
	if key == "" {
		return false
	}
	if _, ok := sensitiveQueryNames[key]; ok {
		return true
	}
	return containsSensitiveToken(key)
}

func canonicalName(name string) string {
	key := strings.ToLower(strings.TrimSpace(name))
	key = strings.ReplaceAll(key, "_", "-")
	key = strings.ReplaceAll(key, " ", "-")
	for strings.Contains(key, "--") {
		key = strings.ReplaceAll(key, "--", "-")
	}
	return strings.Trim(key, "-")
}

func containsSensitiveToken(key string) bool {
	compact := strings.ReplaceAll(key, "-", "")
	for _, token := range []string{"authorization", "apikey", "token", "secret", "password", "passwd", "cookie", "credential", "jwt"} {
		if strings.Contains(compact, token) {
			return true
		}
	}
	return false
}

// Headers returns a redacted copy of h.
func Headers(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for name, values := range h {
		if HeaderNameSensitive(name) {
			out[name] = []string{Mask}
			continue
		}
		copied := make([]string, len(values))
		copy(copied, values)
		out[name] = copied
	}
	return out
}

// HeaderMap returns a redacted copy of a generic header map.
func HeaderMap(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		if HeaderNameSensitive(name) {
			out[name] = Mask
			continue
		}
		out[name] = value
	}
	return out
}

// URLQuery redacts sensitive query parameters in rawURL. Invalid URLs are body-redacted as plain text.
func URLQuery(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return Text(rawURL)
	}
	query := parsed.Query()
	changed := false
	for name := range query {
		if QueryNameSensitive(name) {
			query.Set(name, Mask)
			changed = true
		}
	}
	if changed {
		parsed.RawQuery = query.Encode()
	}
	if parsed.User != nil {
		parsed.User = url.User(Mask)
	}
	return parsed.String()
}

// Text applies conservative text redaction for obvious credentials.
func Text(input string) string {
	out := input
	for _, pattern := range secretWholePatterns {
		out = pattern.ReplaceAllString(out, Mask)
	}
	for _, pattern := range secretKeyValuePatterns {
		out = pattern.ReplaceAllString(out, "${1}"+Mask)
	}
	return out
}

// Fingerprint returns a short stable SHA-256 fingerprint for display and joins.
func Fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}

// HMACFingerprint returns a keyed stable fingerprint suitable for sensitive identifiers.
func HMACFingerprint(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}
