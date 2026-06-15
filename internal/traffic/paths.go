package traffic

import "strings"

// IsProviderTrafficPath reports whether path is a provider-facing API call that
// should appear in the traffic log. Gateway pages, management APIs, health
// checks, and other local control-plane routes must stay out of traffic logs.
func IsProviderTrafficPath(path string) bool {
	path = normalizeTrafficPath(path)
	if path == "" {
		return false
	}

	if strings.HasPrefix(path, "/api/provider") {
		return strings.HasPrefix(path, "/api/provider/")
	}

	if strings.HasPrefix(path, "/v1internal:") {
		return true
	}

	if path == "/backend-api/codex/responses" || path == "/backend-api/codex/responses/compact" {
		return true
	}

	if path == "/v1beta/models" || path == "/v1beta/models/" {
		return false
	}
	if strings.HasPrefix(path, "/v1beta/models/") {
		return true
	}

	switch path {
	case "/v1/chat/completions",
		"/v1/completions",
		"/v1/images/generations",
		"/v1/images/edits",
		"/v1/videos",
		"/v1/videos/generations",
		"/v1/videos/edits",
		"/v1/videos/extensions",
		"/v1/messages",
		"/v1/messages/count_tokens",
		"/v1/responses",
		"/v1/responses/compact":
		return true
	}

	return strings.HasPrefix(path, "/v1/videos/")
}

// IsProviderTrafficEntry reports whether entry represents traffic that reached
// or was bound to an upstream provider. A provider-shaped path alone is not
// enough: local gateway auth/config errors on /v1/... routes must not appear in
// the Traffic page.
func IsProviderTrafficEntry(entry *Entry) bool {
	if entry == nil || !IsProviderTrafficPath(entry.Path) {
		return false
	}
	if strings.TrimSpace(entry.Provider) != "" {
		return true
	}
	if strings.TrimSpace(entry.UpstreamRespBody) != "" ||
		strings.TrimSpace(entry.UpstreamRespBodyHash) != "" ||
		strings.TrimSpace(entry.UpstreamRawRespBody) != "" ||
		strings.TrimSpace(entry.UpstreamRawRespBodyHash) != "" ||
		len(entry.UpstreamRespHeaders) > 0 {
		return true
	}
	if entry.Provenance == nil {
		return false
	}
	return strings.TrimSpace(entry.Provenance.ProviderBindingID) != "" ||
		strings.TrimSpace(entry.Provenance.ResolvedModel) != "" ||
		strings.TrimSpace(entry.Provenance.ProviderRequestID) != "" ||
		strings.TrimSpace(entry.Provenance.UpstreamResponseDigest) != "" ||
		strings.TrimSpace(entry.Provenance.UpstreamRawResponseDigest) != ""
}

func normalizeTrafficPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	path = strings.TrimRight(path, " ")
	if path == "" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}
