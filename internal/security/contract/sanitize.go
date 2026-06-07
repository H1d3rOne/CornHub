package contract

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

const publicMask = "[REDACTED]"

var publicSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`(?i)("(?:key|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|authorization|secret|password|passwd|cookie|private[_-]?key)"\s*:\s*)("[^"]*"|[^\s,}]+)`),
	regexp.MustCompile(`(?i)((?:^|[?&\s])(?:key|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|id[-_]?token|token|client[-_]?secret|authorization|secret|password|passwd|cookie|private[-_]?key)\s*[:=]\s*)("[^"]*"|[^\s,}&#]+)`),
	regexp.MustCompile(`(?i)\bsk-[A-Za-z0-9._-]+`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)RAW[_-]?PROMPT[_A-Z0-9-]*`),
	regexp.MustCompile(`(?i)RAW[_-]?REQUEST[_-]?BODY[_A-Z0-9-]*`),
	regexp.MustCompile(`(?i)RAW[_-]?RESPONSE[_-]?BODY[_A-Z0-9-]*`),
}

func sanitizePublicText(input string) string {
	out := input
	for _, pattern := range publicSecretPatterns {
		out = pattern.ReplaceAllString(out, publicMask)
	}
	return out
}

func sanitizePublicURL(input string) string {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return sanitizePublicText(input)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		if parsed.RawQuery != "" {
			query := parsed.Query()
			for key := range query {
				query.Set(key, publicMask)
			}
			parsed.RawQuery = query.Encode()
			return sanitizePublicText(parsed.String())
		}
		return sanitizePublicText(input)
	}
	parsed.User = nil
	query := parsed.Query()
	for key := range query {
		query.Set(key, publicMask)
	}
	parsed.RawQuery = query.Encode()
	return sanitizePublicText(parsed.String())
}

func sanitizeStringSlice(values []string, sanitize func(string) string) []string {
	if len(values) == 0 {
		return values
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = sanitize(value)
	}
	return out
}

// MarshalJSON ensures envelope URL-like hints and metadata remain redacted in public APIs.
func (e SecurityEnvelope) MarshalJSON() ([]byte, error) {
	type alias SecurityEnvelope
	out := alias(e)
	out.EgressTarget = sanitizePublicURL(out.EgressTarget)
	return json.Marshal(out)
}

// MarshalJSON ensures standalone redacted evidence text remains redacted in public APIs.
func (e RedactedEvidence) MarshalJSON() ([]byte, error) {
	type alias RedactedEvidence
	out := alias(e)
	out.RedactedText = sanitizePublicText(out.RedactedText)
	if !out.Encrypted {
		out.RawEvidenceRef = ""
	}
	return json.Marshal(out)
}

// MarshalJSON ensures detector messages/snippets remain redacted in public APIs.
func (f DetectorFinding) MarshalJSON() ([]byte, error) {
	type alias DetectorFinding
	out := alias(f)
	out.Message = sanitizePublicText(out.Message)
	out.RedactedSnippet = sanitizePublicText(out.RedactedSnippet)
	return json.Marshal(out)
}

// MarshalJSON ensures decision explanation fields remain redacted in public APIs.
func (d PolicyDecision) MarshalJSON() ([]byte, error) {
	type alias PolicyDecision
	out := alias(d)
	out.Reason = sanitizePublicText(out.Reason)
	out.EnforcementResult = sanitizePublicText(out.EnforcementResult)
	out.EnforcementErrorClass = sanitizePublicText(out.EnforcementErrorClass)
	return json.Marshal(out)
}

// MarshalJSON ensures provider error details remain redacted in public APIs.
func (a ProviderAttempt) MarshalJSON() ([]byte, error) {
	type alias ProviderAttempt
	out := alias(a)
	out.Endpoint = sanitizePublicURL(out.Endpoint)
	out.RedactedErrorMessage = sanitizePublicText(out.RedactedErrorMessage)
	return json.Marshal(out)
}

// MarshalJSON ensures URL-like egress fields remain redacted in public APIs.
func (t EgressTarget) MarshalJSON() ([]byte, error) {
	type alias EgressTarget
	out := alias(t)
	out.RedactedURL = sanitizePublicURL(out.RedactedURL)
	out.NormalizedURL = sanitizePublicURL(out.NormalizedURL)
	out.RedactedRedirectChain = sanitizeStringSlice(out.RedactedRedirectChain, sanitizePublicURL)
	out.RedactedFinalURL = sanitizePublicURL(out.RedactedFinalURL)
	return json.Marshal(out)
}

// MarshalJSON ensures containment reasons remain redacted in public APIs.
func (s ContainmentState) MarshalJSON() ([]byte, error) {
	type alias ContainmentState
	out := alias(s)
	out.Reason = sanitizePublicText(out.Reason)
	out.ReleaseReason = sanitizePublicText(out.ReleaseReason)
	return json.Marshal(out)
}

// MarshalJSON ensures streaming enforcement explanations remain redacted in public APIs.
func (e StreamingEnforcement) MarshalJSON() ([]byte, error) {
	type alias StreamingEnforcement
	out := alias(e)
	out.EnforcementResult = sanitizePublicText(out.EnforcementResult)
	out.EnforcementErrorClass = sanitizePublicText(out.EnforcementErrorClass)
	return json.Marshal(out)
}

// MarshalJSON ensures audit events never expose raw evidence references unless
// encrypted raw evidence is explicitly available.
func (e AuditEvent) MarshalJSON() ([]byte, error) {
	type alias AuditEvent
	out := alias(e)
	out.Resource = sanitizePublicURL(out.Resource)
	out.Operation = sanitizePublicText(out.Operation)
	out.AlertKey = sanitizePublicText(out.AlertKey)
	out.DedupeKey = sanitizePublicText(out.DedupeKey)
	out.ErrorCode = sanitizePublicText(out.ErrorCode)
	out.ErrorClass = sanitizePublicText(out.ErrorClass)
	out.RedactedErrorMessage = sanitizePublicText(out.RedactedErrorMessage)
	allowTopRawRef := out.RawAvailable && out.Evidence != nil && out.Evidence.Encrypted
	if !allowTopRawRef {
		out.RawEvidenceRef = ""
	}
	if out.Evidence != nil {
		copyEvidence := *out.Evidence
		if !copyEvidence.Encrypted {
			copyEvidence.RawEvidenceRef = ""
		}
		out.Evidence = &copyEvidence
	}
	if out.RedactedEvidence != nil {
		copyEvidence := *out.RedactedEvidence
		if !copyEvidence.Encrypted {
			copyEvidence.RawEvidenceRef = ""
		}
		out.RedactedEvidence = &copyEvidence
	}
	return json.Marshal(out)
}
