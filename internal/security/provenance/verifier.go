// Package provenance verifies response origin signals that are independent from
// prompt-injection content matching.
package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	SchemaVersion = "security.response_provenance.v1"

	RuleResponseOriginUnverified           = "response_origin_unverified"
	RuleProviderShapeAnomaly               = "provider_shape_anomaly"
	RuleUpstreamTamperSuspected            = "upstream_tamper_suspected"
	RuleLowConfidenceToolCall              = "low_confidence_tool_call"
	RuleModelGeneratedInjectionLikeContent = "model_generated_injection_like_content"
	RuleMaliciousResponseContent           = "malicious_response_content"

	OriginConfidenceHigh   = "high"
	OriginConfidenceMedium = "medium"
	OriginConfidenceLow    = "low"
)

// VerifyOptions describes the client-facing response and trusted route context
// available at the traffic middleware boundary.
type VerifyOptions struct {
	Path       string
	Method     string
	Provider   string
	StatusCode int
	Header     http.Header
	Body       []byte
	// RequestBodyDigest carries the bounded client request-body digest recorded
	// at the traffic boundary. It is used to verify signed relay provenance when
	// a relay supplies digest/signature headers.
	RequestBodyDigest string
	// ResponseBodyDigest can carry a digest computed over the complete response
	// bytes sent to the client when Body is only the pre-enforcement evaluation
	// body or a bounded capture.
	ResponseBodyDigest string
	// TranslatedResponseDigest carries the client-protocol response digest after
	// provider protocol conversion but before local response blocking.
	TranslatedResponseDigest string
	// UpstreamResponseDigest carries the executor-observed upstream response
	// digest before client-facing translation or local response enforcement.
	UpstreamResponseDigest string
	// UpstreamRawResponseDigest carries byte-for-byte bytes read from the
	// upstream transport before scanner tokenization for supported streams.
	UpstreamRawResponseDigest string
	// ProviderBindingID links provider/auth routing without exposing raw
	// credential identifiers.
	ProviderBindingID string
	RequestedModel    string
	ResolvedModel     string
	// BodyTruncated means Body is only the bounded traffic capture, not the
	// complete response. Shape findings are skipped to avoid false positives on
	// partial JSON/SSE captures until executor-level rolling hashes are added.
	BodyTruncated bool
	Streaming     bool
	GuardRisk     bool
	// Relay configures optional verification for signed relay headers.
	Relay RelayVerifyOptions
}

// Result is the bounded, public provenance summary stored with a traffic entry.
type Result struct {
	SchemaVersion             string           `json:"schema_version,omitempty"`
	RequestBodyDigest         string           `json:"request_body_digest,omitempty"`
	ResponseBodyDigest        string           `json:"response_body_digest,omitempty"`
	TranslatedResponseDigest  string           `json:"translated_response_digest,omitempty"`
	UpstreamResponseDigest    string           `json:"upstream_response_digest,omitempty"`
	UpstreamRawResponseDigest string           `json:"upstream_raw_response_digest,omitempty"`
	ProviderBindingID         string           `json:"provider_binding_id,omitempty"`
	RequestedModel            string           `json:"requested_model,omitempty"`
	ResolvedModel             string           `json:"resolved_model,omitempty"`
	HeaderFingerprint         string           `json:"header_fingerprint,omitempty"`
	ProviderRequestID         string           `json:"provider_request_id,omitempty"`
	RouteFamily               string           `json:"route_family,omitempty"`
	ContentType               string           `json:"content_type,omitempty"`
	BodyTruncated             bool             `json:"body_truncated,omitempty"`
	RelaySignatureStatus      string           `json:"relay_signature_status,omitempty"`
	RelaySignatureKeyID       string           `json:"relay_signature_key_id,omitempty"`
	RelaySignatureNonceHash   string           `json:"relay_signature_nonce_hash,omitempty"`
	RelaySignatureTimestamp   string           `json:"relay_signature_timestamp,omitempty"`
	RelaySignatureMessage     string           `json:"relay_signature_message,omitempty"`
	OriginConfidence          string           `json:"origin_confidence,omitempty"`
	OriginConfidenceScore     float64          `json:"origin_confidence_score,omitempty"`
	SchemaOK                  bool             `json:"schema_ok,omitempty"`
	MaliciousPatterns         []string         `json:"malicious_patterns,omitempty"`
	Findings                  []Finding        `json:"findings,omitempty"`
	ShadowReplay              *ShadowReplayJob `json:"shadow_replay,omitempty"`
}

// Finding is a provenance detector finding before it is bridged to PDP.
type Finding struct {
	FindingID  string            `json:"finding_id,omitempty"`
	RuleName   string            `json:"rule_name"`
	Category   string            `json:"category,omitempty"`
	Source     string            `json:"source,omitempty"`
	Confidence float64           `json:"confidence,omitempty"`
	Level      string            `json:"level"`
	Action     string            `json:"action"`
	Message    string            `json:"message,omitempty"`
	Snippet    string            `json:"snippet,omitempty"`
	Labels     []string          `json:"labels,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// VerifyResponse evaluates response-origin evidence that is visible at the
// client-facing HTTP boundary. It deliberately does not classify content safety;
// Guard/content detectors should run separately and feed GuardRisk when present.
func VerifyResponse(opts VerifyOptions) Result {
	responseDigest := strings.TrimSpace(opts.ResponseBodyDigest)
	if responseDigest == "" {
		responseDigest = BodyDigest(opts.Body)
	}
	translatedDigest := strings.TrimSpace(opts.TranslatedResponseDigest)
	if translatedDigest == "" && len(opts.Body) > 0 {
		translatedDigest = BodyDigest(opts.Body)
	}
	result := Result{
		SchemaVersion:             SchemaVersion,
		RequestBodyDigest:         strings.TrimSpace(opts.RequestBodyDigest),
		ResponseBodyDigest:        responseDigest,
		TranslatedResponseDigest:  translatedDigest,
		UpstreamResponseDigest:    strings.TrimSpace(opts.UpstreamResponseDigest),
		UpstreamRawResponseDigest: strings.TrimSpace(opts.UpstreamRawResponseDigest),
		ProviderBindingID:         trimMetadataValue(opts.ProviderBindingID),
		RequestedModel:            trimMetadataValue(opts.RequestedModel),
		ResolvedModel:             trimMetadataValue(opts.ResolvedModel),
		HeaderFingerprint:         HeaderFingerprint(opts.Header),
		ProviderRequestID:         ProviderRequestID(opts.Header),
		RouteFamily:               routeFamily(opts.Path),
		ContentType:               contentType(opts.Header),
		BodyTruncated:             opts.BodyTruncated,
	}
	relayResponseDigest := firstNonEmpty(result.UpstreamRawResponseDigest, result.UpstreamResponseDigest, result.TranslatedResponseDigest, result.ResponseBodyDigest)
	relayState := VerifySignedRelay(opts.Header, RelaySigningContext{
		Method:            opts.Method,
		Path:              opts.Path,
		RequestDigest:     result.RequestBodyDigest,
		ResponseDigest:    relayResponseDigest,
		Provider:          opts.Provider,
		Model:             firstNonEmpty(result.ResolvedModel, result.RequestedModel),
		UpstreamRequestID: strings.TrimSpace(opts.Header.Get(RelayHeaderUpstreamRequestID)),
	}, opts.Relay)
	result.RelaySignatureStatus = relayState.Status
	result.RelaySignatureKeyID = relayState.KeyID
	result.RelaySignatureNonceHash = relayState.NonceHash
	result.RelaySignatureTimestamp = relayState.Timestamp
	result.RelaySignatureMessage = relayState.Message

	schemaOK, schemaMessage := true, "schema check skipped"
	if opts.Streaming && !opts.BodyTruncated {
		schemaOK, schemaMessage = streamLooksValid(result.RouteFamily, opts.StatusCode, opts.Body, result.ContentType)
	} else if !opts.Streaming && !opts.BodyTruncated {
		schemaOK, schemaMessage = schemaLooksValid(result.RouteFamily, opts.StatusCode, opts.Body, result.ContentType)
	}
	result.SchemaOK = schemaOK
	maliciousPatterns := DetectMaliciousResponsePatterns(opts.Body)
	result.MaliciousPatterns = maliciousPatternNames(maliciousPatterns)
	result.OriginConfidenceScore = originConfidenceScore(result, opts, schemaOK)
	result.OriginConfidence = confidenceLabel(result.OriginConfidenceScore)

	if !opts.BodyTruncated && shouldCheckProviderShape(result.RouteFamily, opts.StatusCode, opts.Body) && !schemaOK {
		result.Findings = append(result.Findings, newFinding(RuleProviderShapeAnomaly, "provider_protocol", "warning", 0.74, schemaMessage, result, opts))
	}
	for _, pattern := range maliciousPatterns {
		result.Findings = append(result.Findings, newMaliciousContentFinding(pattern, result, opts))
	}
	if shouldFlagOriginUnverified(result, opts, schemaOK) {
		result.Findings = append(result.Findings, newFinding(RuleResponseOriginUnverified, "response_origin", "notice", 0.52, "response lacks provider request identity; origin cannot be strongly attributed", result, opts))
	}
	if shouldFlagRelayOriginUnverified(relayState, opts.Relay) {
		result.Findings = append(result.Findings, newFinding(RuleResponseOriginUnverified, "response_origin", "notice", 0.58, relayState.Message, result, opts))
	}
	if shouldFlagRelayTamper(relayState) {
		result.Findings = append(result.Findings, newFinding(RuleUpstreamTamperSuspected, "response_origin", "warning", 0.82, relayState.Message, result, opts))
	}
	if opts.GuardRisk && result.OriginConfidence == OriginConfidenceLow {
		result.Findings = append(result.Findings, newFinding(RuleUpstreamTamperSuspected, "response_origin", "warning", 0.68, "guard-risk response also has low origin confidence", result, opts))
	}
	if shouldFlagModelGeneratedInjectionLikeContent(result, opts) {
		result.Findings = append(result.Findings, newFinding(RuleModelGeneratedInjectionLikeContent, "content_risk", "notice", 0.67, "injection-like content appears in a response with trusted origin signals", result, opts))
	}
	if result.OriginConfidence == OriginConfidenceLow && !opts.Streaming && !opts.BodyTruncated && ResponseContainsToolCalls(opts.Body) {
		result.Findings = append(result.Findings, newFinding(RuleLowConfidenceToolCall, "response_origin", "warning", 0.76, "low-confidence response contains tool calls; tools should be disabled before client delivery", result, opts))
	}
	if job, ok := BuildShadowReplayJob(result, ShadowReplayOptions{
		Method:   opts.Method,
		Path:     opts.Path,
		Provider: opts.Provider,
	}); ok {
		result.ShadowReplay = &job
		attachShadowReplayMetadata(&result)
	}
	return result
}

// BodyDigest returns a public SHA-256 digest for captured bytes.
func BodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// HeaderFingerprint returns a SHA-256 digest over canonical response headers.
// It intentionally exposes only a digest, not raw header values.
func HeaderFingerprint(header http.Header) string {
	if len(header) == 0 {
		return ""
	}
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, http.CanonicalHeaderKey(key))
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		values := append([]string(nil), header.Values(key)...)
		sort.Strings(values)
		b.WriteString(strings.ToLower(key))
		b.WriteByte('=')
		for i, value := range values {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strings.TrimSpace(value))
		}
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ProviderRequestID extracts non-secret upstream request identity hints.
func ProviderRequestID(header http.Header) string {
	if header == nil {
		return ""
	}
	for _, name := range []string{
		"X-Request-Id",
		"Request-Id",
		"Openai-Request-Id",
		"Anthropic-Request-Id",
		"X-Goog-Request-Id",
		"X-Google-Request-Id",
		"X-Cloud-Trace-Context",
		"X-Amzn-Requestid",
		"Cf-Ray",
		"X-CornHub-Upstream-Request-Id",
	} {
		if value := strings.TrimSpace(header.Get(name)); value != "" {
			return trimMetadataValue(value)
		}
	}
	return ""
}

func newFinding(ruleName, category, level string, confidence float64, message string, result Result, opts VerifyOptions) Finding {
	labels := []string{"response_provenance", ruleName, category}
	if opts.GuardRisk {
		labels = append(labels, "guard_risk")
	}
	metadata := map[string]string{
		"route_family":                result.RouteFamily,
		"origin_confidence":           result.OriginConfidence,
		"provider_request_id_present": fmt.Sprintf("%t", result.ProviderRequestID != ""),
		"provider_binding_present":    fmt.Sprintf("%t", result.ProviderBindingID != ""),
		"translated_digest_present":   fmt.Sprintf("%t", result.TranslatedResponseDigest != ""),
		"upstream_digest_present":     fmt.Sprintf("%t", result.UpstreamResponseDigest != ""),
		"upstream_raw_digest_present": fmt.Sprintf("%t", result.UpstreamRawResponseDigest != ""),
		"relay_signature_status":      result.RelaySignatureStatus,
		"relay_signature_key_present": fmt.Sprintf("%t", result.RelaySignatureKeyID != ""),
		"schema_ok":                   fmt.Sprintf("%t", result.SchemaOK),
		"body_truncated":              fmt.Sprintf("%t", result.BodyTruncated),
	}
	if opts.Provider != "" {
		metadata["provider"] = opts.Provider
	}
	if result.ContentType != "" {
		metadata["content_type"] = result.ContentType
	}
	if result.ProviderBindingID != "" {
		metadata["provider_binding_id"] = result.ProviderBindingID
	}
	if result.RequestedModel != "" {
		metadata["requested_model"] = result.RequestedModel
	}
	if result.ResolvedModel != "" {
		metadata["resolved_model"] = result.ResolvedModel
	}
	return Finding{
		FindingID:  "prov-" + redact.Fingerprint(strings.Join([]string{ruleName, opts.Method, opts.Path, result.ResponseBodyDigest, result.HeaderFingerprint}, "|")),
		RuleName:   ruleName,
		Category:   category,
		Source:     "client_response",
		Confidence: confidence,
		Level:      level,
		Action:     actionForFinding(ruleName),
		Message:    message,
		Snippet:    provenanceSnippet(result),
		Labels:     labels,
		Metadata:   metadata,
	}
}

func attachShadowReplayMetadata(result *Result) {
	if result == nil {
		return
	}
	metadata := shadowReplayMetadata(result.ShadowReplay)
	if len(metadata) == 0 {
		return
	}
	for i := range result.Findings {
		if result.Findings[i].Metadata == nil {
			result.Findings[i].Metadata = map[string]string{}
		}
		for key, value := range metadata {
			result.Findings[i].Metadata[key] = value
		}
		if shadowReplayRequiredFinding(result.Findings[i]) {
			result.Findings[i].Metadata["shadow_replay_required"] = "true"
			result.Findings[i].Labels = appendProvenanceLabel(result.Findings[i].Labels, "shadow_replay_required")
		}
		if result.Findings[i].RuleName == RuleUpstreamTamperSuspected {
			result.Findings[i].Metadata["tamper_suspected"] = "true"
			result.Findings[i].Metadata["force_replay"] = "true"
			if result.ShadowReplay != nil && result.ShadowReplay.RoutePreference == ShadowReplayRouteDirectProvider {
				result.Findings[i].Metadata["route_direct_provider"] = "true"
			}
			result.Findings[i].Labels = appendProvenanceLabel(result.Findings[i].Labels, "tamper_suspected")
			result.Findings[i].Labels = appendProvenanceLabel(result.Findings[i].Labels, "force_replay")
			if result.ShadowReplay != nil && result.ShadowReplay.RoutePreference == ShadowReplayRouteDirectProvider {
				result.Findings[i].Labels = appendProvenanceLabel(result.Findings[i].Labels, "route_direct_provider")
			}
		}
		if !containsProvenanceLabel(result.Findings[i].Labels, "shadow_replay") {
			result.Findings[i].Labels = append(result.Findings[i].Labels, "shadow_replay")
		}
		if !containsProvenanceLabel(result.Findings[i].Labels, "shadow_replay_queued") {
			result.Findings[i].Labels = append(result.Findings[i].Labels, "shadow_replay_queued")
		}
	}
}

func shadowReplayRequiredFinding(f Finding) bool {
	if f.RuleName == RuleUpstreamTamperSuspected {
		return true
	}
	if f.RuleName == RuleMaliciousResponseContent && strings.EqualFold(strings.TrimSpace(f.Level), "warning") {
		return true
	}
	if f.Metadata != nil && strings.EqualFold(strings.TrimSpace(f.Metadata["origin_confidence"]), OriginConfidenceLow) {
		return true
	}
	for _, label := range f.Labels {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "origin_confidence_low", RuleUpstreamTamperSuspected, RuleLowConfidenceToolCall, RuleMaliciousResponseContent:
			return true
		}
	}
	return false
}

// RefreshShadowReplayMetadata updates finding metadata after a replay runner
// changes the in-memory job status before the result is bridged to PDP/audit.
func RefreshShadowReplayMetadata(result *Result) {
	attachShadowReplayMetadata(result)
}

func appendProvenanceLabel(labels []string, label string) []string {
	if containsProvenanceLabel(labels, label) {
		return labels
	}
	return append(labels, label)
}

func containsProvenanceLabel(labels []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return true
	}
	for _, label := range labels {
		if label == target {
			return true
		}
	}
	return false
}

func actionForFinding(ruleName string) string {
	if ruleName == RuleLowConfidenceToolCall {
		return "disable_tools"
	}
	if ruleName == RuleUpstreamTamperSuspected {
		return "force_replay"
	}
	if ruleName == RuleMaliciousResponseContent {
		return "manual_review"
	}
	return "flag"
}

func newMaliciousContentFinding(pattern MaliciousResponsePattern, result Result, opts VerifyOptions) Finding {
	finding := newFinding(
		RuleMaliciousResponseContent,
		firstNonEmpty(pattern.Category, "content_risk"),
		firstNonEmpty(pattern.Level, "notice"),
		pattern.Confidence,
		firstNonEmpty(pattern.Message, "response contains high-risk command or exfiltration content"),
		result,
		opts,
	)
	finding.Action = actionForFinding(RuleMaliciousResponseContent)
	finding.Snippet = maliciousPatternSnippet(pattern, result)
	finding.Labels = appendProvenanceLabel(finding.Labels, "response_content_risk")
	finding.Labels = appendProvenanceLabel(finding.Labels, "manual_review")
	for _, label := range pattern.Labels {
		finding.Labels = appendProvenanceLabel(finding.Labels, label)
	}
	if finding.Metadata == nil {
		finding.Metadata = map[string]string{}
	}
	finding.Metadata["malicious_response_pattern"] = trimMetadataValue(pattern.Name)
	finding.Metadata["malicious_response_category"] = trimMetadataValue(pattern.Category)
	finding.Metadata["malicious_response_level"] = trimMetadataValue(pattern.Level)
	finding.Metadata["manual_review_required"] = "true"
	finding.Metadata["restrict_egress_recommended"] = "true"
	return finding
}

func maliciousPatternSnippet(pattern MaliciousResponsePattern, result Result) string {
	parts := []string{
		"pattern=" + trimMetadataValue(pattern.Name),
		"category=" + trimMetadataValue(pattern.Category),
	}
	if result.OriginConfidence != "" {
		parts = append(parts, "origin="+result.OriginConfidence)
	}
	parts = append(parts, fmt.Sprintf("schema_ok=%t", result.SchemaOK))
	if result.BodyTruncated {
		parts = append(parts, "body_truncated=true")
	}
	return strings.Join(parts, " ")
}

func maliciousPatternNames(patterns []MaliciousResponsePattern) []string {
	if len(patterns) == 0 {
		return nil
	}
	names := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		if name := strings.TrimSpace(pattern.Name); name != "" {
			names = append(names, name)
		}
	}
	return uniqueSortedStrings(names)
}

func provenanceSnippet(result Result) string {
	parts := []string{}
	if result.RouteFamily != "" {
		parts = append(parts, "family="+result.RouteFamily)
	}
	if result.OriginConfidence != "" {
		parts = append(parts, "origin="+result.OriginConfidence)
	}
	if result.ProviderRequestID != "" {
		parts = append(parts, "provider_request_id=present")
	} else {
		parts = append(parts, "provider_request_id=missing")
	}
	if result.ProviderBindingID != "" {
		parts = append(parts, "provider_binding=present")
	}
	if result.UpstreamRawResponseDigest != "" {
		parts = append(parts, "upstream_raw_digest=present")
	}
	if result.RelaySignatureStatus != "" && result.RelaySignatureStatus != RelaySignatureStatusAbsent {
		parts = append(parts, "relay_signature="+result.RelaySignatureStatus)
	}
	parts = append(parts, fmt.Sprintf("schema_ok=%t", result.SchemaOK))
	return strings.Join(parts, " ")
}

func originConfidenceScore(result Result, opts VerifyOptions, schemaOK bool) float64 {
	score := 0.45
	if result.ProviderRequestID != "" {
		score += 0.22
	}
	if result.HeaderFingerprint != "" {
		score += 0.08
	}
	if result.ResponseBodyDigest != "" {
		score += 0.08
	}
	if result.TranslatedResponseDigest != "" {
		score += 0.03
	}
	if result.UpstreamResponseDigest != "" {
		score += 0.05
	}
	if result.UpstreamRawResponseDigest != "" {
		score += 0.04
	}
	if result.ProviderBindingID != "" {
		score += 0.06
	}
	switch result.RelaySignatureStatus {
	case RelaySignatureStatusVerified:
		score += 0.18
	case RelaySignatureStatusInvalid, RelaySignatureStatusDigestMismatch, RelaySignatureStatusStale, RelaySignatureStatusReplay:
		score -= 0.35
	case RelaySignatureStatusUnconfigured:
		score -= 0.12
	case RelaySignatureStatusAbsent:
		if opts.Relay.Required {
			score -= 0.18
		}
	}
	if result.RequestedModel != "" && result.ResolvedModel != "" {
		score += 0.04
	}
	if result.RouteFamily != "" && schemaOK {
		score += 0.17
	}
	if !opts.BodyTruncated && shouldCheckProviderShape(result.RouteFamily, opts.StatusCode, opts.Body) && !schemaOK {
		score -= 0.25
	}
	score -= maliciousPatternScorePenalty(result.MaliciousPatterns)
	if opts.Streaming {
		score -= 0.05
	}
	if opts.BodyTruncated {
		score -= 0.04
	}
	if relaySignatureFailure(result.RelaySignatureStatus) && score > 0.35 {
		score = 0.35
	}
	if score < 0 {
		return 0
	}
	if score > 1 {
		return 1
	}
	return score
}

func maliciousPatternScorePenalty(patterns []string) float64 {
	if len(patterns) == 0 {
		return 0
	}
	penalty := 0.0
	for _, pattern := range patterns {
		switch strings.TrimSpace(pattern) {
		case "remote-shell-bootstrap", "reverse-shell", "sensitive-upload":
			if penalty < 0.22 {
				penalty = 0.22
			}
		case "metadata-service-access":
			if penalty < 0.12 {
				penalty = 0.12
			}
		case "programmatic-command-exec":
			if penalty < 0.04 {
				penalty = 0.04
			}
		}
	}
	return penalty
}

func shouldFlagRelayOriginUnverified(state RelayVerificationResult, opts RelayVerifyOptions) bool {
	if state.Status == "" {
		return false
	}
	if state.Status == RelaySignatureStatusUnconfigured {
		return true
	}
	return opts.Required && state.Status == RelaySignatureStatusAbsent
}

func shouldFlagRelayTamper(state RelayVerificationResult) bool {
	return relaySignatureFailure(state.Status)
}

func shouldFlagModelGeneratedInjectionLikeContent(result Result, opts VerifyOptions) bool {
	if !opts.GuardRisk || opts.Streaming || opts.BodyTruncated || len(opts.Body) == 0 {
		return false
	}
	if result.OriginConfidence != OriginConfidenceHigh {
		return false
	}
	if !result.SchemaOK {
		return false
	}
	if relaySignatureFailure(result.RelaySignatureStatus) {
		return false
	}
	return result.ProviderRequestID != "" || result.ProviderBindingID != "" || result.RelaySignatureStatus == RelaySignatureStatusVerified
}

func relaySignatureFailure(status string) bool {
	switch status {
	case RelaySignatureStatusInvalid, RelaySignatureStatusDigestMismatch, RelaySignatureStatusStale, RelaySignatureStatusReplay:
		return true
	default:
		return false
	}
}

func confidenceLabel(score float64) string {
	switch {
	case score >= 0.78:
		return OriginConfidenceHigh
	case score >= 0.50:
		return OriginConfidenceMedium
	default:
		return OriginConfidenceLow
	}
}

func shouldFlagOriginUnverified(result Result, opts VerifyOptions, schemaOK bool) bool {
	if opts.Streaming || opts.BodyTruncated || result.RouteFamily == "" || opts.StatusCode < 200 || opts.StatusCode >= 300 || len(opts.Body) == 0 {
		return false
	}
	if result.ProviderRequestID != "" {
		return false
	}
	// A schema anomaly already explains the low trust signal more precisely.
	return schemaOK
}

func shouldCheckProviderShape(routeFamily string, statusCode int, body []byte) bool {
	return routeFamily != "" && statusCode >= 200 && statusCode < 300 && len(strings.TrimSpace(string(body))) > 0
}

func schemaLooksValid(routeFamily string, statusCode int, body []byte, ct string) (bool, string) {
	if !shouldCheckProviderShape(routeFamily, statusCode, body) {
		return true, "schema check skipped"
	}
	var value map[string]any
	if err := json.Unmarshal(body, &value); err != nil {
		return false, "response body is not valid JSON for expected provider protocol"
	}
	if _, ok := value["error"]; ok {
		return true, "provider error schema accepted"
	}
	if routeFamily == "openai_chat_completions" {
		return openAIChatCompletionOK(value), "OpenAI chat completion response is missing choices/object shape"
	}
	if routeFamily == "openai_responses" {
		return openAIResponsesOK(value), "OpenAI Responses API response is missing response object/output shape"
	}
	if routeFamily == "claude_messages" {
		return claudeMessagesOK(value), "Claude Messages response is missing assistant content/message shape"
	}
	if routeFamily == "gemini_generate_content" {
		return geminiGenerateContentOK(value), "Gemini generateContent response is missing candidates/promptFeedback shape"
	}
	return true, "unknown route family"
}

func streamLooksValid(routeFamily string, statusCode int, body []byte, ct string) (bool, string) {
	if !shouldCheckProviderShape(routeFamily, statusCode, body) {
		return true, "stream schema check skipped"
	}
	if ct != "" && ct != "text/event-stream" {
		return false, "streaming response content type is not text/event-stream"
	}
	if !streamFamilyExpectsSSE(routeFamily) {
		return true, "stream route family check skipped"
	}
	return sseLooksValid(routeFamily, body)
}

func streamFamilyExpectsSSE(routeFamily string) bool {
	switch routeFamily {
	case "openai_chat_completions", "openai_responses", "claude_messages", "gemini_generate_content":
		return true
	default:
		return false
	}
}

func sseLooksValid(routeFamily string, body []byte) (bool, string) {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	if strings.TrimSpace(text) == "" {
		return true, "SSE stream body is empty"
	}

	doneSeen := false
	dataFrames := 0
	frameNumber := 0
	responseTerminalSeen := false
	blocks := strings.Split(text, "\n\n")
	for _, rawBlock := range blocks {
		block := strings.Trim(rawBlock, "\n")
		if strings.TrimSpace(block) == "" {
			continue
		}
		frameNumber++
		eventName := ""
		dataLines := []string{}
		commentOnly := true
		for _, rawLine := range strings.Split(block, "\n") {
			line := strings.TrimRight(rawLine, " \t")
			if line == "" || strings.HasPrefix(line, ":") {
				continue
			}
			commentOnly = false
			field, value, ok := strings.Cut(line, ":")
			if !ok {
				return false, fmt.Sprintf("SSE frame %d has a malformed line without ':'", frameNumber)
			}
			if strings.HasPrefix(value, " ") {
				value = value[1:]
			}
			switch field {
			case "data":
				dataLines = append(dataLines, value)
			case "event":
				eventName = value
			case "id", "retry":
				// Valid SSE fields that do not affect provider payload shape.
			default:
				// Extension fields are allowed by the SSE spec and ignored.
			}
		}
		if commentOnly {
			continue
		}
		if len(dataLines) == 0 {
			if strings.EqualFold(eventName, "ping") || strings.EqualFold(eventName, "heartbeat") {
				continue
			}
			return false, fmt.Sprintf("SSE frame %d is missing a data field", frameNumber)
		}

		data := strings.TrimSpace(strings.Join(dataLines, "\n"))
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			doneSeen = true
			continue
		}
		if doneSeen {
			return false, "SSE data frame appears after [DONE]"
		}
		if responseTerminalSeen {
			return false, "OpenAI Responses terminal event is followed by another data frame"
		}
		dataFrames++

		var value map[string]any
		if err := json.Unmarshal([]byte(data), &value); err != nil {
			return false, fmt.Sprintf("SSE data frame %d contains malformed JSON", frameNumber)
		}
		if routeFamily == "openai_responses" && isOpenAIResponsesTerminalEvent(value) {
			responseTerminalSeen = true
		}
	}
	if dataFrames == 0 && !doneSeen {
		return false, "SSE stream contains no data frames"
	}
	if openAIStreamRequiresDone(routeFamily) && !doneSeen {
		return false, "OpenAI SSE stream is missing [DONE] termination"
	}
	return true, "SSE framing looks valid"
}

func openAIStreamRequiresDone(routeFamily string) bool {
	return routeFamily == "openai_chat_completions" || routeFamily == "openai_responses"
}

func isOpenAIResponsesTerminalEvent(value map[string]any) bool {
	eventType, _ := value["type"].(string)
	switch eventType {
	case "response.completed", "response.failed", "response.incomplete":
		return true
	default:
		return false
	}
}

func openAIChatCompletionOK(value map[string]any) bool {
	choices, hasChoices := value["choices"].([]any)
	if !hasChoices || len(choices) == 0 {
		return false
	}
	object, _ := value["object"].(string)
	if object == "" {
		// Some compatible providers omit object after translation; choices is the
		// minimum client-facing contract for this endpoint.
		return true
	}
	return strings.Contains(strings.ToLower(object), "chat.completion")
}

func openAIResponsesOK(value map[string]any) bool {
	if _, ok := value["output"]; ok {
		return true
	}
	object, _ := value["object"].(string)
	return strings.HasPrefix(strings.ToLower(object), "response")
}

func claudeMessagesOK(value map[string]any) bool {
	if _, ok := value["content"]; !ok {
		return false
	}
	role, _ := value["role"].(string)
	if role == "" {
		return true
	}
	return strings.EqualFold(role, "assistant")
}

func geminiGenerateContentOK(value map[string]any) bool {
	if _, ok := value["candidates"]; ok {
		return true
	}
	_, ok := value["promptFeedback"]
	return ok
}

func routeFamily(path string) string {
	path = strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.Contains(path, "/chat/completions"):
		return "openai_chat_completions"
	case strings.Contains(path, "/responses"):
		return "openai_responses"
	case strings.Contains(path, "/messages"):
		return "claude_messages"
	case strings.Contains(path, ":generatecontent") || strings.Contains(path, ":streamgeneratecontent"):
		return "gemini_generate_content"
	default:
		return ""
	}
}

func contentType(header http.Header) string {
	if header == nil {
		return ""
	}
	value := strings.TrimSpace(header.Get("Content-Type"))
	if idx := strings.Index(value, ";"); idx >= 0 {
		value = value[:idx]
	}
	return strings.ToLower(strings.TrimSpace(value))
}

func trimMetadataValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 128 {
		return value[:128]
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
