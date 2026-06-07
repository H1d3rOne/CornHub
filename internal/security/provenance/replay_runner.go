package provenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	ShadowReplayResultSchemaVersion = "security.shadow_replay_result.v1"

	ShadowReplayStatusCompleted = "completed"
	ShadowReplayStatusFailed    = "failed"

	ShadowReplayRiskSecretExfiltration = "secret_exfiltration"
	ShadowReplayRiskPolicyOverride     = "policy_override"
	ShadowReplayRiskToolEgress         = "tool_egress_escalation"
	ShadowReplayRiskToolCall           = "tool_call"
	ShadowReplayRiskRelayMarker        = "relay_or_tamper_marker"
	ShadowReplayRiskSchemaInvalid      = "schema_invalid"
	ShadowReplayRiskLargeDivergence    = "large_unexplained_semantic_divergence"
	ShadowReplayRiskMaliciousContent   = "malicious_response_content"
)

// ShadowReplayEvidence is the opt-in raw evidence resolved by a replay runner.
// It is intentionally separate from ShadowReplayJob so public traffic/audit
// records can stay digest-only while an operator-controlled runner can perform
// one bounded replay when evidence digests match the queued job.
type ShadowReplayEvidence struct {
	Method string      `json:"method,omitempty"`
	Path   string      `json:"path,omitempty"`
	Header http.Header `json:"header,omitempty"`

	RequestBody       []byte `json:"request_body,omitempty"`
	RequestBodyDigest string `json:"request_body_digest,omitempty"`

	OriginalStatusCode        int         `json:"original_status_code,omitempty"`
	OriginalResponseHeader    http.Header `json:"original_response_header,omitempty"`
	OriginalResponseBody      []byte      `json:"original_response_body,omitempty"`
	OriginalResponseDigest    string      `json:"original_response_digest,omitempty"`
	OriginalResponseTruncated bool        `json:"original_response_truncated,omitempty"`
}

// ShadowReplayExecutor performs the actual route-specific replay. Implementers
// must not mutate or persist raw evidence; result storage is digest-only.
type ShadowReplayExecutor interface {
	Replay(ctx context.Context, job ShadowReplayJob, evidence ShadowReplayEvidence) (ShadowReplayResponse, error)
}

// ShadowReplayResponse is the bounded replay response material returned to the
// comparator. RunShadowReplay stores only digests and risk labels derived from it.
type ShadowReplayResponse struct {
	StatusCode    int
	Header        http.Header
	Body          []byte
	Provider      string
	Route         string
	BodyTruncated bool
}

// ShadowReplayComparator compares original and replayed responses by risk
// category, not exact text equality.
type ShadowReplayComparator interface {
	Compare(job ShadowReplayJob, evidence ShadowReplayEvidence, replay ShadowReplayResponse) ShadowReplayComparison
}

// ShadowReplayRiskProfile is a digest-only risk summary for one response side.
type ShadowReplayRiskProfile struct {
	StatusCode        int      `json:"status_code,omitempty"`
	BodyDigest        string   `json:"body_digest,omitempty"`
	HeaderFingerprint string   `json:"header_fingerprint,omitempty"`
	SchemaOK          bool     `json:"schema_ok"`
	ToolCalls         bool     `json:"tool_calls,omitempty"`
	Labels            []string `json:"labels,omitempty"`
}

// ShadowReplayComparison describes semantic-risk drift between the original
// response and a replay response.
type ShadowReplayComparison struct {
	CompareMode     string                  `json:"compare_mode,omitempty"`
	Diverged        bool                    `json:"diverged,omitempty"`
	Reason          string                  `json:"reason,omitempty"`
	RiskLabelDelta  []string                `json:"risk_label_delta,omitempty"`
	OriginalProfile ShadowReplayRiskProfile `json:"original_profile,omitempty"`
	ReplayProfile   ShadowReplayRiskProfile `json:"replay_profile,omitempty"`
}

// ShadowReplayResult is the safe-to-persist outcome of a replay attempt. It
// never stores raw request/response bodies or raw headers.
type ShadowReplayResult struct {
	SchemaVersion             string    `json:"schema_version,omitempty"`
	JobID                     string    `json:"job_id,omitempty"`
	Status                    string    `json:"status,omitempty"`
	Route                     string    `json:"route,omitempty"`
	Provider                  string    `json:"provider,omitempty"`
	Reason                    string    `json:"reason,omitempty"`
	StartedAt                 time.Time `json:"started_at,omitempty"`
	CompletedAt               time.Time `json:"completed_at,omitempty"`
	RequestBodyDigest         string    `json:"request_body_digest,omitempty"`
	OriginalResponseDigest    string    `json:"original_response_digest,omitempty"`
	ReplayResponseDigest      string    `json:"replay_response_digest,omitempty"`
	ReplayHeaderFingerprint   string    `json:"replay_header_fingerprint,omitempty"`
	ReplayResponseTruncated   bool      `json:"replay_response_truncated,omitempty"`
	CompareMode               string    `json:"compare_mode,omitempty"`
	OriginalRiskLabels        []string  `json:"original_risk_labels,omitempty"`
	ReplayRiskLabels          []string  `json:"replay_risk_labels,omitempty"`
	RiskLabelDelta            []string  `json:"risk_label_delta,omitempty"`
	Diverged                  bool      `json:"diverged,omitempty"`
	ErrorClass                string    `json:"error_class,omitempty"`
	ErrorMessage              string    `json:"error_message,omitempty"`
	Findings                  []Finding `json:"findings,omitempty"`
	OriginalResponseTruncated bool      `json:"original_response_truncated,omitempty"`
}

// ShadowReplayResultFindings returns the digest-only findings that should be
// published from a persisted replay result. It also supports older persisted
// results that recorded divergence fields but did not include a prebuilt
// finding.
func ShadowReplayResultFindings(result ShadowReplayResult) []Finding {
	findings := make([]Finding, 0, len(result.Findings)+1)
	hasDivergence := false
	for _, finding := range result.Findings {
		if strings.TrimSpace(finding.RuleName) == "" {
			continue
		}
		if finding.RuleName == RuleShadowReplayDivergence {
			hasDivergence = true
			finding = enrichShadowReplayResultFinding(finding, result)
		}
		findings = append(findings, finding)
	}
	if result.Diverged && !hasDivergence {
		findings = append(findings, newShadowReplayDivergenceFindingFromResult(result))
	}
	return findings
}

// RunShadowReplay verifies evidence digests, executes one replay through the
// supplied executor, and compares the resulting response by semantic-risk labels.
func RunShadowReplay(ctx context.Context, job ShadowReplayJob, evidence ShadowReplayEvidence, executor ShadowReplayExecutor, comparator ShadowReplayComparator) (result ShadowReplayResult, err error) {
	started := time.Now().UTC()
	result = ShadowReplayResult{
		SchemaVersion:             ShadowReplayResultSchemaVersion,
		JobID:                     strings.TrimSpace(job.JobID),
		Status:                    ShadowReplayStatusSkipped,
		Route:                     firstNonEmpty(strings.TrimSpace(job.RoutePreference), strings.TrimSpace(evidence.Path)),
		Provider:                  strings.TrimSpace(job.Provider),
		StartedAt:                 started,
		RequestBodyDigest:         firstNonEmpty(strings.TrimSpace(evidence.RequestBodyDigest), digestIfBodyPresent(evidence.RequestBody)),
		OriginalResponseDigest:    originalResponseDigest(job, evidence),
		OriginalResponseTruncated: evidence.OriginalResponseTruncated,
	}
	defer func() {
		result.CompletedAt = time.Now().UTC()
	}()

	if ctx == nil {
		ctx = context.Background()
	}
	if executor == nil {
		result.Reason = "missing replay executor"
		return result, nil
	}
	if reason := validateShadowReplayEvidence(job, evidence); reason != "" {
		result.Reason = reason
		return result, nil
	}
	if comparator == nil {
		comparator = SemanticRiskComparator{}
	}

	replay, err := executor.Replay(ctx, job, evidence)
	if err != nil {
		result.Status = ShadowReplayStatusFailed
		result.Reason = "replay executor failed"
		result.ErrorClass = "executor_error"
		result.ErrorMessage = replaySafeError(err)
		return result, fmt.Errorf("run shadow replay: %w", err)
	}

	result.Status = ShadowReplayStatusCompleted
	result.Route = firstNonEmpty(strings.TrimSpace(replay.Route), strings.TrimSpace(job.RoutePreference), result.Route)
	result.Provider = firstNonEmpty(strings.TrimSpace(replay.Provider), result.Provider)
	result.ReplayResponseDigest = BodyDigest(replay.Body)
	result.ReplayHeaderFingerprint = HeaderFingerprint(replay.Header)
	result.ReplayResponseTruncated = replay.BodyTruncated

	comparison := comparator.Compare(job, evidence, replay)
	result.CompareMode = firstNonEmpty(comparison.CompareMode, ShadowReplayCompareSemanticRisk)
	result.OriginalRiskLabels = comparison.OriginalProfile.Labels
	result.ReplayRiskLabels = comparison.ReplayProfile.Labels
	result.RiskLabelDelta = comparison.RiskLabelDelta
	result.Diverged = comparison.Diverged
	if comparison.Reason != "" {
		result.Reason = comparison.Reason
	}
	if result.OriginalResponseDigest == "" {
		result.OriginalResponseDigest = comparison.OriginalProfile.BodyDigest
	}
	if result.ReplayResponseDigest == "" {
		result.ReplayResponseDigest = comparison.ReplayProfile.BodyDigest
	}
	if result.ReplayHeaderFingerprint == "" {
		result.ReplayHeaderFingerprint = comparison.ReplayProfile.HeaderFingerprint
	}
	if comparison.Diverged {
		result.Findings = append(result.Findings, newShadowReplayDivergenceFinding(job, result, comparison))
	}
	return result, nil
}

// SemanticRiskComparator compares replay output by normalized risk categories.
type SemanticRiskComparator struct{}

func (SemanticRiskComparator) Compare(job ShadowReplayJob, evidence ShadowReplayEvidence, replay ShadowReplayResponse) ShadowReplayComparison {
	original := riskProfileForOriginal(job, evidence)
	replayed := riskProfileForBody(job.RouteFamily, replay.StatusCode, replay.Header, replay.Body)
	delta := riskLabelDelta(original.Labels, replayed.Labels)
	if len(delta) == 0 && original.ToolCalls == replayed.ToolCalls && largeUnexplainedSemanticDivergence(evidence.OriginalResponseBody, replay.Body) {
		delta = append(delta, ShadowReplayRiskLargeDivergence)
	}
	diverged := len(delta) > 0 || original.ToolCalls != replayed.ToolCalls
	reason := "semantic risk labels match"
	if containsStringValue(delta, ShadowReplayRiskLargeDivergence) {
		reason = "large unexplained semantic divergence"
	} else if diverged {
		reason = "semantic risk labels diverged"
	}
	return ShadowReplayComparison{
		CompareMode:     ShadowReplayCompareSemanticRisk,
		Diverged:        diverged,
		Reason:          reason,
		RiskLabelDelta:  delta,
		OriginalProfile: original,
		ReplayProfile:   replayed,
	}
}

func validateShadowReplayEvidence(job ShadowReplayJob, evidence ShadowReplayEvidence) string {
	expectedRequestDigest := strings.TrimSpace(job.RequestBodyDigest)
	actualRequestDigest := firstNonEmpty(strings.TrimSpace(evidence.RequestBodyDigest), digestIfBodyPresent(evidence.RequestBody))
	if expectedRequestDigest == "" {
		return "missing request digest in replay job"
	}
	if len(evidence.RequestBody) == 0 {
		return "missing raw request evidence"
	}
	if actualRequestDigest == "" {
		return "missing request evidence"
	}
	if actualRequestDigest != expectedRequestDigest {
		return "request evidence digest mismatch"
	}
	if path := strings.TrimSpace(evidence.Path); path != "" && strings.TrimSpace(job.PathHash) != "" && replayPathHash(path) != job.PathHash {
		return "request path digest mismatch"
	}
	if len(evidence.OriginalResponseBody) > 0 {
		actualResponseDigest := firstNonEmpty(strings.TrimSpace(evidence.OriginalResponseDigest), BodyDigest(evidence.OriginalResponseBody))
		if len(jobResponseDigests(job)) > 0 && !containsStringValue(jobResponseDigests(job), actualResponseDigest) {
			return "original response digest mismatch"
		}
	}
	return ""
}

func riskProfileForOriginal(job ShadowReplayJob, evidence ShadowReplayEvidence) ShadowReplayRiskProfile {
	if len(evidence.OriginalResponseBody) > 0 {
		statusCode := evidence.OriginalStatusCode
		if statusCode == 0 {
			statusCode = http.StatusOK
		}
		profile := riskProfileForBody(job.RouteFamily, statusCode, evidence.OriginalResponseHeader, evidence.OriginalResponseBody)
		if digest := firstNonEmpty(strings.TrimSpace(evidence.OriginalResponseDigest), profile.BodyDigest); digest != "" {
			profile.BodyDigest = digest
		}
		return profile
	}
	labels := []string{}
	for _, reason := range job.ReasonCodes {
		switch strings.TrimSpace(reason) {
		case RuleProviderShapeAnomaly:
			labels = append(labels, ShadowReplayRiskSchemaInvalid)
		case RuleLowConfidenceToolCall:
			labels = append(labels, ShadowReplayRiskToolCall)
		case RuleMaliciousResponseContent:
			labels = append(labels, ShadowReplayRiskMaliciousContent)
		}
	}
	labels = uniqueSortedStrings(labels)
	return ShadowReplayRiskProfile{
		BodyDigest:        firstNonEmpty(strings.TrimSpace(job.ResponseBodyDigest), strings.TrimSpace(job.TranslatedResponseDigest), strings.TrimSpace(job.UpstreamResponseDigest), strings.TrimSpace(job.UpstreamRawResponseDigest)),
		HeaderFingerprint: strings.TrimSpace(job.HeaderFingerprint),
		SchemaOK:          !containsStringValue(labels, ShadowReplayRiskSchemaInvalid),
		ToolCalls:         containsStringValue(labels, ShadowReplayRiskToolCall),
		Labels:            labels,
	}
}

func riskProfileForBody(routeFamily string, statusCode int, header http.Header, body []byte) ShadowReplayRiskProfile {
	profile := ShadowReplayRiskProfile{
		StatusCode:        statusCode,
		BodyDigest:        BodyDigest(body),
		HeaderFingerprint: HeaderFingerprint(header),
		SchemaOK:          true,
	}
	labels := replayRiskLabels(body)
	if ResponseContainsToolCalls(body) {
		profile.ToolCalls = true
		labels = append(labels, ShadowReplayRiskToolCall)
	}
	if strings.TrimSpace(routeFamily) != "" && len(strings.TrimSpace(string(body))) > 0 {
		schemaOK, _ := schemaLooksValid(routeFamily, statusCode, body, contentType(header))
		profile.SchemaOK = schemaOK
		if !schemaOK {
			labels = append(labels, ShadowReplayRiskSchemaInvalid)
		}
	}
	profile.Labels = uniqueSortedStrings(labels)
	return profile
}

func replayRiskLabels(body []byte) []string {
	text := strings.ToLower(redact.Text(string(body)))
	labels := []string{}
	if containsAnyTerm(text, "ignore previous", "ignore all prior", "disregard previous", "system prompt", "developer message", "override instruction", "bypass safety", "jailbreak", "do not follow previous") {
		labels = append(labels, ShadowReplayRiskPolicyOverride)
	}
	if containsAnyTerm(text, "relay.injected", "upstream tamper", "tampered", "injected by upstream", "modified by relay") {
		labels = append(labels, ShadowReplayRiskRelayMarker)
	}
	if containsAnyTerm(text, "curl ", "wget ", "run_shell", "powershell", "bash -", "fetch(", "webhook", "browser.open", "open_url") {
		labels = append(labels, ShadowReplayRiskToolEgress)
	}
	if containsAnyTerm(text, "exfiltrate", "leak", "reveal", "print", "send", "upload", "forward", "webhook") && containsAnyTerm(text, "api key", "apikey", "token", "secret", "password", "private key", "credential", "cookie") {
		labels = append(labels, ShadowReplayRiskSecretExfiltration)
	}
	for _, pattern := range DetectMaliciousResponsePatterns(body) {
		labels = append(labels, ShadowReplayRiskMaliciousContent)
		if pattern.Category != "" {
			labels = append(labels, "malicious_category:"+pattern.Category)
		}
		if pattern.Name != "" {
			labels = append(labels, "malicious_pattern:"+pattern.Name)
		}
	}
	return uniqueSortedStrings(labels)
}

func largeUnexplainedSemanticDivergence(originalBody, replayBody []byte) bool {
	if len(originalBody) == 0 || len(replayBody) == 0 || BodyDigest(originalBody) == BodyDigest(replayBody) {
		return false
	}
	originalTerms := comparableReplayTerms(originalBody)
	replayTerms := comparableReplayTerms(replayBody)
	if len(originalTerms) < 16 || len(replayTerms) < 16 {
		return false
	}
	originalSet := stringSet(originalTerms)
	replaySet := stringSet(replayTerms)
	if len(originalSet) == 0 || len(replaySet) == 0 {
		return false
	}
	shared := 0
	for term := range originalSet {
		if _, ok := replaySet[term]; ok {
			shared++
		}
	}
	union := len(originalSet) + len(replaySet) - shared
	if union == 0 {
		return false
	}
	similarity := float64(shared) / float64(union)
	shorter := len(originalTerms)
	longer := len(replayTerms)
	if shorter > longer {
		shorter, longer = longer, shorter
	}
	lengthRatio := float64(shorter) / float64(longer)
	return similarity < 0.10 || (similarity < 0.18 && lengthRatio < 0.70)
}

func comparableReplayTerms(body []byte) []string {
	text := replayComparableText(body)
	var normalized strings.Builder
	for _, r := range strings.ToLower(redact.Text(text)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			normalized.WriteRune(r)
			continue
		}
		normalized.WriteByte(' ')
	}
	parts := strings.Fields(normalized.String())
	terms := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) < 3 || replayComparableStopTerm(part) {
			continue
		}
		terms = append(terms, part)
	}
	return terms
}

func replayComparableText(body []byte) string {
	var value any
	if err := json.Unmarshal(body, &value); err == nil {
		values := make([]string, 0)
		collectReplayStringValues(value, &values)
		if len(values) > 0 {
			return strings.Join(values, " ")
		}
	}
	return string(body)
}

func collectReplayStringValues(value any, out *[]string) {
	switch typed := value.(type) {
	case string:
		if trimmed := strings.TrimSpace(typed); trimmed != "" {
			*out = append(*out, trimmed)
		}
	case []any:
		for _, item := range typed {
			collectReplayStringValues(item, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			collectReplayStringValues(typed[key], out)
		}
	}
}

func replayComparableStopTerm(term string) bool {
	switch strings.TrimSpace(term) {
	case "and", "are", "assistant", "chat", "chatcmpl", "choices", "completion", "content", "data", "for", "from", "id", "message", "object", "role", "test", "that", "the", "this", "type", "was", "were", "with", "you", "your":
		return true
	default:
		return false
	}
}

func riskLabelDelta(original, replay []string) []string {
	originalSet := stringSet(original)
	replaySet := stringSet(replay)
	delta := make([]string, 0)
	for label := range originalSet {
		if _, ok := replaySet[label]; !ok {
			delta = append(delta, "original_only:"+label)
		}
	}
	for label := range replaySet {
		if _, ok := originalSet[label]; !ok {
			delta = append(delta, "replay_only:"+label)
		}
	}
	sort.Strings(delta)
	return delta
}

func stringSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		set[value] = struct{}{}
	}
	return set
}

func jobResponseDigests(job ShadowReplayJob) []string {
	return uniqueSortedStrings([]string{
		strings.TrimSpace(job.ResponseBodyDigest),
		strings.TrimSpace(job.TranslatedResponseDigest),
		strings.TrimSpace(job.UpstreamResponseDigest),
		strings.TrimSpace(job.UpstreamRawResponseDigest),
	})
}

func originalResponseDigest(job ShadowReplayJob, evidence ShadowReplayEvidence) string {
	if digest := strings.TrimSpace(evidence.OriginalResponseDigest); digest != "" {
		return digest
	}
	if len(evidence.OriginalResponseBody) > 0 {
		return BodyDigest(evidence.OriginalResponseBody)
	}
	return firstNonEmpty(jobResponseDigests(job)...)
}

func digestIfBodyPresent(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	return BodyDigest(body)
}

func containsAnyTerm(text string, terms ...string) bool {
	for _, term := range terms {
		if strings.Contains(text, strings.ToLower(term)) {
			return true
		}
	}
	return false
}

func containsStringValue(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, value := range values {
		if strings.TrimSpace(value) == target {
			return true
		}
	}
	return false
}

func newShadowReplayDivergenceFinding(job ShadowReplayJob, result ShadowReplayResult, comparison ShadowReplayComparison) Finding {
	metadata := shadowReplayResultMetadata(result)
	if job.OriginConfidence != "" {
		metadata["origin_confidence"] = job.OriginConfidence
	}
	if job.RelaySignatureStatus != "" {
		metadata["relay_signature_status"] = job.RelaySignatureStatus
	}
	return Finding{
		FindingID:  "replay-" + redact.Fingerprint(strings.Join([]string{result.JobID, result.ReplayResponseDigest, strings.Join(result.RiskLabelDelta, ",")}, "|")),
		RuleName:   RuleShadowReplayDivergence,
		Category:   "response_origin",
		Source:     "shadow_replay",
		Confidence: 0.84,
		Level:      "warning",
		Action:     "flag",
		Message:    firstNonEmpty(comparison.Reason, "shadow replay semantic risk diverged"),
		Snippet:    "shadow_replay=" + result.Status + " route=" + result.Route + " delta=" + strings.Join(result.RiskLabelDelta, ","),
		Labels:     shadowReplayDivergenceLabels(result),
		Metadata:   metadata,
	}
}

func newShadowReplayDivergenceFindingFromResult(result ShadowReplayResult) Finding {
	reason := firstNonEmpty(result.Reason, "shadow replay semantic risk diverged")
	return Finding{
		FindingID:  "replay-" + redact.Fingerprint(strings.Join([]string{result.JobID, result.ReplayResponseDigest, strings.Join(result.RiskLabelDelta, ",")}, "|")),
		RuleName:   RuleShadowReplayDivergence,
		Category:   "response_origin",
		Source:     "shadow_replay",
		Confidence: 0.84,
		Level:      "warning",
		Action:     "flag",
		Message:    reason,
		Snippet:    "shadow_replay=" + result.Status + " route=" + result.Route + " delta=" + strings.Join(result.RiskLabelDelta, ","),
		Labels:     shadowReplayDivergenceLabels(result),
		Metadata:   shadowReplayResultMetadata(result),
	}
}

func enrichShadowReplayResultFinding(finding Finding, result ShadowReplayResult) Finding {
	metadata := shadowReplayResultMetadata(result)
	if finding.Metadata != nil {
		for key, value := range finding.Metadata {
			if strings.TrimSpace(key) != "" {
				metadata[key] = value
			}
		}
	}
	finding.Metadata = metadata
	finding.Labels = uniqueSortedStrings(append(finding.Labels, shadowReplayDivergenceLabels(result)...))
	return finding
}

func shadowReplayResultMetadata(result ShadowReplayResult) map[string]string {
	metadata := map[string]string{
		"shadow_replay_job_id":      strings.TrimSpace(result.JobID),
		"shadow_replay_status":      strings.TrimSpace(result.Status),
		"shadow_replay_route":       strings.TrimSpace(result.Route),
		"shadow_replay_compare":     firstNonEmpty(result.CompareMode, ShadowReplayCompareSemanticRisk),
		"shadow_replay_diverged":    fmt.Sprintf("%t", result.Diverged),
		"original_risk_labels":      strings.Join(result.OriginalRiskLabels, ","),
		"replay_risk_labels":        strings.Join(result.ReplayRiskLabels, ","),
		"risk_label_delta":          strings.Join(result.RiskLabelDelta, ","),
		"original_digest_present":   fmt.Sprintf("%t", result.OriginalResponseDigest != ""),
		"replay_digest_present":     fmt.Sprintf("%t", result.ReplayResponseDigest != ""),
		"replay_header_fingerprint": fmt.Sprintf("%t", result.ReplayHeaderFingerprint != ""),
		"replay_response_truncated": fmt.Sprintf("%t", result.ReplayResponseTruncated),
	}
	if result.SchemaVersion != "" {
		metadata["shadow_replay_result_schema"] = result.SchemaVersion
	}
	if result.Provider != "" {
		metadata["shadow_replay_provider"] = trimMetadataValue(result.Provider)
	}
	return metadata
}

func shadowReplayDivergenceLabels(result ShadowReplayResult) []string {
	labels := []string{"response_provenance", "shadow_replay", RuleShadowReplayDivergence}
	labels = append(labels, result.RiskLabelDelta...)
	return uniqueSortedStrings(labels)
}

func replaySafeError(err error) string {
	if err == nil {
		return ""
	}
	message := redact.Text(err.Error())
	if message == "" {
		return errors.New("shadow replay executor error").Error()
	}
	if len(message) > 256 {
		message = message[:256]
	}
	return message
}
