package provenance

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	ShadowReplaySchemaVersion = "security.shadow_replay_job.v1"

	RuleShadowReplayDivergence = "shadow_replay_divergence"

	ShadowReplayStatusQueued  = "queued"
	ShadowReplayStatusSkipped = "skipped"

	ShadowReplayRouteDirectProvider = "direct_provider"
	ShadowReplayRouteTrustedBackup  = "trusted_backup"

	ShadowReplayCompareSemanticRisk = "semantic_risk"
)

// ShadowReplayOptions carries route facts needed to describe a future replay
// without retaining raw request or response bodies.
type ShadowReplayOptions struct {
	Method          string
	Path            string
	Provider        string
	RoutePreference string
	CreatedAt       time.Time
}

// ShadowReplayJob is a dry-run replay work item for suspicious responses. It
// intentionally stores only digests and bounded public routing metadata; replay
// runners must resolve raw request material from a separate opt-in evidence
// store before performing any network call.
type ShadowReplayJob struct {
	SchemaVersion             string    `json:"schema_version,omitempty"`
	JobID                     string    `json:"job_id,omitempty"`
	Status                    string    `json:"status,omitempty"`
	DryRun                    bool      `json:"dry_run,omitempty"`
	Reason                    string    `json:"reason,omitempty"`
	ReasonCodes               []string  `json:"reason_codes,omitempty"`
	RoutePreference           string    `json:"route_preference,omitempty"`
	CompareMode               string    `json:"compare_mode,omitempty"`
	CreatedAt                 time.Time `json:"created_at,omitempty"`
	RequestBodyDigest         string    `json:"request_body_digest,omitempty"`
	ResponseBodyDigest        string    `json:"response_body_digest,omitempty"`
	TranslatedResponseDigest  string    `json:"translated_response_digest,omitempty"`
	UpstreamResponseDigest    string    `json:"upstream_response_digest,omitempty"`
	UpstreamRawResponseDigest string    `json:"upstream_raw_response_digest,omitempty"`
	HeaderFingerprint         string    `json:"header_fingerprint,omitempty"`
	Provider                  string    `json:"provider,omitempty"`
	ProviderBindingID         string    `json:"provider_binding_id,omitempty"`
	RequestedModel            string    `json:"requested_model,omitempty"`
	ResolvedModel             string    `json:"resolved_model,omitempty"`
	RouteFamily               string    `json:"route_family,omitempty"`
	PathHash                  string    `json:"path_hash,omitempty"`
	OriginConfidence          string    `json:"origin_confidence,omitempty"`
	OriginConfidenceScore     float64   `json:"origin_confidence_score,omitempty"`
	RelaySignatureStatus      string    `json:"relay_signature_status,omitempty"`
	BodyTruncated             bool      `json:"body_truncated,omitempty"`
	FindingIDs                []string  `json:"finding_ids,omitempty"`
}

// BuildShadowReplayJob creates a dry-run replay job for responses whose origin
// evidence is suspicious enough to justify later direct-provider comparison.
func BuildShadowReplayJob(result Result, opts ShadowReplayOptions) (ShadowReplayJob, bool) {
	reasons := shadowReplayReasonCodes(result)
	if len(reasons) == 0 {
		return ShadowReplayJob{}, false
	}
	createdAt := opts.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	job := ShadowReplayJob{
		SchemaVersion:             ShadowReplaySchemaVersion,
		Status:                    ShadowReplayStatusQueued,
		DryRun:                    true,
		Reason:                    strings.Join(reasons, ","),
		ReasonCodes:               reasons,
		RoutePreference:           shadowReplayRoutePreference(result, opts),
		CompareMode:               ShadowReplayCompareSemanticRisk,
		CreatedAt:                 createdAt,
		RequestBodyDigest:         strings.TrimSpace(result.RequestBodyDigest),
		ResponseBodyDigest:        strings.TrimSpace(result.ResponseBodyDigest),
		TranslatedResponseDigest:  strings.TrimSpace(result.TranslatedResponseDigest),
		UpstreamResponseDigest:    strings.TrimSpace(result.UpstreamResponseDigest),
		UpstreamRawResponseDigest: strings.TrimSpace(result.UpstreamRawResponseDigest),
		HeaderFingerprint:         strings.TrimSpace(result.HeaderFingerprint),
		Provider:                  trimMetadataValue(opts.Provider),
		ProviderBindingID:         trimMetadataValue(result.ProviderBindingID),
		RequestedModel:            trimMetadataValue(result.RequestedModel),
		ResolvedModel:             trimMetadataValue(result.ResolvedModel),
		RouteFamily:               trimMetadataValue(result.RouteFamily),
		PathHash:                  replayPathHash(opts.Path),
		OriginConfidence:          trimMetadataValue(result.OriginConfidence),
		OriginConfidenceScore:     result.OriginConfidenceScore,
		RelaySignatureStatus:      trimMetadataValue(result.RelaySignatureStatus),
		BodyTruncated:             result.BodyTruncated,
		FindingIDs:                shadowReplayFindingIDs(result.Findings),
	}
	job.JobID = shadowReplayJobID(job, opts.Method)
	return job, true
}

func shadowReplayReasonCodes(result Result) []string {
	reasons := []string{}
	if strings.EqualFold(strings.TrimSpace(result.OriginConfidence), OriginConfidenceLow) {
		reasons = append(reasons, "low_origin_confidence")
	}
	if relaySignatureFailure(result.RelaySignatureStatus) {
		reasons = append(reasons, "relay_signature_failure")
	}
	for _, finding := range result.Findings {
		switch strings.TrimSpace(finding.RuleName) {
		case RuleProviderShapeAnomaly, RuleUpstreamTamperSuspected, RuleLowConfidenceToolCall:
			reasons = append(reasons, finding.RuleName)
		case RuleMaliciousResponseContent:
			if strings.EqualFold(strings.TrimSpace(finding.Level), "warning") {
				reasons = append(reasons, finding.RuleName)
			}
		}
	}
	return uniqueSortedStrings(reasons)
}

func shadowReplayRoutePreference(result Result, opts ShadowReplayOptions) string {
	switch strings.TrimSpace(opts.RoutePreference) {
	case ShadowReplayRouteDirectProvider, ShadowReplayRouteTrustedBackup:
		return strings.TrimSpace(opts.RoutePreference)
	}
	if relaySignatureFailure(result.RelaySignatureStatus) || provenanceHasReplayFinding(result, RuleUpstreamTamperSuspected) || strings.TrimSpace(result.ProviderBindingID) != "" {
		return ShadowReplayRouteDirectProvider
	}
	return ShadowReplayRouteTrustedBackup
}

func shadowReplayFindingIDs(findings []Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		if id := strings.TrimSpace(finding.FindingID); id != "" {
			ids = append(ids, id)
		}
	}
	return uniqueSortedStrings(ids)
}

func shadowReplayJobID(job ShadowReplayJob, method string) string {
	parts := []string{
		ShadowReplaySchemaVersion,
		strings.ToUpper(strings.TrimSpace(method)),
		job.RouteFamily,
		job.PathHash,
		job.RequestBodyDigest,
		job.ResponseBodyDigest,
		job.TranslatedResponseDigest,
		job.UpstreamResponseDigest,
		job.UpstreamRawResponseDigest,
		job.Provider,
		job.ProviderBindingID,
		job.RequestedModel,
		job.ResolvedModel,
		job.OriginConfidence,
		job.RelaySignatureStatus,
		strings.Join(job.ReasonCodes, ","),
	}
	return "shadow-replay-" + redact.Fingerprint(strings.Join(parts, "|"))
}

func replayPathHash(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	return BodyDigest([]byte(path))
}

func provenanceHasReplayFinding(result Result, ruleName string) bool {
	for _, finding := range result.Findings {
		if finding.RuleName == ruleName {
			return true
		}
	}
	return false
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func shadowReplayMetadata(job *ShadowReplayJob) map[string]string {
	if job == nil || strings.TrimSpace(job.JobID) == "" {
		return nil
	}
	metadata := map[string]string{
		"shadow_replay_job_id":     job.JobID,
		"shadow_replay_status":     job.Status,
		"shadow_replay_route":      job.RoutePreference,
		"shadow_replay_reason":     job.Reason,
		"shadow_replay_compare":    job.CompareMode,
		"shadow_replay_dry_run":    fmt.Sprintf("%t", job.DryRun),
		"shadow_replay_body_store": "digest_only",
	}
	return metadata
}
