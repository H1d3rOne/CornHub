// Package contract defines stable, JSON-serializable security gateway contracts.
//
// The types in this package are intentionally data-plane neutral. Phase 0/1 code
// can use them for tests, audit contracts, UI/API schemas, and future PEP/PDP
// integration without changing provider execution semantics.
//
// This package is the authoritative public security JSON/API schema. Other
// internal/security packages may keep smaller implementation helpers, but
// management APIs, UI code, audit sinks, and cross-package tests should depend on
// these contracts to avoid schema drift.
package contract

import (
	"encoding/json"
	"strings"
	"time"
)

const metadataValueLimit = 256

var forbiddenMetadataTerms = []string{
	"authorization",
	"api_key",
	"apikey",
	"token",
	"secret",
	"password",
	"passwd",
	"cookie",
	"private_key",
	"prompt",
	"request_body",
	"response_body",
	"url",
}

// SecurityMetadata is bounded, redaction-aware metadata for public security
// contracts. Sensitive keys are omitted and sensitive-looking values are masked
// during JSON marshaling so free-form metadata cannot bypass audit redaction.
type SecurityMetadata map[string]string

// MarshalJSON emits a sanitized metadata object.
func (m SecurityMetadata) MarshalJSON() ([]byte, error) {
	if len(m) == 0 {
		return []byte("{}"), nil
	}
	out := make(map[string]string, len(m))
	for key, value := range m {
		if metadataForbidden(key) {
			continue
		}
		clean := sanitizePublicText(value)
		if metadataForbidden(clean) || metadataLooksSensitive(clean) {
			clean = "[REDACTED]"
		}
		if len(clean) > metadataValueLimit {
			clean = clean[:metadataValueLimit]
		}
		out[key] = clean
	}
	return json.Marshal(out)
}

func metadataForbidden(value string) bool {
	lower := strings.ToLower(value)
	for _, term := range forbiddenMetadataTerms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func metadataLooksSensitive(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || trimmed == publicMask {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "://") || strings.Contains(lower, "sk-") {
		return true
	}
	for _, pattern := range publicSecretPatterns {
		if pattern.MatchString(trimmed) {
			return true
		}
	}
	return false
}

// PEPStage identifies the policy enforcement point that produced a decision.
type PEPStage string

const (
	PEPStageIngressAuth     PEPStage = "ingress_auth"
	PEPStageRequestDetector PEPStage = "request_detector"
	PEPStageRoutingProvider PEPStage = "routing_provider"
	PEPStageEgressExecutor  PEPStage = "egress_executor"
	PEPStageResponseStream  PEPStage = "response_stream"
	PEPStageManagement      PEPStage = "management_action"
	PEPStageConfigReload    PEPStage = "config_reload"

	// Deprecated compatibility aliases. Public security API schemas should emit the
	// six PEP v2 stages above.
	PEPStageInbound  PEPStage = "inbound"
	PEPStageRequest  PEPStage = "request"
	PEPStageProvider PEPStage = "provider"
	PEPStageEgress   PEPStage = "egress"
	PEPStageResponse PEPStage = "response"
)

// DecisionAction is the normalized PDP action surfaced to all PEPs.
type DecisionAction string

const (
	DecisionActionAllow           DecisionAction = "allow"
	DecisionActionDeny            DecisionAction = "deny"
	DecisionActionMonitor         DecisionAction = "monitor"
	DecisionActionRedact          DecisionAction = "redact"
	DecisionActionRewrite         DecisionAction = "rewrite"
	DecisionActionTerminate       DecisionAction = "terminate"
	DecisionActionRequireApproval DecisionAction = "require_approval"

	// Deprecated compatibility aliases. Public security API schemas should emit the
	// v2 actions above.
	DecisionActionFlag       DecisionAction = DecisionActionMonitor
	DecisionActionMutate     DecisionAction = DecisionActionRewrite
	DecisionActionQuarantine DecisionAction = DecisionActionTerminate
	DecisionActionAuditOnly  DecisionAction = DecisionActionMonitor
)

// EnforcementMode records whether a decision is monitored or actively enforced.
type EnforcementMode string

const (
	EnforcementModeMonitor EnforcementMode = "monitor"
	EnforcementModeEnforce EnforcementMode = "enforce"

	// Deprecated compatibility aliases. Public security API schemas should emit
	// monitor/enforce only.
	EnforcementModeDryRun    EnforcementMode = EnforcementModeMonitor
	EnforcementModeAuditOnly EnforcementMode = EnforcementModeMonitor
)

// SecurityEnvelope is the lightweight trusted request context shared by PDP,
// audit, egress, provider monitoring, and containment.
type SecurityEnvelope struct {
	SchemaVersion    string           `json:"schema_version,omitempty"`
	RequestID        string           `json:"request_id"`
	TraceID          string           `json:"trace_id,omitempty"`
	CreatedAt        time.Time        `json:"created_at,omitempty"`
	PrincipalID      string           `json:"principal_id,omitempty"`
	ActorID          string           `json:"actor_id,omitempty"`
	ClientKeyID      string           `json:"client_key_id,omitempty"`
	TenantID         string           `json:"tenant_id,omitempty"`
	ProjectID        string           `json:"project_id,omitempty"`
	AccessProvider   string           `json:"access_provider,omitempty"`
	Roles            []string         `json:"roles,omitempty"`
	Scopes           []string         `json:"scopes,omitempty"`
	SourceIP         string           `json:"source_ip,omitempty"`
	SourceIPClass    string           `json:"source_ip_class,omitempty"`
	UserAgentHash    string           `json:"user_agent_hash,omitempty"`
	Protocol         string           `json:"protocol,omitempty"`
	Route            string           `json:"route,omitempty"`
	Method           string           `json:"method,omitempty"`
	RequestClass     string           `json:"request_class,omitempty"`
	ManagementAction string           `json:"management_action,omitempty"`
	ModelRequested   string           `json:"model_requested,omitempty"`
	ModelResolved    string           `json:"model_resolved,omitempty"`
	Streaming        bool             `json:"streaming,omitempty"`
	WebSocket        bool             `json:"is_websocket,omitempty"`
	ToolsSummary     []string         `json:"tools_summary,omitempty"`
	Modalities       []string         `json:"modalities,omitempty"`
	ContentSize      int64            `json:"content_size,omitempty"`
	ContentHash      string           `json:"content_hash,omitempty"`
	ContentHashAlg   string           `json:"content_hash_alg,omitempty"`
	ContentLabels    []string         `json:"content_labels,omitempty"`
	TrustedSource    string           `json:"trusted_source,omitempty"`
	Provenance       string           `json:"provenance,omitempty"`
	ProviderID       string           `json:"provider_id,omitempty"`
	CredentialID     string           `json:"credential_id,omitempty"`
	AuthIndex        string           `json:"auth_index,omitempty"`
	EgressTarget     string           `json:"egress_target,omitempty"`
	PolicyVersion    string           `json:"policy_version,omitempty"`
	PolicyHash       string           `json:"policy_hash,omitempty"`
	ConfigGeneration string           `json:"config_generation,omitempty"`
	PolicySnapshotID string           `json:"policy_snapshot_id,omitempty"`
	Metadata         SecurityMetadata `json:"metadata,omitempty"`
}

// GatewayContext wraps SecurityEnvelope with the policy/audit snapshot used by a
// request. It is the stable shape future handlers can attach to request context.
type GatewayContext struct {
	Envelope         SecurityEnvelope `json:"envelope"`
	DecisionTraceID  string           `json:"decision_trace_id,omitempty"`
	AuditStreamID    string           `json:"audit_stream_id,omitempty"`
	ConfigGeneration string           `json:"config_generation,omitempty"`
	PolicyVersion    string           `json:"policy_version,omitempty"`
	CreatedAt        time.Time        `json:"created_at,omitempty"`
}

// DetectorFinding is a normalized finding emitted by Traffic/Guard or future
// detectors. PDP consumes findings and decides whether to flag, block, redact,
// or quarantine.
type DetectorFinding struct {
	FindingID                string           `json:"finding_id,omitempty"`
	Source                   string           `json:"source"`
	Detector                 string           `json:"detector,omitempty"`
	DetectorID               string           `json:"detector_id,omitempty"`
	RuleID                   string           `json:"rule_id,omitempty"`
	RuleName                 string           `json:"rule_name,omitempty"`
	Phase                    string           `json:"phase,omitempty"`
	Stage                    PEPStage         `json:"stage,omitempty"`
	Level                    string           `json:"level,omitempty"`
	Severity                 string           `json:"severity,omitempty"`
	ActionHint               string           `json:"action_hint,omitempty"`
	Message                  string           `json:"message,omitempty"`
	RedactedSnippet          string           `json:"redacted_snippet,omitempty"`
	SnippetHash              string           `json:"snippet_hash,omitempty"`
	EvidenceHash             string           `json:"evidence_hash,omitempty"`
	Labels                   []string         `json:"labels,omitempty"`
	Streaming                bool             `json:"streaming,omitempty"`
	BytesSentBeforeDetection int64            `json:"bytes_sent_before_detection,omitempty"`
	Redacted                 bool             `json:"redacted,omitempty"`
	EntryID                  string           `json:"entry_id,omitempty"`
	Metadata                 SecurityMetadata `json:"metadata,omitempty"`
}

// RedactionPolicy describes how an evidence surface must be redacted.
type RedactionPolicy struct {
	PolicyID           string   `json:"policy_id,omitempty"`
	Mode               string   `json:"mode,omitempty"`
	Mask               string   `json:"mask,omitempty"`
	HashAlg            string   `json:"hash_alg,omitempty"`
	HMACKeyRef         string   `json:"hmac_key_ref,omitempty"`
	AllowRawEvidence   bool     `json:"allow_raw_evidence,omitempty"`
	SensitiveHeaders   []string `json:"sensitive_headers,omitempty"`
	SensitiveQueryKeys []string `json:"sensitive_query_keys,omitempty"`
}

// Redaction records one redaction operation without retaining the raw secret.
type Redaction struct {
	Path                string `json:"path"`
	Reason              string `json:"reason,omitempty"`
	Strategy            string `json:"strategy,omitempty"`
	OriginalFingerprint string `json:"original_fingerprint,omitempty"`
	HashAlg             string `json:"hash_alg,omitempty"`
}

// RedactionSummary records aggregate redaction status for an event/decision.
type RedactionSummary struct {
	Applied           bool        `json:"applied"`
	Count             int         `json:"count,omitempty"`
	PolicyID          string      `json:"policy_id,omitempty"`
	ContainsSensitive bool        `json:"contains_sensitive"`
	Items             []Redaction `json:"items,omitempty"`
}

// RedactedEvidence references sanitized evidence or encrypted opt-in raw storage.
type RedactedEvidence struct {
	EvidenceID   string `json:"evidence_id,omitempty"`
	EvidenceHash string `json:"evidence_hash,omitempty"`
	HashAlg      string `json:"hash_alg,omitempty"`
	RedactedText string `json:"redacted_text,omitempty"`
	// RawEvidenceRef is only allowed when RawAvailable is true and an encrypted,
	// opt-in evidence store is enabled. Default public APIs must leave it empty.
	RawEvidenceRef string `json:"raw_evidence_ref,omitempty"`
	Encrypted      bool   `json:"encrypted,omitempty"`
}

// PolicyDecision is the normalized result returned by PDP to a PEP.
type PolicyDecision struct {
	SchemaVersion         string            `json:"schema_version,omitempty"`
	DecisionID            string            `json:"decision_id"`
	RequestID             string            `json:"request_id,omitempty"`
	TraceID               string            `json:"trace_id,omitempty"`
	SequenceIndex         int               `json:"sequence_index,omitempty"`
	Stage                 PEPStage          `json:"stage"`
	PEPLayer              PEPStage          `json:"pep_layer,omitempty"`
	Action                DecisionAction    `json:"action"`
	Effect                string            `json:"effect,omitempty"`
	Phase                 string            `json:"phase,omitempty"`
	Mode                  EnforcementMode   `json:"mode,omitempty"`
	Allowed               bool              `json:"allowed"`
	Severity              string            `json:"severity,omitempty"`
	Reason                string            `json:"reason,omitempty"`
	ReasonCodes           []string          `json:"reason_codes,omitempty"`
	PolicyVersion         string            `json:"policy_version,omitempty"`
	PolicyHash            string            `json:"policy_hash,omitempty"`
	PolicySnapshotID      string            `json:"policy_snapshot_id,omitempty"`
	EngineVersion         string            `json:"engine_version,omitempty"`
	InputContextHash      string            `json:"input_context_hash,omitempty"`
	MatchedRules          []string          `json:"matched_rules,omitempty"`
	FindingIDs            []string          `json:"finding_ids,omitempty"`
	Findings              []DetectorFinding `json:"findings,omitempty"`
	Obligations           []string          `json:"obligations,omitempty"`
	ObligationStatus      string            `json:"obligation_status,omitempty"`
	Redactions            []Redaction       `json:"redactions,omitempty"`
	RedactionSummary      *RedactionSummary `json:"redaction_summary,omitempty"`
	EnforcementResult     string            `json:"enforcement_result,omitempty"`
	EnforcementErrorClass string            `json:"enforcement_error_class,omitempty"`
	LatencyMs             int64             `json:"latency_ms,omitempty"`
	Metadata              SecurityMetadata  `json:"metadata,omitempty"`
	EvaluatedAt           time.Time         `json:"evaluated_at,omitempty"`
}

// IsDeny reports whether the decision should block when enforcement is active.
func (d PolicyDecision) IsDeny() bool {
	if d.Action == DecisionActionMonitor {
		return false
	}
	return d.Action == DecisionActionDeny || d.Action == DecisionActionTerminate || !d.Allowed
}

// Enforced reports whether the decision is intended to be enforced rather than
// observed in dry-run or audit-only mode.
func (d PolicyDecision) Enforced() bool {
	return d.Mode == "" || d.Mode == EnforcementModeEnforce
}

// DecisionTrace is an append-only per-request policy decision summary.
type DecisionTrace struct {
	SchemaVersion    string            `json:"schema_version,omitempty"`
	TraceID          string            `json:"trace_id"`
	RequestID        string            `json:"request_id,omitempty"`
	PolicyVersion    string            `json:"policy_version,omitempty"`
	PolicyHash       string            `json:"policy_hash,omitempty"`
	PolicySnapshotID string            `json:"policy_snapshot_id,omitempty"`
	ConfigGeneration string            `json:"config_generation,omitempty"`
	RedactionSummary *RedactionSummary `json:"redaction_summary,omitempty"`
	Decisions        []PolicyDecision  `json:"decisions"`
}

// Append records a decision in the trace.
func (t *DecisionTrace) Append(decision PolicyDecision) {
	if t == nil {
		return
	}
	if decision.TraceID == "" {
		decision.TraceID = t.TraceID
	}
	if decision.RequestID == "" {
		decision.RequestID = t.RequestID
	}
	if decision.SequenceIndex == 0 {
		decision.SequenceIndex = len(t.Decisions) + 1
	}
	t.Decisions = append(t.Decisions, decision)
}

// ProviderAttempt records one upstream provider call attempt.
type ProviderAttempt struct {
	SchemaVersion              string           `json:"schema_version,omitempty"`
	RequestID                  string           `json:"request_id,omitempty"`
	TraceID                    string           `json:"trace_id,omitempty"`
	AttemptID                  string           `json:"attempt_id,omitempty"`
	AttemptIndex               int              `json:"attempt_index,omitempty"`
	FinalAttempt               bool             `json:"is_final_attempt"`
	PreviousAttemptID          string           `json:"previous_attempt_id,omitempty"`
	ParentAttemptID            string           `json:"parent_attempt_id,omitempty"`
	ProviderID                 string           `json:"provider_id"`
	Provider                   string           `json:"provider,omitempty"`
	ProviderType               string           `json:"provider_type,omitempty"`
	ProviderCredentialIDOrHash string           `json:"provider_credential_id_or_hash,omitempty"`
	SecretRefID                string           `json:"secret_ref_id,omitempty"`
	CredentialID               string           `json:"credential_id,omitempty"`
	Model                      string           `json:"model,omitempty"`
	ModelRequested             string           `json:"model_requested,omitempty"`
	ModelResolved              string           `json:"model_resolved,omitempty"`
	Endpoint                   string           `json:"endpoint,omitempty"`
	Method                     string           `json:"method,omitempty"`
	EgressHost                 string           `json:"egress_host,omitempty"`
	EgressPortOrScheme         string           `json:"egress_port_or_scheme,omitempty"`
	StatusCode                 int              `json:"status_code,omitempty"`
	LatencyMs                  int64            `json:"latency_ms,omitempty"`
	StreamingOrWS              bool             `json:"streaming_or_ws,omitempty"`
	Stream                     bool             `json:"stream,omitempty"`
	WebSocket                  bool             `json:"websocket,omitempty"`
	RetryIndex                 int              `json:"retry_index,omitempty"`
	Fallback                   bool             `json:"fallback,omitempty"`
	EgressTarget               *EgressTarget    `json:"egress_target,omitempty"`
	Outcome                    string           `json:"outcome,omitempty"`
	ErrorCode                  string           `json:"error_code,omitempty"`
	ErrorClass                 string           `json:"error_class,omitempty"`
	RedactedErrorMessage       string           `json:"redacted_error_message,omitempty"`
	PromptTokens               int64            `json:"usage_prompt_tokens,omitempty"`
	CompletionTokens           int64            `json:"usage_completion_tokens,omitempty"`
	TotalTokens                int64            `json:"usage_total_tokens,omitempty"`
	PolicySnapshotID           string           `json:"policy_snapshot_id,omitempty"`
	DecisionIDs                []string         `json:"decision_ids,omitempty"`
	RedactionApplied           bool             `json:"redaction_applied"`
	StartedAt                  time.Time        `json:"started_at,omitempty"`
	CompletedAt                time.Time        `json:"completed_at,omitempty"`
	Metadata                   SecurityMetadata `json:"metadata,omitempty"`
}

// EgressTarget describes the upstream network target after URL/proxy resolution.
type EgressTarget struct {
	SchemaVersion   string `json:"schema_version,omitempty"`
	TargetKind      string `json:"target_kind,omitempty"`
	OriginalURLHash string `json:"original_url_hash,omitempty"`
	RedactedURL     string `json:"redacted_url,omitempty"`
	// NormalizedURL must be redacted before assignment. Raw query/userinfo values
	// belong in OriginalURLHash or encrypted evidence, never in public API output.
	NormalizedURL           string    `json:"normalized_url,omitempty"`
	Scheme                  string    `json:"scheme,omitempty"`
	Host                    string    `json:"host"`
	NormalizedHost          string    `json:"normalized_host,omitempty"`
	HostHeader              string    `json:"host_header,omitempty"`
	HostOverrideRequested   bool      `json:"host_override_requested,omitempty"`
	Port                    string    `json:"port,omitempty"`
	PathPrefix              string    `json:"path_prefix,omitempty"`
	ResolvedIP              string    `json:"resolved_ip,omitempty"`
	ResolvedIPs             []string  `json:"resolved_ips,omitempty"`
	IPClass                 string    `json:"ip_class,omitempty"`
	DNSAnswers              []string  `json:"dns_answers,omitempty"`
	ResolvedAt              time.Time `json:"resolved_at,omitempty"`
	ResolutionSource        string    `json:"resolution_source,omitempty"`
	SNIHost                 string    `json:"sni_host,omitempty"`
	TLSServerName           string    `json:"tls_server_name,omitempty"`
	TLSRequired             bool      `json:"tls_required,omitempty"`
	Region                  string    `json:"region,omitempty"`
	ProviderID              string    `json:"provider_id,omitempty"`
	CredentialID            string    `json:"credential_id,omitempty"`
	CredentialBindingID     string    `json:"credential_binding_id,omitempty"`
	ProxyID                 string    `json:"proxy_id,omitempty"`
	ViaProxy                bool      `json:"via_proxy,omitempty"`
	ProxyRef                string    `json:"proxy_ref,omitempty"`
	ProxyURLHash            string    `json:"proxy_url_hash,omitempty"`
	ProxyIPClass            string    `json:"proxy_ip_class,omitempty"`
	ProxyPolicyID           string    `json:"proxy_policy_id,omitempty"`
	RedirectCount           int       `json:"redirect_count,omitempty"`
	RedactedRedirectChain   []string  `json:"redacted_redirect_chain,omitempty"`
	RedirectChainHash       string    `json:"redirect_chain_hash,omitempty"`
	FinalURLHash            string    `json:"final_url_hash,omitempty"`
	RedactedFinalURL        string    `json:"redacted_final_url,omitempty"`
	AllowlistRule           string    `json:"allowlist_rule,omitempty"`
	DecisionID              string    `json:"decision_id,omitempty"`
	TokenSubstitutionUsed   bool      `json:"token_substitution_used,omitempty"`
	TokenDestinationAllowed bool      `json:"token_destination_allowed,omitempty"`
	DenyReason              string    `json:"deny_reason,omitempty"`
}

// ContainmentLevel is the target scope for containment/quarantine.
type ContainmentLevel string

const (
	ContainmentLevelClientKey          ContainmentLevel = "client_key"
	ContainmentLevelTenant             ContainmentLevel = "tenant"
	ContainmentLevelProviderCredential ContainmentLevel = "provider_credential"
	ContainmentLevelModel              ContainmentLevel = "model"
	ContainmentLevelRoute              ContainmentLevel = "route"
	ContainmentLevelGlobal             ContainmentLevel = "global"
)

// ContainmentStatus is the lifecycle state of a containment action.
type ContainmentStatus string

const (
	ContainmentStatusActive     ContainmentStatus = "active"
	ContainmentStatusExpired    ContainmentStatus = "expired"
	ContainmentStatusReleased   ContainmentStatus = "released"
	ContainmentStatusSuperseded ContainmentStatus = "superseded"
)

// ContainmentState records key/tenant/provider/global quarantine state.
type ContainmentState struct {
	SchemaVersion      string            `json:"schema_version,omitempty"`
	ContainmentID      string            `json:"containment_id,omitempty"`
	Level              ContainmentLevel  `json:"level"`
	ScopeType          ContainmentLevel  `json:"scope_type,omitempty"`
	TargetID           string            `json:"target_id"`
	ScopeID            string            `json:"scope_id,omitempty"`
	Status             ContainmentStatus `json:"status"`
	State              ContainmentStatus `json:"state,omitempty"`
	Mode               string            `json:"mode,omitempty"`
	ContainmentMode    string            `json:"containment_mode,omitempty"`
	Action             string            `json:"action,omitempty"`
	ActionLevel        string            `json:"action_level,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	SourceEventID      string            `json:"source_event_id,omitempty"`
	SourceAlertID      string            `json:"source_alert_id,omitempty"`
	SourceDecisionID   string            `json:"source_decision_id,omitempty"`
	MatchedDecisionIDs []string          `json:"matched_decision_ids,omitempty"`
	PolicySnapshotID   string            `json:"policy_snapshot_id,omitempty"`
	CreatedBy          string            `json:"created_by,omitempty"`
	CreatedAt          time.Time         `json:"created_at,omitempty"`
	EffectiveAt        time.Time         `json:"effective_at,omitempty"`
	ExpiresAt          time.Time         `json:"expires_at,omitempty"`
	TTLSeconds         int64             `json:"ttl_seconds,omitempty"`
	SupersededBy       string            `json:"superseded_by,omitempty"`
	ReleasedBy         string            `json:"released_by,omitempty"`
	ReleasedAt         time.Time         `json:"released_at,omitempty"`
	ReleaseReason      string            `json:"release_reason,omitempty"`
	AuditID            string            `json:"audit_id,omitempty"`
	Metadata           SecurityMetadata  `json:"metadata,omitempty"`
}

// StreamingEnforcement records response stream enforcement posture and outcome.
type StreamingEnforcement struct {
	SchemaVersion            string            `json:"schema_version,omitempty"`
	RequestID                string            `json:"request_id,omitempty"`
	TraceID                  string            `json:"trace_id,omitempty"`
	Stage                    PEPStage          `json:"stage,omitempty"`
	Mode                     string            `json:"mode,omitempty"`
	PreBufferBytes           int64             `json:"pre_buffer_bytes,omitempty"`
	PreBufferBlocked         bool              `json:"pre_buffer_blocked,omitempty"`
	ChunkFindings            []DetectorFinding `json:"chunk_findings,omitempty"`
	BytesSentBeforeDetection int64             `json:"bytes_sent_before_detection,omitempty"`
	BytesSentTotal           int64             `json:"bytes_sent_total,omitempty"`
	Terminated               bool              `json:"terminated,omitempty"`
	DecisionIDs              []string          `json:"decision_ids,omitempty"`
	RedactionSummary         *RedactionSummary `json:"redaction_summary,omitempty"`
	EnforcementResult        string            `json:"enforcement_result,omitempty"`
	EnforcementErrorClass    string            `json:"enforcement_error_class,omitempty"`
	Metadata                 SecurityMetadata  `json:"metadata,omitempty"`
}

// AuditOutcome normalizes audit event outcomes.
type AuditOutcome string

const (
	AuditOutcomeSuccess AuditOutcome = "success"
	AuditOutcomeFailure AuditOutcome = "failure"
	AuditOutcomeDenied  AuditOutcome = "denied"
	AuditOutcomeFlagged AuditOutcome = "flagged"
)

// AuditEvent is the stable event shape for request, policy, provider, egress,
// management, and containment audit records.
type AuditEvent struct {
	SchemaVersion        string            `json:"schema_version,omitempty"`
	AuditSchemaVersion   string            `json:"audit_schema_version,omitempty"`
	EventID              string            `json:"event_id"`
	ParentEventID        string            `json:"parent_event_id,omitempty"`
	EventType            string            `json:"event_type"`
	RequestID            string            `json:"request_id,omitempty"`
	TraceID              string            `json:"trace_id,omitempty"`
	Timestamp            time.Time         `json:"timestamp"`
	EventTime            time.Time         `json:"event_time,omitempty"`
	IngestTime           time.Time         `json:"ingest_time,omitempty"`
	Severity             string            `json:"severity,omitempty"`
	Outcome              AuditOutcome      `json:"outcome,omitempty"`
	FinalOutcome         string            `json:"final_outcome,omitempty"`
	Actor                string            `json:"actor,omitempty"`
	Identity             *AuditIdentity    `json:"identity,omitempty"`
	Context              *SecurityEnvelope `json:"context,omitempty"`
	Decision             *PolicyDecision   `json:"decision,omitempty"`
	DecisionTraceRef     string            `json:"decision_trace_ref,omitempty"`
	ProviderAttempt      *ProviderAttempt  `json:"provider_attempt,omitempty"`
	EgressTarget         *EgressTarget     `json:"egress_target,omitempty"`
	Containment          *ContainmentState `json:"containment,omitempty"`
	Findings             []DetectorFinding `json:"findings,omitempty"`
	Redactions           []Redaction       `json:"redactions,omitempty"`
	RedactionStatus      string            `json:"redaction_status,omitempty"`
	RedactionSummary     *RedactionSummary `json:"redaction_summary,omitempty"`
	EvidenceHash         string            `json:"evidence_hash,omitempty"`
	Evidence             *RedactedEvidence `json:"evidence,omitempty"`
	RedactedEvidence     *RedactedEvidence `json:"redacted_evidence,omitempty"`
	RawAvailable         bool              `json:"raw_available"`
	Resource             string            `json:"resource,omitempty"`
	Operation            string            `json:"operation,omitempty"`
	AlertKey             string            `json:"alert_key,omitempty"`
	DedupeKey            string            `json:"dedupe_key,omitempty"`
	RetentionClass       string            `json:"retention_class,omitempty"`
	ExpiresAt            time.Time         `json:"expires_at,omitempty"`
	ContainsSensitive    bool              `json:"contains_sensitive,omitempty"`
	RawEvidenceRef       string            `json:"raw_evidence_ref,omitempty"`
	ErrorCode            string            `json:"error_code,omitempty"`
	ErrorClass           string            `json:"error_class,omitempty"`
	RedactedErrorMessage string            `json:"redacted_error_message,omitempty"`
	Metadata             SecurityMetadata  `json:"metadata,omitempty"`
}

// AuditIdentity records redacted actor identity for audit events.
type AuditIdentity struct {
	PrincipalID    string   `json:"principal_id,omitempty"`
	ActorID        string   `json:"actor_id,omitempty"`
	TenantID       string   `json:"tenant_id,omitempty"`
	ProjectID      string   `json:"project_id,omitempty"`
	ClientKeyID    string   `json:"client_key_id,omitempty"`
	AccessProvider string   `json:"access_provider,omitempty"`
	Roles          []string `json:"roles,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
}
