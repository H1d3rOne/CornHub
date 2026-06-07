package engine

import "github.com/H1d3rOne/CornHub/v7/internal/security/identity"

const (
	ModeMonitor = "monitor"
	ModeEnforce = "enforce"
)

const (
	DecisionAllow           = "allow"
	DecisionDeny            = "deny"
	DecisionMonitor         = "monitor"
	DecisionRedact          = "redact"
	DecisionRewrite         = "rewrite"
	DecisionTerminate       = "terminate"
	DecisionRequireApproval = "require_approval"
)

const (
	StageIngressAuth     = "ingress_auth"
	StageRequestDetector = "request_detector"
	StageRoutingProvider = "routing_provider"
	StageEgressExecutor  = "egress_executor"
	StageResponseStream  = "response_stream"
	StageManagement      = "management_action"
)

// Decision is the canonical PDP result consumed by all PEP layers.
type Decision struct {
	DecisionID        string            `json:"decision_id"`
	Stage             string            `json:"stage"`
	Phase             string            `json:"phase"`
	Decision          string            `json:"decision"`
	Effect            string            `json:"effect"`
	Severity          string            `json:"severity"`
	ReasonCodes       []string          `json:"reason_codes,omitempty"`
	MatchedRules      []string          `json:"matched_rules,omitempty"`
	FindingIDs        []string          `json:"finding_ids,omitempty"`
	Obligations       map[string]string `json:"obligations,omitempty"`
	PolicyVersion     string            `json:"policy_version"`
	PolicyHash        string            `json:"policy_hash"`
	Mode              string            `json:"mode"`
	LatencyMS         int64             `json:"latency_ms"`
	RedactionSummary  string            `json:"redaction_summary"`
	EnforcementResult string            `json:"enforcement_result"`
}

// Trace ties together decisions from all PEP layers for one request.
type Trace struct {
	RequestID string     `json:"request_id"`
	TraceID   string     `json:"trace_id"`
	Decisions []Decision `json:"decisions"`
}

// Input is the minimum evaluator input for MVP policy decisions.
type Input struct {
	Envelope identity.SecurityEnvelope `json:"envelope"`
	Stage    string                    `json:"stage"`
	Findings []DetectorFinding         `json:"findings,omitempty"`
	Metadata map[string]string         `json:"metadata,omitempty"`
}

// DetectorFinding is emitted by Guard, Traffic, egress, and future hostguard sources.
type DetectorFinding struct {
	FindingID                string   `json:"finding_id"`
	DetectorID               string   `json:"detector_id"`
	Source                   string   `json:"source"`
	Stage                    string   `json:"stage"`
	Severity                 string   `json:"severity"`
	ActionHint               string   `json:"action_hint"`
	Labels                   []string `json:"labels,omitempty"`
	SnippetHash              string   `json:"snippet_hash"`
	EvidenceHash             string   `json:"evidence_hash"`
	Streaming                bool     `json:"streaming"`
	BytesSentBeforeDetection int64    `json:"bytes_sent_before_detection"`
}

// StaticEvaluator is a deterministic no-op evaluator used until PolicySet
// compilation is connected. It allows tests and management APIs to depend on a
// stable PDP interface before enforcement is rolled out.
type StaticEvaluator struct {
	DefaultDecision Decision
}

func (e StaticEvaluator) Evaluate(input Input) Decision {
	decision := e.DefaultDecision
	decision.Stage = input.Stage
	decision.PolicyVersion = input.Envelope.PolicyVersion
	decision.PolicyHash = input.Envelope.PolicyHash
	return decision
}
