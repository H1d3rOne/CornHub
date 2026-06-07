package pdp

import (
	"context"
	"strings"
	"time"

	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	securitypolicy "github.com/H1d3rOne/CornHub/v7/internal/security/policy"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	DefaultDecisionSchemaVersion = "security.policy_decision.v1"
	DefaultEngineVersion         = "local-pdp-bridge.v1"
)

// DecisionInput carries a PEP decision and the runtime context needed to
// normalize it into the public PDP contract.
type DecisionInput struct {
	Stage        contract.PEPStage
	Decision     contract.PolicyDecision
	EgressTarget *contract.EgressTarget
	Metadata     contract.SecurityMetadata
}

// Decisioner is the stable PDP bridge interface used by PEPs.
type Decisioner interface {
	Decide(ctx context.Context, input DecisionInput) contract.PolicyDecision
}

// Bridge is the local PDP bridge. It preserves the PEP's base action while
// attaching the trusted request envelope, current policy snapshot, and audit
// trail expected from a PDP decision.
type Bridge struct {
	Audit         securityaudit.Bus
	Snapshot      func() securitypolicy.Snapshot
	EngineVersion string
	PublishAudit  bool
}

// NewLocalBridge creates a local pass-through PDP bridge with audit enabled.
func NewLocalBridge(bus securityaudit.Bus) Bridge {
	return Bridge{Audit: bus, Snapshot: securitypolicy.Current, EngineVersion: DefaultEngineVersion, PublishAudit: true}
}

// Decide enriches a PEP decision with PDP metadata and publishes a
// policy_decision audit event when enabled.
func (b Bridge) Decide(ctx context.Context, input DecisionInput) contract.PolicyDecision {
	started := time.Now()
	decision := input.Decision
	if decision.SchemaVersion == "" {
		decision.SchemaVersion = DefaultDecisionSchemaVersion
	}
	stage := input.Stage
	if stage == "" {
		stage = decision.Stage
	}
	if stage == "" {
		stage = contract.PEPStageRequestDetector
	}
	if decision.Stage == "" {
		decision.Stage = stage
	}
	if decision.PEPLayer == "" {
		decision.PEPLayer = stage
	}
	if decision.Action == "" {
		decision.Action = contract.DecisionActionAllow
		decision.Allowed = true
	}

	snapshot := b.currentSnapshot()
	if decision.PolicyVersion == "" {
		decision.PolicyVersion = snapshot.Version
	}
	if decision.PolicyHash == "" {
		decision.PolicyHash = snapshot.PolicyHash
	}
	if decision.PolicySnapshotID == "" {
		decision.PolicySnapshotID = snapshot.SnapshotID
	}
	if decision.Mode == "" {
		decision.Mode = snapshotMode(snapshot.Mode)
	}
	if decision.EngineVersion == "" {
		decision.EngineVersion = firstNonEmpty(b.EngineVersion, DefaultEngineVersion)
	}
	if decision.EvaluatedAt.IsZero() {
		decision.EvaluatedAt = time.Now().UTC()
	}

	gatewayContext, _ := identity.GatewayContextFromContext(ctx)
	envelope := gatewayContext.Envelope
	if decision.RequestID == "" {
		decision.RequestID = envelope.RequestID
	}
	if decision.TraceID == "" {
		decision.TraceID = firstNonEmpty(envelope.TraceID, gatewayContext.DecisionTraceID)
	}
	if decision.LatencyMs == 0 {
		decision.LatencyMs = time.Since(started).Milliseconds()
	}
	decision.Metadata = mergeMetadata(input.Metadata, decision.Metadata)
	decision = securitypolicy.EvaluateSnapshot(snapshot, securitypolicy.EvalInput{
		Stage:        stage,
		Decision:     decision,
		EgressTarget: input.EgressTarget,
		Envelope:     envelope,
		Metadata:     input.Metadata,
	}).Decision
	if decision.DecisionID == "" {
		decision.DecisionID = decisionID(decision)
	}
	if input.EgressTarget != nil {
		input.EgressTarget.DecisionID = decision.DecisionID
	}

	if b.PublishAudit {
		b.publishDecision(ctx, decision, input.EgressTarget)
	}
	return decision
}

// PublishEgressDenied records an enforced egress denial. It is separate from
// policy_decision so operators can alert on blocked network attempts directly.
func PublishEgressDenied(ctx context.Context, bus securityaudit.Bus, decision contract.PolicyDecision, target contract.EgressTarget) {
	publishAudit(ctx, bus, securityaudit.EventEgressDenied, decision, &target, contract.AuditOutcomeDenied, "high", "egress.evaluate", "provider/egress")
}

// PublishProviderEgress records the normalized provider egress target after PDP
// enrichment. It is emitted for both allowed and monitored provider calls.
func PublishProviderEgress(ctx context.Context, bus securityaudit.Bus, decision contract.PolicyDecision, target contract.EgressTarget) {
	outcome := outcomeForDecision(decision)
	severity := firstNonEmpty(decision.Severity, severityForOutcome(outcome))
	publishAudit(ctx, bus, securityaudit.EventProviderEgress, decision, &target, outcome, severity, "egress.evaluate", "provider/egress")
}

// PublishDetectorFinding records a normalized Guard/Traffic finding after PDP
// enrichment. It is separate from policy_decision so operators can query detector
// signals directly while still following the linked decision_id.
func PublishDetectorFinding(ctx context.Context, bus securityaudit.Bus, decision contract.PolicyDecision, finding contract.DetectorFinding) {
	if strings.TrimSpace(finding.FindingID) == "" && len(decision.FindingIDs) > 0 {
		finding.FindingID = decision.FindingIDs[0]
	}
	outcome := outcomeForDecision(decision)
	if outcome == contract.AuditOutcomeSuccess {
		outcome = contract.AuditOutcomeFlagged
	}
	severity := firstNonEmpty(decision.Severity, finding.Severity, severityForOutcome(outcome))
	publishDetectorAudit(ctx, bus, decision, finding, outcome, severity)
}

func (b Bridge) currentSnapshot() securitypolicy.Snapshot {
	if b.Snapshot != nil {
		return b.Snapshot()
	}
	return securitypolicy.Current()
}

func (b Bridge) publishDecision(ctx context.Context, decision contract.PolicyDecision, target *contract.EgressTarget) {
	outcome := outcomeForDecision(decision)
	severity := firstNonEmpty(decision.Severity, severityForOutcome(outcome))
	publishAudit(ctx, b.Audit, securityaudit.EventPolicyDecision, decision, target, outcome, severity, "pdp.decide", string(decision.Stage))
}

func publishAudit(ctx context.Context, bus securityaudit.Bus, eventType string, decision contract.PolicyDecision, target *contract.EgressTarget, outcome contract.AuditOutcome, severity, operation, resource string) {
	if bus == nil {
		bus = securityaudit.Default
	}
	if bus == nil {
		return
	}
	now := time.Now().UTC()
	envelope := envelopeForAudit(ctx, decision, target)
	metadata := contract.SecurityMetadata{
		"pdp_engine": firstNonEmpty(decision.EngineVersion, DefaultEngineVersion),
		"stage":      string(decision.Stage),
	}
	if target != nil && target.TargetKind != "" {
		metadata["target_kind"] = target.TargetKind
	}
	if len(decision.ReasonCodes) > 0 {
		metadata["reason_code"] = decision.ReasonCodes[0]
	}
	event := contract.AuditEvent{
		SchemaVersion:      securityaudit.SchemaVersion,
		AuditSchemaVersion: securityaudit.SchemaVersion,
		EventID:            eventID(eventType, decision.DecisionID, now),
		EventType:          eventType,
		RequestID:          decision.RequestID,
		TraceID:            decision.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           severity,
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		Decision:           &decision,
		EgressTarget:       target,
		Resource:           resource,
		Operation:          operation,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Metadata:           metadata,
	}
	if target != nil && target.ProviderID != "" {
		event.Resource = firstNonEmpty(resource, "provider/"+target.ProviderID)
	}
	bus.Publish(event)
}

func publishDetectorAudit(ctx context.Context, bus securityaudit.Bus, decision contract.PolicyDecision, finding contract.DetectorFinding, outcome contract.AuditOutcome, severity string) {
	if bus == nil {
		bus = securityaudit.Default
	}
	if bus == nil {
		return
	}
	now := time.Now().UTC()
	envelope := envelopeForAudit(ctx, decision, nil)
	metadata := contract.SecurityMetadata{
		"pdp_engine": firstNonEmpty(decision.EngineVersion, DefaultEngineVersion),
		"stage":      string(decision.Stage),
		"detector":   firstNonEmpty(finding.Detector, finding.DetectorID, "guard"),
	}
	if finding.RuleName != "" {
		metadata["rule"] = finding.RuleName
	}
	if finding.ActionHint != "" {
		metadata["action_hint"] = finding.ActionHint
	}
	event := contract.AuditEvent{
		SchemaVersion:      securityaudit.SchemaVersion,
		AuditSchemaVersion: securityaudit.SchemaVersion,
		EventID:            eventID(securityaudit.EventDetectorFinding, firstNonEmpty(finding.FindingID, decision.DecisionID), now),
		EventType:          securityaudit.EventDetectorFinding,
		RequestID:          decision.RequestID,
		TraceID:            decision.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           severity,
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		Decision:           &decision,
		Findings:           []contract.DetectorFinding{finding},
		Resource:           string(decision.Stage),
		Operation:          "guard.detect",
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Metadata:           metadata,
	}
	bus.Publish(event)
}

func envelopeForAudit(ctx context.Context, decision contract.PolicyDecision, target *contract.EgressTarget) contract.SecurityEnvelope {
	gatewayContext, _ := identity.GatewayContextFromContext(ctx)
	envelope := gatewayContext.Envelope
	if envelope.SchemaVersion == "" {
		envelope.SchemaVersion = "security.envelope.v1"
	}
	if envelope.RequestID == "" {
		envelope.RequestID = decision.RequestID
	}
	if envelope.TraceID == "" {
		envelope.TraceID = decision.TraceID
	}
	envelope.PolicyVersion = firstNonEmpty(envelope.PolicyVersion, decision.PolicyVersion)
	envelope.PolicyHash = firstNonEmpty(envelope.PolicyHash, decision.PolicyHash)
	envelope.PolicySnapshotID = firstNonEmpty(envelope.PolicySnapshotID, decision.PolicySnapshotID)
	if target != nil {
		envelope.ProviderID = firstNonEmpty(envelope.ProviderID, target.ProviderID)
		envelope.CredentialID = firstNonEmpty(envelope.CredentialID, target.CredentialID)
		envelope.EgressTarget = firstNonEmpty(envelope.EgressTarget, target.RedactedURL, target.NormalizedURL, target.Host)
	}
	return envelope
}

func outcomeForDecision(decision contract.PolicyDecision) contract.AuditOutcome {
	if decision.IsDeny() && decision.Enforced() {
		return contract.AuditOutcomeDenied
	}
	if decision.Action == contract.DecisionActionMonitor || len(decision.ReasonCodes) > 0 {
		return contract.AuditOutcomeFlagged
	}
	return contract.AuditOutcomeSuccess
}

func severityForOutcome(outcome contract.AuditOutcome) string {
	switch outcome {
	case contract.AuditOutcomeDenied:
		return "high"
	case contract.AuditOutcomeFlagged:
		return "warning"
	default:
		return "info"
	}
}

func snapshotMode(mode string) contract.EnforcementMode {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case string(contract.EnforcementModeEnforce):
		return contract.EnforcementModeEnforce
	default:
		return contract.EnforcementModeMonitor
	}
}

func mergeMetadata(base, override contract.SecurityMetadata) contract.SecurityMetadata {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(contract.SecurityMetadata, len(base)+len(override))
	for key, value := range base {
		if strings.TrimSpace(key) != "" {
			out[key] = value
		}
	}
	for key, value := range override {
		if strings.TrimSpace(key) != "" {
			out[key] = value
		}
	}
	return out
}

func decisionID(decision contract.PolicyDecision) string {
	parts := []string{
		string(decision.Stage),
		string(decision.Action),
		string(decision.Mode),
		decision.RequestID,
		strings.Join(decision.ReasonCodes, ","),
		decision.PolicySnapshotID,
	}
	return "pdp-" + redact.Fingerprint(strings.Join(parts, "|"))
}

func eventID(eventType, decisionID string, now time.Time) string {
	return "audit-" + redact.Fingerprint(strings.Join([]string{eventType, decisionID, now.Format(time.RFC3339Nano)}, "|"))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
