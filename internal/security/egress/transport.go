package egress

import (
	"context"
	"net/http"
	"strings"
	"time"

	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	securitycontainment "github.com/H1d3rOne/CornHub/v7/internal/security/containment"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/pdp"
)

// RoundTripper wraps outbound HTTP calls with egress evaluation. Denied enforce
// decisions return before the underlying transport is called.
type RoundTripper struct {
	Base     http.RoundTripper
	Options  EvalOptions
	Decision pdp.Decisioner
	Audit    securityaudit.Bus
}

// WrapRoundTripper returns an egress-aware HTTP transport.
func WrapRoundTripper(base http.RoundTripper, opts EvalOptions) http.RoundTripper {
	return WrapRoundTripperWithPDP(base, opts, nil, nil)
}

// WrapRoundTripperWithPDP returns an egress-aware HTTP transport wired to the
// provided PDP bridge and audit bus. Nil values use the process-local defaults.
func WrapRoundTripperWithPDP(base http.RoundTripper, opts EvalOptions, decisioner pdp.Decisioner, bus securityaudit.Bus) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &RoundTripper{Base: base, Options: opts, Decision: decisioner, Audit: bus}
}

func (t *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return t.Base.RoundTrip(req)
	}
	opts := t.Options
	if req.Host != "" {
		opts.HostHeader = req.Host
	}
	opts = WithResolvedHostIPs(req.Context(), req.URL.Hostname(), opts)
	target, decision, err := EvaluateWithPDP(req.Context(), req.URL.String(), opts, t.Decision, t.Audit)
	if err != nil {
		return nil, err
	}
	if decision.IsDeny() && decision.Enforced() {
		return nil, DeniedError{Decision: decision, Target: target}
	}
	return t.Base.RoundTrip(req)
}

// EvaluateWithPDP runs local egress evaluation, enriches the result through the
// PDP bridge, and publishes provider_egress/egress_denied audit events.
func EvaluateWithPDP(ctx context.Context, rawURL string, opts EvalOptions, decisioner pdp.Decisioner, bus securityaudit.Bus) (contract.EgressTarget, contract.PolicyDecision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opts = applyStrictModeContainment(ctx, opts)
	target, decision, err := Evaluate(rawURL, opts)
	if err != nil {
		return target, decision, err
	}
	decision = applyContextRiskToEgress(ctx, decision, opts)
	target, decision = applyContainmentToEgress(ctx, target, decision, opts)
	if bus == nil {
		bus = securityaudit.Default
	}
	if decisioner == nil {
		bridge := pdp.NewLocalBridge(bus)
		decisioner = bridge
	}
	decision = decisioner.Decide(ctx, pdp.DecisionInput{
		Stage:        contract.PEPStageEgressExecutor,
		Decision:     decision,
		EgressTarget: &target,
		Metadata:     opts.Metadata,
	})
	target.DecisionID = decision.DecisionID
	pdp.PublishProviderEgress(ctx, bus, decision, target)
	if decision.IsDeny() && decision.Enforced() {
		pdp.PublishEgressDenied(ctx, bus, decision, target)
	}
	return target, decision, nil
}

func applyStrictModeContainment(ctx context.Context, opts EvalOptions) EvalOptions {
	scope := egressContainmentScope(ctx, opts)
	state, ok := securitycontainment.EgressStrictModeMatch(securitycontainment.DefaultStore(), scope.providerID, scope.credentialID, scope.modelID, scope.routeID, time.Now().UTC())
	if !ok {
		return opts
	}
	opts.Mode = ModeEnforce
	if opts.Metadata == nil {
		opts.Metadata = contract.SecurityMetadata{}
	}
	opts.Metadata["containment_strict_mode"] = "true"
	opts.Metadata["containment_strict_level"] = string(state.Level)
	if state.ContainmentID != "" {
		opts.Metadata["containment_strict_id"] = state.ContainmentID
	}
	return opts
}

func applyContainmentToEgress(ctx context.Context, target contract.EgressTarget, decision contract.PolicyDecision, opts EvalOptions) (contract.EgressTarget, contract.PolicyDecision) {
	scope := egressContainmentScope(ctx, opts)
	providerID := firstNonEmptyEgress(target.ProviderID, scope.providerID)
	credentialID := firstNonEmptyEgress(target.CredentialID, scope.credentialID)
	state, ok := securitycontainment.MatchEgressScoped(securitycontainment.DefaultStore(), providerID, credentialID, scope.modelID, scope.routeID, time.Now().UTC())
	if !ok {
		return target, decision
	}
	target.DenyReason = "containment_active"
	return target, enforceContainmentDecision(decision, state, "containment_egress_denied", "provider egress blocked by active containment")
}

func enforceContainmentDecision(decision contract.PolicyDecision, state contract.ContainmentState, reasonCode, reason string) contract.PolicyDecision {
	decision.DecisionID = ""
	decision.Action = contract.DecisionActionDeny
	decision.Mode = contract.EnforcementModeEnforce
	decision.Allowed = false
	decision.Severity = containmentDecisionSeverity(state)
	if strings.TrimSpace(decision.Reason) == "" || decision.Reason == reason {
		decision.Reason = reason
	}
	decision.ReasonCodes = appendReasonCode(decision.ReasonCodes, reasonCode)
	if state.Action != "" {
		decision.ReasonCodes = appendReasonCode(decision.ReasonCodes, "containment_"+strings.ToLower(strings.TrimSpace(state.Action)))
	}
	if decision.Metadata == nil {
		decision.Metadata = contract.SecurityMetadata{}
	}
	decision.Metadata["containment_id"] = state.ContainmentID
	decision.Metadata["containment_level"] = string(state.Level)
	decision.Metadata["containment_action"] = state.Action
	return decision
}

type egressContainmentScopeFacts struct {
	providerID   string
	credentialID string
	modelID      string
	routeID      string
}

func egressContainmentScope(ctx context.Context, opts EvalOptions) egressContainmentScopeFacts {
	scope := egressContainmentScopeFacts{
		providerID:   opts.ProviderID,
		credentialID: opts.CredentialID,
		modelID:      opts.ModelID,
		routeID:      opts.RouteID,
	}
	if gatewayContext, ok := identity.GatewayContextFromContext(ctx); ok {
		envelope := gatewayContext.Envelope
		scope.providerID = firstNonEmptyEgress(scope.providerID, envelope.ProviderID)
		scope.credentialID = firstNonEmptyEgress(scope.credentialID, envelope.CredentialID)
		scope.modelID = firstNonEmptyEgress(scope.modelID, envelope.ModelResolved, envelope.ModelRequested)
		scope.routeID = firstNonEmptyEgress(scope.routeID, envelope.Route)
	}
	scope.modelID = firstNonEmptyEgress(scope.modelID, metadataValue(opts.Metadata, "model_resolved"), metadataValue(opts.Metadata, "model_requested"), metadataValue(opts.Metadata, "model"))
	scope.routeID = firstNonEmptyEgress(scope.routeID, metadataValue(opts.Metadata, "route"))
	return scope
}

func metadataValue(metadata contract.SecurityMetadata, key string) string {
	if len(metadata) == 0 {
		return ""
	}
	for candidate, value := range metadata {
		if strings.EqualFold(strings.TrimSpace(candidate), key) {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func firstNonEmptyEgress(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func containmentDecisionSeverity(state contract.ContainmentState) string {
	if state.Level == contract.ContainmentLevelGlobal {
		return "critical"
	}
	return "high"
}

func applyContextRiskToEgress(ctx context.Context, decision contract.PolicyDecision, opts EvalOptions) contract.PolicyDecision {
	decision = applyGuardRiskToEgress(ctx, decision, opts)
	decision = applyTamperSuspicionToEgress(ctx, decision, opts)
	return applyLowOriginConfidenceToEgress(ctx, decision, opts)
}

func applyGuardRiskToEgress(ctx context.Context, decision contract.PolicyDecision, opts EvalOptions) contract.PolicyDecision {
	if !contextHasGuardRisk(ctx) {
		return decision
	}
	return applyContextEgressRestriction(decision, opts, "guard_risk", "true", "guard_risk_egress_restricted", "egress restricted after guard injection finding")
}

func applyLowOriginConfidenceToEgress(ctx context.Context, decision contract.PolicyDecision, opts EvalOptions) contract.PolicyDecision {
	if !contextHasLowOriginConfidence(ctx) {
		return decision
	}
	return applyContextEgressRestriction(decision, opts, "origin_confidence", "low", "low_origin_confidence_egress_restricted", "egress restricted after low-confidence response provenance")
}

func applyTamperSuspicionToEgress(ctx context.Context, decision contract.PolicyDecision, opts EvalOptions) contract.PolicyDecision {
	if !contextHasTamperSuspicion(ctx) {
		return decision
	}
	return applyContextEgressRestriction(decision, opts, "tamper_suspected", "true", "tamper_suspected_egress_restricted", "egress restricted after upstream tamper suspicion")
}

func applyContextEgressRestriction(decision contract.PolicyDecision, opts EvalOptions, metadataKey, metadataValue, reasonCode, reason string) contract.PolicyDecision {
	if decision.Metadata == nil {
		decision.Metadata = contract.SecurityMetadata{}
	}
	decision.Metadata[metadataKey] = metadataValue
	decision.ReasonCodes = appendReasonCode(decision.ReasonCodes, reasonCode)
	if decision.Reason == "" {
		decision.Reason = reason
	}
	if decision.Action != contract.DecisionActionAllow || !decision.Allowed {
		return decision
	}
	if normalizedMode(opts.Mode) == contract.EnforcementModeEnforce {
		decision.Action = contract.DecisionActionDeny
		decision.Mode = contract.EnforcementModeEnforce
		decision.Allowed = false
		decision.Severity = "high"
		return decision
	}
	decision.Action = contract.DecisionActionMonitor
	decision.Mode = contract.EnforcementModeMonitor
	decision.Allowed = true
	if decision.Severity == "" || decision.Severity == "info" {
		decision.Severity = "warning"
	}
	return decision
}

func contextHasGuardRisk(ctx context.Context) bool {
	gatewayContext, ok := identity.GatewayContextFromContext(ctx)
	if !ok {
		return false
	}
	for _, label := range gatewayContext.Envelope.ContentLabels {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "guard_injection", "guard_warning", "guard_block_hint":
			return true
		}
	}
	return false
}

func contextHasLowOriginConfidence(ctx context.Context) bool {
	gatewayContext, ok := identity.GatewayContextFromContext(ctx)
	if !ok {
		return false
	}
	for _, label := range gatewayContext.Envelope.ContentLabels {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "origin_confidence_low",
			"low_origin_confidence",
			"response_origin_unverified",
			"upstream_tamper_suspected",
			"low_confidence_tool_call":
			return true
		}
	}
	for key, value := range gatewayContext.Envelope.Metadata {
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.ToLower(strings.TrimSpace(value))
		switch key {
		case "origin_confidence", "response_origin_confidence":
			if value == "low" {
				return true
			}
		case "tamper_suspected":
			if value == "true" {
				return true
			}
		}
	}
	return false
}

func contextHasTamperSuspicion(ctx context.Context) bool {
	gatewayContext, ok := identity.GatewayContextFromContext(ctx)
	if !ok {
		return false
	}
	for _, label := range gatewayContext.Envelope.ContentLabels {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "tamper_suspected", "upstream_tamper_suspected":
			return true
		}
	}
	for key, value := range gatewayContext.Envelope.Metadata {
		if strings.ToLower(strings.TrimSpace(key)) == "tamper_suspected" && strings.EqualFold(strings.TrimSpace(value), "true") {
			return true
		}
	}
	return false
}

func appendReasonCode(values []string, reasonCode string) []string {
	reasonCode = strings.TrimSpace(reasonCode)
	if reasonCode == "" {
		return values
	}
	for _, value := range values {
		if value == reasonCode {
			return values
		}
	}
	return append(values, reasonCode)
}
