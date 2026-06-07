package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

const (
	defaultRulePriority = 1000
	policyEngineVersion = "policy-compiler.v1"
)

// EvalInput contains the normalized runtime facts used by the local policy
// compiler. It intentionally carries only redacted/public contract fields.
type EvalInput struct {
	Stage        contract.PEPStage
	Decision     contract.PolicyDecision
	EgressTarget *contract.EgressTarget
	Envelope     contract.SecurityEnvelope
	Metadata     contract.SecurityMetadata
}

// ExplainStep is a compact rule evaluation trace for management simulation and
// PDP audit metadata. Non-matching rules are omitted from runtime decisions.
type ExplainStep struct {
	RuleID   string `json:"rule_id,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Matched  bool   `json:"matched"`
	Action   string `json:"action,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Evaluation is the result of applying a compiled policy snapshot to a PEP
// decision. Decision remains the canonical answer returned to the PEP.
type Evaluation struct {
	Decision     contract.PolicyDecision `json:"decision"`
	Trace        contract.DecisionTrace  `json:"trace"`
	MatchedRules []string                `json:"matched_rules,omitempty"`
	Explain      []ExplainStep           `json:"explain,omitempty"`
}

// CompiledSnapshot is an immutable, sorted view of a published policy snapshot.
type CompiledSnapshot struct {
	Snapshot      Snapshot
	Active        bool
	Mode          contract.EnforcementMode
	DefaultAction contract.DecisionAction
	Rules         []CompiledRule
}

// CompiledRule stores normalized stage and action facts for one enabled rule.
type CompiledRule struct {
	Rule     Rule
	Priority int
	Stages   map[string]struct{}
	Action   contract.DecisionAction
}

// CompileSnapshot normalizes and sorts enabled rules so runtime PEP decisions
// can evaluate a stable policy view without reparsing YAML/JSON.
func CompileSnapshot(snapshot Snapshot) CompiledSnapshot {
	if !snapshotHasPolicy(snapshot) {
		return CompiledSnapshot{Snapshot: snapshot, Active: false}
	}
	set := normalize(snapshot.Set)
	compiled := CompiledSnapshot{
		Snapshot:      snapshot,
		Active:        true,
		Mode:          contract.EnforcementMode(set.Mode),
		DefaultAction: contract.DecisionAction(set.DefaultAction),
	}
	for _, rule := range enabledRules(set.Policies) {
		cr := CompiledRule{
			Rule:     rule,
			Priority: normalizedPriority(rule.Priority),
			Stages:   stageSet(rule),
			Action:   contract.DecisionAction(rule.Action.Type),
		}
		compiled.Rules = append(compiled.Rules, cr)
	}
	sort.SliceStable(compiled.Rules, func(i, j int) bool {
		if compiled.Rules[i].Priority != compiled.Rules[j].Priority {
			return compiled.Rules[i].Priority < compiled.Rules[j].Priority
		}
		return compiled.Rules[i].Rule.ID < compiled.Rules[j].Rule.ID
	})
	return compiled
}

// EvaluateSnapshot applies the compiled policy snapshot to the PEP decision.
// Local PEP denies are never downgraded by a policy allow/monitor rule.
func EvaluateSnapshot(snapshot Snapshot, input EvalInput) Evaluation {
	return EvaluateCompiled(CompileSnapshot(snapshot), input)
}

// EvaluateCompiled applies an already compiled snapshot to the PEP decision.
func EvaluateCompiled(compiled CompiledSnapshot, input EvalInput) Evaluation {
	decision := input.Decision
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
	if decision.PolicyVersion == "" {
		decision.PolicyVersion = compiled.Snapshot.Version
	}
	if decision.PolicyHash == "" {
		decision.PolicyHash = compiled.Snapshot.PolicyHash
	}
	if decision.PolicySnapshotID == "" {
		decision.PolicySnapshotID = compiled.Snapshot.SnapshotID
	}
	trace := contract.DecisionTrace{
		SchemaVersion:    "security.decision_trace.v1",
		TraceID:          firstNonEmpty(input.Envelope.TraceID, decision.TraceID),
		RequestID:        firstNonEmpty(input.Envelope.RequestID, decision.RequestID),
		PolicyVersion:    compiled.Snapshot.Version,
		PolicyHash:       compiled.Snapshot.PolicyHash,
		PolicySnapshotID: compiled.Snapshot.SnapshotID,
	}
	if !compiled.Active {
		trace.Append(decision)
		return Evaluation{Decision: decision, Trace: trace}
	}

	facts := factsFromInput(stage, input, decision)
	var matched []CompiledRule
	var explain []ExplainStep
	for _, rule := range compiled.Rules {
		if !rule.matchesStage(stage) {
			continue
		}
		ok, reason := ruleMatches(rule.Rule.Match, facts)
		if !ok {
			continue
		}
		matched = append(matched, rule)
		explain = append(explain, ExplainStep{RuleID: rule.Rule.ID, Priority: rule.Priority, Matched: true, Action: string(rule.Action), Reason: reason})
	}

	appliedDefault := false
	var selected *CompiledRule
	if len(matched) > 0 {
		selected = selectWinningRule(matched)
		decision = applyRuleDecision(decision, compiled, *selected)
	} else if shouldApplyDefaultAction(compiled.DefaultAction, decision) {
		decision = applyPolicyAction(decision, compiled, compiled.DefaultAction, "policy_default_action", "policy default action applied", "")
		appliedDefault = true
	}

	if len(matched) > 0 || appliedDefault {
		decision.DecisionID = ""
		decision.EngineVersion = firstNonEmpty(decision.EngineVersion, policyEngineVersion)
		if decision.Metadata == nil {
			decision.Metadata = contract.SecurityMetadata{}
		}
		decision.Metadata["policy_compiled"] = "true"
		if len(matched) > 0 {
			decision.Metadata["policy_match_count"] = fmt.Sprintf("%d", len(matched))
		}
		if selected != nil {
			decision.Metadata["policy_winning_rule"] = selected.Rule.ID
			decision.Metadata["policy_winning_priority"] = fmt.Sprintf("%d", selected.Priority)
		}
	}
	for _, rule := range matched {
		decision.MatchedRules = appendUnique(decision.MatchedRules, rule.Rule.ID)
	}
	trace.Append(decision)
	matchedIDs := make([]string, 0, len(matched))
	for _, rule := range matched {
		matchedIDs = append(matchedIDs, rule.Rule.ID)
	}
	return Evaluation{Decision: decision, Trace: trace, MatchedRules: matchedIDs, Explain: explain}
}

func snapshotHasPolicy(snapshot Snapshot) bool {
	set := snapshot.Set
	return set.SchemaVersion != "" || set.Version != "" || set.Mode != "" || set.DefaultAction != "" || set.DefaultActionAlt != "" || len(set.Policies) > 0
}

func normalizedPriority(priority int) int {
	if priority == 0 {
		return defaultRulePriority
	}
	return priority
}

func stageSet(rule Rule) map[string]struct{} {
	values := append([]string{}, rule.Stages...)
	values = append(values, rule.Phases...)
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			out[value] = struct{}{}
		}
	}
	return out
}

func (r CompiledRule) matchesStage(stage contract.PEPStage) bool {
	if len(r.Stages) == 0 {
		return false
	}
	_, ok := r.Stages[strings.ToLower(strings.TrimSpace(string(stage)))]
	return ok
}

func selectWinningRule(rules []CompiledRule) *CompiledRule {
	if len(rules) == 0 {
		return nil
	}
	winner := rules[0]
	for _, candidate := range rules[1:] {
		if candidate.Priority < winner.Priority {
			winner = candidate
			continue
		}
		if candidate.Priority == winner.Priority && actionRank(candidate.Action) > actionRank(winner.Action) {
			winner = candidate
		}
	}
	return &winner
}

func applyRuleDecision(decision contract.PolicyDecision, compiled CompiledSnapshot, rule CompiledRule) contract.PolicyDecision {
	reason := strings.TrimSpace(rule.Rule.Action.Message)
	if reason == "" {
		reason = "policy rule matched: " + rule.Rule.ID
	}
	return applyPolicyAction(decision, compiled, rule.Action, "policy_rule_matched", reason, rule.Rule.ID)
}

func applyPolicyAction(decision contract.PolicyDecision, compiled CompiledSnapshot, action contract.DecisionAction, reasonCode, reason, ruleID string) contract.PolicyDecision {
	if action == "" {
		return decision
	}
	mode := compiled.Mode
	if mode == "" {
		mode = contract.EnforcementModeMonitor
	}
	if actionRank(action) >= actionRank(decision.Action) || decision.Action == "" {
		decision.Action = action
		decision.Mode = mode
		decision.Allowed = actionAllowed(action, mode)
		decision.Severity = firstNonEmpty(decision.Severity, severityForAction(action))
		if severityForAction(action) == "high" || severityForAction(action) == "critical" {
			decision.Severity = severityForAction(action)
		}
		decision.Reason = firstNonEmpty(reason, decision.Reason)
	} else if decision.Mode == "" {
		decision.Mode = mode
	}
	decision.ReasonCodes = appendUnique(decision.ReasonCodes, reasonCode)
	if ruleID != "" {
		decision.ReasonCodes = appendUnique(decision.ReasonCodes, "policy_rule_"+sanitizeRuleCode(ruleID))
	}
	return decision
}

func shouldApplyDefaultAction(action contract.DecisionAction, decision contract.PolicyDecision) bool {
	switch action {
	case contract.DecisionActionDeny, contract.DecisionActionTerminate, contract.DecisionActionRequireApproval, contract.DecisionActionRedact, contract.DecisionActionRewrite:
		return true
	case contract.DecisionActionAllow:
		return decision.Action == ""
	default:
		return false
	}
}

func actionAllowed(action contract.DecisionAction, mode contract.EnforcementMode) bool {
	if mode != contract.EnforcementModeEnforce {
		return true
	}
	switch action {
	case contract.DecisionActionDeny, contract.DecisionActionTerminate, contract.DecisionActionRequireApproval:
		return false
	default:
		return true
	}
}

func actionRank(action contract.DecisionAction) int {
	switch action {
	case contract.DecisionActionAllow:
		return 0
	case contract.DecisionActionMonitor, "":
		return 1
	case contract.DecisionActionRequireApproval:
		return 2
	case contract.DecisionActionRedact, contract.DecisionActionRewrite:
		return 3
	case contract.DecisionActionDeny:
		return 4
	case contract.DecisionActionTerminate:
		return 5
	default:
		return 1
	}
}

func severityForAction(action contract.DecisionAction) string {
	switch action {
	case contract.DecisionActionTerminate:
		return "critical"
	case contract.DecisionActionDeny, contract.DecisionActionRequireApproval:
		return "high"
	case contract.DecisionActionRedact, contract.DecisionActionRewrite:
		return "warning"
	default:
		return "info"
	}
}

func sanitizeRuleCode(ruleID string) string {
	ruleID = strings.ToLower(strings.TrimSpace(ruleID))
	var b strings.Builder
	for _, r := range ruleID {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		if b.Len() > 0 && b.String()[b.Len()-1] != '_' {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "matched"
	}
	if len(out) > 48 {
		return out[:48]
	}
	return out
}

func appendUnique(values []string, next string) []string {
	next = strings.TrimSpace(next)
	if next == "" {
		return values
	}
	for _, value := range values {
		if value == next {
			return values
		}
	}
	return append(values, next)
}
