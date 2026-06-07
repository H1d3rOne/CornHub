package policy

import (
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

func TestValidateSourceAcceptsYAMLAndNormalizesAliases(t *testing.T) {
	result := ValidateSource(Source{YAML: `version: test-v1
mode: enforce
default-action: allow
policies:
  - id: deny-secrets
    enabled: true
    stages: [request_detector]
    action:
      type: block
`})
	if !result.Valid {
		t.Fatalf("expected valid policy, got %#v", result.Diagnostics)
	}
	if result.Set.DefaultAction != string(contract.DecisionActionAllow) {
		t.Fatalf("default action not normalized: %#v", result.Set)
	}
	if result.Set.Policies[0].Action.Type != string(contract.DecisionActionDeny) {
		t.Fatalf("block alias should normalize to deny: %#v", result.Set.Policies[0].Action)
	}
	if result.PolicyHash == "" {
		t.Fatal("expected policy hash")
	}
}

func TestValidateRejectsBadModeDuplicateRuleAndStage(t *testing.T) {
	result := Validate(PolicySet{Mode: "strict", Policies: []Rule{{ID: "r", Stages: []string{"bad"}, Action: Action{Type: "allow"}}, {ID: "r", Action: Action{Type: "bad"}}}})
	if result.Valid {
		t.Fatalf("expected invalid result")
	}
	codes := map[string]bool{}
	for _, d := range result.Diagnostics {
		codes[d.Code] = true
	}
	for _, code := range []string{"invalid_mode", "invalid_stage", "duplicate_rule_id", "invalid_action"} {
		if !codes[code] {
			t.Fatalf("missing diagnostic %s in %#v", code, result.Diagnostics)
		}
	}
}

func TestPublishUpdatesCurrentSnapshot(t *testing.T) {
	snap, result := Publish(PolicySet{Version: "pub-v1", Mode: "monitor", DefaultAction: "monitor"})
	if !result.Valid {
		t.Fatalf("publish validation failed: %#v", result.Diagnostics)
	}
	if snap.SnapshotID == "" || snap.PolicyHash == "" || snap.Version != "pub-v1" {
		t.Fatalf("bad snapshot: %#v", snap)
	}
	got := Current()
	if got.SnapshotID != snap.SnapshotID || got.Version != "pub-v1" {
		t.Fatalf("current snapshot not updated: %#v", got)
	}
}

func TestSimulateUsesDefaultAction(t *testing.T) {
	trace := Simulate(PolicySet{Version: "sim-v1", Mode: "enforce", DefaultAction: "deny"}, "egress_executor")
	if len(trace.Decisions) != 1 {
		t.Fatalf("expected one decision, got %#v", trace)
	}
	decision := trace.Decisions[0]
	if decision.Stage != contract.PEPStageEgressExecutor || decision.Action != contract.DecisionActionDeny || decision.Allowed {
		t.Fatalf("unexpected simulation decision: %#v", decision)
	}
}

func TestEvaluateSnapshotMatchesScopedRuleAndPriority(t *testing.T) {
	set := PolicySet{
		Version:       "runtime-v1",
		Mode:          "enforce",
		DefaultAction: "allow",
		Policies: []Rule{
			{
				ID:       "monitor-openai",
				Enabled:  boolPtr(true),
				Priority: 50,
				Stages:   []string{"egress_executor"},
				Match:    map[string]any{"provider_id": "openai-main"},
				Action:   Action{Type: "monitor"},
			},
			{
				ID:       "deny-c2-upload",
				Enabled:  boolPtr(true),
				Priority: 10,
				Stages:   []string{"egress_executor"},
				Match: map[string]any{
					"provider_id":   "openai-main",
					"credential_id": "cred-1",
					"tenant_id":     "tenant-a",
					"model":         "gpt-5.4",
					"route":         "/v1/chat/completions",
					"method":        "POST",
					"target_host":   "*.c2.example",
				},
				Action: Action{Type: "deny", Message: "scoped egress policy denied target"},
			},
		},
	}
	snap, result := Publish(set)
	if !result.Valid {
		t.Fatalf("publish failed: %#v", result.Diagnostics)
	}

	eval := EvaluateSnapshot(snap, EvalInput{
		Stage: contract.PEPStageEgressExecutor,
		Decision: contract.PolicyDecision{
			Action:  contract.DecisionActionAllow,
			Mode:    contract.EnforcementModeMonitor,
			Allowed: true,
		},
		Envelope: contract.SecurityEnvelope{
			TenantID:      "tenant-a",
			ModelResolved: "gpt-5.4",
			Route:         "/v1/chat/completions",
			Method:        "POST",
		},
		EgressTarget: &contract.EgressTarget{
			TargetKind:   "provider_call",
			Host:         "upload.c2.example",
			ProviderID:   "openai-main",
			CredentialID: "cred-1",
		},
	})

	decision := eval.Decision
	if decision.Action != contract.DecisionActionDeny || decision.Mode != contract.EnforcementModeEnforce || decision.Allowed {
		t.Fatalf("expected enforced deny, got %#v", decision)
	}
	if decision.Reason != "scoped egress policy denied target" {
		t.Fatalf("reason = %q", decision.Reason)
	}
	if !containsForTest(decision.MatchedRules, "deny-c2-upload") || !containsForTest(decision.MatchedRules, "monitor-openai") {
		t.Fatalf("matched rules missing: %#v", decision.MatchedRules)
	}
	if decision.Metadata["policy_winning_rule"] != "deny-c2-upload" || len(eval.Explain) != 2 {
		t.Fatalf("missing explain metadata: decision=%#v explain=%#v", decision, eval.Explain)
	}
	if CurrentCompiled().Snapshot.SnapshotID != snap.SnapshotID {
		t.Fatalf("published compiled snapshot not current")
	}
}

func TestEvaluateSnapshotDoesNotDowngradeLocalDeny(t *testing.T) {
	snap, result := Publish(PolicySet{
		Version:       "no-downgrade",
		Mode:          "enforce",
		DefaultAction: "allow",
		Policies: []Rule{{
			ID:      "allow-stage",
			Stages:  []string{"egress_executor"},
			Match:   map[string]any{"target_host": "api.example.test"},
			Action:  Action{Type: "allow"},
			Enabled: boolPtr(true),
		}},
	})
	if !result.Valid {
		t.Fatalf("publish failed: %#v", result.Diagnostics)
	}
	eval := EvaluateSnapshot(snap, EvalInput{
		Stage: contract.PEPStageEgressExecutor,
		Decision: contract.PolicyDecision{
			Action:      contract.DecisionActionDeny,
			Mode:        contract.EnforcementModeEnforce,
			Allowed:     false,
			ReasonCodes: []string{"deny_private_network"},
		},
		EgressTarget: &contract.EgressTarget{Host: "api.example.test"},
	})
	if eval.Decision.Action != contract.DecisionActionDeny || eval.Decision.Allowed {
		t.Fatalf("policy allow downgraded local deny: %#v", eval.Decision)
	}
	if !containsForTest(eval.Decision.MatchedRules, "allow-stage") {
		t.Fatalf("policy match should still be recorded: %#v", eval.Decision.MatchedRules)
	}
}

func boolPtr(v bool) *bool {
	return &v
}

func containsForTest(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}
