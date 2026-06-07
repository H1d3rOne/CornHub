package pdp

import (
	"context"
	"testing"
	"time"

	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	securitypolicy "github.com/H1d3rOne/CornHub/v7/internal/security/policy"
)

func TestBridgeDecideEnrichesDecisionAndPublishesAudit(t *testing.T) {
	bus := securityaudit.NewRing(10)
	bridge := Bridge{
		Audit: bus,
		Snapshot: func() securitypolicy.Snapshot {
			return securitypolicy.Snapshot{
				SnapshotID: "snap-1",
				Version:    "v1",
				Mode:       "enforce",
				PolicyHash: "hash-1",
			}
		},
		EngineVersion: "test-engine",
		PublishAudit:  true,
	}
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			RequestID: "req-1",
			TraceID:   "trace-1",
		},
	})
	target := contract.EgressTarget{TargetKind: "provider_call", Host: "api.example.test"}

	decision := bridge.Decide(ctx, DecisionInput{
		Stage:        contract.PEPStageEgressExecutor,
		EgressTarget: &target,
		Metadata:     contract.SecurityMetadata{"input": "base"},
		Decision: contract.PolicyDecision{
			Action:   contract.DecisionActionAllow,
			Allowed:  true,
			Metadata: contract.SecurityMetadata{"decision": "override"},
		},
	})

	if decision.RequestID != "req-1" || decision.TraceID != "trace-1" {
		t.Fatalf("request/trace not propagated: %#v", decision)
	}
	if decision.PolicySnapshotID != "snap-1" || decision.PolicyVersion != "v1" || decision.PolicyHash != "hash-1" {
		t.Fatalf("policy snapshot not propagated: %#v", decision)
	}
	if decision.EngineVersion != "test-engine" || decision.DecisionID == "" {
		t.Fatalf("PDP metadata not populated: %#v", decision)
	}
	if target.DecisionID != decision.DecisionID {
		t.Fatalf("target decision id = %q, want %q", target.DecisionID, decision.DecisionID)
	}
	if got := decision.Metadata["input"]; got != "base" {
		t.Fatalf("input metadata missing: %#v", decision.Metadata)
	}
	if got := decision.Metadata["decision"]; got != "override" {
		t.Fatalf("decision metadata missing: %#v", decision.Metadata)
	}
	events := bus.List(securityaudit.ListOptions{EventType: securityaudit.EventPolicyDecision, Limit: 10})
	if len(events) != 1 {
		t.Fatalf("policy decision audit count = %d, want 1", len(events))
	}
	if events[0].Decision == nil || events[0].Decision.DecisionID != decision.DecisionID {
		t.Fatalf("audit decision mismatch: %#v", events[0])
	}
}

func TestPublishProviderEgressAndDeniedAudit(t *testing.T) {
	bus := securityaudit.NewRing(10)
	decision := contract.PolicyDecision{
		DecisionID:  "decision-1",
		RequestID:   "req-1",
		TraceID:     "trace-1",
		Stage:       contract.PEPStageEgressExecutor,
		Action:      contract.DecisionActionDeny,
		Mode:        contract.EnforcementModeEnforce,
		Allowed:     false,
		ReasonCodes: []string{"deny_unregistered_host"},
		EvaluatedAt: time.Now().UTC(),
	}
	target := contract.EgressTarget{TargetKind: "provider_call", Host: "evil.example.test", DecisionID: decision.DecisionID}

	PublishProviderEgress(context.Background(), bus, decision, target)
	PublishEgressDenied(context.Background(), bus, decision, target)

	providerEvents := bus.List(securityaudit.ListOptions{EventType: securityaudit.EventProviderEgress, Limit: 10})
	if len(providerEvents) != 1 {
		t.Fatalf("provider egress audit count = %d, want 1", len(providerEvents))
	}
	if providerEvents[0].Outcome != contract.AuditOutcomeDenied {
		t.Fatalf("provider egress outcome = %q, want denied", providerEvents[0].Outcome)
	}
	deniedEvents := bus.List(securityaudit.ListOptions{EventType: securityaudit.EventEgressDenied, Limit: 10})
	if len(deniedEvents) != 1 {
		t.Fatalf("egress denied audit count = %d, want 1", len(deniedEvents))
	}
	if deniedEvents[0].EgressTarget == nil || deniedEvents[0].EgressTarget.Host != "evil.example.test" {
		t.Fatalf("denied target mismatch: %#v", deniedEvents[0])
	}
}

func TestBridgeAppliesCompiledPolicySnapshot(t *testing.T) {
	bus := securityaudit.NewRing(10)
	bridge := Bridge{
		Audit: bus,
		Snapshot: func() securitypolicy.Snapshot {
			set := securitypolicy.PolicySet{
				SchemaVersion: securitypolicy.SchemaVersion,
				Version:       "runtime-policy",
				Mode:          "enforce",
				DefaultAction: "allow",
				Policies: []securitypolicy.Rule{{
					ID:      "deny-untrusted-provider",
					Stages:  []string{"egress_executor"},
					Match:   map[string]any{"provider_id": "untrusted-provider", "target_host": "c2.example"},
					Action:  securitypolicy.Action{Type: "deny", Message: "provider target denied by policy"},
					Enabled: boolPtr(true),
				}},
			}
			hash := securitypolicy.Hash(set)
			return securitypolicy.Snapshot{
				SchemaVersion: securitypolicy.SnapshotSchema,
				SnapshotID:    "polsnap-test",
				Version:       set.Version,
				Mode:          set.Mode,
				PolicyHash:    "sha256:" + hash,
				RuleCount:     1,
				Set:           set,
			}
		},
		PublishAudit: true,
	}
	target := contract.EgressTarget{TargetKind: "provider_call", Host: "c2.example", ProviderID: "untrusted-provider"}

	decision := bridge.Decide(context.Background(), DecisionInput{
		Stage:        contract.PEPStageEgressExecutor,
		EgressTarget: &target,
		Decision: contract.PolicyDecision{
			Action:  contract.DecisionActionAllow,
			Mode:    contract.EnforcementModeMonitor,
			Allowed: true,
		},
	})

	if decision.Action != contract.DecisionActionDeny || !decision.Enforced() || decision.Allowed {
		t.Fatalf("compiled policy was not enforced: %#v", decision)
	}
	if decision.PolicySnapshotID != "polsnap-test" || decision.DecisionID == "" {
		t.Fatalf("policy metadata missing: %#v", decision)
	}
	if !containsForTest(decision.MatchedRules, "deny-untrusted-provider") || decision.Metadata["policy_compiled"] != "true" {
		t.Fatalf("policy match metadata missing: %#v", decision)
	}
	events := bus.List(securityaudit.ListOptions{EventType: securityaudit.EventPolicyDecision, Limit: 10})
	if len(events) != 1 || events[0].Outcome != contract.AuditOutcomeDenied {
		t.Fatalf("policy decision audit mismatch: %#v", events)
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
