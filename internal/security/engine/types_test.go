package engine

import "testing"

func TestStaticEvaluatorCopiesEnvelopePolicyMetadata(t *testing.T) {
	evaluator := StaticEvaluator{DefaultDecision: Decision{DecisionID: "dec_1", Decision: DecisionAllow, Mode: ModeMonitor}}
	input := Input{Stage: StageEgressExecutor}
	input.Envelope.PolicyVersion = "v1"
	input.Envelope.PolicyHash = "hash"

	decision := evaluator.Evaluate(input)
	if decision.Stage != StageEgressExecutor {
		t.Fatalf("expected stage %q, got %q", StageEgressExecutor, decision.Stage)
	}
	if decision.PolicyVersion != "v1" || decision.PolicyHash != "hash" {
		t.Fatalf("expected policy metadata from envelope, got version=%q hash=%q", decision.PolicyVersion, decision.PolicyHash)
	}
	if decision.Decision != DecisionAllow {
		t.Fatalf("expected default decision to be preserved, got %q", decision.Decision)
	}
}
