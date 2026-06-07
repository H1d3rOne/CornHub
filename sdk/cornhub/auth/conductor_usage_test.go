package auth

import (
	"context"
	"testing"

	cornhubexecutor "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/executor"
	coreusage "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/usage"
)

func TestContextWithRequestedModelAliasIncludesReasoningEffort(t *testing.T) {
	ctx := contextWithRequestedModelAlias(context.Background(), cornhubexecutor.Options{
		Metadata: map[string]any{
			cornhubexecutor.RequestedModelMetadataKey:  "client-model",
			cornhubexecutor.ReasoningEffortMetadataKey: "medium",
		},
	}, "fallback-model")

	if got := coreusage.RequestedModelAliasFromContext(ctx); got != "client-model" {
		t.Fatalf("requested model alias = %q, want %q", got, "client-model")
	}
	if got := coreusage.ReasoningEffortFromContext(ctx); got != "medium" {
		t.Fatalf("reasoning effort = %q, want %q", got, "medium")
	}
}
