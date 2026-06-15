package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	coreexecutor "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/executor"
	"github.com/gin-gonic/gin"
	"golang.org/x/net/context"
)

func TestRequestExecutionMetadataIncludesExecutionSessionWithoutIdempotencyKey(t *testing.T) {
	ctx := WithExecutionSessionID(context.Background(), "session-1")

	meta := requestExecutionMetadata(ctx)
	if got := meta[coreexecutor.ExecutionSessionMetadataKey]; got != "session-1" {
		t.Fatalf("ExecutionSessionMetadataKey = %v, want %q", got, "session-1")
	}
	if _, ok := meta[idempotencyKeyMetadataKey]; ok {
		t.Fatalf("unexpected idempotency key in metadata: %v", meta[idempotencyKeyMetadataKey])
	}
}

func TestRequestExecutionMetadataIncludesPinnedAuthFromAccessMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(recorder)
	ginCtx.Set("accessMetadata", map[string]string{coreexecutor.PinnedAuthMetadataKey: "auth-1"})
	ctx := context.WithValue(context.Background(), "gin", ginCtx)

	meta := requestExecutionMetadata(ctx)
	if got := meta[coreexecutor.PinnedAuthMetadataKey]; got != "auth-1" {
		t.Fatalf("PinnedAuthMetadataKey = %v, want %q", got, "auth-1")
	}
}

func TestRequestExecutionMetadataContextPinnedAuthOverridesAccessMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(recorder)
	ginCtx.Set("accessMetadata", map[string]string{coreexecutor.PinnedAuthMetadataKey: "auth-from-access"})
	ctx := context.WithValue(context.Background(), "gin", ginCtx)
	ctx = WithPinnedAuthID(ctx, "auth-from-context")

	meta := requestExecutionMetadata(ctx)
	if got := meta[coreexecutor.PinnedAuthMetadataKey]; got != "auth-from-context" {
		t.Fatalf("PinnedAuthMetadataKey = %v, want %q", got, "auth-from-context")
	}
}

func TestSetReasoningEffortMetadataUsesSuffixOverBody(t *testing.T) {
	meta := make(map[string]any)

	setReasoningEffortMetadata(meta, "openai", "gpt-5.4(high)", []byte(`{"reasoning_effort":"low"}`))

	if got := meta[coreexecutor.ReasoningEffortMetadataKey]; got != "high" {
		t.Fatalf("ReasoningEffortMetadataKey = %v, want %q", got, "high")
	}
}

func TestSetReasoningEffortMetadataSupportsOpenAIResponses(t *testing.T) {
	meta := make(map[string]any)

	setReasoningEffortMetadata(meta, "openai-response", "gpt-5.4", []byte(`{"reasoning":{"effort":"medium"}}`))

	if got := meta[coreexecutor.ReasoningEffortMetadataKey]; got != "medium" {
		t.Fatalf("ReasoningEffortMetadataKey = %v, want %q", got, "medium")
	}
}

func TestProvenanceRouteBindingMetadataRecordsSelectedAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(recorder)
	ctx := context.WithValue(context.Background(), "gin", ginCtx)

	recordProvenanceRouteBinding(ctx, []string{"codex"}, "client-model", "resolved-model")
	meta := requestExecutionMetadata(ctx)
	attachProvenanceSelectedAuthCallback(ctx, meta, []string{"codex"})

	callback, ok := meta[coreexecutor.SelectedAuthCallbackMetadataKey].(func(string))
	if !ok || callback == nil {
		t.Fatal("selected auth callback was not attached")
	}
	callback("auth-secret")

	value, exists := ginCtx.Get(provenance.BindingGinKey)
	if !exists {
		t.Fatal("provenance binding not stored in gin context")
	}
	binding := provenance.BindingFromValue(value)
	if binding.RequestedModel != "client-model" || binding.ResolvedModel != "resolved-model" {
		t.Fatalf("model binding = requested %q resolved %q", binding.RequestedModel, binding.ResolvedModel)
	}
	if binding.ProviderBindingID == "" || binding.ProviderBindingID == "codex:auth:auth-secret" {
		t.Fatalf("provider binding id missing or leaked raw auth id: %q", binding.ProviderBindingID)
	}
}
