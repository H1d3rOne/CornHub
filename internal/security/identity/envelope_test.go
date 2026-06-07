package identity

import (
	"context"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

func TestGatewayContextRoundTripThroughContext(t *testing.T) {
	gatewayContext := contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			RequestID: "req-ctx",
			TraceID:   "trace-ctx",
			Route:     "/v1/chat/completions",
			Method:    "POST",
		},
		AuditStreamID: "req-ctx",
	}

	ctx := WithGatewayContext(context.Background(), gatewayContext)
	got, ok := GatewayContextFromContext(ctx)
	if !ok {
		t.Fatal("expected gateway context to be present")
	}
	if got.Envelope.RequestID != gatewayContext.Envelope.RequestID || got.Envelope.TraceID != gatewayContext.Envelope.TraceID {
		t.Fatalf("unexpected gateway context: %#v", got)
	}

	if _, ok := GatewayContextFromContext(context.Background()); ok {
		t.Fatal("expected empty context to not contain gateway context")
	}
}

func TestReservedHeaderRejectsTrustedGatewayPrefixes(t *testing.T) {
	for _, header := range []string{
		"X-CornHub-Request-ID",
		"x-cornhub-trace-id",
		"X-CornHub-Anything",
		"X-Policy-Decision",
		"X-Policy-Version",
		"X_Audit_Trace",
		" X-Provider-Credential ",
		"x provider id",
	} {
		if !ReservedHeader(header) {
			t.Fatalf("expected %q to be reserved", header)
		}
	}

	for _, header := range []string{"Authorization", "X-Api-Key", "X-Providerish", "Policy-Version"} {
		if ReservedHeader(header) {
			t.Fatalf("expected %q to remain client controlled", header)
		}
	}
}
