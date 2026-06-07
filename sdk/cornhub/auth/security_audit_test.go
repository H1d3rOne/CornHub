package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/registry"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	cornhubexecutor "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/executor"
)

type providerAttemptAuditExecutor struct {
	executeResp *cornhubexecutor.Response
	executeErr  error
	httpResp    *http.Response
	httpErr     error
}

func (e *providerAttemptAuditExecutor) Identifier() string { return "openrouter" }

func (e *providerAttemptAuditExecutor) Execute(context.Context, *Auth, cornhubexecutor.Request, cornhubexecutor.Options) (cornhubexecutor.Response, error) {
	if e.executeResp != nil {
		return *e.executeResp, e.executeErr
	}
	return cornhubexecutor.Response{}, e.executeErr
}

func (e *providerAttemptAuditExecutor) ExecuteStream(context.Context, *Auth, cornhubexecutor.Request, cornhubexecutor.Options) (*cornhubexecutor.StreamResult, error) {
	ch := make(chan cornhubexecutor.StreamChunk)
	close(ch)
	return &cornhubexecutor.StreamResult{Chunks: ch}, nil
}

func (e *providerAttemptAuditExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (e *providerAttemptAuditExecutor) CountTokens(context.Context, *Auth, cornhubexecutor.Request, cornhubexecutor.Options) (cornhubexecutor.Response, error) {
	return cornhubexecutor.Response{Payload: []byte(`{"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}`)}, nil
}

func (e *providerAttemptAuditExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	if e.httpResp != nil {
		return e.httpResp, e.httpErr
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     http.StatusText(http.StatusOK),
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("{}")),
	}, e.httpErr
}

func TestManagerPublishesProviderAttemptAuditForExecute(t *testing.T) {
	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(16)
	securityaudit.Default = ring
	defer func() { securityaudit.Default = previousBus }()

	manager := NewManager(nil, nil, nil)
	executor := &providerAttemptAuditExecutor{
		executeResp: &cornhubexecutor.Response{Payload: []byte(`{"ok":true}`)},
	}
	manager.RegisterExecutor(executor)

	auth := &Auth{
		ID:       "auth-1",
		Provider: "openrouter",
		Attributes: map[string]string{
			"api_key":      "sk-test-secret",
			"base_url":     "https://api.openrouter.ai/v1",
			"provider_key": "openrouter",
			"compat_name":  "openrouter",
		},
		Metadata: map[string]any{"source": "test"},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(auth.ID, "openrouter", []*registry.ModelInfo{{ID: "audit-model"}})

	gatewayCtx := contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			SchemaVersion:  "security.envelope.v1",
			RequestID:      "req-audit-1",
			TraceID:        "trace-audit-1",
			AccessProvider: "gateway",
		},
	}
	ctx := identity.WithGatewayContext(context.Background(), gatewayCtx)

	resp, err := manager.Execute(ctx, []string{"openrouter"}, cornhubexecutor.Request{Model: "audit-model", Payload: []byte(`{}`)}, cornhubexecutor.Options{})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if string(resp.Payload) != `{"ok":true}` {
		t.Fatalf("payload = %s", resp.Payload)
	}

	events := ring.List(securityaudit.ListOptions{EventType: securityaudit.EventProviderAttempt, RequestID: "req-audit-1", ProviderID: "openrouter", Limit: 8})
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %#v", len(events), events)
	}
	event := events[0]
	if event.Outcome != contract.AuditOutcomeSuccess || event.FinalOutcome != "success" {
		t.Fatalf("unexpected outcome: %#v", event)
	}
	if event.ProviderAttempt == nil {
		t.Fatal("missing provider attempt")
	}
	if event.ProviderAttempt.ProviderType != "openai" {
		t.Fatalf("provider_type = %q, want openai", event.ProviderAttempt.ProviderType)
	}
	if event.ProviderAttempt.StatusCode != http.StatusOK {
		t.Fatalf("status_code = %d, want %d", event.ProviderAttempt.StatusCode, http.StatusOK)
	}
	if event.ProviderAttempt.ProviderCredentialIDOrHash == "" || strings.Contains(event.ProviderAttempt.ProviderCredentialIDOrHash, "sk-test-secret") {
		t.Fatalf("credential hash looks wrong: %#v", event.ProviderAttempt)
	}
	if event.Context == nil || event.Context.RequestID != "req-audit-1" || event.Context.TraceID != "trace-audit-1" {
		t.Fatalf("trusted context mismatch: %#v", event.Context)
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if strings.Contains(string(data), "sk-test-secret") {
		t.Fatalf("audit leaked raw api key: %s", data)
	}
}

func TestManagerPublishesProviderAttemptAuditForHttpRequestStatusFailure(t *testing.T) {
	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(16)
	securityaudit.Default = ring
	defer func() { securityaudit.Default = previousBus }()

	manager := NewManager(nil, nil, nil)
	executor := &providerAttemptAuditExecutor{
		httpResp: &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Status:     http.StatusText(http.StatusTooManyRequests),
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(`{"error":"rate limited"}`)),
		},
	}
	manager.RegisterExecutor(executor)

	auth := &Auth{
		ID:       "auth-2",
		Provider: "openrouter",
		Attributes: map[string]string{
			"api_key":      "sk-test-secret-2",
			"base_url":     "https://api.openrouter.ai/v1",
			"provider_key": "openrouter",
			"compat_name":  "openrouter",
		},
		Metadata: map[string]any{"source": "test"},
	}
	if _, err := manager.Register(context.Background(), auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "https://api.openrouter.ai/v1/chat/completions?token=secret", strings.NewReader(`{}`))
	ctx := identity.WithGatewayContext(req.Context(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			SchemaVersion: "security.envelope.v1",
			RequestID:     "req-audit-2",
			TraceID:       "trace-audit-2",
		},
	})
	req = req.WithContext(ctx)

	resp, err := manager.HttpRequest(ctx, auth, req)
	if err == nil {
		t.Fatal("expected http request to fail on 429 status")
	}
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("response status = %#v", resp)
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	events := ring.List(securityaudit.ListOptions{EventType: securityaudit.EventProviderAttempt, RequestID: "req-audit-2", ProviderID: "openrouter", Limit: 8})
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1: %#v", len(events), events)
	}
	event := events[0]
	if event.Outcome != contract.AuditOutcomeFailure || event.FinalOutcome != "rate_limited" {
		t.Fatalf("unexpected outcome: %#v", event)
	}
	if event.ProviderAttempt == nil || event.ProviderAttempt.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("unexpected provider attempt: %#v", event.ProviderAttempt)
	}
	if event.ProviderAttempt.RedactedErrorMessage == "" {
		t.Fatalf("expected redacted error message: %#v", event.ProviderAttempt)
	}
	if event.ProviderAttempt.Endpoint == "" || strings.Contains(event.ProviderAttempt.Endpoint, "token=secret") {
		t.Fatalf("endpoint should be redacted: %#v", event.ProviderAttempt.Endpoint)
	}
}
