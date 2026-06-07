package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	proxyconfig "github.com/H1d3rOne/CornHub/v7/internal/config"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	securitycontainment "github.com/H1d3rOne/CornHub/v7/internal/security/containment"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	sdkaccess "github.com/H1d3rOne/CornHub/v7/sdk/access"
	"github.com/gin-gonic/gin"
)

type securityAuditTestProvider struct{}

func (securityAuditTestProvider) Identifier() string { return "unit-access-provider" }

func (securityAuditTestProvider) Authenticate(_ context.Context, r *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if r != nil && r.Header.Get("Authorization") == "Bearer sk-test-secret" {
		return &sdkaccess.Result{
			Provider:  "unit-access-provider",
			Principal: "sk-test-secret",
			Metadata: map[string]string{
				"source": "authorization",
				"note":   "Bearer metadata-secret",
			},
		}, nil
	}
	return nil, sdkaccess.NewInvalidCredentialError()
}

func TestAuthMiddlewareAttachesTrustedEnvelopeAndPublishesRequestAuditEvents(t *testing.T) {
	gin.SetMode(gin.TestMode)

	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	manager := sdkaccess.NewManager()
	manager.SetProviders([]sdkaccess.Provider{securityAuditTestProvider{}})

	router := gin.New()
	router.Use(AuthMiddleware(manager))
	router.POST("/v1/chat/completions", func(c *gin.Context) {
		if got := c.GetHeader("X-CornHub-Request-ID"); got != "" {
			t.Fatalf("reserved trusted header was not stripped: %q", got)
		}

		value, ok := c.Get("securityGatewayContext")
		if !ok {
			t.Fatal("security gateway context missing from gin context")
		}
		gatewayContext, ok := value.(contract.GatewayContext)
		if !ok {
			t.Fatalf("unexpected security gateway context type: %T", value)
		}
		if gatewayContext.Envelope.SchemaVersion != "security.envelope.v1" {
			t.Fatalf("unexpected envelope schema: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.RequestID == "" || gatewayContext.Envelope.TraceID == "" {
			t.Fatalf("request/trace id missing from envelope: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.PrincipalID == "" || gatewayContext.Envelope.PrincipalID == "sk-test-secret" {
			t.Fatalf("principal id should be fingerprinted: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.ClientKeyID != gatewayContext.Envelope.PrincipalID {
			t.Fatalf("client key id should follow fingerprinted principal: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.AccessProvider != "unit-access-provider" {
			t.Fatalf("access provider missing from trusted envelope: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.Route != "/v1/chat/completions" || gatewayContext.Envelope.Method != http.MethodPost {
			t.Fatalf("route/method missing from trusted envelope: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.RequestClass != "chat_completion" {
			t.Fatalf("unexpected request class: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.TrustedSource != "gateway" || gatewayContext.Envelope.Provenance != "trusted_gateway_context" {
			t.Fatalf("trusted source/provenance missing: %#v", gatewayContext.Envelope)
		}

		requestContext, ok := identity.GatewayContextFromContext(c.Request.Context())
		if !ok || requestContext.Envelope.RequestID != gatewayContext.Envelope.RequestID {
			t.Fatalf("security gateway context missing from request context: %#v", requestContext)
		}

		c.JSON(http.StatusCreated, gin.H{"request_id": gatewayContext.Envelope.RequestID})
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"test"}`))
	req.Header.Set("Authorization", "Bearer sk-test-secret")
	req.Header.Set("X-CornHub-Request-ID", "spoofed-request-id")
	req.Header.Set("User-Agent", "unit-test-agent")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusCreated, rr.Body.String())
	}

	events := ring.List(securityaudit.ListOptions{Limit: 8})
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2: %#v", len(events), events)
	}
	if events[0].EventType != securityaudit.EventRequestEnd || events[1].EventType != securityaudit.EventRequestStart {
		t.Fatalf("unexpected newest-first event order: %#v", events)
	}
	if events[0].RequestID == "" || events[0].RequestID != events[1].RequestID {
		t.Fatalf("request ids should be stable across start/end: %#v", events)
	}
	if events[0].Outcome != contract.AuditOutcomeSuccess || events[0].FinalOutcome != "success" {
		t.Fatalf("unexpected request_end outcome: %#v", events[0])
	}
	if events[0].Metadata["http_status"] != "201" {
		t.Fatalf("request_end should include redacted http_status metadata: %#v", events[0].Metadata)
	}
	for _, event := range events {
		if event.Context == nil {
			t.Fatalf("audit event missing trusted context: %#v", event)
		}
		if event.Context.AccessProvider != "unit-access-provider" {
			t.Fatalf("audit event context lost access provider: %#v", event.Context)
		}
		if event.Context.PrincipalID == "" || event.Context.PrincipalID == "sk-test-secret" {
			t.Fatalf("audit event leaked raw principal: %#v", event.Context)
		}
		if event.RawAvailable || event.RawEvidenceRef != "" || event.RedactionStatus != "redacted" {
			t.Fatalf("audit event redaction defaults not enforced: %#v", event)
		}
	}

	data, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	body := string(data)
	for _, leaked := range []string{"sk-test-secret", "metadata-secret", "spoofed-request-id", "unit-test-agent"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("audit events leaked %q: %s", leaked, body)
		}
	}
}

func TestAuthMiddlewareDeniesContainedClientKey(t *testing.T) {
	gin.SetMode(gin.TestMode)

	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelClientKey,
		TargetID: redact.Fingerprint("sk-test-secret"),
		Action:   securitycontainment.ActionDenyNewRequests,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	manager := sdkaccess.NewManager()
	manager.SetProviders([]sdkaccess.Provider{securityAuditTestProvider{}})

	router := gin.New()
	router.Use(AuthMiddleware(manager))
	reached := false
	router.POST("/v1/chat/completions", func(c *gin.Context) {
		reached = true
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"test"}`))
	req.Header.Set("Authorization", "Bearer sk-test-secret")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if reached {
		t.Fatal("handler should not be reached for contained client key")
	}
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusForbidden, rr.Body.String())
	}
	events := ring.List(securityaudit.ListOptions{Limit: 8})
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want 3: %#v", len(events), events)
	}
	if events[1].EventType != securityaudit.EventPolicyDecision || events[1].Outcome != contract.AuditOutcomeDenied {
		t.Fatalf("expected denied containment policy decision: %#v", events[1])
	}
	if events[1].Decision == nil || !containsTestString(events[1].Decision.ReasonCodes, "containment_ingress_denied") {
		t.Fatalf("missing containment decision reason: %#v", events[1].Decision)
	}
	if events[1].Containment == nil || events[1].Containment.TargetID != redact.Fingerprint("sk-test-secret") {
		t.Fatalf("containment state missing from audit: %#v", events[1])
	}
}

func TestAuthMiddlewareGlobalStrictModeFailsClosedWithoutProviders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelGlobal,
		TargetID: "global",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	cfg := &proxyconfig.Config{Security: proxyconfig.SecurityConfig{Mode: "monitor"}}
	manager := sdkaccess.NewManager()

	router := gin.New()
	router.Use(AuthMiddlewareWithConfig(manager, func() *proxyconfig.Config { return cfg }))
	reached := false
	router.GET("/v1/models", func(c *gin.Context) {
		reached = true
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if reached {
		t.Fatal("handler should not be reached when global strict-mode containment fails closed")
	}
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestAuthMiddlewareSecurityEnforceFailsClosedWithoutProviders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	cfg := &proxyconfig.Config{Security: proxyconfig.SecurityConfig{Mode: "enforce"}}
	manager := sdkaccess.NewManager()

	router := gin.New()
	router.Use(AuthMiddlewareWithConfig(manager, func() *proxyconfig.Config { return cfg }))
	reached := false
	router.POST("/v1/chat/completions", func(c *gin.Context) {
		reached = true
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"test"}`))
	req.Header.Set("X-CornHub-Request-ID", "spoofed-request-id")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if reached {
		t.Fatal("handler should not be reached when security.mode=enforce and no access providers exist")
	}
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}

	events := ring.List(securityaudit.ListOptions{Limit: 8})
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want 3: %#v", len(events), events)
	}
	if events[0].EventType != securityaudit.EventRequestEnd || events[1].EventType != securityaudit.EventPolicyDecision || events[2].EventType != securityaudit.EventRequestStart {
		t.Fatalf("unexpected newest-first event order: %#v", events)
	}
	if events[1].Outcome != contract.AuditOutcomeDenied || events[1].Decision == nil || events[1].Decision.Allowed {
		t.Fatalf("expected denied auth policy decision: %#v", events[1])
	}

	data, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	if strings.Contains(string(data), "spoofed-request-id") {
		t.Fatalf("audit events leaked spoofed request id: %s", string(data))
	}
}

func TestAuthMiddlewareSecurityEnforceFailsClosedWithoutManager(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfg := &proxyconfig.Config{Security: proxyconfig.SecurityConfig{Mode: "enforce"}}
	router := gin.New()
	router.Use(AuthMiddlewareWithConfig(nil, func() *proxyconfig.Config { return cfg }))
	router.GET("/v1/models", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusServiceUnavailable, rr.Body.String())
	}
}

func TestAuthMiddlewareMonitorModePreservesLegacyOpenWhenNoProviders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfg := &proxyconfig.Config{Security: proxyconfig.SecurityConfig{Mode: "monitor"}}
	manager := sdkaccess.NewManager()

	router := gin.New()
	router.Use(AuthMiddlewareWithConfig(manager, func() *proxyconfig.Config { return cfg }))
	router.GET("/v1/models", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
}

func containsTestString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
