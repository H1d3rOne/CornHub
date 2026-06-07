package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	securityalert "github.com/H1d3rOne/CornHub/v7/internal/security/alert"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	securitycontainment "github.com/H1d3rOne/CornHub/v7/internal/security/containment"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	securityreview "github.com/H1d3rOne/CornHub/v7/internal/security/review"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

func TestAuthenticateManagementKey_LocalhostIPBan_BlocksCorrectKeyDuringBan(t *testing.T) {
	h := &Handler{
		cfg:            &config.Config{},
		failedAttempts: make(map[string]*attemptInfo),
		envSecret:      "test-secret",
	}

	for i := 0; i < 5; i++ {
		allowed, statusCode, errMsg := h.AuthenticateManagementKey("127.0.0.1", true, "wrong-secret")
		if allowed {
			t.Fatalf("expected auth to be denied at attempt %d", i+1)
		}
		if statusCode != http.StatusUnauthorized || errMsg != "invalid management key" {
			t.Fatalf("unexpected auth failure at attempt %d: status=%d msg=%q", i+1, statusCode, errMsg)
		}
	}

	allowed, statusCode, errMsg := h.AuthenticateManagementKey("127.0.0.1", true, "test-secret")
	if allowed {
		t.Fatalf("expected correct key to be denied while banned")
	}
	if statusCode != http.StatusForbidden {
		t.Fatalf("expected forbidden status while banned, got %d", statusCode)
	}
	if !strings.HasPrefix(errMsg, "IP banned due to too many failed attempts. Try again in") {
		t.Fatalf("unexpected banned message: %q", errMsg)
	}
}

func TestManagementMiddlewarePublishesRedactedAuditAndContext(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "management-test-secret")

	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(4)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	h := NewHandlerWithoutConfigFilePath(&config.Config{
		Security: config.SecurityConfig{Mode: "enforce"},
	}, nil)

	router := gin.New()
	router.Use(h.Middleware())
	router.PUT("/v0/management/config", func(c *gin.Context) {
		if got := c.GetHeader("X-CornHub-Request-ID"); got != "" {
			t.Fatalf("reserved trusted header was not stripped: %q", got)
		}
		gatewayContext, ok := identity.GatewayContextFromContext(c.Request.Context())
		if !ok {
			t.Fatal("management security gateway context missing")
		}
		if gatewayContext.Envelope.RequestID == "" || gatewayContext.Envelope.TraceID == "" {
			t.Fatalf("management request/trace id missing: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.AccessProvider != "management" || gatewayContext.Envelope.RequestClass != "management" {
			t.Fatalf("unexpected management envelope: %#v", gatewayContext.Envelope)
		}
		if gatewayContext.Envelope.PrincipalID == "" || gatewayContext.Envelope.PrincipalID == "management-test-secret" {
			t.Fatalf("management principal should be fingerprinted: %#v", gatewayContext.Envelope)
		}
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodPut, "/v0/management/config", strings.NewReader(`{"debug":true}`))
	req.Header.Set("Authorization", "Bearer management-test-secret")
	req.Header.Set("X-CornHub-Request-ID", "spoofed-management-id")
	req.Header.Set("User-Agent", "management-test-agent")
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	events := ring.List(securityaudit.ListOptions{EventType: securityaudit.EventManagementOperation, Limit: 4})
	if len(events) != 1 {
		t.Fatalf("management audit events = %d, want 1: %#v", len(events), events)
	}
	event := events[0]
	if event.Outcome != contract.AuditOutcomeSuccess || event.Context == nil {
		t.Fatalf("unexpected management audit event: %#v", event)
	}
	if event.Context.AccessProvider != "management" || event.Context.RequestClass != "management" {
		t.Fatalf("management context missing from audit event: %#v", event.Context)
	}
	if event.Operation == "" || event.Resource == "" {
		t.Fatalf("management audit should include operation/resource: %#v", event)
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal audit event: %v", err)
	}
	body := string(data)
	for _, leaked := range []string{"management-test-secret", "spoofed-management-id", "management-test-agent"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("management audit event leaked %q: %s", leaked, body)
		}
	}
}

func TestSecuritySummaryAndProviderHealthAreRedacted(t *testing.T) {
	h := NewHandlerWithoutConfigFilePath(&config.Config{
		Traffic: config.TrafficConfig{
			Enabled: true,
			Detection: config.DetectionConfig{
				Enabled: true,
				Rules:   []traffic.DetectionRule{{Name: "r1", Enabled: true, Pattern: "ignore"}},
			},
		},
		OpenAICompatibility: []config.OpenAICompatibility{
			{
				Name:    "provider-a",
				BaseURL: "https://api.example.test/v1?key=provider-secret",
				Models:  []config.OpenAICompatibilityModel{{Name: "gpt-test", Alias: "gpt-test"}},
				APIKeyEntries: []config.OpenAICompatibilityAPIKey{{
					APIKey: "sk-provider-secret",
				}},
			},
			{
				Name:    "provider-no-path-query",
				BaseURL: "https://api2.example.test?key=no-path-secret",
				APIKeyEntries: []config.OpenAICompatibilityAPIKey{{
					APIKey: "sk-no-path-secret",
				}},
			},
			{
				Name:    "provider-userinfo-query",
				BaseURL: "https://user:pass-secret@api3.example.test:8443?client_secret=client-query-secret&password=password-query-secret",
				APIKeyEntries: []config.OpenAICompatibilityAPIKey{{
					APIKey: "sk-userinfo-secret",
				}},
			},
		},
	}, nil)

	router := gin.New()
	router.GET("/summary", h.GetSecuritySummary)
	router.GET("/providers/health", h.GetSecurityProvidersHealth)

	summaryRecorder := httptest.NewRecorder()
	summaryRequest, err := http.NewRequest(http.MethodGet, "/summary", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	router.ServeHTTP(summaryRecorder, summaryRequest)
	if summaryRecorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", summaryRecorder.Code, summaryRecorder.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRecorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary["schema_version"] != "security.summary.v1" {
		t.Fatalf("unexpected summary schema: %v", summary["schema_version"])
	}
	if summary["security_posture"] != "monitoring" {
		t.Fatalf("unexpected posture: %v", summary["security_posture"])
	}

	healthRecorder := httptest.NewRecorder()
	healthRequest, err := http.NewRequest(http.MethodGet, "/providers/health", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	router.ServeHTTP(healthRecorder, healthRequest)
	if healthRecorder.Code != http.StatusOK {
		t.Fatalf("health status = %d, body=%s", healthRecorder.Code, healthRecorder.Body.String())
	}
	body := healthRecorder.Body.String()
	for _, leaked := range []string{"provider-secret", "sk-provider-secret", "no-path-secret", "sk-no-path-secret", "pass-secret", "client-query-secret", "password-query-secret", "sk-userinfo-secret"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("provider health leaked secret %q: %s", leaked, body)
		}
	}
	for _, forbidden := range []string{"\"credential_refs\"", "\"credential_ref\"", "\"original_url\"", "\"final_url\""} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("provider health emitted forbidden field %q: %s", forbidden, body)
		}
	}
	var health map[string]any
	if err := json.Unmarshal(healthRecorder.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["schema_version"] != "security.providers_health.v1" {
		t.Fatalf("unexpected health schema: %v", health["schema_version"])
	}
	items, ok := health["items"].([]any)
	if !ok || len(items) != 3 {
		t.Fatalf("unexpected providers health items: %v", health["items"])
	}
}

func TestSecurityPolicyAndContainmentEndpoints(t *testing.T) {
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.GET("/schema/policy", h.GetSecurityPolicySchema)
	router.POST("/policies/validate", h.ValidateSecurityPolicy)
	router.POST("/policies/simulate", h.SimulateSecurityPolicy)
	router.POST("/policies/publish", h.PublishSecurityPolicy)
	router.POST("/containment/preview", h.PreviewSecurityContainment)

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		status int
	}{
		{name: "schema", method: http.MethodGet, path: "/schema/policy", status: http.StatusOK},
		{name: "validate", method: http.MethodPost, path: "/policies/validate", body: `{"policy":{"mode":"monitor"}}`, status: http.StatusOK},
		{name: "simulate", method: http.MethodPost, path: "/policies/simulate", body: `{"policy":{"version":"sim-v1","mode":"monitor","default_action":"monitor"}}`, status: http.StatusOK},
		{name: "publish", method: http.MethodPost, path: "/policies/publish", body: `{"policy":{"version":"pub-v1","mode":"monitor","default_action":"monitor"}}`, status: http.StatusOK},
		{name: "containment preview", method: http.MethodPost, path: "/containment/preview", body: `{"level":"client_key","target_id":"key-1","action":"deny_new_requests","ttl_seconds":60}`, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request, err := http.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if tc.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			router.ServeHTTP(recorder, request)
			if recorder.Code != tc.status {
				t.Fatalf("status = %d, want %d, body=%s", recorder.Code, tc.status, recorder.Body.String())
			}
		})
	}
}

func TestSecurityAlertsListPatchAndSummary(t *testing.T) {
	previousAlerts := securityalert.DefaultStore()
	securityalert.SetDefaultStore(securityalert.NewMemoryStore(10))
	securityalert.ConfigureDefault(securityalert.Config{})
	defer func() {
		securityalert.SetDefaultStore(previousAlerts)
		securityalert.ConfigureDefault(securityalert.Config{})
	}()

	created := securityalert.Publish(context.Background(), securityalert.Alert{
		AlertID:            "alert-1",
		Type:               "host_probe_finding",
		Source:             "hostprobe",
		Severity:           "high",
		Title:              "Host Probe: sensitive_data_upload from curl",
		Message:            "token=sk-alert-secret",
		AuditEventID:       "audit-alert-1",
		HostProbeFindingID: "finding-alert-1",
	})
	if created.Status != securityalert.StatusOpen {
		t.Fatalf("created status = %q, want open", created.Status)
	}

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.GET("/summary", h.GetSecuritySummary)
	router.GET("/alerts", h.GetSecurityAlerts)
	router.PATCH("/alerts/:id", h.PatchSecurityAlert)

	listRecorder := httptest.NewRecorder()
	listRequest, err := http.NewRequest(http.MethodGet, "/alerts?status=open&limit=10", nil)
	if err != nil {
		t.Fatalf("new list request: %v", err)
	}
	router.ServeHTTP(listRecorder, listRequest)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	if strings.Contains(listRecorder.Body.String(), "sk-alert-secret") {
		t.Fatalf("alerts response leaked secret: %s", listRecorder.Body.String())
	}
	var listed map[string]any
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode alerts: %v", err)
	}
	items, ok := listed["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("unexpected alerts list: %#v", listed["items"])
	}
	item := items[0].(map[string]any)
	if item["audit_event_id"] != "audit-alert-1" || item["host_probe_finding_id"] != "finding-alert-1" {
		t.Fatalf("alert missing linkage: %#v", item)
	}
	delivery, ok := listed["delivery"].(map[string]any)
	if !ok || delivery["webhook_enabled"] != false {
		t.Fatalf("unexpected delivery summary: %#v", listed["delivery"])
	}

	summaryRecorder := httptest.NewRecorder()
	summaryRequest, err := http.NewRequest(http.MethodGet, "/summary", nil)
	if err != nil {
		t.Fatalf("new summary request: %v", err)
	}
	router.ServeHTTP(summaryRecorder, summaryRequest)
	if summaryRecorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", summaryRecorder.Code, summaryRecorder.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRecorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if got := int(summary["alerts"].(float64)); got != 1 {
		t.Fatalf("summary alerts = %d, want 1", got)
	}

	patchRecorder := httptest.NewRecorder()
	patchRequest, err := http.NewRequest(http.MethodPatch, "/alerts/alert-1", strings.NewReader(`{"status":"suppressed","reason":"triaged","silence_seconds":60}`))
	if err != nil {
		t.Fatalf("new patch request: %v", err)
	}
	patchRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(patchRecorder, patchRequest)
	if patchRecorder.Code != http.StatusOK {
		t.Fatalf("patch status = %d, body=%s", patchRecorder.Code, patchRecorder.Body.String())
	}
	if !strings.Contains(patchRecorder.Body.String(), `"status":"suppressed"`) || !strings.Contains(patchRecorder.Body.String(), `"suppressed_until"`) {
		t.Fatalf("patch response missing suppression state: %s", patchRecorder.Body.String())
	}
}

func TestSecurityReviewMarkSafeStoresRedactedDispositionAndResolvesAlert(t *testing.T) {
	previousReview := securityreview.SetDefaultStore(securityreview.NewMemoryStore())
	previousAlerts := securityalert.DefaultStore()
	securityalert.SetDefaultStore(securityalert.NewMemoryStore(10))
	securityalert.ConfigureDefault(securityalert.Config{})
	defer func() {
		securityreview.SetDefaultStore(previousReview)
		securityalert.SetDefaultStore(previousAlerts)
		securityalert.ConfigureDefault(securityalert.Config{})
	}()

	securityalert.Publish(context.Background(), securityalert.Alert{
		AlertID:  "alert-review-1",
		Type:     "response_content_risk",
		Source:   "guard",
		Severity: "high",
		Title:    "review me",
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.POST("/review/:kind/:id/mark-safe", h.MarkSecurityReviewSafe)
	router.GET("/review/dispositions", h.GetSecurityReviewDispositions)

	markRecorder := httptest.NewRecorder()
	markRequest, err := http.NewRequest(http.MethodPost, "/review/traffic/42/mark-safe", strings.NewReader(`{"reason":"false positive token=review-secret","provider_id":"provider-a","alert_id":"alert-review-1","traffic_id":"42","request_digest":"sha256:req","response_digest":"sha256:resp","review_reasons":["malicious","low_origin"],"metadata":{"note":"api_key=metadata-secret"}}`))
	if err != nil {
		t.Fatalf("new mark-safe request: %v", err)
	}
	markRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(markRecorder, markRequest)
	if markRecorder.Code != http.StatusOK {
		t.Fatalf("mark-safe status = %d, body=%s", markRecorder.Code, markRecorder.Body.String())
	}
	for _, leaked := range []string{"review-secret", "metadata-secret"} {
		if strings.Contains(markRecorder.Body.String(), leaked) {
			t.Fatalf("mark-safe response leaked %q: %s", leaked, markRecorder.Body.String())
		}
	}
	if !strings.Contains(markRecorder.Body.String(), `"marked_safe":true`) || !strings.Contains(markRecorder.Body.String(), `"kind":"traffic"`) {
		t.Fatalf("mark-safe response missing disposition fields: %s", markRecorder.Body.String())
	}
	alert, ok := securityalert.DefaultStore().Get("alert-review-1")
	if !ok || alert.Status != securityalert.StatusResolved {
		t.Fatalf("alert was not resolved after mark-safe: ok=%v alert=%#v", ok, alert)
	}

	listRecorder := httptest.NewRecorder()
	listRequest, err := http.NewRequest(http.MethodGet, "/review/dispositions?kind=traffic&status=safe&limit=10", nil)
	if err != nil {
		t.Fatalf("new list request: %v", err)
	}
	router.ServeHTTP(listRecorder, listRequest)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	if strings.Contains(listRecorder.Body.String(), "review-secret") || strings.Contains(listRecorder.Body.String(), "metadata-secret") {
		t.Fatalf("review disposition list leaked secret: %s", listRecorder.Body.String())
	}
	var listed map[string]any
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listed["schema_version"] != "security.review_dispositions.v1" {
		t.Fatalf("unexpected list schema: %#v", listed)
	}
	items, ok := listed["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("unexpected disposition list: %#v", listed["items"])
	}
}

func TestSecurityContainmentApplyListRelease(t *testing.T) {
	previousStore := securitycontainment.SetDefaultStore(securitycontainment.NewMemoryStore())
	defer securitycontainment.SetDefaultStore(previousStore)

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.POST("/containment/apply", h.ApplySecurityContainment)
	router.GET("/containment", h.GetSecurityContainments)
	router.GET("/containment/:id", h.GetSecurityContainmentByID)
	router.POST("/containment/:id/release", h.ReleaseSecurityContainment)
	router.GET("/summary", h.GetSecuritySummary)

	applyRecorder := httptest.NewRecorder()
	applyRequest, err := http.NewRequest(http.MethodPost, "/containment/apply", strings.NewReader(`{"level":"client_key","target_id":"key-1","action":"deny_new_requests","reason":"api_key=sk-containment-secret","ttl_seconds":60}`))
	if err != nil {
		t.Fatalf("new apply request: %v", err)
	}
	applyRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(applyRecorder, applyRequest)
	if applyRecorder.Code != http.StatusOK {
		t.Fatalf("apply status = %d, body=%s", applyRecorder.Code, applyRecorder.Body.String())
	}
	if strings.Contains(applyRecorder.Body.String(), "sk-containment-secret") {
		t.Fatalf("apply response leaked containment reason: %s", applyRecorder.Body.String())
	}
	var applied map[string]any
	if err := json.Unmarshal(applyRecorder.Body.Bytes(), &applied); err != nil {
		t.Fatalf("decode apply: %v", err)
	}
	if applied["applied"] != true {
		t.Fatalf("applied = %#v", applied["applied"])
	}
	containmentBody, ok := applied["containment"].(map[string]any)
	if !ok {
		t.Fatalf("missing containment body: %#v", applied)
	}
	containmentID, ok := containmentBody["containment_id"].(string)
	if !ok || containmentID == "" || containmentID == "preview" {
		t.Fatalf("unexpected containment id: %#v", containmentBody["containment_id"])
	}

	listRecorder := httptest.NewRecorder()
	listRequest, err := http.NewRequest(http.MethodGet, "/containment?status=active", nil)
	if err != nil {
		t.Fatalf("new list request: %v", err)
	}
	router.ServeHTTP(listRecorder, listRequest)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	var listed map[string]any
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	items, ok := listed["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("unexpected active containment list: %#v", listed["items"])
	}

	summaryRecorder := httptest.NewRecorder()
	summaryRequest, err := http.NewRequest(http.MethodGet, "/summary", nil)
	if err != nil {
		t.Fatalf("new summary request: %v", err)
	}
	router.ServeHTTP(summaryRecorder, summaryRequest)
	if summaryRecorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", summaryRecorder.Code, summaryRecorder.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRecorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if got := int(summary["containments"].(float64)); got != 1 {
		t.Fatalf("summary containments = %d, want 1", got)
	}

	releaseRecorder := httptest.NewRecorder()
	releaseRequest, err := http.NewRequest(http.MethodPost, "/containment/"+containmentID+"/release", strings.NewReader(`{"reason":"resolved"}`))
	if err != nil {
		t.Fatalf("new release request: %v", err)
	}
	releaseRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(releaseRecorder, releaseRequest)
	if releaseRecorder.Code != http.StatusOK {
		t.Fatalf("release status = %d, body=%s", releaseRecorder.Code, releaseRecorder.Body.String())
	}

	detailRecorder := httptest.NewRecorder()
	detailRequest, err := http.NewRequest(http.MethodGet, "/containment/"+containmentID, nil)
	if err != nil {
		t.Fatalf("new detail request: %v", err)
	}
	router.ServeHTTP(detailRecorder, detailRequest)
	if detailRecorder.Code != http.StatusOK {
		t.Fatalf("detail status = %d, body=%s", detailRecorder.Code, detailRecorder.Body.String())
	}
	if !strings.Contains(detailRecorder.Body.String(), `"status":"released"`) {
		t.Fatalf("released detail missing released status: %s", detailRecorder.Body.String())
	}
}

func TestSecurityPolicyPublishUpdatesSummarySnapshot(t *testing.T) {
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.POST("/policies/publish", h.PublishSecurityPolicy)
	router.GET("/summary", h.GetSecuritySummary)

	publishBody := `{"policy":{"version":"summary-v1","mode":"enforce","default_action":"monitor","policies":[{"id":"r1","stages":["request_detector"],"action":{"type":"monitor"}}]}}`
	publishRecorder := httptest.NewRecorder()
	publishRequest, err := http.NewRequest(http.MethodPost, "/policies/publish", strings.NewReader(publishBody))
	if err != nil {
		t.Fatalf("new publish request: %v", err)
	}
	publishRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(publishRecorder, publishRequest)
	if publishRecorder.Code != http.StatusOK {
		t.Fatalf("publish status = %d, body=%s", publishRecorder.Code, publishRecorder.Body.String())
	}
	var published map[string]any
	if err := json.Unmarshal(publishRecorder.Body.Bytes(), &published); err != nil {
		t.Fatalf("decode publish: %v", err)
	}
	if published["published"] != true {
		t.Fatalf("expected published true, got %#v", published)
	}

	summaryRecorder := httptest.NewRecorder()
	summaryRequest, err := http.NewRequest(http.MethodGet, "/summary", nil)
	if err != nil {
		t.Fatalf("new summary request: %v", err)
	}
	router.ServeHTTP(summaryRecorder, summaryRequest)
	if summaryRecorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", summaryRecorder.Code, summaryRecorder.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRecorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary["policy_version"] != "summary-v1" || summary["mode"] != "enforce" || summary["policy_hash"] == "" {
		t.Fatalf("summary did not reflect policy snapshot: %#v", summary)
	}
}

func TestSecurityAuditListDetailFiltersAndRedaction(t *testing.T) {

	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(4)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	ts := time.Date(2026, 6, 3, 1, 2, 3, 0, time.UTC)
	ring.Publish(contract.AuditEvent{
		EventID:   "evt-other",
		EventType: securityaudit.EventRequestEnd,
		Timestamp: ts,
		Outcome:   contract.AuditOutcomeSuccess,
		Context: &contract.SecurityEnvelope{
			RequestID:  "req-other",
			TenantID:   "tenant-other",
			ProviderID: "provider-other",
		},
	})
	ring.Publish(contract.AuditEvent{
		EventID:        "evt-provider",
		EventType:      securityaudit.EventProviderAttempt,
		RequestID:      "req-provider",
		Timestamp:      ts.Add(time.Second),
		Severity:       "warning",
		Outcome:        contract.AuditOutcomeDenied,
		RawAvailable:   true,
		RawEvidenceRef: "raw-evidence-ref",
		Identity: &contract.AuditIdentity{
			TenantID:    "tenant-a",
			ProjectID:   "project-a",
			ClientKeyID: "key-a",
		},
		Context: &contract.SecurityEnvelope{
			RequestID:    "req-provider",
			TenantID:     "tenant-a",
			ProjectID:    "project-a",
			ClientKeyID:  "key-a",
			ProviderID:   "provider-a",
			EgressTarget: "https://api.example.test/v1?key=envelope-token",
			Metadata: contract.SecurityMetadata{
				"note": "Bearer metadata-token",
			},
		},
		ProviderAttempt: &contract.ProviderAttempt{
			ProviderID:           "provider-a",
			Endpoint:             "https://user:pass-token@api.example.test/v1?client_secret=endpoint-token",
			RedactedErrorMessage: "api_key=error-token",
		},
		Resource:  "provider/provider-a",
		Operation: "provider.call",
		Metadata: contract.SecurityMetadata{
			"note": "client_secret=metadata-token",
		},
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.GET("/audit", h.GetSecurityAudit)
	router.GET("/audit/:id", h.GetSecurityAuditByID)

	listRecorder := httptest.NewRecorder()
	listRequest, err := http.NewRequest(http.MethodGet, "/audit?provider_id=provider-a&tenant_id=tenant-a&project_id=project-a&client_key_id=key-a&request_id=req-provider&type=provider_attempt&outcome=denied&severity=warning&resource=provider/provider-a&operation=provider.call&limit=1", nil)
	if err != nil {
		t.Fatalf("new list request: %v", err)
	}
	router.ServeHTTP(listRecorder, listRequest)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	assertSecurityAuditBodyRedacted(t, listRecorder.Body.String())

	var list map[string]any
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if list["schema_version"] != "security.audit.v1" {
		t.Fatalf("unexpected list schema: %v", list["schema_version"])
	}
	items, ok := list["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("unexpected list items: %#v", list["items"])
	}
	item, ok := items[0].(map[string]any)
	if !ok || item["event_id"] != "evt-provider" {
		t.Fatalf("unexpected list item: %#v", items[0])
	}
	if item["raw_available"] != false {
		t.Fatalf("raw_available should be false in management audit list: %#v", item)
	}

	detailRecorder := httptest.NewRecorder()
	detailRequest, err := http.NewRequest(http.MethodGet, "/audit/evt-provider", nil)
	if err != nil {
		t.Fatalf("new detail request: %v", err)
	}
	router.ServeHTTP(detailRecorder, detailRequest)
	if detailRecorder.Code != http.StatusOK {
		t.Fatalf("detail status = %d, body=%s", detailRecorder.Code, detailRecorder.Body.String())
	}
	assertSecurityAuditBodyRedacted(t, detailRecorder.Body.String())
	var detail map[string]any
	if err := json.Unmarshal(detailRecorder.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail["event_id"] != "evt-provider" || detail["raw_available"] != false {
		t.Fatalf("unexpected detail body: %#v", detail)
	}

	missingRecorder := httptest.NewRecorder()
	missingRequest, err := http.NewRequest(http.MethodGet, "/audit/missing", nil)
	if err != nil {
		t.Fatalf("new missing request: %v", err)
	}
	router.ServeHTTP(missingRecorder, missingRequest)
	if missingRecorder.Code != http.StatusNotFound {
		t.Fatalf("missing status = %d, body=%s", missingRecorder.Code, missingRecorder.Body.String())
	}
}

func assertSecurityAuditBodyRedacted(t *testing.T, body string) {
	t.Helper()
	for _, leaked := range []string{
		"raw-evidence-ref",
		"envelope-token",
		"metadata-token",
		"pass-token",
		"endpoint-token",
		"error-token",
	} {
		if strings.Contains(body, leaked) {
			t.Fatalf("security audit response leaked %q: %s", leaked, body)
		}
	}
}
