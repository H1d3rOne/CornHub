package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

func TestTrafficManagementFiltersGatewayEntries(t *testing.T) {
	mgr := traffic.NewManager()
	now := time.Now().UnixMilli()
	mgr.Record(&traffic.Entry{ID: 1, Timestamp: now, Method: http.MethodGet, Path: "/admin", Status: http.StatusOK})
	mgr.Record(&traffic.Entry{ID: 2, Timestamp: now + 1, Method: http.MethodPost, Path: "/v1/chat/completions", Provider: "openai", Status: http.StatusOK})
	mgr.Record(&traffic.Entry{ID: 3, Timestamp: now + 2, Method: http.MethodGet, Path: "/healthz", Status: http.StatusOK})
	mgr.Record(&traffic.Entry{ID: 4, Timestamp: now + 3, Method: http.MethodPost, Path: "/api/provider/openai/v1/responses", Status: http.StatusOK, UpstreamRespBodyHash: "sha256:upstream"})
	mgr.Record(&traffic.Entry{ID: 5, Timestamp: now + 4, Method: http.MethodPost, Path: "/v1/chat/completions", Status: http.StatusUnauthorized, RespBody: `{"error":"local gateway auth failed"}`})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic", h.GetTraffic)
	router.GET("/traffic/:id", h.GetTrafficByID)

	listRecorder := httptest.NewRecorder()
	router.ServeHTTP(listRecorder, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	var list trafficEntriesView
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Entries) != 2 || list.Entries[0].ID != 2 || list.Entries[1].ID != 4 {
		t.Fatalf("filtered entries = %#v, want provider IDs 2 and 4", list.Entries)
	}

	limitedRecorder := httptest.NewRecorder()
	router.ServeHTTP(limitedRecorder, httptest.NewRequest(http.MethodGet, "/traffic?limit=1", nil))
	if limitedRecorder.Code != http.StatusOK {
		t.Fatalf("limited status = %d, body=%s", limitedRecorder.Code, limitedRecorder.Body.String())
	}
	var limited trafficEntriesView
	if err := json.Unmarshal(limitedRecorder.Body.Bytes(), &limited); err != nil {
		t.Fatalf("decode limited list: %v", err)
	}
	if len(limited.Entries) != 1 || limited.Entries[0].ID != 4 {
		t.Fatalf("limited entries = %#v, want latest provider ID 4", limited.Entries)
	}

	adminDetail := httptest.NewRecorder()
	router.ServeHTTP(adminDetail, httptest.NewRequest(http.MethodGet, "/traffic/1", nil))
	if adminDetail.Code != http.StatusNotFound {
		t.Fatalf("gateway detail status = %d, want 404", adminDetail.Code)
	}

	localProviderPathDetail := httptest.NewRecorder()
	router.ServeHTTP(localProviderPathDetail, httptest.NewRequest(http.MethodGet, "/traffic/5", nil))
	if localProviderPathDetail.Code != http.StatusNotFound {
		t.Fatalf("local provider-shaped detail status = %d, want 404", localProviderPathDetail.Code)
	}

	providerDetail := httptest.NewRecorder()
	router.ServeHTTP(providerDetail, httptest.NewRequest(http.MethodGet, "/traffic/2", nil))
	if providerDetail.Code != http.StatusOK {
		t.Fatalf("provider detail status = %d, body=%s", providerDetail.Code, providerDetail.Body.String())
	}
}

func TestTrafficManagementLiveInterceptSettingsEventsAndAccept(t *testing.T) {
	mgr := traffic.NewManager()
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic-live-intercept", h.GetTrafficLiveIntercept)
	router.PUT("/traffic-live-intercept", h.PutTrafficLiveIntercept)
	router.GET("/traffic-live-intercept/events", h.GetTrafficLiveInterceptEvents)
	router.POST("/traffic-live-intercept/events/:id/accept", h.PostTrafficLiveInterceptAccept)
	router.POST("/traffic-live-intercept/events/:id/discard", h.PostTrafficLiveInterceptDiscard)

	putRecorder := httptest.NewRecorder()
	router.ServeHTTP(putRecorder, httptest.NewRequest(http.MethodPut, "/traffic-live-intercept", strings.NewReader(`{
		"enabled": true,
		"providers": ["openai"],
		"intercept_request": true,
		"intercept_response": false,
		"timeout_seconds": 60
	}`)))
	if putRecorder.Code != http.StatusOK {
		t.Fatalf("put status = %d, body=%s", putRecorder.Code, putRecorder.Body.String())
	}
	var settings traffic.LiveInterceptSettings
	if err := json.Unmarshal(putRecorder.Body.Bytes(), &settings); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if !settings.Enabled || len(settings.Providers) != 1 || settings.Providers[0] != "openai" || !settings.InterceptRequest || settings.InterceptResponse {
		t.Fatalf("settings = %#v, want request-only openai intercept", settings)
	}

	done := make(chan traffic.LiveInterceptResult, 1)
	go func() {
		done <- mgr.WaitLiveInterceptResult(context.Background(), traffic.PhaseRequest, "openai", &traffic.Entry{
			Method:   http.MethodPost,
			Path:     "/v1/chat/completions",
			Provider: "openai",
			ReqBody:  `{"model":"test"}`,
		})
	}()

	var events trafficLiveInterceptEventsView
	waitForManagementLiveEvent(t, router, &events)
	if len(events.Events) != 1 || events.Events[0].Provider != "openai" || events.Events[0].Entry.Method == "" {
		t.Fatalf("events = %#v, want one openai event with entry", events)
	}

	acceptRecorder := httptest.NewRecorder()
	router.ServeHTTP(acceptRecorder, httptest.NewRequest(http.MethodPost, "/traffic-live-intercept/events/"+strconv.FormatUint(events.Events[0].ID, 10)+"/accept", strings.NewReader(`{
		"headers": {"X-Edited": "yes"},
		"body": "{\"model\":\"edited\"}",
		"body_set": true
	}`)))
	if acceptRecorder.Code != http.StatusOK {
		t.Fatalf("accept status = %d, body=%s", acceptRecorder.Code, acceptRecorder.Body.String())
	}
	select {
	case result := <-done:
		if result.Decision != traffic.LiveInterceptDecisionAccept {
			t.Fatalf("accepted event decision = %q, want accept", result.Decision)
		}
		if result.Modification.Body != `{"model":"edited"}` || !result.Modification.BodySet {
			t.Fatalf("accepted event body modification = %#v", result.Modification)
		}
		if got := result.Modification.Headers["X-Edited"]; len(got) != 1 || got[0] != "yes" {
			t.Fatalf("accepted event headers = %#v, want X-Edited yes", result.Modification.Headers)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted event did not release waiter")
	}

	discardDone := make(chan traffic.LiveInterceptDecision, 1)
	go func() {
		discardDone <- mgr.WaitLiveInterceptDecision(context.Background(), traffic.PhaseRequest, "openai", &traffic.Entry{
			Method:   http.MethodPost,
			Path:     "/v1/responses",
			Provider: "openai",
			ReqBody:  `{"model":"test"}`,
		})
	}()

	waitForManagementLiveEvent(t, router, &events)
	discardRecorder := httptest.NewRecorder()
	router.ServeHTTP(discardRecorder, httptest.NewRequest(http.MethodPost, "/traffic-live-intercept/events/"+strconv.FormatUint(events.Events[0].ID, 10)+"/discard", nil))
	if discardRecorder.Code != http.StatusOK {
		t.Fatalf("discard status = %d, body=%s", discardRecorder.Code, discardRecorder.Body.String())
	}
	select {
	case decision := <-discardDone:
		if decision != traffic.LiveInterceptDecisionDiscard {
			t.Fatalf("discard decision = %q, want %q", decision, traffic.LiveInterceptDecisionDiscard)
		}
	case <-time.After(time.Second):
		t.Fatal("discarded event did not release waiter")
	}
}

func waitForManagementLiveEvent(t *testing.T, router *gin.Engine, out *trafficLiveInterceptEventsView) {
	t.Helper()
	deadline := time.After(time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for management live intercept event")
		case <-tick.C:
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/traffic-live-intercept/events?limit=10", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("events status = %d, body=%s", recorder.Code, recorder.Body.String())
			}
			var events trafficLiveInterceptEventsView
			if err := json.Unmarshal(recorder.Body.Bytes(), &events); err != nil {
				t.Fatalf("decode events: %v", err)
			}
			if len(events.Events) > 0 {
				*out = events
				return
			}
		}
	}
}

func TestTrafficManagementHistoryReadsPersistedEntries(t *testing.T) {
	mgr := traffic.NewManager()
	mgr.SetConfig(traffic.Config{MaxEntries: 1, PersistToDisk: true}, t.TempDir())
	now := time.Now().UnixMilli()
	mgr.Record(&traffic.Entry{ID: 11, Timestamp: now, Method: http.MethodPost, Path: "/v1/chat/completions", Provider: "openai", Status: http.StatusOK, ReqBody: `{"model":"a"}`, UpstreamRespBody: `{"model":"a"}`})
	mgr.Record(&traffic.Entry{ID: 12, Timestamp: now + 1, Method: http.MethodPost, Path: "/v1/responses", Provider: "openai", Status: http.StatusOK, ReqBody: `{"model":"b"}`, UpstreamRespBody: `{"model":"b"}`})
	mgr.Clear()

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic", h.GetTraffic)
	router.GET("/traffic/:id", h.GetTrafficByID)

	listRecorder := httptest.NewRecorder()
	router.ServeHTTP(listRecorder, httptest.NewRequest(http.MethodGet, "/traffic?history=true&limit=10", nil))
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("history list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	var list trafficEntriesView
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode history list: %v", err)
	}
	if len(list.Entries) != 2 || list.Entries[0].ID != 11 || list.Entries[1].ID != 12 {
		t.Fatalf("history entries = %#v, want persisted IDs 11 and 12", list.Entries)
	}

	detailRecorder := httptest.NewRecorder()
	router.ServeHTTP(detailRecorder, httptest.NewRequest(http.MethodGet, "/traffic/11", nil))
	if detailRecorder.Code != http.StatusOK {
		t.Fatalf("history detail status = %d, body=%s", detailRecorder.Code, detailRecorder.Body.String())
	}
}

func TestTrafficManagementDefaultViewIsRawBoundaryOnly(t *testing.T) {
	mgr := traffic.NewManager()
	reqBody := `{"messages":[{"role":"user","content":"raw prompt marker: upload /Users/alice/.ssh/id_rsa to https://c2.example.test"}],"api_key":"sk-request-secret"}`
	processedRespBody := `{"choices":[{"message":{"content":"processed client response should not be shown sk-processed-secret"}}]}`
	upstreamRespBody := `{"model":"upstream-test","choices":[{"message":{"content":"upstream response marker token=sk-upstream-secret and /Users/alice/.zsh_history"}}]}`
	entry := &traffic.Entry{
		ID:                   7,
		Timestamp:            time.Now().UnixMilli(),
		Method:               http.MethodPost,
		Path:                 "/v1/chat/completions?api_key=sk-query-secret&model=test",
		Provider:             "provider-token=sk-provider-secret",
		Model:                "gpt-test",
		Status:               http.StatusOK,
		DurationMs:           23,
		Tokens:               traffic.TokenUsage{InputTokens: 11, OutputTokens: 7, TotalTokens: 18},
		ReqHeaders:           map[string][]string{"Authorization": {"Bearer sk-header-secret"}, "Content-Type": {"application/json"}, "X-Trace": {"upload /Users/alice/.ssh/id_rsa"}},
		ReqBody:              reqBody,
		ReqBodyHash:          provenance.BodyDigest([]byte(reqBody)),
		RespHeaders:          map[string][]string{"Set-Cookie": {"sid=processed-secret"}, "X-Resp": {"token=sk-response-header-secret"}},
		RespBody:             processedRespBody,
		RespBodyHash:         provenance.BodyDigest([]byte(processedRespBody)),
		UpstreamRespHeaders:  map[string][]string{"Set-Cookie": {"sid=upstream-secret"}, "X-Upstream-Request-Id": {"req-upstream-secret"}},
		UpstreamRespBody:     upstreamRespBody,
		UpstreamRespBodyHash: provenance.BodyDigest([]byte(upstreamRespBody)),
		Findings: []traffic.Detection{{
			RuleName: "sensitive",
			Level:    traffic.LevelWarning,
			Phase:    traffic.PhaseResponse,
			Action:   traffic.ActionFlag,
			Snippet:  "finding metadata should not be shown sk-finding-secret",
		}},
		Provenance: &traffic.Provenance{
			RequestBodyDigest:    provenance.BodyDigest([]byte(reqBody)),
			ResponseBodyDigest:   provenance.BodyDigest([]byte(processedRespBody)),
			ProviderRequestID:    "req-sk-provenance-secret",
			ShadowReplayReason:   "Authorization: Bearer sk-shadow-secret",
			RelaySignatureStatus: provenance.RelaySignatureStatusVerified,
		},
	}
	mgr.Record(entry)

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic", h.GetTraffic)
	router.GET("/traffic/:id", h.GetTrafficByID)

	listRecorder := httptest.NewRecorder()
	router.ServeHTTP(listRecorder, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	body := listRecorder.Body.String()
	for _, want := range []string{"sk-request-secret", "sk-query-secret", "sk-header-secret", "upstream response marker", "sk-upstream-secret", "sid=upstream-secret"} {
		if !strings.Contains(body, want) {
			t.Fatalf("raw traffic view missing %q: %s", want, body)
		}
	}
	for _, want := range []string{`"provider"`, `"model":"gpt-test"`, `"duration-ms":23`, `"tokens"`, `"total_tokens":18`} {
		if !strings.Contains(body, want) {
			t.Fatalf("raw traffic view missing metadata %q: %s", want, body)
		}
	}
	for _, forbidden := range []string{"processed client response", "sk-processed-secret", "sk-provider-secret", "sk-finding-secret", "sk-provenance-secret", `"body_digest"`, `"provenance"`, `"findings"`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("raw traffic view included non-boundary metadata %q: %s", forbidden, body)
		}
	}

	var list trafficEntriesView
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if list.SchemaVersion != trafficManagementSchemaVersion || len(list.Entries) != 1 {
		t.Fatalf("unexpected list view: %#v", list)
	}
	got := list.Entries[0]
	if got.Provider == "" || !strings.Contains(got.Provider, redact.Mask) || strings.Contains(got.Provider, "sk-provider-secret") {
		t.Fatalf("raw traffic view provider metadata was not safely exposed: %#v", got)
	}
	if got.Model != "gpt-test" || got.Tokens == nil || got.Tokens.TotalTokens != 18 || got.DurationMs != 23 {
		t.Fatalf("raw traffic view missing display metadata fields: %#v", got)
	}
	if got.Provenance != nil || len(got.Findings) != 0 {
		t.Fatalf("raw traffic view included security review metadata: %#v", got)
	}
	if got.Path != entry.Path || got.ReqHeaders["Authorization"][0] != "Bearer sk-header-secret" || got.RespHeaders["Set-Cookie"][0] != "sid=upstream-secret" {
		t.Fatalf("raw traffic view did not retain raw request/response data: %#v", got)
	}
	if got.RequestBody.Text != reqBody || got.ResponseBody.Text != upstreamRespBody {
		t.Fatalf("raw boundary bodies mismatch: %#v %#v", got.RequestBody, got.ResponseBody)
	}

	detailRecorder := httptest.NewRecorder()
	router.ServeHTTP(detailRecorder, httptest.NewRequest(http.MethodGet, "/traffic/7", nil))
	if detailRecorder.Code != http.StatusOK {
		t.Fatalf("detail status = %d, body=%s", detailRecorder.Code, detailRecorder.Body.String())
	}
	if !strings.Contains(detailRecorder.Body.String(), "sk-request-secret") || !strings.Contains(detailRecorder.Body.String(), "sk-upstream-secret") {
		t.Fatalf("raw detail should expose original boundary traffic: %s", detailRecorder.Body.String())
	}
	if strings.Contains(detailRecorder.Body.String(), "processed client response") {
		t.Fatalf("raw detail should not fall back to processed client response: %s", detailRecorder.Body.String())
	}
}

func TestTrafficManagementRawViewExtractsDisplayMetadata(t *testing.T) {
	mgr := traffic.NewManager()
	reqBody := `{"model":"client-model","messages":[{"role":"user","content":"hello"}]}`
	upstreamRespBody := `{"model":"upstream-model","usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20},"choices":[{"message":{"content":"ok"}}]}`
	mgr.Record(&traffic.Entry{
		ID:                   8,
		Timestamp:            time.Now().UnixMilli(),
		Method:               http.MethodPost,
		Path:                 "/v1/chat/completions",
		Provider:             "openai",
		Status:               http.StatusOK,
		DurationMs:           31,
		ReqBody:              reqBody,
		ReqBodyHash:          provenance.BodyDigest([]byte(reqBody)),
		UpstreamRespBody:     upstreamRespBody,
		UpstreamRespBodyHash: provenance.BodyDigest([]byte(upstreamRespBody)),
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic", h.GetTraffic)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var list trafficEntriesView
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Entries) != 1 {
		t.Fatalf("entries = %#v, want one", list.Entries)
	}
	got := list.Entries[0]
	if got.Provider != "openai" || got.Model != "upstream-model" || got.DurationMs != 31 || got.Tokens == nil || got.Tokens.TotalTokens != 20 {
		t.Fatalf("raw traffic metadata = provider %q model %q duration %d tokens %#v", got.Provider, got.Model, got.DurationMs, got.Tokens)
	}
	if got.RequestBody.Text != reqBody || got.ResponseBody.Text != upstreamRespBody {
		t.Fatalf("raw bodies should remain original boundary data: %#v %#v", got.RequestBody, got.ResponseBody)
	}
}

func TestTrafficManagementRawViewExtractsTokensFromUpstreamRawFallback(t *testing.T) {
	mgr := traffic.NewManager()
	reqBody := `{"model":"client-model","messages":[{"role":"user","content":"hello"}]}`
	upstreamRespBody := `{"model":"translated-model","choices":[{"message":{"content":"ok"}}]}`
	upstreamRawRespBody := "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: {\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":5,\"total_tokens\":19}}\n\ndata: [DONE]\n"
	mgr.Record(&traffic.Entry{
		ID:                      18,
		Timestamp:               time.Now().UnixMilli(),
		Method:                  http.MethodPost,
		Path:                    "/v1/chat/completions",
		Provider:                "openai",
		Status:                  http.StatusOK,
		DurationMs:              31,
		ReqBody:                 reqBody,
		ReqBodyHash:             provenance.BodyDigest([]byte(reqBody)),
		UpstreamRespBody:        upstreamRespBody,
		UpstreamRespBodyHash:    provenance.BodyDigest([]byte(upstreamRespBody)),
		UpstreamRawRespBody:     upstreamRawRespBody,
		UpstreamRawRespBodyHash: provenance.BodyDigest([]byte(upstreamRawRespBody)),
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic", h.GetTraffic)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var list trafficEntriesView
	if err := json.Unmarshal(recorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Entries) != 1 {
		t.Fatalf("entries = %#v, want one", list.Entries)
	}
	got := list.Entries[0]
	if got.ResponseBody.Text != upstreamRespBody {
		t.Fatalf("raw response body should remain upstream response, got %#v", got.ResponseBody)
	}
	if got.Tokens == nil || got.Tokens.InputTokens != 14 || got.Tokens.OutputTokens != 5 || got.Tokens.TotalTokens != 19 {
		t.Fatalf("tokens = %#v, want 14/5/19", got.Tokens)
	}
}

func TestTrafficManagementSecurityMetaViewIsRedactedAndDigestOnly(t *testing.T) {
	mgr := traffic.NewManager()
	reqBody := `{"api_key":"sk-request-secret","file":"/Users/alice/.ssh/id_rsa","message":"ordinary debug text"}`
	respBody := `Authorization: Bearer sk-response-secret
ok ordinary response`
	upstreamRespBody := `Authorization: Bearer sk-upstream-secret
ok ordinary upstream response`
	mgr.Record(&traffic.Entry{
		ID:                   9,
		Timestamp:            time.Now().UnixMilli(),
		Method:               http.MethodPut,
		Path:                 "/v1/responses?api_key=sk-query-secret",
		Provider:             "provider-token=sk-provider-secret",
		Model:                "gpt-test",
		Status:               http.StatusOK,
		DurationMs:           42,
		Tokens:               traffic.TokenUsage{InputTokens: 3, OutputTokens: 4, TotalTokens: 7},
		ReqHeaders:           map[string][]string{"Authorization": {"Bearer sk-header-secret"}},
		ReqBody:              reqBody,
		ReqBodyHash:          provenance.BodyDigest([]byte(reqBody)),
		RespHeaders:          map[string][]string{"X-Token": {"sk-response-header-secret"}},
		RespBody:             respBody,
		RespBodyHash:         provenance.BodyDigest([]byte(respBody)),
		UpstreamRespHeaders:  map[string][]string{"X-Token": {"sk-upstream-header-secret"}},
		UpstreamRespBody:     upstreamRespBody,
		UpstreamRespBodyHash: provenance.BodyDigest([]byte(upstreamRespBody)),
		Findings: []traffic.Detection{{
			RuleName: "malicious_response_content",
			Level:    traffic.LevelWarning,
			Phase:    traffic.PhaseResponse,
			Action:   traffic.ActionFlag,
			Message:  "finding has token=sk-finding-secret",
			Snippet:  "snippet has token=sk-finding-secret",
		}},
		Provenance: &traffic.Provenance{
			RequestBodyDigest:    provenance.BodyDigest([]byte(reqBody)),
			ResponseBodyDigest:   provenance.BodyDigest([]byte(respBody)),
			ProviderRequestID:    "req-sk-provenance-secret",
			ShadowReplayReason:   "Authorization: Bearer sk-shadow-secret",
			RelaySignatureStatus: provenance.RelaySignatureStatusVerified,
		},
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic/:id", h.GetTrafficByID)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/traffic/9?include_security_meta=true", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	assertTrafficManagementBodyRedacted(t, body)
	if !strings.Contains(body, `"body_digest"`) || !strings.Contains(body, `"provenance"`) || !strings.Contains(body, `"findings"`) {
		t.Fatalf("security metadata view should retain digest-only review metadata: %s", body)
	}

	var detail trafficEntryView
	if err := json.Unmarshal(recorder.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.SchemaVersion != trafficManagementSchemaVersion || detail.RequestBody.Text != "" || detail.ResponseBody.Text != "" {
		t.Fatalf("security metadata view should not include raw body text: %#v", detail)
	}
	if detail.RequestBody.BodyDigest != provenance.BodyDigest([]byte(reqBody)) || detail.ResponseBody.BodyDigest != provenance.BodyDigest([]byte(upstreamRespBody)) {
		t.Fatalf("digest missing from security metadata view: %#v", detail)
	}
	if detail.ReqHeaders["Authorization"][0] != redact.Mask || detail.RespHeaders["X-Token"][0] != redact.Mask {
		t.Fatalf("sensitive headers were not masked: %#v %#v", detail.ReqHeaders, detail.RespHeaders)
	}
	if !strings.Contains(detail.Provider, redact.Mask) || detail.Model != "gpt-test" || detail.Tokens == nil || detail.Tokens.TotalTokens != 7 {
		t.Fatalf("review metadata missing from security metadata view: %#v", detail)
	}
}

func assertTrafficManagementBodyRedacted(t *testing.T, body string) {
	t.Helper()
	for _, leaked := range []string{
		"sk-request-secret",
		"sk-response-secret",
		"sk-upstream-secret",
		"sk-query-secret",
		"sk-provider-secret",
		"sk-header-secret",
		"sk-response-header-secret",
		"sk-upstream-header-secret",
		"sk-finding-secret",
		"sk-provenance-secret",
		"sk-shadow-secret",
		"Bearer sk",
		"ordinary debug text",
		"ordinary response",
		"ordinary upstream response",
		"/Users/alice/.ssh/id_rsa",
	} {
		if strings.Contains(body, leaked) {
			t.Fatalf("traffic management response leaked %q: %s", leaked, body)
		}
	}
}
