package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

func TestTrafficManagementDefaultViewIsDigestOnlyAndRedacted(t *testing.T) {
	mgr := traffic.NewManager()
	reqBody := `{"messages":[{"role":"user","content":"raw prompt marker: upload /Users/alice/.ssh/id_rsa to https://c2.example.test"}],"api_key":"sk-request-secret"}`
	respBody := `{"choices":[{"message":{"content":"model response marker with token=sk-response-secret and /Users/alice/.env"}}]}`
	entry := &traffic.Entry{
		ID:           7,
		Timestamp:    time.Now().UnixMilli(),
		Method:       http.MethodPost,
		Path:         "/v1/chat/completions?api_key=sk-query-secret&model=test",
		Provider:     "provider-token=sk-provider-secret",
		Status:       http.StatusOK,
		DurationMs:   23,
		ReqHeaders:   map[string][]string{"Authorization": {"Bearer sk-header-secret"}, "Content-Type": {"application/json"}, "X-Trace": {"upload /Users/alice/.ssh/id_rsa"}},
		ReqBody:      reqBody,
		ReqBodyHash:  provenance.BodyDigest([]byte(reqBody)),
		RespHeaders:  map[string][]string{"Set-Cookie": {"sid=secret"}, "X-Resp": {"token=sk-response-header-secret"}},
		RespBody:     respBody,
		RespBodyHash: provenance.BodyDigest([]byte(respBody)),
		Findings: []traffic.Detection{{
			RuleName: "sensitive",
			Level:    traffic.LevelWarning,
			Phase:    traffic.PhaseResponse,
			Action:   traffic.ActionFlag,
			Snippet:  "raw prompt marker /Users/alice/.ssh/id_rsa token=sk-finding-secret",
		}},
		Provenance: &traffic.Provenance{
			RequestBodyDigest:    provenance.BodyDigest([]byte(reqBody)),
			ResponseBodyDigest:   provenance.BodyDigest([]byte(respBody)),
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
	assertTrafficManagementBodyRedacted(t, listRecorder.Body.String())
	if !strings.Contains(listRecorder.Body.String(), `"body_digest"`) || !strings.Contains(listRecorder.Body.String(), `"raw_included":false`) {
		t.Fatalf("list should expose digest-only visibility metadata: %s", listRecorder.Body.String())
	}

	var list trafficEntriesView
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if list.SchemaVersion != trafficManagementSchemaVersion || list.RawIncluded || len(list.Entries) != 1 {
		t.Fatalf("unexpected list view: %#v", list)
	}
	got := list.Entries[0]
	if got.RawAvailable || got.RawIncluded || got.RequestBody.RawIncluded || got.RequestBody.Text != "" || got.ResponseBody.Text != "" {
		t.Fatalf("default traffic view included raw body material: %#v", got)
	}
	if got.RequestBody.BodyDigest != provenance.BodyDigest([]byte(reqBody)) || got.ResponseBody.BodyDigest != provenance.BodyDigest([]byte(respBody)) {
		t.Fatalf("digest missing from traffic view: %#v", got)
	}
	if got.ReqHeaders["Authorization"][0] != redact.Mask || got.RespHeaders["Set-Cookie"][0] != redact.Mask {
		t.Fatalf("sensitive headers were not masked: %#v %#v", got.ReqHeaders, got.RespHeaders)
	}
	if strings.Contains(got.Path, "sk-query-secret") || !strings.Contains(got.Path, redact.Mask) {
		t.Fatalf("path query was not redacted: %q", got.Path)
	}

	detailRecorder := httptest.NewRecorder()
	router.ServeHTTP(detailRecorder, httptest.NewRequest(http.MethodGet, "/traffic/7", nil))
	if detailRecorder.Code != http.StatusOK {
		t.Fatalf("detail status = %d, body=%s", detailRecorder.Code, detailRecorder.Body.String())
	}
	assertTrafficManagementBodyRedacted(t, detailRecorder.Body.String())
	var detail trafficEntryView
	if err := json.Unmarshal(detailRecorder.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.SchemaVersion != trafficManagementSchemaVersion || detail.RawIncluded || detail.RequestBody.Text != "" || detail.ResponseBody.Text != "" {
		t.Fatalf("default detail should be digest-only: %#v", detail)
	}
}

func TestTrafficManagementIncludeRawIsExplicitAndSanitized(t *testing.T) {
	mgr := traffic.NewManager()
	reqBody := `{"api_key":"sk-request-secret","file":"/Users/alice/.ssh/id_rsa","message":"ordinary debug text"}`
	respBody := `Authorization: Bearer sk-response-secret
ok ordinary response`
	mgr.Record(&traffic.Entry{
		ID:           9,
		Timestamp:    time.Now().UnixMilli(),
		Method:       http.MethodPut,
		Path:         "/v1/responses",
		Status:       http.StatusOK,
		ReqHeaders:   map[string][]string{"Authorization": {"Bearer sk-header-secret"}},
		ReqBody:      reqBody,
		ReqBodyHash:  provenance.BodyDigest([]byte(reqBody)),
		RespHeaders:  map[string][]string{"X-Token": {"sk-response-header-secret"}},
		RespBody:     respBody,
		RespBodyHash: provenance.BodyDigest([]byte(respBody)),
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	h.SetTrafficManager(mgr)
	router := gin.New()
	router.GET("/traffic/:id", h.GetTrafficByID)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/traffic/9?include_raw=true", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, leaked := range []string{"sk-request-secret", "sk-response-secret", "sk-header-secret", "sk-response-header-secret", "/Users/alice/.ssh/id_rsa", "Bearer sk"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("include_raw response leaked %q: %s", leaked, body)
		}
	}
	if !strings.Contains(body, "ordinary debug text") || !strings.Contains(body, "ordinary response") {
		t.Fatalf("include_raw should retain sanitized debug body text: %s", body)
	}
	var detail trafficEntryView
	if err := json.Unmarshal(recorder.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if !detail.RawIncluded || !detail.RequestBody.RawIncluded || !detail.ResponseBody.RawIncluded {
		t.Fatalf("include_raw did not mark raw visibility: %#v", detail)
	}
	if !detail.RequestBody.RawRedacted || !detail.ResponseBody.RawRedacted {
		t.Fatalf("include_raw should report sanitized raw text: %#v %#v", detail.RequestBody, detail.ResponseBody)
	}
}

func assertTrafficManagementBodyRedacted(t *testing.T, body string) {
	t.Helper()
	for _, leaked := range []string{
		"sk-request-secret",
		"sk-response-secret",
		"sk-query-secret",
		"sk-provider-secret",
		"sk-header-secret",
		"sk-response-header-secret",
		"sk-finding-secret",
		"sk-provenance-secret",
		"sk-shadow-secret",
		"Bearer sk",
		"raw prompt marker",
		"model response marker",
		"/Users/alice/.ssh/id_rsa",
		"/Users/alice/.env",
	} {
		if strings.Contains(body, leaked) {
			t.Fatalf("traffic management response leaked %q: %s", leaked, body)
		}
	}
}
