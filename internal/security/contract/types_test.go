package contract

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSecurityEnvelopeJSONContract(t *testing.T) {
	env := SecurityEnvelope{
		SchemaVersion:    "security.envelope.v1",
		RequestID:        "req-1",
		TraceID:          "trace-1",
		TenantID:         "tenant-a",
		ProjectID:        "project-a",
		ClientKeyID:      "key-1",
		AccessProvider:   "config",
		Roles:            []string{"developer"},
		Scopes:           []string{"chat"},
		SourceIPClass:    "public",
		UserAgentHash:    "sha256:agent",
		Protocol:         "openai-responses",
		Route:            "POST /v1/responses",
		Method:           "POST",
		RequestClass:     "chat_completion",
		ModelRequested:   "gpt-5.4",
		Streaming:        true,
		ToolsSummary:     []string{"function:lookup"},
		ContentHashAlg:   "sha256",
		TrustedSource:    "gateway",
		Provenance:       "trusted_context",
		ConfigGeneration: "cfg-7",
		PolicyVersion:    "policy-1",
	}

	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"schema_version", "request_id", "trace_id", "tenant_id", "project_id", "client_key_id", "access_provider", "roles", "scopes", "source_ip_class", "user_agent_hash", "protocol", "route", "model_requested", "request_class", "streaming", "content_hash_alg", "trusted_source", "provenance", "config_generation", "policy_version"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("missing JSON key %q in %s", key, data)
		}
	}
	if out["tenant_id"] != "tenant-a" || out["streaming"] != true {
		t.Fatalf("unexpected envelope JSON: %s", data)
	}
}

func TestPolicyDecisionHelpers(t *testing.T) {
	deny := PolicyDecision{Action: DecisionActionDeny, Allowed: false, Mode: EnforcementModeEnforce}
	if !deny.IsDeny() || !deny.Enforced() {
		t.Fatalf("deny decision helpers failed: %#v", deny)
	}

	monitor := PolicyDecision{Action: DecisionActionMonitor, Allowed: false, Mode: EnforcementModeMonitor}
	if monitor.IsDeny() || monitor.Enforced() {
		t.Fatalf("monitor decision helpers failed: %#v", monitor)
	}
}

func TestDecisionTraceAppendSetsTraceAndRequestID(t *testing.T) {
	trace := DecisionTrace{TraceID: "trace-1", RequestID: "req-1"}
	trace.Append(PolicyDecision{DecisionID: "dec-1", Stage: PEPStageRequestDetector, Action: DecisionActionAllow, Allowed: true})

	if len(trace.Decisions) != 1 {
		t.Fatalf("decisions = %d, want 1", len(trace.Decisions))
	}
	if got := trace.Decisions[0].TraceID; got != "trace-1" {
		t.Fatalf("decision trace_id = %q, want trace-1", got)
	}
	if got := trace.Decisions[0].RequestID; got != "req-1" {
		t.Fatalf("decision request_id = %q, want req-1", got)
	}
	if got := trace.Decisions[0].SequenceIndex; got != 1 {
		t.Fatalf("decision sequence_index = %d, want 1", got)
	}
}

func TestAuditEventJSONContract(t *testing.T) {
	ts := time.Date(2026, 6, 3, 1, 2, 3, 0, time.UTC)
	event := AuditEvent{
		SchemaVersion:      "security.audit.v1",
		AuditSchemaVersion: "security.audit.v1",
		EventID:            "evt-1",
		EventType:          "provider_attempt",
		RequestID:          "req-1",
		TraceID:            "trace-1",
		Timestamp:          ts,
		EventTime:          ts,
		IngestTime:         ts,
		Outcome:            AuditOutcomeSuccess,
		FinalOutcome:       "success",
		Actor:              "principal-1",
		Identity: &AuditIdentity{
			PrincipalID: "principal-1",
			TenantID:    "tenant-a",
		},
		Context: &SecurityEnvelope{
			RequestID: "req-1",
			TraceID:   "trace-1",
			TenantID:  "tenant-a",
		},
		ProviderAttempt: &ProviderAttempt{
			SchemaVersion:              "security.provider_attempt.v1",
			RequestID:                  "req-1",
			TraceID:                    "trace-1",
			AttemptID:                  "attempt-1",
			AttemptIndex:               1,
			FinalAttempt:               true,
			ProviderID:                 "openai-compatible",
			ProviderType:               "openai",
			ProviderCredentialIDOrHash: "sha256:provider-key",
			StatusCode:                 200,
			LatencyMs:                  42,
			Outcome:                    "success",
			PromptTokens:               10,
			CompletionTokens:           11,
			TotalTokens:                21,
			EgressTarget: &EgressTarget{
				SchemaVersion:   "security.egress_target.v1",
				TargetKind:      "provider_call",
				OriginalURLHash: "sha256:url",
				RedactedURL:     "https://api.example.test/v1/chat/completions",
				NormalizedURL:   "https://api.example.test/v1/chat/completions",
				Scheme:          "https",
				Host:            "api.example.test",
				NormalizedHost:  "api.example.test",
				IPClass:         "public",
				TLSRequired:     true,
			},
		},
		Findings: []DetectorFinding{{
			Source:       "guard",
			DetectorID:   "traffic.guard",
			RuleName:     "test-rule",
			Phase:        "response",
			Stage:        PEPStageResponseStream,
			Severity:     "medium",
			EvidenceHash: "sha256:evidence",
		}},
		Redactions: []Redaction{{Path: "headers.Authorization", Strategy: "mask", OriginalFingerprint: "abc123", HashAlg: "sha256"}},
		RedactionSummary: &RedactionSummary{
			Applied:           true,
			Count:             1,
			ContainsSensitive: true,
		},
		DecisionTraceRef:  "trace-1",
		Resource:          "provider/openai-compatible",
		Operation:         "chat.completions",
		DedupeKey:         "req-1:provider_attempt",
		RetentionClass:    "security",
		ContainsSensitive: true,
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"schema_version", "audit_schema_version", "event_id", "event_type", "request_id", "trace_id", "timestamp", "event_time", "ingest_time", "outcome", "final_outcome", "actor", "identity", "context", "provider_attempt", "findings", "redactions", "redaction_summary", "decision_trace_ref", "dedupe_key", "retention_class", "contains_sensitive", "raw_available"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("missing JSON key %q in %s", key, data)
		}
	}
	for _, forbidden := range []string{"\"credential_ref\"", "\"error_message\"", "\"snippet\"", "\"original_url\"", "\"final_url\"", "\"allow_private_network\"", "\"allow_loopback\"", "\"type\"", "\"envelope\"", "\"url\"", "\"redirect_chain\""} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("forbidden JSON key %q in nested JSON: %s", forbidden, data)
		}
	}
}

func TestPublicSecurityContractsDoNotExposeRawSecrets(t *testing.T) {
	secretURL := "https://user:pass-secret@api.example.test/v1?key=query-secret&client_secret=client-secret"
	event := AuditEvent{
		SchemaVersion:      "security.audit.v1",
		AuditSchemaVersion: "security.audit.v1",
		EventID:            "evt-secret",
		EventType:          "policy_decision",
		RequestID:          "req-secret",
		TraceID:            "trace-secret",
		Timestamp:          time.Date(2026, 6, 3, 1, 2, 3, 0, time.UTC),
		Context: &SecurityEnvelope{
			RequestID:    "req-secret",
			EgressTarget: "api.example.test/v1?key=envelopeplain",
			Metadata: SecurityMetadata{
				"authorization": "Bearer metadata-secret",
				"safe":          "Authorization: Bearer value-secret",
				"relative_url":  "/v1?key=plainabc",
			},
		},
		Decision: &PolicyDecision{
			DecisionID:        "dec-secret",
			Stage:             PEPStageRequestDetector,
			Action:            DecisionActionMonitor,
			Allowed:           true,
			Reason:            "Authorization: Bearer reason-secret RAW_PROMPT_MARKER",
			EnforcementResult: `{"api_key":"decision-json-secret"}`,
		},
		ProviderAttempt: &ProviderAttempt{
			ProviderID:                 "provider-a",
			ProviderCredentialIDOrHash: "sha256:credential-hash",
			Endpoint:                   "/v1?key=endpointplain",
			RedactedErrorMessage:       "Proxy-Authorization: Basic basic-secret",
			EgressTarget: &EgressTarget{
				Host:                  "api.example.test",
				RedactedURL:           secretURL,
				NormalizedURL:         secretURL,
				RedactedRedirectChain: []string{secretURL},
				RedactedFinalURL:      secretURL,
			},
		},
		Findings: []DetectorFinding{{
			Source:          "guard",
			Message:         "password=finding-secret",
			RedactedSnippet: `{"api_key":"finding-json-secret"}`,
		}},
		Containment: &ContainmentState{
			Level:         ContainmentLevelClientKey,
			TargetID:      "key-1",
			Status:        ContainmentStatusActive,
			Reason:        "client_secret=containment-secret",
			ReleaseReason: "Authorization: Bearer release-secret",
		},
		EgressTarget: &EgressTarget{
			Host:          "api.example.test",
			RedactedURL:   secretURL,
			NormalizedURL: secretURL,
		},
		Evidence:         &RedactedEvidence{RawEvidenceRef: "raw-secret-ref"},
		RedactedEvidence: &RedactedEvidence{RawEvidenceRef: "raw-secret-ref-2"},
		RawAvailable:     false,
		RawEvidenceRef:   "raw-secret-ref-3",
		Metadata: SecurityMetadata{
			"request_body": "raw request body secret",
			"note":         "Bearer audit-metadata-secret",
		},
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	jsonText := string(data)
	for _, leaked := range []string{
		"pass-secret",
		"query-secret",
		"client-secret",
		"metadata-secret",
		"value-secret",
		"reason-secret",
		"RAW_PROMPT_MARKER",
		"decision-json-secret",
		"basic-secret",
		"finding-secret",
		"finding-json-secret",
		"containment-secret",
		"release-secret",
		"raw-secret-ref",
		"raw-secret-ref-2",
		"raw-secret-ref-3",
		"raw request body secret",
		"audit-metadata-secret",
		"plainabc",
		"endpointplain",
		"envelopeplain",
		"resourceplain",
		"operationplain",
		"alertplain",
		"dedupeplain",
	} {
		if strings.Contains(jsonText, leaked) {
			t.Fatalf("public contract leaked %q: %s", leaked, jsonText)
		}
	}
	for _, forbiddenKey := range []string{"\"credential_ref\"", "\"error_message\"", "\"snippet\"", "\"original_url\"", "\"final_url\"", "\"allow_private_network\"", "\"allow_loopback\"", "\"type\"", "\"envelope\"", "\"url\"", "\"redirect_chain\""} {
		if strings.Contains(jsonText, forbiddenKey) {
			t.Fatalf("public contract emitted forbidden key %q: %s", forbiddenKey, jsonText)
		}
	}
}
