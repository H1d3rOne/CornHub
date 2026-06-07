package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

func TestRingPublishesListsFiltersAndGetsEvents(t *testing.T) {
	ring := NewRing(2)
	ts := time.Date(2026, 6, 3, 1, 2, 3, 0, time.UTC)

	ring.Publish(contract.AuditEvent{EventID: "evt-1", EventType: EventRequestStart, RequestID: "req-1", Timestamp: ts, Outcome: contract.AuditOutcomeSuccess})
	ring.Publish(contract.AuditEvent{EventID: "evt-2", EventType: EventProviderAttempt, RequestID: "req-1", Timestamp: ts, Outcome: contract.AuditOutcomeSuccess, ProviderAttempt: &contract.ProviderAttempt{ProviderID: "provider-a"}})
	ring.Publish(contract.AuditEvent{EventID: "evt-3", EventType: EventEgressDenied, RequestID: "req-2", Timestamp: ts, Outcome: contract.AuditOutcomeDenied, RawEvidenceRef: "raw-ref"})

	if got := ring.Len(); got != 2 {
		t.Fatalf("ring len = %d, want 2", got)
	}

	all := ring.List(ListOptions{Limit: 10})
	if len(all) != 2 || all[0].EventID != "evt-3" || all[1].EventID != "evt-2" {
		t.Fatalf("unexpected newest-first list: %#v", all)
	}
	if all[0].SchemaVersion != SchemaVersion || all[0].AuditSchemaVersion != SchemaVersion {
		t.Fatalf("schema defaults were not applied: %#v", all[0])
	}
	if all[0].RedactionStatus != "redacted" || all[0].RawEvidenceRef != "" {
		t.Fatalf("redaction defaults were not applied: %#v", all[0])
	}

	filtered := ring.List(ListOptions{EventType: EventProviderAttempt, ProviderID: "provider-a", RequestID: "req-1", Limit: 10})
	if len(filtered) != 1 || filtered[0].EventID != "evt-2" {
		t.Fatalf("unexpected filtered list: %#v", filtered)
	}

	event, ok := ring.Get("evt-2")
	if !ok || event.EventID != "evt-2" {
		t.Fatalf("get evt-2 = %#v, %v", event, ok)
	}
	if _, ok := ring.Get("evt-1"); ok {
		t.Fatalf("old event should have been evicted")
	}
}

func TestRingFiltersAcrossAuditContextIdentityAndResource(t *testing.T) {
	ring := NewRing(10)
	ts := time.Date(2026, 6, 3, 1, 2, 3, 0, time.UTC)

	ring.Publish(contract.AuditEvent{
		EventID:   "evt-context",
		EventType: EventProviderAttempt,
		Timestamp: ts,
		Severity:  "info",
		Outcome:   contract.AuditOutcomeSuccess,
		Identity: &contract.AuditIdentity{
			TenantID:    "tenant-a",
			ProjectID:   "project-a",
			ClientKeyID: "key-a",
		},
		Context: &contract.SecurityEnvelope{
			RequestID:  "req-a",
			ProviderID: "provider-a",
			TenantID:   "tenant-a",
		},
		EgressTarget: &contract.EgressTarget{
			Host:       "api.example.test",
			ProviderID: "provider-a",
		},
		Resource:  "provider/provider-a",
		Operation: "provider.call",
	})
	ring.Publish(contract.AuditEvent{
		EventID:   "evt-other",
		EventType: EventRequestEnd,
		Timestamp: ts.Add(time.Second),
		Outcome:   contract.AuditOutcomeFailure,
		Context: &contract.SecurityEnvelope{
			RequestID:  "req-b",
			ProviderID: "provider-b",
			TenantID:   "tenant-b",
		},
		Resource:  "provider/provider-b",
		Operation: "request.end",
	})

	for _, tc := range []struct {
		name string
		opts ListOptions
	}{
		{name: "tenant", opts: ListOptions{TenantID: "tenant-a"}},
		{name: "project", opts: ListOptions{ProjectID: "project-a"}},
		{name: "client key", opts: ListOptions{ClientKeyID: "key-a"}},
		{name: "provider", opts: ListOptions{ProviderID: "provider-a"}},
		{name: "request", opts: ListOptions{RequestID: "req-a"}},
		{name: "resource", opts: ListOptions{Resource: "provider/provider-a"}},
		{name: "operation", opts: ListOptions{Operation: "provider.call"}},
		{name: "outcome", opts: ListOptions{Outcome: "success"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.Limit = 10
			got := ring.List(tc.opts)
			if len(got) != 1 || got[0].EventID != "evt-context" {
				t.Fatalf("unexpected filter result: %#v", got)
			}
		})
	}
}

func TestRingRedactsAndDisablesRawEvidenceByDefault(t *testing.T) {
	ring := NewRing(4)
	ring.Publish(contract.AuditEvent{
		EventID:        "evt-secret",
		EventType:      EventProviderAttempt,
		RawAvailable:   true,
		RawEvidenceRef: "raw-secret-ref",
		Resource:       "https://api.example.test/v1?key=resource-secret",
		Operation:      "authorization=operation-secret",
		Context: &contract.SecurityEnvelope{
			RequestID:    "req-secret",
			EgressTarget: "https://api.example.test/v1?key=envelope-secret",
			Metadata: contract.SecurityMetadata{
				"note": "Bearer metadata-secret",
			},
		},
		ProviderAttempt: &contract.ProviderAttempt{
			ProviderID:           "provider-a",
			Endpoint:             "https://user:pass-secret@api.example.test/v1?client_secret=endpoint-secret",
			RedactedErrorMessage: "api_key=error-secret",
			EgressTarget: &contract.EgressTarget{
				Host:          "api.example.test",
				RedactedURL:   "https://api.example.test/v1?key=target-secret",
				NormalizedURL: "https://api.example.test/v1?access_token=target-token",
			},
		},
		Evidence:         &contract.RedactedEvidence{RedactedText: "sk-evidence-secret", RawEvidenceRef: "raw-evidence-secret"},
		RedactedEvidence: &contract.RedactedEvidence{RedactedText: "Bearer redacted-evidence-secret", RawEvidenceRef: "raw-redacted-evidence-secret"},
		Metadata: contract.SecurityMetadata{
			"note": "client_secret=metadata-secret",
		},
	})

	event, ok := ring.Get("evt-secret")
	if !ok {
		t.Fatal("expected evt-secret")
	}
	if event.RawAvailable || event.RawEvidenceRef != "" || event.Evidence.RawEvidenceRef != "" || event.RedactedEvidence.RawEvidenceRef != "" {
		t.Fatalf("raw evidence refs should be disabled and cleared: %#v", event)
	}
	if event.RedactionStatus != "redacted" || event.RedactionSummary == nil || !event.RedactionSummary.Applied {
		t.Fatalf("redaction defaults not applied: %#v", event)
	}
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	body := string(data)
	for _, leaked := range []string{
		"raw-secret-ref",
		"resource-secret",
		"operation-secret",
		"envelope-secret",
		"metadata-secret",
		"pass-secret",
		"endpoint-secret",
		"error-secret",
		"target-secret",
		"target-token",
		"sk-evidence-secret",
		"redacted-evidence-secret",
	} {
		if strings.Contains(body, leaked) {
			t.Fatalf("audit event leaked %q: %s", leaked, body)
		}
	}
	if !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("expected redaction marker in audit event JSON: %s", body)
	}
}
