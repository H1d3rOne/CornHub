package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookReceivesRedactedPayloadAndCooldown(t *testing.T) {
	SetDefaultStore(NewMemoryStore(10))
	defer func() {
		SetDefaultStore(NewMemoryStore(DefaultCapacity))
		ConfigureDefault(Config{})
	}()

	var calls int32
	var firstPayload []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		firstPayload = append(firstPayload[:0], body...)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	ConfigureDefault(Config{MaxEvents: 10, Webhook: WebhookConfig{Enabled: true, URL: server.URL + "/hook?token=webhook-secret", Cooldown: time.Hour}})

	first := Publish(context.Background(), Alert{
		Type:               "host_probe_finding",
		Source:             "hostprobe",
		Severity:           "high",
		Title:              "Host Probe: sensitive_data_upload from curl",
		Message:            "blocked sk-test-secret token=raw-secret",
		AuditEventID:       "audit-1",
		HostProbeFindingID: "finding-1",
		Resource:           "process/curl/target/https://c2.example/upload?token=raw-secret",
		Metadata: map[string]string{
			"safe_host": "c2.example",
			"secret":    "must-not-ship",
			"callback":  "https://example.test/cb?api_key=raw-secret",
		},
	})
	if first.Delivery.Status != DeliveryStatusDelivered {
		t.Fatalf("first delivery status = %q, want delivered", first.Delivery.Status)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("webhook calls = %d, want 1", calls)
	}
	body := string(firstPayload)
	for _, leaked := range []string{"sk-test-secret", "raw-secret", "webhook-secret", "must-not-ship"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("webhook payload leaked %q: %s", leaked, body)
		}
	}
	if !strings.Contains(body, "[REDACTED]") || !strings.Contains(body, "audit-1") || !strings.Contains(body, "finding-1") {
		t.Fatalf("webhook payload missing redacted/link fields: %s", body)
	}

	second := Publish(context.Background(), Alert{Type: "host_probe_finding", Source: "hostprobe", Severity: "high", Title: "again", AuditEventID: "audit-2"})
	if second.Delivery.Status != DeliveryStatusCooldownSuppressed {
		t.Fatalf("second delivery status = %q, want cooldown_suppressed", second.Delivery.Status)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("webhook calls after cooldown = %d, want 1", calls)
	}
	if second.Delivery.CooldownUntil == nil {
		t.Fatalf("second delivery missing cooldown_until: %+v", second.Delivery)
	}
	if strings.Contains(second.Delivery.Target, "token=") {
		t.Fatalf("delivery target leaked query: %q", second.Delivery.Target)
	}
}

func TestAlertStorePatchAcknowledgesAndSuppresses(t *testing.T) {
	store := NewMemoryStore(4)
	created := store.Publish(Alert{AlertID: "alert-test", Severity: "warning", Title: "test"})
	if created.Status != StatusOpen {
		t.Fatalf("status = %q, want open", created.Status)
	}
	ack, ok := store.Patch("alert-test", PatchOptions{Status: "ack", Reason: "handled", Now: time.Unix(10, 0).UTC()})
	if !ok || ack.Status != StatusAcknowledged || ack.AcknowledgedAt == nil || ack.Reason != "handled" {
		t.Fatalf("unexpected ack patch: ok=%v alert=%+v", ok, ack)
	}
	suppressed, ok := store.Patch("alert-test", PatchOptions{Status: "silence", SilenceSeconds: 60, Now: time.Unix(20, 0).UTC()})
	if !ok || suppressed.Status != StatusSuppressed || suppressed.SuppressedUntil == nil {
		t.Fatalf("unexpected suppress patch: ok=%v alert=%+v", ok, suppressed)
	}
	if got, want := suppressed.SuppressedUntil.Sub(time.Unix(20, 0).UTC()), 60*time.Second; got != want {
		t.Fatalf("suppressed duration = %v, want %v", got, want)
	}
}

func TestRedactedWebhookPayloadIsValidJSON(t *testing.T) {
	payload := redactedWebhookPayload(Alert{Title: "hello", Metadata: map[string]string{"token": "secret", "host": "example.test"}})
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if strings.Contains(string(data), "secret") || !strings.Contains(string(data), "example.test") {
		t.Fatalf("unexpected payload redaction: %s", data)
	}
}
