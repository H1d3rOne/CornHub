package review

import (
	"strings"
	"testing"
	"time"
)

func TestMemoryStoreMarkSafeRedactsAndUpdates(t *testing.T) {
	store := NewMemoryStore()
	now := time.Date(2026, 6, 7, 1, 2, 3, 0, time.UTC)

	created, err := store.MarkSafe(Disposition{
		Kind:           "traffic",
		ItemID:         "42",
		Reason:         "false positive token=raw-secret",
		ProviderID:     "provider-a",
		RequestDigest:  "sha256:request-digest",
		ResponseDigest: "sha256:response-digest",
		ReviewReasons:  []string{"malicious", "malicious", "low_origin"},
		Metadata: map[string]string{
			"note":   "api_key=metadata-secret",
			"unsafe": "contains spaces and token=secret",
		},
	}, MarkOptions{Now: now})
	if err != nil {
		t.Fatalf("mark safe: %v", err)
	}
	if created.SchemaVersion != SchemaVersion || created.Status != StatusSafe || created.DispositionID == "" {
		t.Fatalf("unexpected disposition: %#v", created)
	}
	if strings.Contains(created.Reason, "raw-secret") || strings.Contains(created.Metadata["note"], "metadata-secret") || strings.Contains(created.Metadata["unsafe"], "secret") {
		t.Fatalf("disposition leaked secret: %#v", created)
	}
	if got := store.Len(); got != 1 {
		t.Fatalf("len = %d, want 1", got)
	}
	if got := len(created.ReviewReasons); got != 2 {
		t.Fatalf("review reasons = %d, want 2: %#v", got, created.ReviewReasons)
	}

	updated, err := store.MarkSafe(Disposition{Kind: "traffic", ItemID: "42", Reason: "ok"}, MarkOptions{Now: now.Add(time.Minute)})
	if err != nil {
		t.Fatalf("update mark safe: %v", err)
	}
	if !updated.CreatedAt.Equal(created.CreatedAt) || !updated.UpdatedAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("unexpected timestamps after update: created=%s updated=%s", updated.CreatedAt, updated.UpdatedAt)
	}
	if got := len(store.List(ListOptions{Kind: "traffic", Status: StatusSafe, Limit: 10})); got != 1 {
		t.Fatalf("filtered list = %d, want 1", got)
	}
	if _, ok := store.Get("traffic", "42"); !ok {
		t.Fatal("stored disposition not found")
	}
}
