package containment

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

func TestMemoryStoreAppliesExpiresAndReleasesContainment(t *testing.T) {
	store := NewMemoryStore()
	now := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)

	state, err := store.Apply(contract.ContainmentState{
		Level:      contract.ContainmentLevelClientKey,
		TargetID:   "key-1",
		Action:     ActionDenyNewRequests,
		Reason:     "operator secret=should-redact",
		CreatedAt:  now,
		TTLSeconds: 1,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if state.ContainmentID == "" || state.Status != contract.ContainmentStatusActive {
		t.Fatalf("unexpected applied state: %#v", state)
	}
	if strings.Contains(state.Reason, "should-redact") {
		t.Fatalf("reason was not redacted: %q", state.Reason)
	}
	if got := store.ActiveCount(now); got != 1 {
		t.Fatalf("active count = %d, want 1", got)
	}
	if got := store.ActiveCount(now.Add(2 * time.Second)); got != 0 {
		t.Fatalf("active count after expiry = %d, want 0", got)
	}
	expired, ok := store.Get(state.ContainmentID, now.Add(2*time.Second))
	if !ok || expired.Status != contract.ContainmentStatusExpired {
		t.Fatalf("expired state = %#v ok=%v", expired, ok)
	}

	released, ok := store.Release(state.ContainmentID, ReleaseOptions{
		ReleasedBy:    "tester",
		ReleaseReason: "done",
		Now:           now.Add(3 * time.Second),
	})
	if !ok || released.Status != contract.ContainmentStatusReleased || released.ReleasedBy != "tester" {
		t.Fatalf("released state = %#v ok=%v", released, ok)
	}
}

func TestFileStorePersistsContainmentState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "containment.jsonl")
	now := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("new file store: %v", err)
	}
	state, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelProviderCredential,
		TargetID:  "provider-key-1",
		Action:    ActionDenyEgress,
		CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, ok := store.Release(state.ContainmentID, ReleaseOptions{ReleasedBy: "tester", Now: now.Add(time.Minute)}); !ok {
		t.Fatal("release failed")
	}

	reloaded, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("reload file store: %v", err)
	}
	got, ok := reloaded.Get(state.ContainmentID, now.Add(2*time.Minute))
	if !ok {
		t.Fatal("reloaded state not found")
	}
	if got.Status != contract.ContainmentStatusReleased || got.Action != ActionDenyEgress {
		t.Fatalf("unexpected reloaded state: %#v", got)
	}
}
