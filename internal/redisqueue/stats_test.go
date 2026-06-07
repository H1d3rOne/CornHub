package redisqueue

import (
	"path/filepath"
	"testing"
	"time"
)

func TestUsageStatsSnapshotIncludesTotalAndToday(t *testing.T) {
	resetUsageStats()
	defer resetUsageStats()

	now := time.Now()
	yesterday := now.AddDate(0, 0, -1)
	recordUsageStats(queuedUsageDetail{
		requestDetail: requestDetail{
			Timestamp: yesterday,
			LatencyMs: 100,
			Source:    "openai-key-yesterday",
			Tokens: tokenStats{
				InputTokens:  10,
				OutputTokens: 20,
				TotalTokens:  30,
			},
			Failed: false,
		},
		Provider: "openai",
		Model:    "model-yesterday",
		Endpoint: "POST /v1/chat/completions",
	})
	recordUsageStats(queuedUsageDetail{
		requestDetail: requestDetail{
			Timestamp: now,
			LatencyMs: 200,
			Source:    "openai-key-today",
			Tokens: tokenStats{
				InputTokens:  3,
				OutputTokens: 4,
				TotalTokens:  7,
			},
			Failed: false,
		},
		Provider: "openai",
		Model:    "model-today",
		Endpoint: "POST /v1/responses",
	})
	recordUsageStats(queuedUsageDetail{
		requestDetail: requestDetail{
			Timestamp: now,
			LatencyMs: 400,
			Source:    "gemini-key-today",
			Tokens: tokenStats{
				InputTokens: 5,
				TotalTokens: 5,
			},
			Failed: true,
			Fail:   failDetail{StatusCode: 502},
		},
		Provider: "gemini",
		Model:    "model-today",
		Endpoint: "POST /v1beta/models/generateContent",
	})

	snapshot := SnapshotUsageStats()
	if snapshot.TotalRequests != 3 || snapshot.Total.TotalRequests != 3 {
		t.Fatalf("total requests = top-level %d nested %d, want 3", snapshot.TotalRequests, snapshot.Total.TotalRequests)
	}
	if snapshot.Today.TotalRequests != 2 {
		t.Fatalf("today requests = %d, want 2", snapshot.Today.TotalRequests)
	}
	if snapshot.Today.SuccessRequests != 1 || snapshot.Today.FailedRequests != 1 {
		t.Fatalf("today success/failed = %d/%d, want 1/1", snapshot.Today.SuccessRequests, snapshot.Today.FailedRequests)
	}
	if snapshot.Total.Tokens.TotalTokens != 42 {
		t.Fatalf("total tokens = %d, want 42", snapshot.Total.Tokens.TotalTokens)
	}
	if snapshot.Today.Tokens.TotalTokens != 12 {
		t.Fatalf("today tokens = %d, want 12", snapshot.Today.Tokens.TotalTokens)
	}
	if snapshot.Today.Date != usageStatsDayKey(now) {
		t.Fatalf("today date = %q, want %q", snapshot.Today.Date, usageStatsDayKey(now))
	}
	if len(snapshot.Total.ByProvider) != 2 {
		t.Fatalf("total provider buckets = %d, want 2", len(snapshot.Total.ByProvider))
	}
	if len(snapshot.Today.ByProvider) != 2 {
		t.Fatalf("today provider buckets = %d, want 2", len(snapshot.Today.ByProvider))
	}
	if len(snapshot.Total.ByProviderModel) != 3 {
		t.Fatalf("total provider-model buckets = %d, want 3", len(snapshot.Total.ByProviderModel))
	}
	if len(snapshot.Today.ByProviderModel) != 2 {
		t.Fatalf("today provider-model buckets = %d, want 2", len(snapshot.Today.ByProviderModel))
	}
	if len(snapshot.Total.ByProviderKey) != 3 {
		t.Fatalf("total provider-key buckets = %d, want 3", len(snapshot.Total.ByProviderKey))
	}
	if len(snapshot.Today.ByProviderKey) != 2 {
		t.Fatalf("today provider-key buckets = %d, want 2", len(snapshot.Today.ByProviderKey))
	}
}

func TestUsageStatsPersistenceLoadsTotalAndToday(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage-stats.json")
	now := time.Now()

	store := newUsageStatsStore()
	store.setPersistencePath(path)
	store.record(queuedUsageDetail{
		requestDetail: requestDetail{
			Timestamp: now,
			LatencyMs: 250,
			Source:    "persisted-key",
			Tokens: tokenStats{
				InputTokens:  11,
				OutputTokens: 13,
				TotalTokens:  24,
			},
		},
		Provider: "openai",
		Model:    "persisted-model",
		Endpoint: "POST /v1/chat/completions",
	})

	loaded := newUsageStatsStore()
	loaded.setPersistencePath(path)
	snapshot := loaded.snapshot()
	if snapshot.Total.TotalRequests != 1 || snapshot.Today.TotalRequests != 1 {
		t.Fatalf("loaded requests total/today = %d/%d, want 1/1", snapshot.Total.TotalRequests, snapshot.Today.TotalRequests)
	}
	if snapshot.Total.Tokens.TotalTokens != 24 || snapshot.Today.Tokens.TotalTokens != 24 {
		t.Fatalf("loaded tokens total/today = %d/%d, want 24/24", snapshot.Total.Tokens.TotalTokens, snapshot.Today.Tokens.TotalTokens)
	}
	if len(snapshot.Total.ByProvider) != 1 || snapshot.Total.ByProvider[0].Key != "openai" {
		t.Fatalf("loaded provider buckets = %#v", snapshot.Total.ByProvider)
	}
	if len(snapshot.Total.ByProviderModel) != 1 {
		t.Fatalf("loaded provider-model buckets = %#v", snapshot.Total.ByProviderModel)
	}
	loadedBucket := snapshot.Total.ByProviderModel[0]
	if loadedBucket.Provider != "openai" || loadedBucket.Model != "persisted-model" || loadedBucket.Requests != 1 {
		t.Fatalf("loaded provider-model bucket = %#v", loadedBucket)
	}
	if len(snapshot.Total.ByProviderKey) != 1 {
		t.Fatalf("loaded provider-key buckets = %#v", snapshot.Total.ByProviderKey)
	}
	loadedKeyBucket := snapshot.Total.ByProviderKey[0]
	if loadedKeyBucket.Provider != "openai" || loadedKeyBucket.Key != "persisted-key" || loadedKeyBucket.Requests != 1 {
		t.Fatalf("loaded provider-key bucket = %#v", loadedKeyBucket)
	}
}
