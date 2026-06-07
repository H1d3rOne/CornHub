package redisqueue

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const usageStatsRecentLimit = 100

type UsageStatsSnapshot struct {
	GeneratedAt     time.Time                       `json:"generated_at"`
	Total           UsageStatsRange                 `json:"total"`
	Today           UsageStatsRange                 `json:"today"`
	TotalRequests   int64                           `json:"total_requests"`
	SuccessRequests int64                           `json:"success_requests"`
	FailedRequests  int64                           `json:"failed_requests"`
	AverageLatency  float64                         `json:"average_latency_ms"`
	Tokens          tokenStats                      `json:"tokens"`
	ByProvider      []UsageStatsBucket              `json:"by_provider"`
	ByModel         []UsageStatsBucket              `json:"by_model"`
	ByEndpoint      []UsageStatsBucket              `json:"by_endpoint"`
	ByProviderModel []UsageStatsProviderModelBucket `json:"by_provider_model"`
	ByProviderKey   []UsageStatsProviderKeyBucket   `json:"by_provider_key"`
	RecentRequests  []UsageStatsRequest             `json:"recent_requests"`
}

type UsageStatsRange struct {
	Date            string                          `json:"date,omitempty"`
	TotalRequests   int64                           `json:"total_requests"`
	SuccessRequests int64                           `json:"success_requests"`
	FailedRequests  int64                           `json:"failed_requests"`
	AverageLatency  float64                         `json:"average_latency_ms"`
	Tokens          tokenStats                      `json:"tokens"`
	ByProvider      []UsageStatsBucket              `json:"by_provider"`
	ByModel         []UsageStatsBucket              `json:"by_model"`
	ByEndpoint      []UsageStatsBucket              `json:"by_endpoint"`
	ByProviderModel []UsageStatsProviderModelBucket `json:"by_provider_model"`
	ByProviderKey   []UsageStatsProviderKeyBucket   `json:"by_provider_key"`
}

type UsageStatsBucket struct {
	Key             string     `json:"key"`
	Requests        int64      `json:"requests"`
	SuccessRequests int64      `json:"success_requests"`
	FailedRequests  int64      `json:"failed_requests"`
	AverageLatency  float64    `json:"average_latency_ms"`
	LastRequestAt   time.Time  `json:"last_request_at"`
	Tokens          tokenStats `json:"tokens"`
}

type UsageStatsProviderModelBucket struct {
	Provider        string     `json:"provider"`
	Model           string     `json:"model"`
	Requests        int64      `json:"requests"`
	SuccessRequests int64      `json:"success_requests"`
	FailedRequests  int64      `json:"failed_requests"`
	AverageLatency  float64    `json:"average_latency_ms"`
	LastRequestAt   time.Time  `json:"last_request_at"`
	Tokens          tokenStats `json:"tokens"`
}

type UsageStatsProviderKeyBucket struct {
	Provider        string     `json:"provider"`
	Key             string     `json:"key"`
	Requests        int64      `json:"requests"`
	SuccessRequests int64      `json:"success_requests"`
	FailedRequests  int64      `json:"failed_requests"`
	AverageLatency  float64    `json:"average_latency_ms"`
	LastRequestAt   time.Time  `json:"last_request_at"`
	Tokens          tokenStats `json:"tokens"`
}

type UsageStatsRequest struct {
	Timestamp       time.Time  `json:"timestamp"`
	Provider        string     `json:"provider"`
	Model           string     `json:"model"`
	Alias           string     `json:"alias"`
	Endpoint        string     `json:"endpoint"`
	RequestID       string     `json:"request_id"`
	StatusCode      int        `json:"status_code"`
	Failed          bool       `json:"failed"`
	LatencyMs       int64      `json:"latency_ms"`
	ReasoningEffort string     `json:"reasoning_effort,omitempty"`
	Tokens          tokenStats `json:"tokens"`
}

type usageStatsStore struct {
	mu             sync.Mutex
	total          UsageStatsBucket
	provider       map[string]*UsageStatsBucket
	model          map[string]*UsageStatsBucket
	endpoint       map[string]*UsageStatsBucket
	providerModel  map[string]*UsageStatsProviderModelBucket
	providerKey    map[string]*UsageStatsProviderKeyBucket
	todayKey       string
	today          UsageStatsBucket
	tProvider      map[string]*UsageStatsBucket
	tModel         map[string]*UsageStatsBucket
	tEndpoint      map[string]*UsageStatsBucket
	tProviderModel map[string]*UsageStatsProviderModelBucket
	tProviderKey   map[string]*UsageStatsProviderKeyBucket
	recent         []UsageStatsRequest
	persistPath    string
}

var globalUsageStats = newUsageStatsStore()

func newUsageStatsStore() *usageStatsStore {
	return &usageStatsStore{
		provider:       make(map[string]*UsageStatsBucket),
		model:          make(map[string]*UsageStatsBucket),
		endpoint:       make(map[string]*UsageStatsBucket),
		providerModel:  make(map[string]*UsageStatsProviderModelBucket),
		providerKey:    make(map[string]*UsageStatsProviderKeyBucket),
		tProvider:      make(map[string]*UsageStatsBucket),
		tModel:         make(map[string]*UsageStatsBucket),
		tEndpoint:      make(map[string]*UsageStatsBucket),
		tProviderModel: make(map[string]*UsageStatsProviderModelBucket),
		tProviderKey:   make(map[string]*UsageStatsProviderKeyBucket),
		recent:         make([]UsageStatsRequest, 0, usageStatsRecentLimit),
	}
}

func recordUsageStats(record queuedUsageDetail) {
	globalUsageStats.record(record)
}

func SnapshotUsageStats() UsageStatsSnapshot {
	return globalUsageStats.snapshot()
}

func SetUsageStatsPersistencePath(path string) {
	globalUsageStats.setPersistencePath(path)
}

func resetUsageStats() {
	globalUsageStats.reset()
}

func (s *usageStatsStore) setPersistencePath(path string) {
	if s == nil {
		return
	}
	path = strings.TrimSpace(path)
	s.mu.Lock()
	defer s.mu.Unlock()

	s.persistPath = path
	if path == "" {
		return
	}
	s.loadLocked()
	dayKey := usageStatsDayKey(time.Now())
	if s.todayKey != "" && s.todayKey != dayKey {
		s.resetTodayLocked(dayKey)
	}
}

func (s *usageStatsStore) reset() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total = UsageStatsBucket{}
	s.provider = make(map[string]*UsageStatsBucket)
	s.model = make(map[string]*UsageStatsBucket)
	s.endpoint = make(map[string]*UsageStatsBucket)
	s.providerModel = make(map[string]*UsageStatsProviderModelBucket)
	s.providerKey = make(map[string]*UsageStatsProviderKeyBucket)
	s.resetTodayLocked("")
	s.recent = s.recent[:0]
}

func (s *usageStatsStore) record(record queuedUsageDetail) {
	if s == nil {
		return
	}

	timestamp := record.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	provider := normalizedStatsKey(record.Provider, "unknown")
	model := normalizedStatsKey(record.Model, "unknown")
	endpoint := normalizedStatsKey(record.Endpoint, "unknown")
	source := strings.TrimSpace(record.Source)
	statusCode := record.Fail.StatusCode
	if statusCode <= 0 {
		if record.Failed {
			statusCode = 500
		} else {
			statusCode = 200
		}
	}

	req := UsageStatsRequest{
		Timestamp:       timestamp,
		Provider:        provider,
		Model:           model,
		Alias:           strings.TrimSpace(record.Alias),
		Endpoint:        endpoint,
		RequestID:       strings.TrimSpace(record.RequestID),
		StatusCode:      statusCode,
		Failed:          record.Failed,
		LatencyMs:       record.LatencyMs,
		ReasoningEffort: strings.TrimSpace(record.ReasoningEffort),
		Tokens:          record.Tokens,
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dayKey := usageStatsDayKey(timestamp)
	if s.todayKey != dayKey {
		s.resetTodayLocked(dayKey)
	}
	addUsageToBucket(&s.total, "", req)
	addUsageToBucket(s.bucketLocked(s.provider, provider), provider, req)
	addUsageToBucket(s.bucketLocked(s.model, model), model, req)
	addUsageToBucket(s.bucketLocked(s.endpoint, endpoint), endpoint, req)
	addUsageToProviderModelBucket(s.providerModelBucketLocked(s.providerModel, provider, model), req)
	if source != "" {
		addUsageToProviderKeyBucket(s.providerKeyBucketLocked(s.providerKey, provider, source), req)
	}
	addUsageToBucket(&s.today, "", req)
	addUsageToBucket(s.bucketLocked(s.tProvider, provider), provider, req)
	addUsageToBucket(s.bucketLocked(s.tModel, model), model, req)
	addUsageToBucket(s.bucketLocked(s.tEndpoint, endpoint), endpoint, req)
	addUsageToProviderModelBucket(s.providerModelBucketLocked(s.tProviderModel, provider, model), req)
	if source != "" {
		addUsageToProviderKeyBucket(s.providerKeyBucketLocked(s.tProviderKey, provider, source), req)
	}
	s.recent = append(s.recent, req)
	if len(s.recent) > usageStatsRecentLimit {
		copy(s.recent, s.recent[len(s.recent)-usageStatsRecentLimit:])
		s.recent = s.recent[:usageStatsRecentLimit]
	}
	s.persistLocked()
}

func (s *usageStatsStore) snapshot() UsageStatsSnapshot {
	if s == nil {
		return UsageStatsSnapshot{GeneratedAt: time.Now()}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	dayKey := usageStatsDayKey(now)
	if s.todayKey != "" && s.todayKey != dayKey {
		s.resetTodayLocked(dayKey)
	}
	recent := make([]UsageStatsRequest, len(s.recent))
	for i := range s.recent {
		recent[len(s.recent)-1-i] = s.recent[i]
	}
	total := snapshotRange("", s.total, s.provider, s.model, s.endpoint, s.providerModel, s.providerKey)
	today := snapshotRange(dayKey, s.today, s.tProvider, s.tModel, s.tEndpoint, s.tProviderModel, s.tProviderKey)
	return UsageStatsSnapshot{
		GeneratedAt:     now,
		Total:           total,
		Today:           today,
		TotalRequests:   total.TotalRequests,
		SuccessRequests: total.SuccessRequests,
		FailedRequests:  total.FailedRequests,
		AverageLatency:  total.AverageLatency,
		Tokens:          total.Tokens,
		ByProvider:      total.ByProvider,
		ByModel:         total.ByModel,
		ByEndpoint:      total.ByEndpoint,
		ByProviderModel: total.ByProviderModel,
		ByProviderKey:   total.ByProviderKey,
		RecentRequests:  recent,
	}
}

func (s *usageStatsStore) resetTodayLocked(dayKey string) {
	s.todayKey = dayKey
	s.today = UsageStatsBucket{}
	s.tProvider = make(map[string]*UsageStatsBucket)
	s.tModel = make(map[string]*UsageStatsBucket)
	s.tEndpoint = make(map[string]*UsageStatsBucket)
	s.tProviderModel = make(map[string]*UsageStatsProviderModelBucket)
	s.tProviderKey = make(map[string]*UsageStatsProviderKeyBucket)
}

func (s *usageStatsStore) bucketLocked(buckets map[string]*UsageStatsBucket, key string) *UsageStatsBucket {
	bucket := buckets[key]
	if bucket == nil {
		bucket = &UsageStatsBucket{Key: key}
		buckets[key] = bucket
	}
	return bucket
}

func (s *usageStatsStore) providerModelBucketLocked(buckets map[string]*UsageStatsProviderModelBucket, provider, model string) *UsageStatsProviderModelBucket {
	key := providerModelStatsKey(provider, model)
	bucket := buckets[key]
	if bucket == nil {
		bucket = &UsageStatsProviderModelBucket{Provider: provider, Model: model}
		buckets[key] = bucket
	}
	return bucket
}

func (s *usageStatsStore) providerKeyBucketLocked(buckets map[string]*UsageStatsProviderKeyBucket, provider, key string) *UsageStatsProviderKeyBucket {
	mapKey := providerKeyStatsKey(provider, key)
	bucket := buckets[mapKey]
	if bucket == nil {
		bucket = &UsageStatsProviderKeyBucket{Provider: provider, Key: key}
		buckets[mapKey] = bucket
	}
	return bucket
}

func addUsageToBucket(bucket *UsageStatsBucket, key string, req UsageStatsRequest) {
	if bucket == nil {
		return
	}
	if key != "" {
		bucket.Key = key
	}
	bucket.Requests++
	if req.Failed {
		bucket.FailedRequests++
	} else {
		bucket.SuccessRequests++
	}
	bucket.AverageLatency += float64(req.LatencyMs)
	bucket.LastRequestAt = req.Timestamp
	addTokenStats(&bucket.Tokens, req.Tokens)
}

func addUsageToProviderModelBucket(bucket *UsageStatsProviderModelBucket, req UsageStatsRequest) {
	if bucket == nil {
		return
	}
	bucket.Requests++
	if req.Failed {
		bucket.FailedRequests++
	} else {
		bucket.SuccessRequests++
	}
	bucket.AverageLatency += float64(req.LatencyMs)
	bucket.LastRequestAt = req.Timestamp
	addTokenStats(&bucket.Tokens, req.Tokens)
}

func addUsageToProviderKeyBucket(bucket *UsageStatsProviderKeyBucket, req UsageStatsRequest) {
	if bucket == nil {
		return
	}
	bucket.Requests++
	if req.Failed {
		bucket.FailedRequests++
	} else {
		bucket.SuccessRequests++
	}
	bucket.AverageLatency += float64(req.LatencyMs)
	bucket.LastRequestAt = req.Timestamp
	addTokenStats(&bucket.Tokens, req.Tokens)
}

func snapshotBuckets(source map[string]*UsageStatsBucket) []UsageStatsBucket {
	out := make([]UsageStatsBucket, 0, len(source))
	for _, bucket := range source {
		if bucket == nil {
			continue
		}
		copied := *bucket
		copied.AverageLatency = averageLatency(copied)
		out = append(out, copied)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func snapshotProviderKeyBuckets(source map[string]*UsageStatsProviderKeyBucket) []UsageStatsProviderKeyBucket {
	out := make([]UsageStatsProviderKeyBucket, 0, len(source))
	for _, bucket := range source {
		if bucket == nil {
			continue
		}
		copied := *bucket
		copied.AverageLatency = averageProviderKeyLatency(copied)
		out = append(out, copied)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func snapshotProviderModelBuckets(source map[string]*UsageStatsProviderModelBucket) []UsageStatsProviderModelBucket {
	out := make([]UsageStatsProviderModelBucket, 0, len(source))
	for _, bucket := range source {
		if bucket == nil {
			continue
		}
		copied := *bucket
		copied.AverageLatency = averageProviderModelLatency(copied)
		out = append(out, copied)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		if out[i].Provider != out[j].Provider {
			return out[i].Provider < out[j].Provider
		}
		return out[i].Model < out[j].Model
	})
	return out
}

func snapshotRange(date string, total UsageStatsBucket, provider, model, endpoint map[string]*UsageStatsBucket, providerModel map[string]*UsageStatsProviderModelBucket, providerKey map[string]*UsageStatsProviderKeyBucket) UsageStatsRange {
	return UsageStatsRange{
		Date:            date,
		TotalRequests:   total.Requests,
		SuccessRequests: total.SuccessRequests,
		FailedRequests:  total.FailedRequests,
		AverageLatency:  averageLatency(total),
		Tokens:          total.Tokens,
		ByProvider:      snapshotBuckets(provider),
		ByModel:         snapshotBuckets(model),
		ByEndpoint:      snapshotBuckets(endpoint),
		ByProviderModel: snapshotProviderModelBuckets(providerModel),
		ByProviderKey:   snapshotProviderKeyBuckets(providerKey),
	}
}

type usageStatsPersisted struct {
	Total          UsageStatsBucket                         `json:"total"`
	Provider       map[string]UsageStatsBucket              `json:"provider"`
	Model          map[string]UsageStatsBucket              `json:"model"`
	Endpoint       map[string]UsageStatsBucket              `json:"endpoint"`
	ProviderModel  map[string]UsageStatsProviderModelBucket `json:"provider_model"`
	ProviderKey    map[string]UsageStatsProviderKeyBucket   `json:"provider_key"`
	TodayKey       string                                   `json:"today_key"`
	Today          UsageStatsBucket                         `json:"today"`
	TProvider      map[string]UsageStatsBucket              `json:"today_provider"`
	TModel         map[string]UsageStatsBucket              `json:"today_model"`
	TEndpoint      map[string]UsageStatsBucket              `json:"today_endpoint"`
	TProviderModel map[string]UsageStatsProviderModelBucket `json:"today_provider_model"`
	TProviderKey   map[string]UsageStatsProviderKeyBucket   `json:"today_provider_key"`
	Recent         []UsageStatsRequest                      `json:"recent"`
}

func (s *usageStatsStore) loadLocked() {
	if s == nil || s.persistPath == "" {
		return
	}
	data, errRead := os.ReadFile(s.persistPath)
	if errRead != nil || len(data) == 0 {
		return
	}
	var persisted usageStatsPersisted
	if errUnmarshal := json.Unmarshal(data, &persisted); errUnmarshal != nil {
		return
	}
	s.total = persisted.Total
	s.provider = bucketPointerMap(persisted.Provider)
	s.model = bucketPointerMap(persisted.Model)
	s.endpoint = bucketPointerMap(persisted.Endpoint)
	s.providerModel = providerModelBucketPointerMap(persisted.ProviderModel)
	s.providerKey = providerKeyBucketPointerMap(persisted.ProviderKey)
	s.todayKey = strings.TrimSpace(persisted.TodayKey)
	s.today = persisted.Today
	s.tProvider = bucketPointerMap(persisted.TProvider)
	s.tModel = bucketPointerMap(persisted.TModel)
	s.tEndpoint = bucketPointerMap(persisted.TEndpoint)
	s.tProviderModel = providerModelBucketPointerMap(persisted.TProviderModel)
	s.tProviderKey = providerKeyBucketPointerMap(persisted.TProviderKey)
	s.recent = append(s.recent[:0], persisted.Recent...)
	if len(s.recent) > usageStatsRecentLimit {
		s.recent = append([]UsageStatsRequest(nil), s.recent[len(s.recent)-usageStatsRecentLimit:]...)
	}
}

func (s *usageStatsStore) persistLocked() {
	if s == nil || s.persistPath == "" {
		return
	}
	persisted := usageStatsPersisted{
		Total:          s.total,
		Provider:       bucketValueMap(s.provider),
		Model:          bucketValueMap(s.model),
		Endpoint:       bucketValueMap(s.endpoint),
		ProviderModel:  providerModelBucketValueMap(s.providerModel),
		ProviderKey:    providerKeyBucketValueMap(s.providerKey),
		TodayKey:       s.todayKey,
		Today:          s.today,
		TProvider:      bucketValueMap(s.tProvider),
		TModel:         bucketValueMap(s.tModel),
		TEndpoint:      bucketValueMap(s.tEndpoint),
		TProviderModel: providerModelBucketValueMap(s.tProviderModel),
		TProviderKey:   providerKeyBucketValueMap(s.tProviderKey),
		Recent:         append([]UsageStatsRequest(nil), s.recent...),
	}
	data, errMarshal := json.MarshalIndent(persisted, "", "  ")
	if errMarshal != nil {
		return
	}
	if errMkdir := os.MkdirAll(filepath.Dir(s.persistPath), 0o700); errMkdir != nil {
		return
	}
	_ = os.WriteFile(s.persistPath, data, 0o600)
}

func bucketValueMap(source map[string]*UsageStatsBucket) map[string]UsageStatsBucket {
	out := make(map[string]UsageStatsBucket, len(source))
	for key, bucket := range source {
		if bucket == nil {
			continue
		}
		out[key] = *bucket
	}
	return out
}

func bucketPointerMap(source map[string]UsageStatsBucket) map[string]*UsageStatsBucket {
	out := make(map[string]*UsageStatsBucket, len(source))
	for key, bucket := range source {
		copied := bucket
		out[key] = &copied
	}
	return out
}

func providerModelBucketValueMap(source map[string]*UsageStatsProviderModelBucket) map[string]UsageStatsProviderModelBucket {
	out := make(map[string]UsageStatsProviderModelBucket, len(source))
	for key, bucket := range source {
		if bucket == nil {
			continue
		}
		out[key] = *bucket
	}
	return out
}

func providerModelBucketPointerMap(source map[string]UsageStatsProviderModelBucket) map[string]*UsageStatsProviderModelBucket {
	out := make(map[string]*UsageStatsProviderModelBucket, len(source))
	for key, bucket := range source {
		copied := bucket
		out[key] = &copied
	}
	return out
}

func providerKeyBucketValueMap(source map[string]*UsageStatsProviderKeyBucket) map[string]UsageStatsProviderKeyBucket {
	out := make(map[string]UsageStatsProviderKeyBucket, len(source))
	for key, bucket := range source {
		if bucket == nil {
			continue
		}
		out[key] = *bucket
	}
	return out
}

func providerKeyBucketPointerMap(source map[string]UsageStatsProviderKeyBucket) map[string]*UsageStatsProviderKeyBucket {
	out := make(map[string]*UsageStatsProviderKeyBucket, len(source))
	for key, bucket := range source {
		copied := bucket
		out[key] = &copied
	}
	return out
}

func addTokenStats(dst *tokenStats, src tokenStats) {
	if dst == nil {
		return
	}
	dst.InputTokens += src.InputTokens
	dst.OutputTokens += src.OutputTokens
	dst.ReasoningTokens += src.ReasoningTokens
	dst.CachedTokens += src.CachedTokens
	dst.CacheReadTokens += src.CacheReadTokens
	dst.CacheCreationTokens += src.CacheCreationTokens
	dst.TotalTokens += src.TotalTokens
}

func averageLatency(bucket UsageStatsBucket) float64 {
	if bucket.Requests <= 0 {
		return 0
	}
	return bucket.AverageLatency / float64(bucket.Requests)
}

func averageProviderModelLatency(bucket UsageStatsProviderModelBucket) float64 {
	if bucket.Requests <= 0 {
		return 0
	}
	return bucket.AverageLatency / float64(bucket.Requests)
}

func averageProviderKeyLatency(bucket UsageStatsProviderKeyBucket) float64 {
	if bucket.Requests <= 0 {
		return 0
	}
	return bucket.AverageLatency / float64(bucket.Requests)
}

func normalizedStatsKey(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func providerModelStatsKey(provider, model string) string {
	return provider + "\x1f" + model
}

func providerKeyStatsKey(provider, key string) string {
	return provider + "\x1f" + key
}

func usageStatsDayKey(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Local().Format("2006-01-02")
}
