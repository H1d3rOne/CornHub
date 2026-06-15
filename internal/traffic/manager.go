package traffic

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	log "github.com/sirupsen/logrus"
)

const trafficLogFileName = "traffic.log"

// ManagerGinKey is the Gin context key used to expose the active traffic manager
// to upgraded protocols such as WebSockets after the HTTP middleware hands off.
const ManagerGinKey = "traffic.manager"

// Entry is a single captured client-side request/response pair.
type Entry struct {
	ID           uint64              `json:"id"`
	Timestamp    int64               `json:"timestamp"`
	Method       string              `json:"method"`
	Path         string              `json:"path"`
	Provider     string              `json:"provider,omitempty"`
	Model        string              `json:"model,omitempty"`
	Status       int                 `json:"status"`
	DurationMs   int64               `json:"duration-ms"`
	Tokens       TokenUsage          `json:"tokens,omitempty"`
	ReqHeaders   map[string][]string `json:"req-headers"`
	ReqBody      string              `json:"req-body"`
	ReqBodyHash  string              `json:"req-body-hash,omitempty"`
	RespHeaders  map[string][]string `json:"resp-headers"`
	RespBody     string              `json:"resp-body"`
	RespBodyHash string              `json:"resp-body-hash,omitempty"`
	// UpstreamResp* captures the provider response observed before gateway
	// response rewriting, translation, or enforcement. Resp* remains the final
	// client-facing response for backwards compatibility.
	UpstreamRespHeaders       map[string][]string `json:"upstream-resp-headers,omitempty"`
	UpstreamRespBody          string              `json:"upstream-resp-body,omitempty"`
	UpstreamRespBodyHash      string              `json:"upstream-resp-body-hash,omitempty"`
	UpstreamRespBodyTruncated bool                `json:"upstream-resp-body-truncated,omitempty"`
	UpstreamRawRespBody       string              `json:"upstream-raw-resp-body,omitempty"`
	UpstreamRawRespBodyHash   string              `json:"upstream-raw-resp-body-hash,omitempty"`
	UpstreamRawRespTruncated  bool                `json:"upstream-raw-resp-truncated,omitempty"`
	Streaming                 bool                `json:"streaming"`
	Rewritten                 bool                `json:"rewritten"`
	Provenance                *Provenance         `json:"provenance,omitempty"`
	Findings                  []Detection         `json:"findings,omitempty"`
}

// TokenUsage is a provider-neutral token summary derived from the processed
// response body when available.
type TokenUsage struct {
	InputTokens  int64 `json:"input_tokens,omitempty"`
	OutputTokens int64 `json:"output_tokens,omitempty"`
	TotalTokens  int64 `json:"total_tokens,omitempty"`
}

// Provenance is a bounded, public response-origin summary stored with traffic
// entries. It contains only digests, provider identity hints, and verification
// state; raw upstream evidence belongs in future encrypted evidence storage.
type Provenance struct {
	SchemaVersion             string   `json:"schema_version,omitempty"`
	RequestBodyDigest         string   `json:"request_body_digest,omitempty"`
	ResponseBodyDigest        string   `json:"response_body_digest,omitempty"`
	TranslatedResponseDigest  string   `json:"translated_response_digest,omitempty"`
	UpstreamResponseDigest    string   `json:"upstream_response_digest,omitempty"`
	UpstreamRawResponseDigest string   `json:"upstream_raw_response_digest,omitempty"`
	ProviderBindingID         string   `json:"provider_binding_id,omitempty"`
	RequestedModel            string   `json:"requested_model,omitempty"`
	ResolvedModel             string   `json:"resolved_model,omitempty"`
	HeaderFingerprint         string   `json:"header_fingerprint,omitempty"`
	ProviderRequestID         string   `json:"provider_request_id,omitempty"`
	RouteFamily               string   `json:"route_family,omitempty"`
	ContentType               string   `json:"content_type,omitempty"`
	BodyTruncated             bool     `json:"body_truncated,omitempty"`
	RelaySignatureStatus      string   `json:"relay_signature_status,omitempty"`
	RelaySignatureKeyID       string   `json:"relay_signature_key_id,omitempty"`
	RelaySignatureNonceHash   string   `json:"relay_signature_nonce_hash,omitempty"`
	RelaySignatureTimestamp   string   `json:"relay_signature_timestamp,omitempty"`
	RelaySignatureMessage     string   `json:"relay_signature_message,omitempty"`
	OriginConfidence          string   `json:"origin_confidence,omitempty"`
	OriginConfidenceScore     float64  `json:"origin_confidence_score,omitempty"`
	SchemaOK                  bool     `json:"schema_ok,omitempty"`
	MaliciousPatterns         []string `json:"malicious_patterns,omitempty"`
	ShadowReplayJobID         string   `json:"shadow_replay_job_id,omitempty"`
	ShadowReplayStatus        string   `json:"shadow_replay_status,omitempty"`
	ShadowReplayRoute         string   `json:"shadow_replay_route,omitempty"`
	ShadowReplayReason        string   `json:"shadow_replay_reason,omitempty"`
}

// Config holds the runtime configuration applied to a Manager.
type Config struct {
	Enabled           bool
	MaxEntries        int
	PersistToDisk     bool
	Rules             []Rule
	LiveIntercept     LiveInterceptSettings
	SecurityMode      string
	RelayVerification RelayVerificationConfig
	ShadowReplay      ShadowReplayConfig
}

// RelayPublicKey is a configured trusted relay Ed25519 public key.
type RelayPublicKey struct {
	KeyID     string
	PublicKey string
}

// RelayVerificationConfig configures signed relay provenance verification.
type RelayVerificationConfig struct {
	Required            bool
	MaxClockSkewSeconds int
	NonceWindowSeconds  int
	PublicKeys          []RelayPublicKey
}

// ShadowReplayConfig wires the operator-controlled replay executor, raw
// evidence handoff, and result store. Raw evidence capture stays disabled unless
// CaptureEvidence is explicitly enabled.
type ShadowReplayConfig struct {
	Enabled         bool
	CaptureEvidence bool
	PersistResults  bool
	ResultPath      string
	PersistEvidence bool
	EvidencePath    string
	EvidenceKey     string
	AsyncWorkers    int
	Routes          []provenance.ShadowReplayHTTPRoute
	Transport       http.RoundTripper
}

// ShadowReplayJobStatus is a digest-only operational view of one replay job.
// It intentionally omits raw headers, paths, request bodies, and response
// bodies.
type ShadowReplayJobStatus struct {
	JobID                    string    `json:"job_id,omitempty"`
	Enabled                  bool      `json:"enabled"`
	CaptureEvidenceEnabled   bool      `json:"capture_evidence_enabled"`
	ExecutorConfigured       bool      `json:"executor_configured"`
	AsyncWorkerEnabled       bool      `json:"async_worker_enabled"`
	EvidenceStoreEnabled     bool      `json:"evidence_store_enabled"`
	EvidenceAvailable        bool      `json:"evidence_available"`
	EvidenceEnvelopeSchema   string    `json:"evidence_envelope_schema,omitempty"`
	EvidenceAlgorithm        string    `json:"evidence_algorithm,omitempty"`
	EvidenceStoredAt         time.Time `json:"evidence_stored_at,omitempty"`
	EvidenceRequestDigest    string    `json:"evidence_request_body_digest,omitempty"`
	EvidenceResponseDigest   string    `json:"evidence_original_response_digest,omitempty"`
	ResultStoreEnabled       bool      `json:"result_store_enabled"`
	LastReplayResultFound    bool      `json:"last_replay_result_found"`
	LastReplayStatus         string    `json:"last_replay_status,omitempty"`
	LastReplayRoute          string    `json:"last_replay_route,omitempty"`
	LastReplayProvider       string    `json:"last_replay_provider,omitempty"`
	LastReplayDiverged       *bool     `json:"last_replay_diverged,omitempty"`
	LastReplayCompletedAt    time.Time `json:"last_replay_completed_at,omitempty"`
	LastReplayDigestPresent  bool      `json:"last_replay_digest_present,omitempty"`
	StoredEvidenceReplayable bool      `json:"stored_evidence_replayable"`
}

// Manager owns the rewrite rules and the in-memory (optionally disk-backed)
// traffic log. It is safe for concurrent use.
type Manager struct {
	mu                  sync.RWMutex
	liveMu              sync.Mutex
	diskMu              sync.Mutex
	enabled             bool
	maxEntries          int
	persist             bool
	logDir              string
	rules               []*Rule
	detectionEnabled    bool
	detectionRules      []*DetectionRule
	securityMode        string
	relay               RelayVerificationConfig
	relayNonceCache     *provenance.RelayNonceCache
	shadowReplay        ShadowReplayConfig
	replayExecutor      provenance.ShadowReplayExecutor
	replayResultStore   provenance.ShadowReplayResultStore
	replayEvidenceStore provenance.ShadowReplayEvidenceStore
	replayQueue         chan string
	replayWorkerCancel  context.CancelFunc
	replayWorkerWG      sync.WaitGroup
	entries             []*Entry
	seq                 uint64
	loadedLogPath       string
	liveSettings        LiveInterceptSettings
	liveSeq             uint64
	liveEvents          []*liveInterceptEvent
}

// NewManager creates an empty disabled Manager.
func NewManager() *Manager {
	return &Manager{maxEntries: 500, relayNonceCache: provenance.NewRelayNonceCache()}
}

// SetConfig applies cfg and the log directory. Rules are copied so callers can
// reuse the slice. Existing recorded entries are kept.
func (m *Manager) SetConfig(cfg Config, logDir string) {
	if m == nil {
		return
	}
	m.stopShadowReplayWorkers()

	m.mu.Lock()
	m.enabled = cfg.Enabled
	m.maxEntries = cfg.MaxEntries
	if m.maxEntries <= 0 {
		m.maxEntries = 500
	}
	m.persist = cfg.PersistToDisk
	m.logDir = logDir
	m.securityMode = strings.TrimSpace(cfg.SecurityMode)
	m.relay = cloneRelayVerificationConfig(cfg.RelayVerification)
	if m.relayNonceCache == nil {
		m.relayNonceCache = provenance.NewRelayNonceCache()
	}
	m.shadowReplay = cloneShadowReplayConfig(cfg.ShadowReplay)
	m.replayExecutor = nil
	m.replayResultStore = nil
	m.replayEvidenceStore = nil
	m.replayQueue = nil
	m.replayWorkerCancel = nil
	if m.shadowReplay.Enabled && len(m.shadowReplay.Routes) > 0 {
		m.replayExecutor = provenance.NewHTTPShadowReplayExecutorWithTransport(m.shadowReplay.Routes, m.shadowReplay.Transport)
	}
	if m.shadowReplay.PersistResults {
		resultPath := strings.TrimSpace(m.shadowReplay.ResultPath)
		if resultPath == "" && logDir != "" {
			resultPath = filepath.Join(logDir, provenance.DefaultShadowReplayResultsFileName)
		}
		if resultPath != "" {
			store, errStore := provenance.NewFileShadowReplayResultStore(resultPath)
			if errStore != nil {
				log.Errorf("traffic: configure shadow replay result store: %v", errStore)
			} else {
				m.replayResultStore = store
			}
		}
	}
	if m.shadowReplay.PersistEvidence {
		evidencePath := strings.TrimSpace(m.shadowReplay.EvidencePath)
		if evidencePath == "" && logDir != "" {
			evidencePath = filepath.Join(logDir, provenance.DefaultShadowReplayEvidenceDirName)
		}
		if evidencePath != "" {
			store, errStore := provenance.NewEncryptedFileShadowReplayEvidenceStore(evidencePath, m.shadowReplay.EvidenceKey)
			if errStore != nil {
				log.Errorf("traffic: configure shadow replay evidence store: %v", errStore)
			} else {
				m.replayEvidenceStore = store
			}
		}
	}
	workers := normalizedShadowReplayWorkers(m.shadowReplay.AsyncWorkers)
	var workerCtx context.Context
	var queue chan string
	if workers > 0 && m.replayEvidenceStore != nil && m.replayExecutor != nil {
		workerCtx, m.replayWorkerCancel = context.WithCancel(context.Background())
		queue = make(chan string, workers*8)
		m.replayQueue = queue
	}
	rules := make([]*Rule, 0, len(cfg.Rules))
	for i := range cfg.Rules {
		rules = append(rules, cloneRuleConfig(&cfg.Rules[i]))
	}
	m.rules = rules
	// Trim entries if the new cap is smaller.
	if len(m.entries) > m.maxEntries {
		m.entries = m.entries[len(m.entries)-m.maxEntries:]
	}
	loadLogPath := ""
	if m.persist && strings.TrimSpace(logDir) != "" {
		loadLogPath = filepath.Join(logDir, trafficLogFileName)
		if filepath.Clean(loadLogPath) == m.loadedLogPath {
			loadLogPath = ""
		}
	}
	m.mu.Unlock()

	m.SetLiveInterceptSettings(cfg.LiveIntercept)

	if loadLogPath != "" {
		m.loadDisk(loadLogPath)
	}

	if workerCtx != nil && queue != nil {
		m.startShadowReplayWorkers(workerCtx, queue, workers)
	}
}

// Close stops background shadow replay workers owned by the manager.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.stopShadowReplayWorkers()
}

func (m *Manager) startShadowReplayWorkers(ctx context.Context, queue <-chan string, workers int) {
	if workers <= 0 || queue == nil {
		return
	}
	for i := 0; i < workers; i++ {
		m.replayWorkerWG.Add(1)
		go m.shadowReplayWorker(ctx, queue)
	}
}

func (m *Manager) stopShadowReplayWorkers() {
	m.mu.Lock()
	cancel := m.replayWorkerCancel
	m.replayWorkerCancel = nil
	m.replayQueue = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		m.replayWorkerWG.Wait()
	}
}

func (m *Manager) shadowReplayWorker(ctx context.Context, queue <-chan string) {
	defer m.replayWorkerWG.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case jobID := <-queue:
			jobID = strings.TrimSpace(jobID)
			if jobID == "" {
				continue
			}
			if _, ok, errRun := m.RunStoredShadowReplay(ctx, jobID); errRun != nil {
				log.Errorf("traffic: async shadow replay %s failed: %v", jobID, errRun)
			} else if !ok {
				log.Warnf("traffic: async shadow replay evidence not found for %s", jobID)
			}
		}
	}
}

func normalizedShadowReplayWorkers(workers int) int {
	if workers <= 0 {
		return 0
	}
	if workers > 8 {
		return 8
	}
	return workers
}

// SecurityMode returns the configured security enforcement mode.
func (m *Manager) SecurityMode() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.securityMode
}

// RelayFailClosedEnabled reports whether required signed relay verification
// should fail closed on enforceable response paths.
func (m *Manager) RelayFailClosedEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return strings.EqualFold(strings.TrimSpace(m.securityMode), "enforce") && m.relay.Required
}

// GuardStreamPrebufferEnabled reports whether response-phase block rules should
// be enforceable for high-risk streaming routes before the first byte is sent.
func (m *Manager) GuardStreamPrebufferEnabled(path string) bool {
	if m == nil || !highRiskGuardStreamPath(path) {
		return false
	}
	m.mu.RLock()
	enabled := m.detectionEnabled && strings.EqualFold(strings.TrimSpace(m.securityMode), "enforce")
	m.mu.RUnlock()
	if !enabled {
		return false
	}
	for _, rule := range m.detectionRuleSet() {
		if rule.appliesTo(PhaseResponse) && rule.action() == ActionBlock {
			return true
		}
	}
	return false
}

func highRiskGuardStreamPath(path string) bool {
	path = strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.Contains(path, "/chat/completions"):
		return true
	case strings.Contains(path, "/responses"):
		return true
	case strings.Contains(path, "/messages"):
		return true
	case strings.Contains(path, ":generatecontent") || strings.Contains(path, ":streamgeneratecontent"):
		return true
	default:
		return false
	}
}

// RelayVerificationOptions returns provenance verifier options for signed relay
// headers.
func (m *Manager) RelayVerificationOptions() provenance.RelayVerifyOptions {
	if m == nil {
		return provenance.RelayVerifyOptions{}
	}
	m.mu.RLock()
	cfg := cloneRelayVerificationConfig(m.relay)
	nonceCache := m.relayNonceCache
	m.mu.RUnlock()
	keys := make([]provenance.RelayPublicKey, 0, len(cfg.PublicKeys))
	for _, key := range cfg.PublicKeys {
		keys = append(keys, provenance.RelayPublicKey{KeyID: key.KeyID, PublicKey: key.PublicKey})
	}
	return provenance.RelayVerifyOptions{
		PublicKeys:   keys,
		Required:     cfg.Required,
		MaxClockSkew: time.Duration(cfg.MaxClockSkewSeconds) * time.Second,
		NonceWindow:  time.Duration(cfg.NonceWindowSeconds) * time.Second,
		NonceStore:   nonceCache,
	}
}

// ShadowReplayEnabled reports whether operator-controlled replay is configured.
func (m *Manager) ShadowReplayEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.shadowReplay.Enabled
}

// ShadowReplayEvidenceCaptureEnabled reports whether opt-in raw evidence
// handoff should save or run bounded non-streaming replay material.
func (m *Manager) ShadowReplayEvidenceCaptureEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.shadowReplay.Enabled && m.shadowReplay.CaptureEvidence && (m.replayExecutor != nil || m.replayEvidenceStore != nil)
}

// ShadowReplayExecutor returns the configured HTTP replay executor, if any.
func (m *Manager) ShadowReplayExecutor() provenance.ShadowReplayExecutor {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.replayExecutor
}

// ShadowReplayResultStore returns the configured digest-only result store.
func (m *Manager) ShadowReplayResultStore() provenance.ShadowReplayResultStore {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.replayResultStore
}

// ShadowReplayEvidenceStore returns the configured encrypted raw evidence store.
func (m *Manager) ShadowReplayEvidenceStore() provenance.ShadowReplayEvidenceStore {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.replayEvidenceStore
}

// ShadowReplayAsyncEnabled reports whether background replay workers are active.
func (m *Manager) ShadowReplayAsyncEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.replayQueue != nil
}

// ShadowReplayJobStatus returns a digest-only operational status for one replay
// job. It does not decrypt evidence or expose raw traffic material.
func (m *Manager) ShadowReplayJobStatus(ctx context.Context, jobID string) (ShadowReplayJobStatus, error) {
	jobID = strings.TrimSpace(jobID)
	if m == nil || jobID == "" {
		return ShadowReplayJobStatus{JobID: jobID}, nil
	}
	m.mu.RLock()
	status := ShadowReplayJobStatus{
		JobID:                  jobID,
		Enabled:                m.shadowReplay.Enabled,
		CaptureEvidenceEnabled: m.shadowReplay.Enabled && m.shadowReplay.CaptureEvidence,
		ExecutorConfigured:     m.replayExecutor != nil,
		AsyncWorkerEnabled:     m.replayQueue != nil,
		EvidenceStoreEnabled:   m.replayEvidenceStore != nil,
		ResultStoreEnabled:     m.replayResultStore != nil,
	}
	evidenceStore := m.replayEvidenceStore
	resultStore := m.replayResultStore
	m.mu.RUnlock()

	if evidenceStore != nil {
		if statusStore, ok := evidenceStore.(provenance.ShadowReplayEvidenceStatusStore); ok {
			evidenceStatus, found, errStatus := statusStore.Status(ctx, jobID)
			if errStatus != nil {
				return status, errStatus
			}
			status.EvidenceAvailable = found
			if found {
				status.EvidenceEnvelopeSchema = evidenceStatus.EnvelopeSchemaVersion
				status.EvidenceAlgorithm = evidenceStatus.Algorithm
				status.EvidenceStoredAt = evidenceStatus.StoredAt
				status.EvidenceRequestDigest = evidenceStatus.RequestBodyDigest
				status.EvidenceResponseDigest = evidenceStatus.OriginalResponseDigest
			}
		}
	}

	if resultStore != nil {
		result, found, errResult := resultStore.Get(ctx, jobID)
		if errResult != nil {
			return status, errResult
		}
		status.LastReplayResultFound = found
		if found {
			diverged := result.Diverged
			status.LastReplayDiverged = &diverged
			status.LastReplayStatus = strings.TrimSpace(result.Status)
			status.LastReplayRoute = strings.TrimSpace(result.Route)
			status.LastReplayProvider = strings.TrimSpace(result.Provider)
			status.LastReplayCompletedAt = result.CompletedAt
			status.LastReplayDigestPresent = strings.TrimSpace(result.ReplayResponseDigest) != "" || strings.TrimSpace(result.OriginalResponseDigest) != ""
		}
	}
	status.StoredEvidenceReplayable = status.EvidenceAvailable && status.ExecutorConfigured
	return status, nil
}

// RecordShadowReplayResult persists a digest-only replay result when configured.
func (m *Manager) RecordShadowReplayResult(ctx context.Context, result provenance.ShadowReplayResult) error {
	if m == nil {
		return nil
	}
	store := m.ShadowReplayResultStore()
	if store == nil {
		return nil
	}
	return store.Save(ctx, result)
}

// RecordShadowReplayEvidence persists encrypted raw replay evidence when configured.
func (m *Manager) RecordShadowReplayEvidence(ctx context.Context, job provenance.ShadowReplayJob, evidence provenance.ShadowReplayEvidence) error {
	if m == nil {
		return nil
	}
	store := m.ShadowReplayEvidenceStore()
	if store == nil {
		return nil
	}
	return store.Save(ctx, job, evidence)
}

// QueueStoredShadowReplay schedules a persisted evidence replay on background workers.
func (m *Manager) QueueStoredShadowReplay(jobID string) bool {
	jobID = strings.TrimSpace(jobID)
	if m == nil || jobID == "" {
		return false
	}
	m.mu.RLock()
	queue := m.replayQueue
	m.mu.RUnlock()
	if queue == nil {
		return false
	}
	select {
	case queue <- jobID:
		return true
	default:
		log.Warnf("traffic: shadow replay queue full for %s", jobID)
		return false
	}
}

// RunStoredShadowReplay loads encrypted evidence by job id, runs digest-gated
// replay, and persists the digest-only result when configured.
func (m *Manager) RunStoredShadowReplay(ctx context.Context, jobID string) (provenance.ShadowReplayResult, bool, error) {
	if m == nil {
		return provenance.ShadowReplayResult{}, false, nil
	}
	store := m.ShadowReplayEvidenceStore()
	if store == nil {
		return provenance.ShadowReplayResult{}, false, nil
	}
	job, evidence, ok, errLoad := store.Load(ctx, jobID)
	if errLoad != nil || !ok {
		return provenance.ShadowReplayResult{}, ok, errLoad
	}
	result, errRun := m.RunShadowReplay(ctx, job, evidence)
	return result, true, errRun
}

// RunShadowReplay executes a digest-gated replay through the configured
// executor and persists the digest-only result when a result store is configured.
func (m *Manager) RunShadowReplay(ctx context.Context, job provenance.ShadowReplayJob, evidence provenance.ShadowReplayEvidence) (provenance.ShadowReplayResult, error) {
	if m == nil {
		return provenance.ShadowReplayResult{}, nil
	}
	result, errRun := provenance.RunShadowReplay(ctx, job, evidence, m.ShadowReplayExecutor(), nil)
	if errStore := m.RecordShadowReplayResult(ctx, result); errStore != nil {
		log.Errorf("traffic: record shadow replay result: %v", errStore)
		if errRun == nil {
			errRun = errStore
		}
	}
	return result, errRun
}

// Enabled reports whether interception is active.
func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// PersistToDiskEnabled reports whether captured entries should be appended to
// the historical traffic log.
func (m *Manager) PersistToDiskEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.persist && strings.TrimSpace(m.logDir) != ""
}

// Rules returns a copy of the current rules for display.
func (m *Manager) Rules() []Rule {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Rule, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, *cloneRuleConfig(r))
	}
	return out
}

// Entries returns up to limit entries with ID greater than after, newest last.
func (m *Manager) Entries(limit int, after uint64) []*Entry {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Entry, 0, len(m.entries))
	for _, e := range m.entries {
		if e.ID > after {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Get returns the entry with the given ID, or nil.
func (m *Manager) Get(id uint64) *Entry {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, e := range m.entries {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// PersistedEntries returns captured entries from the append-only traffic log.
// It is intended for historical management views; live tailing should use Entries.
func (m *Manager) PersistedEntries(limit int, after uint64) []*Entry {
	if m == nil {
		return nil
	}
	path := m.persistedLogPath()
	if path == "" {
		return nil
	}
	entries, _ := m.readDiskEntries(path, limit, after)
	return entries
}

// GetPersisted returns a single entry from the append-only traffic log.
func (m *Manager) GetPersisted(id uint64) *Entry {
	if m == nil || id == 0 {
		return nil
	}
	path := m.persistedLogPath()
	if path == "" {
		return nil
	}
	entries, _ := m.readDiskEntries(path, 0, 0)
	for _, entry := range entries {
		if entry != nil && entry.ID == id {
			return entry
		}
	}
	return nil
}

func (m *Manager) persistedLogPath() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.persist || strings.TrimSpace(m.logDir) == "" {
		return ""
	}
	return filepath.Join(m.logDir, trafficLogFileName)
}

// Clear removes all in-memory entries.
func (m *Manager) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = nil
}

// NextID reserves and returns the next entry sequence number.
func (m *Manager) NextID() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	return m.seq
}

// Record appends an entry to the ring buffer and optionally to disk.
func (m *Manager) Record(e *Entry) {
	if m == nil || e == nil {
		return
	}
	m.mu.Lock()
	m.entries = append(m.entries, e)
	if len(m.entries) > m.maxEntries {
		m.entries = m.entries[len(m.entries)-m.maxEntries:]
	}
	persist := m.persist
	logDir := m.logDir
	m.mu.Unlock()

	if persist && logDir != "" {
		m.appendDisk(logDir, e)
	}
}

func (m *Manager) appendDisk(logDir string, e *Entry) {
	m.diskMu.Lock()
	defer m.diskMu.Unlock()

	data, err := json.Marshal(e)
	if err != nil {
		log.Errorf("traffic: marshal entry: %v", err)
		return
	}
	if errMkdir := os.MkdirAll(logDir, 0o700); errMkdir != nil {
		log.Errorf("traffic: create log directory %s: %v", logDir, errMkdir)
		return
	}
	path := filepath.Join(logDir, trafficLogFileName)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Errorf("traffic: open %s: %v", path, err)
		return
	}
	defer func() {
		if errClose := f.Close(); errClose != nil {
			log.Errorf("traffic: close %s: %v", path, errClose)
		}
	}()
	w := bufio.NewWriter(f)
	if _, errWrite := w.Write(append(data, '\n')); errWrite != nil {
		log.Errorf("traffic: write %s: %v", path, errWrite)
		return
	}
	if errFlush := w.Flush(); errFlush != nil {
		log.Errorf("traffic: flush %s: %v", path, errFlush)
	}
}

func (m *Manager) loadDisk(path string) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "" || m == nil {
		return
	}
	maxEntries := m.currentMaxEntries()
	loaded, maxID := m.readDiskEntries(path, maxEntries, 0)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadedLogPath == path {
		return
	}
	m.entries = mergeEntriesByID(m.entries, loaded, m.maxEntries)
	for _, entry := range m.entries {
		if entry != nil && entry.ID > maxID {
			maxID = entry.ID
		}
	}
	if maxID > m.seq {
		m.seq = maxID
	}
	m.loadedLogPath = path
}

func (m *Manager) readDiskEntries(path string, limit int, after uint64) ([]*Entry, uint64) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "" || m == nil {
		return nil, 0
	}
	if limit < 0 {
		limit = 0
	}
	m.diskMu.Lock()
	defer m.diskMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			m.markDiskLoaded(path)
			return nil, 0
		}
		log.Errorf("traffic: open persisted log %s: %v", path, err)
		return nil, 0
	}
	defer func() {
		if errClose := f.Close(); errClose != nil {
			log.Errorf("traffic: close persisted log %s: %v", path, errClose)
		}
	}()

	loaded := make([]*Entry, 0, max(limit, 0))
	var maxID uint64
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 128<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry Entry
		if errUnmarshal := json.Unmarshal([]byte(line), &entry); errUnmarshal != nil {
			log.Warnf("traffic: skip malformed persisted entry %s:%d: %v", path, lineNo, errUnmarshal)
			continue
		}
		if entry.ID > maxID {
			maxID = entry.ID
		}
		if entry.ID <= after {
			continue
		}
		entryCopy := entry
		loaded = append(loaded, &entryCopy)
		if limit > 0 && len(loaded) > limit {
			loaded = loaded[len(loaded)-limit:]
		}
	}
	if errScan := scanner.Err(); errScan != nil {
		log.Warnf("traffic: read persisted log %s: %v", path, errScan)
	}
	return loaded, maxID
}

func (m *Manager) markDiskLoaded(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadedLogPath = path
}

func (m *Manager) currentMaxEntries() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.maxEntries <= 0 {
		return 500
	}
	return m.maxEntries
}

func mergeEntriesByID(current, loaded []*Entry, maxEntries int) []*Entry {
	if maxEntries <= 0 {
		maxEntries = 500
	}
	combined := make([]*Entry, 0, len(current)+len(loaded))
	seen := make(map[uint64]struct{}, len(current)+len(loaded))
	for _, entry := range current {
		if entry == nil {
			continue
		}
		combined = append(combined, entry)
		seen[entry.ID] = struct{}{}
	}
	for _, entry := range loaded {
		if entry == nil {
			continue
		}
		if _, ok := seen[entry.ID]; ok {
			continue
		}
		combined = append(combined, entry)
		seen[entry.ID] = struct{}{}
	}
	sort.SliceStable(combined, func(i, j int) bool {
		return combined[i].ID < combined[j].ID
	})
	if len(combined) > maxEntries {
		combined = combined[len(combined)-maxEntries:]
	}
	return combined
}

func cloneRuleConfig(r *Rule) *Rule {
	if r == nil {
		return nil
	}
	return &Rule{
		Enabled:       r.Enabled,
		Name:          r.Name,
		Phase:         r.Phase,
		MatchPath:     r.MatchPath,
		MatchMethod:   r.MatchMethod,
		BodyPattern:   r.BodyPattern,
		BodyReplace:   r.BodyReplace,
		SetHeaders:    cloneStringMap(r.SetHeaders),
		RemoveHeaders: cloneStringSlice(r.RemoveHeaders),
	}
}

func cloneRelayVerificationConfig(cfg RelayVerificationConfig) RelayVerificationConfig {
	out := RelayVerificationConfig{
		Required:            cfg.Required,
		MaxClockSkewSeconds: cfg.MaxClockSkewSeconds,
		NonceWindowSeconds:  cfg.NonceWindowSeconds,
	}
	if len(cfg.PublicKeys) > 0 {
		out.PublicKeys = append([]RelayPublicKey(nil), cfg.PublicKeys...)
	}
	return out
}

func cloneShadowReplayConfig(cfg ShadowReplayConfig) ShadowReplayConfig {
	out := ShadowReplayConfig{
		Enabled:         cfg.Enabled,
		CaptureEvidence: cfg.CaptureEvidence,
		PersistResults:  cfg.PersistResults,
		ResultPath:      strings.TrimSpace(cfg.ResultPath),
		PersistEvidence: cfg.PersistEvidence,
		EvidencePath:    strings.TrimSpace(cfg.EvidencePath),
		EvidenceKey:     strings.TrimSpace(cfg.EvidenceKey),
		AsyncWorkers:    normalizedShadowReplayWorkers(cfg.AsyncWorkers),
		Transport:       cfg.Transport,
	}
	if len(cfg.Routes) > 0 {
		out.Routes = make([]provenance.ShadowReplayHTTPRoute, 0, len(cfg.Routes))
		for _, route := range cfg.Routes {
			route.Header = cloneHTTPHeader(route.Header)
			route.ForwardRequestHeaders = append([]string(nil), route.ForwardRequestHeaders...)
			out.Routes = append(out.Routes, route)
		}
	}
	return out
}

func cloneHTTPHeader(header http.Header) http.Header {
	if len(header) == 0 {
		return nil
	}
	out := make(http.Header, len(header))
	for key, values := range header {
		out[key] = append([]string(nil), values...)
	}
	return out
}

func cloneDetectionRuleConfig(r *DetectionRule) *DetectionRule {
	if r == nil {
		return nil
	}
	return &DetectionRule{
		Enabled:     r.Enabled,
		Name:        r.Name,
		Phase:       r.Phase,
		Pattern:     r.Pattern,
		Level:       r.Level,
		Action:      r.Action,
		Category:    r.Category,
		Confidence:  r.Confidence,
		Description: r.Description,
		Builtin:     r.Builtin,
	}
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func cloneStringSlice(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}

// ApplyRequest runs request-phase rules against the body and headers. It
// returns the possibly-rewritten body and whether any change occurred.
func (m *Manager) ApplyRequest(path, method string, headers http.Header, body []byte) ([]byte, bool) {
	if m == nil {
		return body, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	changed := false
	for _, r := range rules {
		if !r.matches(PhaseRequest, path, method) {
			continue
		}
		if newBody, ok := r.rewriteBody(body); ok {
			body = newBody
			changed = true
		}
		if headers != nil && r.applyHeaders(headers) {
			changed = true
		}
	}
	return body, changed
}

// ApplyResponse runs response-phase rules against a complete (non-streaming)
// body and headers. It returns the possibly-rewritten body and whether any
// change occurred.
func (m *Manager) ApplyResponse(path, method string, headers http.Header, body []byte) ([]byte, bool) {
	if m == nil {
		return body, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	changed := false
	for _, r := range rules {
		if !r.matches(PhaseResponse, path, method) {
			continue
		}
		if newBody, ok := r.rewriteBody(body); ok {
			body = newBody
			changed = true
		}
		if headers != nil && r.applyHeaders(headers) {
			changed = true
		}
	}
	return body, changed
}

// ApplyChunk runs response-phase body rewrites against a single streaming
// chunk. Header rules do not apply to chunks.
func (m *Manager) ApplyChunk(path, method string, chunk []byte) ([]byte, bool) {
	if m == nil {
		return chunk, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	changed := false
	for _, r := range rules {
		if !r.matches(PhaseResponse, path, method) {
			continue
		}
		if newChunk, ok := r.rewriteBody(chunk); ok {
			chunk = newChunk
			changed = true
		}
	}
	return chunk, changed
}

// SetRules replaces the rule set at runtime (used by the management API after
// validation). It does not persist to disk.
func (m *Manager) SetRules(rules []Rule) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Rule, 0, len(rules))
	for i := range rules {
		out = append(out, cloneRuleConfig(&rules[i]))
	}
	m.rules = out
}

// SetEnabled toggles interception at runtime.
func (m *Manager) SetEnabled(enabled bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.enabled = enabled
	m.mu.Unlock()
}

// SetDetection replaces the injection-detection toggle and custom rule set at
// runtime. Built-in rules are not stored here; they are merged on each Detect
// call. Custom rules are copied so callers may reuse the slice.
func (m *Manager) SetDetection(enabled bool, rules []DetectionRule) {
	if m == nil {
		return
	}
	out := make([]*DetectionRule, 0, len(rules))
	for i := range rules {
		rule := cloneDetectionRuleConfig(&rules[i])
		rule.Builtin = false
		out = append(out, rule)
	}
	m.mu.Lock()
	m.detectionEnabled = enabled
	m.detectionRules = out
	m.mu.Unlock()
}

// DetectionEnabled reports whether injection detection is active.
func (m *Manager) DetectionEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.detectionEnabled
}

// DetectionRules returns a copy of the custom (config) detection rules for
// display. Built-in rules are exposed separately via BuiltinDetectionRules.
func (m *Manager) DetectionRules() []DetectionRule {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DetectionRule, 0, len(m.detectionRules))
	for _, r := range m.detectionRules {
		out = append(out, *cloneDetectionRuleConfig(r))
	}
	return out
}

// detectionRuleSet returns built-in rules followed by the configured custom
// rules as compiled pointers. Built-in rules are rebuilt per call (cheap) so
// they stay read-only and never leak into config.
func (m *Manager) detectionRuleSet() []*DetectionRule {
	m.mu.RLock()
	custom := m.detectionRules
	m.mu.RUnlock()
	builtin := BuiltinDetectionRules()
	out := make([]*DetectionRule, 0, len(builtin)+len(custom))
	for i := range builtin {
		out = append(out, cloneDetectionRuleConfig(&builtin[i]))
	}
	out = append(out, custom...)
	return out
}

// Detect runs built-in and custom detection rules against a body for one phase.
// It is safe to call even when detection is disabled; callers gate on
// DetectionEnabled to avoid the work.
func (m *Manager) Detect(phase, body string) []Detection {
	if m == nil {
		return nil
	}
	return scanText(m.detectionRuleSet(), phase, body)
}

// HeaderMap converts an http.Header to a plain map for entry storage.
func HeaderMap(h http.Header) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}
