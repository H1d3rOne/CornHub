package review

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	SchemaVersion = "security.review_disposition.v1"

	StatusSafe = "safe"
)

const defaultLimit = 100

var safeTokenPattern = regexp.MustCompile(`[^a-zA-Z0-9._:-]+`)

// Disposition records an operator decision for a digest-only review item.
type Disposition struct {
	SchemaVersion     string            `json:"schema_version"`
	DispositionID     string            `json:"disposition_id"`
	Kind              string            `json:"kind"`
	ItemID            string            `json:"item_id"`
	Status            string            `json:"status"`
	Reason            string            `json:"reason,omitempty"`
	Actor             string            `json:"actor"`
	ProviderID        string            `json:"provider_id,omitempty"`
	AlertID           string            `json:"alert_id,omitempty"`
	AuditEventID      string            `json:"audit_event_id,omitempty"`
	RequestID         string            `json:"request_id,omitempty"`
	TrafficID         string            `json:"traffic_id,omitempty"`
	ShadowReplayJobID string            `json:"shadow_replay_job_id,omitempty"`
	RequestDigest     string            `json:"request_digest,omitempty"`
	ResponseDigest    string            `json:"response_digest,omitempty"`
	ReviewReasons     []string          `json:"review_reasons,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// MarkOptions controls a disposition mutation.
type MarkOptions struct {
	Now time.Time
}

// ListOptions filters stored dispositions.
type ListOptions struct {
	Kind   string
	Status string
	Limit  int
}

// Store is the review disposition storage contract.
type Store interface {
	MarkSafe(disposition Disposition, opts MarkOptions) (Disposition, error)
	List(opts ListOptions) []Disposition
	Get(kind, itemID string) (Disposition, bool)
	Len() int
}

var (
	defaultStoreMu sync.RWMutex
	defaultStore   Store = NewMemoryStore()
)

// DefaultStore returns the process-local review disposition store.
func DefaultStore() Store {
	defaultStoreMu.RLock()
	defer defaultStoreMu.RUnlock()
	return defaultStore
}

// SetDefaultStore replaces the process-local review disposition store and
// returns the previous store. Passing nil installs a fresh memory store.
func SetDefaultStore(store Store) Store {
	if store == nil {
		store = NewMemoryStore()
	}
	defaultStoreMu.Lock()
	defer defaultStoreMu.Unlock()
	previous := defaultStore
	defaultStore = store
	return previous
}

// MemoryStore keeps review disposition state in memory.
type MemoryStore struct {
	mu    sync.RWMutex
	items map[string]Disposition
	order []string
}

// NewMemoryStore creates an empty in-memory review disposition store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: map[string]Disposition{}}
}

// MarkSafe stores or updates a safe/false-positive disposition.
func (s *MemoryStore) MarkSafe(disposition Disposition, opts MarkOptions) (Disposition, error) {
	if s == nil {
		return Disposition{}, errors.New("review store is nil")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	disposition = normalizeDisposition(disposition, now)
	if disposition.Kind == "" || disposition.ItemID == "" {
		return Disposition{}, errors.New("kind and item_id are required")
	}
	key := dispositionKey(disposition.Kind, disposition.ItemID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.items[key]; ok {
		disposition.CreatedAt = existing.CreatedAt
	} else {
		s.order = append(s.order, key)
	}
	s.items[key] = disposition
	return disposition, nil
}

// List returns newest-first dispositions matching opts.
func (s *MemoryStore) List(opts ListOptions) []Disposition {
	if s == nil {
		return nil
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > 1000 {
		limit = 1000
	}
	kind := normalizeToken(opts.Kind, 64)
	status := normalizeToken(opts.Status, 32)

	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Disposition, 0, minInt(limit, len(s.order)))
	for i := len(s.order) - 1; i >= 0; i-- {
		item, ok := s.items[s.order[i]]
		if !ok {
			continue
		}
		if kind != "" && item.Kind != kind {
			continue
		}
		if status != "" && item.Status != status {
			continue
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// Get returns one disposition by kind and item id.
func (s *MemoryStore) Get(kind, itemID string) (Disposition, bool) {
	if s == nil {
		return Disposition{}, false
	}
	key := dispositionKey(kind, itemID)
	if key == "" {
		return Disposition{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[key]
	return item, ok
}

// Len returns the number of stored dispositions.
func (s *MemoryStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.items)
}

func normalizeDisposition(input Disposition, now time.Time) Disposition {
	input.SchemaVersion = SchemaVersion
	input.Kind = normalizeToken(input.Kind, 64)
	input.ItemID = normalizeToken(input.ItemID, 160)
	input.Status = StatusSafe
	input.Actor = firstNonEmpty(normalizeToken(input.Actor, 64), "management")
	input.ProviderID = normalizeToken(input.ProviderID, 160)
	input.AlertID = normalizeToken(input.AlertID, 160)
	input.AuditEventID = normalizeToken(input.AuditEventID, 160)
	input.RequestID = normalizeToken(input.RequestID, 160)
	input.TrafficID = normalizeToken(input.TrafficID, 64)
	input.ShadowReplayJobID = normalizeToken(input.ShadowReplayJobID, 160)
	input.RequestDigest = normalizeDigest(input.RequestDigest)
	input.ResponseDigest = normalizeDigest(input.ResponseDigest)
	input.Reason = truncate(redact.Text(strings.TrimSpace(input.Reason)), 512)
	input.ReviewReasons = normalizeStringList(input.ReviewReasons, 32, 24)
	input.Metadata = normalizeMetadata(input.Metadata)
	input.DispositionID = "review-" + redact.Fingerprint(input.Kind+"|"+input.ItemID)
	if input.CreatedAt.IsZero() {
		input.CreatedAt = now
	}
	input.UpdatedAt = now
	return input
}

func normalizeMetadata(input map[string]string) map[string]string {
	if len(input) == 0 {
		return nil
	}
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make(map[string]string, minInt(16, len(keys)))
	for _, key := range keys {
		if len(out) >= 16 {
			break
		}
		normalKey := normalizeToken(key, 64)
		if normalKey == "" {
			continue
		}
		value := truncate(redact.Text(strings.TrimSpace(input[key])), 160)
		if value == "" {
			continue
		}
		out[normalKey] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeStringList(values []string, maxItems int, maxLen int) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, minInt(maxItems, len(values)))
	for _, value := range values {
		if len(out) >= maxItems {
			break
		}
		value = normalizeToken(value, maxLen)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func normalizeDigest(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = redact.Text(value)
	return truncate(safeTokenPattern.ReplaceAllString(value, "_"), 96)
}

func normalizeToken(value string, maxLen int) string {
	value = strings.TrimSpace(redact.Text(value))
	if value == "" {
		return ""
	}
	value = safeTokenPattern.ReplaceAllString(value, "_")
	value = strings.Trim(value, "_.:-")
	return truncate(value, maxLen)
}

func dispositionKey(kind, itemID string) string {
	kind = normalizeToken(kind, 64)
	itemID = normalizeToken(itemID, 160)
	if kind == "" || itemID == "" {
		return ""
	}
	return kind + ":" + itemID
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func truncate(value string, maxLen int) string {
	if maxLen <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= maxLen {
		return value
	}
	return string(runes[:maxLen])
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
