package alert

import (
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const DefaultCapacity = 1024

var (
	defaultMu    sync.RWMutex
	defaultStore Store = NewMemoryStore(DefaultCapacity)
)

// DefaultStore returns the process-local alert store.
func DefaultStore() Store {
	defaultMu.RLock()
	store := defaultStore
	defaultMu.RUnlock()
	if store != nil {
		return store
	}
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultStore == nil {
		defaultStore = NewMemoryStore(DefaultCapacity)
	}
	return defaultStore
}

// SetDefaultStore replaces the process-local alert store and returns the installed store.
func SetDefaultStore(store Store) Store {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if store == nil {
		store = NewMemoryStore(DefaultCapacity)
	}
	defaultStore = store
	return defaultStore
}

// MemoryStore is a bounded newest-first in-memory alert history.
type MemoryStore struct {
	mu       sync.RWMutex
	capacity int
	order    []string
	items    map[string]Alert
}

// NewMemoryStore creates a bounded in-memory alert store.
func NewMemoryStore(capacity int) *MemoryStore {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &MemoryStore{capacity: capacity, items: make(map[string]Alert, capacity)}
}

// Publish stores a normalized redacted alert.
func (s *MemoryStore) Publish(input Alert) Alert {
	if s == nil {
		return normalizeAlert(input)
	}
	alert := normalizeAlert(input)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.items[alert.AlertID]; !exists {
		s.order = append([]string{alert.AlertID}, s.order...)
	} else {
		s.removeOrderLocked(alert.AlertID)
		s.order = append([]string{alert.AlertID}, s.order...)
	}
	s.items[alert.AlertID] = alert
	for len(s.order) > s.capacity {
		oldest := s.order[len(s.order)-1]
		delete(s.items, oldest)
		s.order = s.order[:len(s.order)-1]
	}
	return alert
}

// List returns newest-first alerts matching opts.
func (s *MemoryStore) List(opts ListOptions) []Alert {
	if s == nil {
		return nil
	}
	if opts.Limit <= 0 || opts.Limit > s.capacity {
		opts.Limit = s.capacity
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Alert, 0, minInt(opts.Limit, len(s.order)))
	for _, id := range s.order {
		item, ok := s.items[id]
		if !ok || !matches(item, opts) {
			continue
		}
		out = append(out, item)
		if len(out) >= opts.Limit {
			break
		}
	}
	return out
}

// Get returns one alert by id.
func (s *MemoryStore) Get(alertID string) (Alert, bool) {
	if s == nil || strings.TrimSpace(alertID) == "" {
		return Alert{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[strings.TrimSpace(alertID)]
	return item, ok
}

// Patch updates the triage state for one alert.
func (s *MemoryStore) Patch(alertID string, opts PatchOptions) (Alert, bool) {
	if s == nil || strings.TrimSpace(alertID) == "" {
		return Alert{}, false
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[strings.TrimSpace(alertID)]
	if !ok {
		return Alert{}, false
	}
	status := normalizeStatus(opts.Status)
	if status != "" {
		item.Status = status
		switch status {
		case StatusAcknowledged:
			item.AcknowledgedAt = &now
		case StatusResolved:
			item.ResolvedAt = &now
		case StatusSuppressed:
			until := opts.SuppressedUntil
			if until.IsZero() && opts.SilenceSeconds > 0 {
				until = now.Add(time.Duration(opts.SilenceSeconds) * time.Second)
			}
			if !until.IsZero() {
				item.SuppressedUntil = &until
			}
		case StatusOpen:
			item.AcknowledgedAt = nil
			item.ResolvedAt = nil
			item.SuppressedUntil = nil
		}
	}
	if reason := sanitizeString(opts.Reason); reason != "" {
		item.Reason = reason
	}
	item.UpdatedAt = now
	s.items[item.AlertID] = item
	return item, true
}

func (s *MemoryStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

func (s *MemoryStore) Count(opts ListOptions) int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, id := range s.order {
		item, ok := s.items[id]
		if ok && matches(item, opts) {
			count++
		}
	}
	return count
}

func (s *MemoryStore) removeOrderLocked(alertID string) {
	for i, id := range s.order {
		if id == alertID {
			s.order = append(s.order[:i], s.order[i+1:]...)
			return
		}
	}
}

func normalizeAlert(input Alert) Alert {
	now := input.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	input.SchemaVersion = SchemaVersion
	if strings.TrimSpace(input.AlertID) == "" {
		seed := strings.Join([]string{input.Type, input.Source, input.AuditEventID, input.HostProbeFindingID, input.AlertKey, now.Format(time.RFC3339Nano)}, "|")
		input.AlertID = "alert-" + redact.Fingerprint(seed)
	}
	input.AlertID = strings.TrimSpace(input.AlertID)
	input.Type = sanitizeString(input.Type)
	if input.Type == "" {
		input.Type = "security_event"
	}
	input.Source = sanitizeString(input.Source)
	if input.Source == "" {
		input.Source = "security"
	}
	input.Severity = normalizeSeverity(input.Severity)
	input.Status = normalizeStatus(input.Status)
	if input.Status == "" {
		input.Status = StatusOpen
	}
	input.Title = sanitizeString(input.Title)
	if input.Title == "" {
		input.Title = "Security alert"
	}
	input.Message = sanitizeString(input.Message)
	input.AuditEventID = sanitizeString(input.AuditEventID)
	input.HostProbeFindingID = sanitizeString(input.HostProbeFindingID)
	input.RequestID = sanitizeString(input.RequestID)
	input.ProviderID = sanitizeString(input.ProviderID)
	input.Resource = sanitizeString(input.Resource)
	input.Operation = sanitizeString(input.Operation)
	input.AlertKey = sanitizeString(input.AlertKey)
	input.DedupeKey = sanitizeString(input.DedupeKey)
	input.Reason = sanitizeString(input.Reason)
	input.Metadata = sanitizeMetadata(input.Metadata)
	input.Labels = sanitizeList(input.Labels)
	input.CreatedAt = now
	if input.UpdatedAt.IsZero() {
		input.UpdatedAt = now
	}
	input.Delivery.Target = sanitizeWebhookTarget(input.Delivery.Target)
	input.Delivery.Status = sanitizeString(input.Delivery.Status)
	input.Delivery.ErrorClass = sanitizeString(input.Delivery.ErrorClass)
	return input
}

func normalizeStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "open":
		return strings.ToLower(strings.TrimSpace(status))
	case "ack", "acknowledge", StatusAcknowledged:
		return StatusAcknowledged
	case "resolve", StatusResolved:
		return StatusResolved
	case "silence", "silent", "suppress", StatusSuppressed:
		return StatusSuppressed
	default:
		return ""
	}
}

func normalizeSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high", "medium", "low", "warning", "info", "notice":
		return strings.ToLower(strings.TrimSpace(severity))
	default:
		return "warning"
	}
}

func matches(item Alert, opts ListOptions) bool {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if opts.Status != "" && !strings.EqualFold(item.Status, normalizeStatus(opts.Status)) {
		return false
	}
	if opts.Severity != "" && !strings.EqualFold(item.Severity, opts.Severity) {
		return false
	}
	if opts.Source != "" && !strings.EqualFold(item.Source, opts.Source) {
		return false
	}
	if opts.AlertType != "" && !strings.EqualFold(item.Type, opts.AlertType) {
		return false
	}
	if opts.AuditEvent != "" && item.AuditEventID != opts.AuditEvent {
		return false
	}
	return true
}

func sanitizeMetadata(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		key = sanitizeString(key)
		if key == "" || metadataKeySensitive(key) {
			continue
		}
		out[key] = sanitizeString(value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func metadataKeySensitive(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{"authorization", "api_key", "apikey", "token", "secret", "password", "cookie", "private_key", "prompt", "request_body", "response_body"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func sanitizeList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = sanitizeString(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeString(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		value = redact.URLQuery(value)
	}
	return redact.Text(value)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
