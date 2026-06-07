package audit

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const DefaultCapacity = 1024

// ListOptions filters audit events returned from an in-memory sink snapshot.
type ListOptions struct {
	EventType   string
	Outcome     string
	Severity    string
	ProviderID  string
	RequestID   string
	TenantID    string
	ProjectID   string
	ClientKeyID string
	Resource    string
	Operation   string
	Limit       int
}

// Bus records redacted security audit events. Implementations must store and
// return contract.AuditEvent only; helper schemas must not cross this boundary.
type Bus interface {
	Publish(event contract.AuditEvent)
	List(opts ListOptions) []contract.AuditEvent
	Get(eventID string) (contract.AuditEvent, bool)
	Len() int
}

// Ring is a bounded in-memory audit bus for the security MVP.
type Ring struct {
	mu       sync.RWMutex
	capacity int
	events   []contract.AuditEvent
	next     int
	full     bool
}

// Default is the process-local security audit bus used before persistent sinks
// are wired.
var Default Bus = NewRing(DefaultCapacity)

// NewRing creates a bounded in-memory audit ring. Non-positive capacities use
// DefaultCapacity.
func NewRing(capacity int) *Ring {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Ring{capacity: capacity, events: make([]contract.AuditEvent, capacity)}
}

// Publish appends an audit event. Events without explicit redaction state are
// forced to safe defaults, and retained events are normalized through the public
// security contract JSON marshaler so management APIs cannot become raw log dumps.
func (r *Ring) Publish(event contract.AuditEvent) {
	if r == nil {
		return
	}
	event = normalizeEvent(event)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.events[r.next] = event
	r.next = (r.next + 1) % r.capacity
	if r.next == 0 {
		r.full = true
	}
}

// List returns a newest-first snapshot matching opts.
func (r *Ring) List(opts ListOptions) []contract.AuditEvent {
	if r == nil {
		return nil
	}
	if opts.Limit <= 0 || opts.Limit > r.capacity {
		opts.Limit = r.capacity
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]contract.AuditEvent, 0, minInt(opts.Limit, r.lenLocked()))
	for _, event := range r.snapshotNewestLocked() {
		if !matches(event, opts) {
			continue
		}
		out = append(out, event)
		if len(out) >= opts.Limit {
			break
		}
	}
	return out
}

// Get returns an event by event_id.
func (r *Ring) Get(eventID string) (contract.AuditEvent, bool) {
	if r == nil || strings.TrimSpace(eventID) == "" {
		return contract.AuditEvent{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, event := range r.snapshotNewestLocked() {
		if event.EventID == eventID {
			return event, true
		}
	}
	return contract.AuditEvent{}, false
}

// Len returns the number of currently retained events.
func (r *Ring) Len() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lenLocked()
}

func (r *Ring) lenLocked() int {
	if r.full {
		return r.capacity
	}
	return r.next
}

func (r *Ring) snapshotNewestLocked() []contract.AuditEvent {
	count := r.lenLocked()
	out := make([]contract.AuditEvent, 0, count)
	for i := 0; i < count; i++ {
		idx := r.next - 1 - i
		if idx < 0 {
			idx += r.capacity
		}
		out = append(out, r.events[idx])
	}
	return out
}

func normalizeEvent(event contract.AuditEvent) contract.AuditEvent {
	if event.SchemaVersion == "" {
		event.SchemaVersion = SchemaVersion
	}
	if event.AuditSchemaVersion == "" {
		event.AuditSchemaVersion = SchemaVersion
	}
	now := time.Now().UTC()
	if event.Timestamp.IsZero() {
		event.Timestamp = now
	}
	if event.EventTime.IsZero() {
		event.EventTime = event.Timestamp
	}
	if event.IngestTime.IsZero() {
		event.IngestTime = now
	}
	if event.RedactionStatus == "" {
		event.RedactionStatus = "redacted"
	}
	event.Resource = sanitizeEventText(event.Resource)
	event.Operation = sanitizeEventText(event.Operation)
	event.AlertKey = sanitizeEventText(event.AlertKey)
	event.DedupeKey = sanitizeEventText(event.DedupeKey)
	if event.RedactionSummary == nil {
		event.RedactionSummary = &contract.RedactionSummary{
			Applied:           true,
			Count:             len(event.Redactions),
			PolicyID:          "builtin-redaction",
			ContainsSensitive: event.ContainsSensitive,
		}
	}
	event.RawAvailable = false
	clearRawEvidenceRefs(&event)

	data, err := json.Marshal(event)
	if err != nil {
		return event
	}
	data = sanitizeEventJSON(data)
	var redacted contract.AuditEvent
	if err := json.Unmarshal(data, &redacted); err != nil {
		return event
	}
	redacted.RawAvailable = false
	clearRawEvidenceRefs(&redacted)
	return redacted
}

func sanitizeEventJSON(data []byte) []byte {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return data
	}
	sanitized := sanitizeJSONValue(value)
	out, err := json.Marshal(sanitized)
	if err != nil {
		return data
	}
	return out
}

func sanitizeJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			typed[key] = sanitizeJSONValue(child)
		}
		return typed
	case []any:
		for i, child := range typed {
			typed[i] = sanitizeJSONValue(child)
		}
		return typed
	case string:
		return sanitizeEventText(typed)
	default:
		return value
	}
}

func sanitizeEventText(value string) string {
	if strings.Contains(value, "://") {
		value = redact.URLQuery(value)
	}
	return redact.Text(value)
}

func clearRawEvidenceRefs(event *contract.AuditEvent) {
	if event == nil {
		return
	}
	event.RawEvidenceRef = ""
	if event.Evidence != nil {
		evidence := *event.Evidence
		evidence.RawEvidenceRef = ""
		event.Evidence = &evidence
	}
	if event.RedactedEvidence != nil {
		evidence := *event.RedactedEvidence
		evidence.RawEvidenceRef = ""
		event.RedactedEvidence = &evidence
	}
}

func matches(event contract.AuditEvent, opts ListOptions) bool {
	if opts.EventType != "" && event.EventType != opts.EventType {
		return false
	}
	if opts.Outcome != "" && string(event.Outcome) != opts.Outcome && event.FinalOutcome != opts.Outcome {
		return false
	}
	if opts.Severity != "" && event.Severity != opts.Severity {
		return false
	}
	if opts.RequestID != "" && !matchesAny(opts.RequestID, event.RequestID, contextValue(event.Context, func(ctx *contract.SecurityEnvelope) string { return ctx.RequestID }), providerAttemptValue(event.ProviderAttempt, func(attempt *contract.ProviderAttempt) string { return attempt.RequestID })) {
		return false
	}
	if opts.ProviderID != "" && !matchesAny(opts.ProviderID, contextValue(event.Context, func(ctx *contract.SecurityEnvelope) string { return ctx.ProviderID }), providerAttemptValue(event.ProviderAttempt, func(attempt *contract.ProviderAttempt) string { return attempt.ProviderID }), egressTargetValue(event.EgressTarget, func(target *contract.EgressTarget) string { return target.ProviderID }), egressTargetValue(providerAttemptEgress(event.ProviderAttempt), func(target *contract.EgressTarget) string { return target.ProviderID })) {
		return false
	}
	if opts.TenantID != "" && !matchesAny(opts.TenantID, identityValue(event.Identity, func(identity *contract.AuditIdentity) string { return identity.TenantID }), contextValue(event.Context, func(ctx *contract.SecurityEnvelope) string { return ctx.TenantID })) {
		return false
	}
	if opts.ProjectID != "" && !matchesAny(opts.ProjectID, identityValue(event.Identity, func(identity *contract.AuditIdentity) string { return identity.ProjectID }), contextValue(event.Context, func(ctx *contract.SecurityEnvelope) string { return ctx.ProjectID })) {
		return false
	}
	if opts.ClientKeyID != "" && !matchesAny(opts.ClientKeyID, identityValue(event.Identity, func(identity *contract.AuditIdentity) string { return identity.ClientKeyID }), contextValue(event.Context, func(ctx *contract.SecurityEnvelope) string { return ctx.ClientKeyID })) {
		return false
	}
	if opts.Resource != "" && event.Resource != opts.Resource {
		return false
	}
	if opts.Operation != "" && event.Operation != opts.Operation {
		return false
	}
	return true
}

func matchesAny(want string, values ...string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func identityValue(identity *contract.AuditIdentity, getter func(*contract.AuditIdentity) string) string {
	if identity == nil {
		return ""
	}
	return getter(identity)
}

func contextValue(ctx *contract.SecurityEnvelope, getter func(*contract.SecurityEnvelope) string) string {
	if ctx == nil {
		return ""
	}
	return getter(ctx)
}

func providerAttemptValue(attempt *contract.ProviderAttempt, getter func(*contract.ProviderAttempt) string) string {
	if attempt == nil {
		return ""
	}
	return getter(attempt)
}

func providerAttemptEgress(attempt *contract.ProviderAttempt) *contract.EgressTarget {
	if attempt == nil {
		return nil
	}
	return attempt.EgressTarget
}

func egressTargetValue(target *contract.EgressTarget, getter func(*contract.EgressTarget) string) string {
	if target == nil {
		return ""
	}
	return getter(target)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
