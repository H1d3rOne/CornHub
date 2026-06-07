package alert

import "time"

const (
	SchemaVersion = "security.alert.v1"

	StatusOpen         = "open"
	StatusAcknowledged = "acknowledged"
	StatusResolved     = "resolved"
	StatusSuppressed   = "suppressed"

	DeliveryStatusDisabled           = "disabled"
	DeliveryStatusDelivered          = "delivered"
	DeliveryStatusFailed             = "failed"
	DeliveryStatusCooldownSuppressed = "cooldown_suppressed"
	DeliveryStatusInvalidTarget      = "invalid_target"
)

// Alert is a redacted triage record derived from audit events and detector findings.
type Alert struct {
	SchemaVersion      string            `json:"schema_version"`
	AlertID            string            `json:"alert_id"`
	Type               string            `json:"type"`
	Source             string            `json:"source"`
	Severity           string            `json:"severity"`
	Status             string            `json:"status"`
	Title              string            `json:"title"`
	Message            string            `json:"message,omitempty"`
	AuditEventID       string            `json:"audit_event_id,omitempty"`
	HostProbeFindingID string            `json:"host_probe_finding_id,omitempty"`
	RequestID          string            `json:"request_id,omitempty"`
	ProviderID         string            `json:"provider_id,omitempty"`
	Resource           string            `json:"resource,omitempty"`
	Operation          string            `json:"operation,omitempty"`
	AlertKey           string            `json:"alert_key,omitempty"`
	DedupeKey          string            `json:"dedupe_key,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	Labels             []string          `json:"labels,omitempty"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
	AcknowledgedAt     *time.Time        `json:"acknowledged_at,omitempty"`
	ResolvedAt         *time.Time        `json:"resolved_at,omitempty"`
	SuppressedUntil    *time.Time        `json:"suppressed_until,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	Delivery           DeliveryState     `json:"delivery"`
}

// DeliveryState summarizes non-local alert delivery without exposing webhook secrets.
type DeliveryState struct {
	WebhookEnabled bool       `json:"webhook_enabled"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	LastAttemptAt  *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	CooldownUntil  *time.Time `json:"cooldown_until,omitempty"`
	ErrorClass     string     `json:"error_class,omitempty"`
	Target         string     `json:"target,omitempty"`
}

// ListOptions filters alerts returned by a store.
type ListOptions struct {
	Status     string
	Severity   string
	Source     string
	AlertType  string
	AuditEvent string
	Limit      int
	Now        time.Time
}

// PatchOptions updates alert triage state.
type PatchOptions struct {
	Status          string
	Reason          string
	SilenceSeconds  int64
	SuppressedUntil time.Time
	Now             time.Time
}

// Config controls alert history and non-local delivery.
type Config struct {
	MaxEvents int
	Webhook   WebhookConfig
}

// WebhookConfig controls optional redacted webhook delivery.
type WebhookConfig struct {
	Enabled  bool
	URL      string
	Cooldown time.Duration
}

// DispatcherStatus is a safe management summary for webhook delivery state.
type DispatcherStatus struct {
	WebhookEnabled  bool       `json:"webhook_enabled"`
	WebhookTarget   string     `json:"webhook_target,omitempty"`
	CooldownSeconds int        `json:"cooldown_seconds"`
	LastAttemptAt   *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	CooldownUntil   *time.Time `json:"cooldown_until,omitempty"`
	LastStatus      string     `json:"last_status,omitempty"`
	LastErrorClass  string     `json:"last_error_class,omitempty"`
}

// Store is a bounded redacted alert history and triage state store.
type Store interface {
	Publish(alert Alert) Alert
	List(opts ListOptions) []Alert
	Get(alertID string) (Alert, bool)
	Patch(alertID string, opts PatchOptions) (Alert, bool)
	Len() int
	Count(ListOptions) int
}
