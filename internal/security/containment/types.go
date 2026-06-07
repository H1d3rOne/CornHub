package containment

import "time"

const (
	ScopeClientKey          = "client_key"
	ScopeTenant             = "tenant"
	ScopeProviderCredential = "provider_credential"
	ScopeModel              = "model"
	ScopeRoute              = "route"
	ScopeGlobal             = "global"
)

const (
	StateActive   = "active"
	StateReleased = "released"
	StateExpired  = "expired"
)

const (
	ActionDenyNewRequests = "deny_new_requests"
	ActionDenyEgress      = "deny_egress"
	ActionSuspend         = "suspend"
	ActionStrictMode      = "strict_mode"
	ActionMonitorOnly     = "monitor_only"
)

// State is the runtime containment contract. Runtime containment should be an
// atomic PDP input first; config persistence may happen asynchronously.
type State struct {
	ContainmentID string    `json:"containment_id"`
	ScopeType     string    `json:"scope_type"`
	ScopeID       string    `json:"scope_id"`
	Action        string    `json:"action"`
	State         string    `json:"state"`
	Reason        string    `json:"reason"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	SourceEventID string    `json:"source_event_id"`
	SourceAlertID string    `json:"source_alert_id"`
	ReleasedBy    string    `json:"released_by,omitempty"`
	ReleasedAt    time.Time `json:"released_at,omitempty"`
	AuditID       string    `json:"audit_id"`
}

// ActiveAt reports whether this containment state should affect PDP decisions
// at the supplied time.
func (s State) ActiveAt(now time.Time) bool {
	if s.State != StateActive {
		return false
	}
	if s.ExpiresAt.IsZero() {
		return true
	}
	return now.Before(s.ExpiresAt)
}
