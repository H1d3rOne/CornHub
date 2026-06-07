package audit

import (
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

const SchemaVersion = "security.audit.v1"

const (
	EventRequestStart        = "request_start"
	EventPolicyDecision      = "policy_decision"
	EventProviderAttempt     = "provider_attempt"
	EventProviderEgress      = "provider_egress"
	EventRequestEnd          = "request_end"
	EventDetectorFinding     = "detector_finding"
	EventManagementOperation = "management_operation"
	EventContainment         = "containment_event"
	EventEgressDenied        = "egress_denied"
	EventHostProbe           = "host_probe_event"
)

// Event is the authoritative public security audit schema. Keep this package as
// an audit implementation facade; JSON/API shape lives in contract.AuditEvent.
type Event = contract.AuditEvent

type Identity = contract.AuditIdentity

type DecisionSummary = contract.PolicyDecision

type ProviderAttempt = contract.ProviderAttempt

type EgressSummary = contract.EgressTarget

func New(eventID, eventType string, ts time.Time) Event {
	return Event{
		SchemaVersion:      SchemaVersion,
		AuditSchemaVersion: SchemaVersion,
		EventID:            eventID,
		EventType:          eventType,
		Timestamp:          ts,
		EventTime:          ts,
		IngestTime:         ts,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
	}
}
