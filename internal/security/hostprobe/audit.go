package hostprobe

import (
	"context"
	"strconv"
	"strings"
	"time"

	securityalert "github.com/H1d3rOne/CornHub/v7/internal/security/alert"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

func publishFinding(ctx context.Context, bus securityaudit.Bus, finding Finding, observedAt time.Time) contract.AuditEvent {
	_ = ctx
	if bus == nil {
		bus = securityaudit.Default
	}
	if bus == nil {
		return contract.AuditEvent{}
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	metadata := findingAuditMetadata(finding)
	detector := "host_egress"
	detectorID := "hostprobe.process_egress"
	if finding.Operation != "" {
		detector = "host_activity"
		detectorID = "hostprobe.suspicious_activity"
	}
	contractFinding := contract.DetectorFinding{
		FindingID:  finding.FindingID,
		Source:     "hostprobe",
		Detector:   detector,
		DetectorID: detectorID,
		RuleID:     finding.RuleID,
		RuleName:   finding.RuleID,
		Phase:      "host",
		Stage:      contract.PEPStage("hostguard"),
		Level:      finding.Severity,
		Severity:   finding.Severity,
		ActionHint: finding.ActionHint,
		Message:    finding.Message,
		Labels:     append([]string(nil), finding.Labels...),
		Metadata:   metadata,
	}
	event := contract.AuditEvent{
		SchemaVersion:      securityaudit.SchemaVersion,
		AuditSchemaVersion: securityaudit.SchemaVersion,
		EventID:            "hostprobe-" + finding.FindingID + "-" + strconv.FormatInt(observedAt.UnixNano(), 10),
		EventType:          securityaudit.EventHostProbe,
		Timestamp:          observedAt,
		EventTime:          observedAt,
		Severity:           finding.Severity,
		Outcome:            contract.AuditOutcomeFlagged,
		FinalOutcome:       string(contract.AuditOutcomeFlagged),
		Findings:           []contract.DetectorFinding{contractFinding},
		Resource:           findingResource(finding),
		Operation:          "hostprobe.scan",
		AlertKey:           finding.Key,
		DedupeKey:          finding.Key,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Metadata: contract.SecurityMetadata{
			"source":      "hostprobe",
			"rule":        finding.RuleID,
			"action_hint": finding.ActionHint,
			"operation":   strings.TrimSpace(finding.Operation),
		},
	}
	for key, value := range metadata {
		if _, exists := event.Metadata[key]; !exists {
			event.Metadata[key] = value
		}
	}
	bus.Publish(event)
	publishFindingAlert(ctx, event, finding, metadata)
	return event
}

func findingAuditMetadata(finding Finding) contract.SecurityMetadata {
	if finding.Operation != "" || finding.Process.Command != "" {
		process := finding.Process
		return contract.SecurityMetadata{
			"process":           normalizeProcessName(process.Command),
			"pid":               strconv.Itoa(process.PID),
			"ppid":              strconv.Itoa(process.PPID),
			"operation":         strings.TrimSpace(finding.Operation),
			"http_method":       strings.ToUpper(strings.TrimSpace(finding.Method)),
			"target_scheme":     strings.ToLower(strings.TrimSpace(finding.TargetScheme)),
			"target_host":       normalizeHost(finding.TargetHost),
			"target_port":       strings.TrimSpace(finding.TargetPort),
			"target_scope":      strings.TrimSpace(finding.TargetScope),
			"sensitive_classes": strings.Join(finding.SensitiveClasses, ","),
		}
	}
	conn := finding.Connection
	return contract.SecurityMetadata{
		"process":      normalizeProcessName(conn.Command),
		"pid":          strconv.Itoa(conn.PID),
		"protocol":     strings.ToLower(strings.TrimSpace(conn.Protocol)),
		"remote_host":  normalizeHost(conn.RemoteHost),
		"remote_port":  strings.TrimSpace(conn.RemotePort),
		"remote_scope": strings.TrimSpace(conn.RemoteScope),
	}
}

func findingResource(finding Finding) string {
	if finding.Operation != "" || finding.Process.Command != "" {
		return activityResource(finding)
	}
	return connectionResource(finding.Connection)
}

func publishFindingAlert(ctx context.Context, event contract.AuditEvent, finding Finding, metadata contract.SecurityMetadata) {
	if event.EventID == "" || finding.FindingID == "" {
		return
	}
	alertMetadata := make(map[string]string, len(metadata)+3)
	alertMetadata["rule_id"] = finding.RuleID
	alertMetadata["action_hint"] = finding.ActionHint
	alertMetadata["operation"] = strings.TrimSpace(finding.Operation)
	for key, value := range metadata {
		alertMetadata[key] = value
	}
	securityalert.Publish(ctx, securityalert.Alert{
		Type:               "host_probe_finding",
		Source:             "hostprobe",
		Severity:           finding.Severity,
		Title:              hostProbeAlertTitle(finding),
		Message:            finding.Message,
		AuditEventID:       event.EventID,
		HostProbeFindingID: finding.FindingID,
		RequestID:          event.RequestID,
		Resource:           event.Resource,
		Operation:          event.Operation,
		AlertKey:           finding.Key,
		DedupeKey:          finding.Key,
		Labels:             finding.Labels,
		Metadata:           alertMetadata,
		CreatedAt:          event.Timestamp,
		UpdatedAt:          event.Timestamp,
	})
}

func hostProbeAlertTitle(finding Finding) string {
	rule := strings.TrimSpace(finding.RuleID)
	if rule == "" {
		rule = "host_probe_finding"
	}
	process := ""
	if finding.Operation != "" || finding.Process.Command != "" {
		process = normalizeProcessName(finding.Process.Command)
	} else {
		process = normalizeProcessName(finding.Connection.Command)
	}
	if process == "" {
		return "Host Probe: " + rule
	}
	return "Host Probe: " + rule + " from " + process
}

func publishScanError(ctx context.Context, bus securityaudit.Bus, err error) {
	_ = ctx
	if err == nil {
		return
	}
	if bus == nil {
		bus = securityaudit.Default
	}
	if bus == nil {
		return
	}
	now := time.Now().UTC()
	event := contract.AuditEvent{
		SchemaVersion:        securityaudit.SchemaVersion,
		AuditSchemaVersion:   securityaudit.SchemaVersion,
		EventID:              "hostprobe-scan-error-" + strconv.FormatInt(now.UnixNano(), 10),
		EventType:            securityaudit.EventHostProbe,
		Timestamp:            now,
		EventTime:            now,
		Severity:             "warning",
		Outcome:              contract.AuditOutcomeFailure,
		FinalOutcome:         string(contract.AuditOutcomeFailure),
		Resource:             "host/probe",
		Operation:            "hostprobe.scan",
		AlertKey:             "hostprobe.scan_error",
		DedupeKey:            "hostprobe.scan_error",
		RedactionStatus:      "redacted",
		RawAvailable:         false,
		ErrorClass:           "host_probe_scan_failed",
		RedactedErrorMessage: err.Error(),
		Metadata: contract.SecurityMetadata{
			"source": "hostprobe",
		},
	}
	bus.Publish(event)
}
