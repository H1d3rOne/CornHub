package management

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/hostprobe"
	"github.com/gin-gonic/gin"
)

const (
	securityHostProbeSchemaVersion         = "security.host_probe.v1"
	securityHostProbeFindingsSchemaVersion = "security.host_probe_findings.v1"
)

type securityHostProbeSummaryResponse struct {
	SchemaVersion         string         `json:"schema_version"`
	Enabled               bool           `json:"enabled"`
	HealthStatus          string         `json:"health_status"`
	Mode                  string         `json:"mode"`
	InspectProcessArgs    bool           `json:"inspect_process_args"`
	IntervalSeconds       int            `json:"interval_seconds"`
	CommandTimeoutSeconds int            `json:"command_timeout_seconds"`
	DedupeSeconds         int            `json:"dedupe_seconds"`
	MaxEvents             int            `json:"max_events"`
	DenyPrivateNetwork    bool           `json:"deny_private_network"`
	DenyMetadata          bool           `json:"deny_metadata"`
	DenyUnregistered      bool           `json:"deny_unregistered"`
	AllowedHosts          int            `json:"allowed_hosts"`
	AllowedProcesses      int            `json:"allowed_processes"`
	HighRiskProcesses     int            `json:"high_risk_processes"`
	AlertSound            bool           `json:"alert_sound"`
	AlertCooldownSeconds  int            `json:"alert_sound_cooldown_seconds"`
	SampleLimit           int            `json:"sample_limit"`
	WindowSeconds         int            `json:"window_seconds"`
	Total                 int            `json:"total"`
	Recent                int            `json:"recent"`
	ByRule                map[string]int `json:"by_rule"`
	BySeverity            map[string]int `json:"by_severity"`
	ByProcess             map[string]int `json:"by_process"`
	ByTargetScope         map[string]int `json:"by_target_scope"`
	ByRemoteScope         map[string]int `json:"by_remote_scope"`
	ByHTTPMethod          map[string]int `json:"by_http_method"`
	LastEventAt           *time.Time     `json:"last_event_at,omitempty"`
	LastErrorClass        string         `json:"last_error_class,omitempty"`
	LastErrorAt           *time.Time     `json:"last_error_at,omitempty"`
	LastErrorMessage      string         `json:"last_error_message,omitempty"`
	UpdatedAt             time.Time      `json:"updated_at"`
}

type hostProbeEventRollup struct {
	Recent              int
	LastEventAt         *time.Time
	LastErrorClass      string
	LastErrorAt         *time.Time
	LastErrorMessage    string
	LastErrorSeverity   string
	LastErrorOutcome    string
	LastErrorFinalState string
}

type securityHostProbeFindingItem struct {
	EventID          string    `json:"event_id"`
	Timestamp        time.Time `json:"timestamp"`
	Severity         string    `json:"severity,omitempty"`
	Outcome          string    `json:"outcome,omitempty"`
	RuleID           string    `json:"rule_id,omitempty"`
	Message          string    `json:"message,omitempty"`
	ActionHint       string    `json:"action_hint,omitempty"`
	Process          string    `json:"process,omitempty"`
	PID              string    `json:"pid,omitempty"`
	PPID             string    `json:"ppid,omitempty"`
	Protocol         string    `json:"protocol,omitempty"`
	RemoteHost       string    `json:"remote_host,omitempty"`
	RemotePort       string    `json:"remote_port,omitempty"`
	RemoteScope      string    `json:"remote_scope,omitempty"`
	Operation        string    `json:"operation,omitempty"`
	HTTPMethod       string    `json:"http_method,omitempty"`
	TargetScheme     string    `json:"target_scheme,omitempty"`
	TargetHost       string    `json:"target_host,omitempty"`
	TargetPort       string    `json:"target_port,omitempty"`
	TargetScope      string    `json:"target_scope,omitempty"`
	SensitiveClasses []string  `json:"sensitive_classes,omitempty"`
	Resource         string    `json:"resource,omitempty"`
}

type securityHostProbeFindingsResponse struct {
	SchemaVersion string                         `json:"schema_version"`
	Items         []securityHostProbeFindingItem `json:"items"`
	Total         int                            `json:"total"`
	Limit         int                            `json:"limit"`
}

// GetSecurityHostProbeSummary returns sanitized host-probe status and recent finding aggregates.
func (h *Handler) GetSecurityHostProbeSummary(c *gin.Context) {
	probe := hostprobe.FromConfig(h.currentConfig())
	limit := hostProbeQueryLimit(c, 200)
	windowSeconds := hostProbeWindowSeconds(c.Query("window_seconds"))
	events := securityaudit.Default.List(securityaudit.ListOptions{EventType: securityaudit.EventHostProbe, Limit: limit})

	now := time.Now().UTC()
	rollup := hostProbeRollupEvents(events, now, windowSeconds)
	summary := securityHostProbeSummaryResponse{
		SchemaVersion:         securityHostProbeSchemaVersion,
		Enabled:               probe.Enabled,
		HealthStatus:          hostProbeHealthStatus(probe.Enabled, rollup, now, windowSeconds),
		Mode:                  "monitor",
		InspectProcessArgs:    probe.InspectProcessArgs,
		IntervalSeconds:       int(probe.Interval / time.Second),
		CommandTimeoutSeconds: int(probe.CommandTimeout / time.Second),
		DedupeSeconds:         int(probe.DedupeWindow / time.Second),
		MaxEvents:             probe.MaxEvents,
		DenyPrivateNetwork:    probe.DenyPrivateNetwork,
		DenyMetadata:          probe.DenyMetadata,
		DenyUnregistered:      probe.DenyUnregistered,
		AllowedHosts:          len(probe.AllowedHosts),
		AllowedProcesses:      len(probe.AllowedProcesses),
		HighRiskProcesses:     len(probe.HighRiskProcesses),
		AlertSound:            probe.AlertSound,
		AlertCooldownSeconds:  int(probe.AlertCooldown / time.Second),
		SampleLimit:           limit,
		WindowSeconds:         windowSeconds,
		Total:                 len(events),
		ByRule:                map[string]int{},
		BySeverity:            map[string]int{},
		ByProcess:             map[string]int{},
		ByTargetScope:         map[string]int{},
		ByRemoteScope:         map[string]int{},
		ByHTTPMethod:          map[string]int{},
		Recent:                rollup.Recent,
		LastEventAt:           rollup.LastEventAt,
		LastErrorClass:        rollup.LastErrorClass,
		LastErrorAt:           rollup.LastErrorAt,
		LastErrorMessage:      rollup.LastErrorMessage,
		UpdatedAt:             now,
	}

	for _, event := range events {
		item := hostProbeFindingItemFromEvent(event)
		incrementHostProbeCounter(summary.ByRule, item.RuleID)
		incrementHostProbeCounter(summary.BySeverity, item.Severity)
		incrementHostProbeCounter(summary.ByProcess, item.Process)
		incrementHostProbeCounter(summary.ByTargetScope, item.TargetScope)
		incrementHostProbeCounter(summary.ByRemoteScope, item.RemoteScope)
		incrementHostProbeCounter(summary.ByHTTPMethod, item.HTTPMethod)
	}

	c.JSON(http.StatusOK, summary)
}

func securityHostProbeOverviewFromConfig(cfg *config.Config, now time.Time) securityHostProbeOverview {
	probe := hostprobe.FromConfig(cfg)
	const windowSeconds = 3600
	events := securityaudit.Default.List(securityaudit.ListOptions{EventType: securityaudit.EventHostProbe, Limit: 200})
	rollup := hostProbeRollupEvents(events, now, windowSeconds)
	return securityHostProbeOverview{
		Enabled:          probe.Enabled,
		HealthStatus:     hostProbeHealthStatus(probe.Enabled, rollup, now, windowSeconds),
		Recent:           rollup.Recent,
		Total:            len(events),
		LastEventAt:      rollup.LastEventAt,
		LastErrorClass:   rollup.LastErrorClass,
		LastErrorAt:      rollup.LastErrorAt,
		LastErrorMessage: rollup.LastErrorMessage,
	}
}

// GetSecurityHostProbeFindings returns a sanitized, host-probe-specific recent findings list.
func (h *Handler) GetSecurityHostProbeFindings(c *gin.Context) {
	limit := hostProbeQueryLimit(c, 100)
	events := securityaudit.Default.List(securityaudit.ListOptions{EventType: securityaudit.EventHostProbe, Limit: 1000})
	filters := hostProbeFindingFiltersFromQuery(c)

	items := make([]securityHostProbeFindingItem, 0, limit)
	for _, event := range events {
		item := hostProbeFindingItemFromEvent(event)
		if !hostProbeFindingMatches(item, filters) {
			continue
		}
		items = append(items, item)
		if len(items) >= limit {
			break
		}
	}

	c.JSON(http.StatusOK, securityHostProbeFindingsResponse{
		SchemaVersion: securityHostProbeFindingsSchemaVersion,
		Items:         items,
		Total:         len(items),
		Limit:         limit,
	})
}

type hostProbeFindingFilters struct {
	Rule        string
	Severity    string
	Process     string
	TargetScope string
	RemoteScope string
	Scope       string
	HTTPMethod  string
	Operation   string
}

func hostProbeFindingFiltersFromQuery(c *gin.Context) hostProbeFindingFilters {
	return hostProbeFindingFilters{
		Rule:        strings.TrimSpace(c.Query("rule")),
		Severity:    strings.TrimSpace(c.Query("severity")),
		Process:     strings.TrimSpace(c.Query("process")),
		TargetScope: strings.TrimSpace(c.Query("target_scope")),
		RemoteScope: strings.TrimSpace(c.Query("remote_scope")),
		Scope:       strings.TrimSpace(c.Query("scope")),
		HTTPMethod:  strings.ToUpper(strings.TrimSpace(c.Query("http_method"))),
		Operation:   strings.TrimSpace(c.Query("operation")),
	}
}

func hostProbeFindingMatches(item securityHostProbeFindingItem, filters hostProbeFindingFilters) bool {
	if filters.Rule != "" && !strings.EqualFold(item.RuleID, filters.Rule) {
		return false
	}
	if filters.Severity != "" && !strings.EqualFold(item.Severity, filters.Severity) {
		return false
	}
	if filters.Process != "" && !strings.EqualFold(item.Process, filters.Process) {
		return false
	}
	if filters.TargetScope != "" && !strings.EqualFold(item.TargetScope, filters.TargetScope) {
		return false
	}
	if filters.RemoteScope != "" && !strings.EqualFold(item.RemoteScope, filters.RemoteScope) {
		return false
	}
	if filters.Scope != "" && !strings.EqualFold(item.TargetScope, filters.Scope) && !strings.EqualFold(item.RemoteScope, filters.Scope) {
		return false
	}
	if filters.HTTPMethod != "" && !strings.EqualFold(item.HTTPMethod, filters.HTTPMethod) {
		return false
	}
	if filters.Operation != "" && !strings.EqualFold(item.Operation, filters.Operation) {
		return false
	}
	return true
}

func hostProbeFindingItemFromEvent(event contract.AuditEvent) securityHostProbeFindingItem {
	finding := hostProbeFirstFinding(event)
	metadata := hostProbeMergedMetadata(event, finding)

	item := securityHostProbeFindingItem{
		EventID:          event.EventID,
		Timestamp:        event.Timestamp,
		Severity:         strings.TrimSpace(event.Severity),
		Outcome:          hostProbeOutcome(event),
		RuleID:           hostProbeRuleID(event, finding, metadata),
		ActionHint:       hostProbeValue(metadata, "action_hint"),
		Process:          hostProbeProcess(event, metadata),
		PID:              hostProbeValue(metadata, "pid"),
		PPID:             hostProbeValue(metadata, "ppid"),
		Protocol:         hostProbeValue(metadata, "protocol"),
		RemoteHost:       hostProbeValue(metadata, "remote_host"),
		RemotePort:       hostProbeValue(metadata, "remote_port"),
		RemoteScope:      hostProbeValue(metadata, "remote_scope"),
		Operation:        hostProbeValue(metadata, "operation"),
		HTTPMethod:       strings.ToUpper(hostProbeValue(metadata, "http_method")),
		TargetScheme:     hostProbeValue(metadata, "target_scheme"),
		TargetHost:       hostProbeValue(metadata, "target_host"),
		TargetPort:       hostProbeValue(metadata, "target_port"),
		TargetScope:      hostProbeValue(metadata, "target_scope"),
		SensitiveClasses: hostProbeCSV(hostProbeValue(metadata, "sensitive_classes")),
		Resource:         hostProbeSafeResource(event.Resource),
	}
	if finding != nil {
		if item.Severity == "" {
			item.Severity = strings.TrimSpace(hostProbeFirstNonEmpty(finding.Severity, finding.Level))
		}
		item.Message = hostProbeSafeMessage(finding.Message, item.RuleID)
	}
	if item.Message == "" && event.ErrorClass != "" {
		item.Message = "host probe scan failed"
	}
	if item.Message == "" && item.RuleID != "" {
		item.Message = item.RuleID
	}
	return item
}

func hostProbeFirstFinding(event contract.AuditEvent) *contract.DetectorFinding {
	if len(event.Findings) == 0 {
		return nil
	}
	return &event.Findings[0]
}

func hostProbeMergedMetadata(event contract.AuditEvent, finding *contract.DetectorFinding) map[string]string {
	metadata := make(map[string]string)
	for key, value := range event.Metadata {
		metadata[key] = value
	}
	if finding != nil {
		for key, value := range finding.Metadata {
			metadata[key] = value
		}
	}
	return metadata
}

func hostProbeOutcome(event contract.AuditEvent) string {
	if event.Outcome != "" {
		return string(event.Outcome)
	}
	return strings.TrimSpace(event.FinalOutcome)
}

func hostProbeRuleID(event contract.AuditEvent, finding *contract.DetectorFinding, metadata map[string]string) string {
	if finding != nil {
		if ruleID := strings.TrimSpace(finding.RuleID); ruleID != "" {
			return ruleID
		}
	}
	if ruleID := hostProbeValue(metadata, "rule"); ruleID != "" {
		return ruleID
	}
	if event.ErrorClass != "" {
		return event.ErrorClass
	}
	return "unknown"
}

func hostProbeProcess(event contract.AuditEvent, metadata map[string]string) string {
	process := hostProbeValue(metadata, "process")
	if process != "" && process != "[REDACTED]" {
		return process
	}
	return hostProbeProcessFromResource(event.Resource)
}

func hostProbeProcessFromResource(resource string) string {
	parts := strings.Split(strings.TrimSpace(resource), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] != "process" {
			continue
		}
		process := strings.TrimSpace(parts[i+1])
		if process == "" || hostProbeLooksUnsafePublicText(process) {
			return ""
		}
		return process
	}
	return ""
}

func hostProbeValue(metadata map[string]string, key string) string {
	if len(metadata) == 0 {
		return ""
	}
	return strings.TrimSpace(metadata[key])
}

func hostProbeFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func hostProbeCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]struct{}{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

func hostProbeSafeMessage(message, fallback string) string {
	message = strings.TrimSpace(message)
	if message == "" || hostProbeLooksUnsafePublicText(message) {
		return strings.TrimSpace(fallback)
	}
	return message
}

func hostProbeSafeResource(resource string) string {
	resource = strings.TrimSpace(resource)
	if hostProbeLooksUnsafePublicText(resource) {
		return ""
	}
	return resource
}

func hostProbeLooksUnsafePublicText(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false
	}
	unsafeFragments := []string{
		"/users/",
		"/home/",
		"\\users\\",
		".ssh",
		".aws",
		".config/gcloud",
		".env",
		"id_rsa",
		"private_key",
		"authorization",
		"api_key",
		"apikey",
		"token",
		"secret",
		"password",
		"cookie",
		"curl -d",
		"curl --data",
		"--upload-file",
	}
	for _, fragment := range unsafeFragments {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

func hostProbeQueryLimit(c *gin.Context, defaultLimit int) int {
	value := strings.TrimSpace(c.Query("limit"))
	if value == "" {
		return defaultLimit
	}
	return parseSecurityLimit(value)
}

func hostProbeWindowSeconds(value string) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return 3600
	}
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds < 0 {
		return 3600
	}
	if seconds > 86400 {
		return 86400
	}
	return seconds
}

func hostProbeWithinWindow(ts, now time.Time, windowSeconds int) bool {
	if ts.IsZero() {
		return false
	}
	if windowSeconds == 0 {
		return true
	}
	return !ts.Before(now.Add(-time.Duration(windowSeconds) * time.Second))
}

func hostProbeRollupEvents(events []contract.AuditEvent, now time.Time, windowSeconds int) hostProbeEventRollup {
	rollup := hostProbeEventRollup{}
	for _, event := range events {
		if !event.Timestamp.IsZero() {
			if rollup.LastEventAt == nil || event.Timestamp.After(*rollup.LastEventAt) {
				ts := event.Timestamp
				rollup.LastEventAt = &ts
			}
			if hostProbeWithinWindow(event.Timestamp, now, windowSeconds) {
				rollup.Recent++
			}
		}
		if !hostProbeIsErrorEvent(event) {
			continue
		}
		if rollup.LastErrorAt != nil && !event.Timestamp.After(*rollup.LastErrorAt) {
			continue
		}
		errorAt := event.Timestamp
		if errorAt.IsZero() {
			errorAt = now
		}
		rollup.LastErrorAt = &errorAt
		rollup.LastErrorClass = strings.TrimSpace(event.ErrorClass)
		if rollup.LastErrorClass == "" {
			rollup.LastErrorClass = "host_probe_error"
		}
		rollup.LastErrorSeverity = strings.TrimSpace(event.Severity)
		rollup.LastErrorOutcome = string(event.Outcome)
		rollup.LastErrorFinalState = strings.TrimSpace(event.FinalOutcome)
		rollup.LastErrorMessage = hostProbeSafeMessage(event.RedactedErrorMessage, rollup.LastErrorClass)
	}
	return rollup
}

func hostProbeIsErrorEvent(event contract.AuditEvent) bool {
	if strings.TrimSpace(event.ErrorClass) != "" {
		return true
	}
	if event.Outcome == contract.AuditOutcomeFailure {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(event.FinalOutcome), string(contract.AuditOutcomeFailure))
}

func hostProbeHealthStatus(enabled bool, rollup hostProbeEventRollup, now time.Time, windowSeconds int) string {
	if !enabled {
		return "disabled"
	}
	if rollup.LastErrorAt == nil {
		return "healthy"
	}
	if hostProbeWithinWindow(*rollup.LastErrorAt, now, windowSeconds) {
		return "error"
	}
	return "warning"
}

func incrementHostProbeCounter(values map[string]int, key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	values[key]++
}
