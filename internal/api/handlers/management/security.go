package management

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	securityalert "github.com/H1d3rOne/CornHub/v7/internal/security/alert"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	securitycontainment "github.com/H1d3rOne/CornHub/v7/internal/security/containment"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	securitypolicy "github.com/H1d3rOne/CornHub/v7/internal/security/policy"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	securityreview "github.com/H1d3rOne/CornHub/v7/internal/security/review"
	"github.com/gin-gonic/gin"
)

const (
	securityPolicySchemaVersion = "security.policy.v1"
	securityAuditSchemaVersion  = "security.audit.v1"
)

type securitySummaryResponse struct {
	SchemaVersion    string                    `json:"schema_version"`
	Mode             string                    `json:"mode"`
	PolicyVersion    string                    `json:"policy_version"`
	PolicyHash       string                    `json:"policy_hash"`
	PolicySnapshotID string                    `json:"policy_snapshot_id"`
	SecurityPosture  string                    `json:"security_posture"`
	Providers        securityProviderCounts    `json:"providers"`
	AuditEvents      int                       `json:"audit_events"`
	Alerts           int                       `json:"alerts"`
	Containments     int                       `json:"containments"`
	TrafficGuard     securityGuardSummary      `json:"traffic_guard"`
	HostProbe        securityHostProbeOverview `json:"host_probe"`
	StreamingMode    string                    `json:"streaming_mode"`
	EgressMode       string                    `json:"egress_mode"`
	Redaction        contract.RedactionSummary `json:"redaction"`
	UpdatedAt        time.Time                 `json:"updated_at"`
}

type securityProviderCounts struct {
	Total    int `json:"total"`
	Enabled  int `json:"enabled"`
	Disabled int `json:"disabled"`
}

type securityGuardSummary struct {
	TrafficEnabled   bool `json:"traffic_enabled"`
	DetectionEnabled bool `json:"detection_enabled"`
	Rules            int  `json:"rules"`
}

type securityHostProbeOverview struct {
	Enabled          bool       `json:"enabled"`
	HealthStatus     string     `json:"health_status"`
	Recent           int        `json:"recent"`
	Total            int        `json:"total"`
	LastEventAt      *time.Time `json:"last_event_at,omitempty"`
	LastErrorClass   string     `json:"last_error_class,omitempty"`
	LastErrorAt      *time.Time `json:"last_error_at,omitempty"`
	LastErrorMessage string     `json:"last_error_message,omitempty"`
}

type securityProviderHealth struct {
	ProviderID      string                    `json:"provider_id"`
	ProviderType    string                    `json:"provider_type"`
	Status          string                    `json:"status"`
	Disabled        bool                      `json:"disabled"`
	BaseURL         string                    `json:"base_url"`
	EgressTarget    contract.EgressTarget     `json:"egress_target"`
	Models          int                       `json:"models"`
	CredentialCount int                       `json:"credential_count"`
	LastAttempt     *contract.ProviderAttempt `json:"last_attempt,omitempty"`
	Issues          []string                  `json:"issues,omitempty"`
}

type securityListResponse struct {
	SchemaVersion string `json:"schema_version"`
	Items         any    `json:"items"`
	Total         int    `json:"total"`
}

type securityPolicyValidationRequest struct {
	Policy       any                       `json:"policy"`
	YAML         string                    `json:"yaml"`
	JSON         string                    `json:"json"`
	Stage        string                    `json:"stage"`
	Context      contract.SecurityEnvelope `json:"context"`
	Decision     contract.PolicyDecision   `json:"decision"`
	EgressTarget contract.EgressTarget     `json:"egress_target"`
	Metadata     contract.SecurityMetadata `json:"metadata"`
}

type securityPolicyValidationResponse struct {
	SchemaVersion string                      `json:"schema_version"`
	Valid         bool                        `json:"valid"`
	Mode          string                      `json:"mode"`
	Version       string                      `json:"version,omitempty"`
	PolicyHash    string                      `json:"policy_hash,omitempty"`
	Diagnostics   []securitypolicy.Diagnostic `json:"diagnostics"`
}

type securityContainmentRequest struct {
	Level      contract.ContainmentLevel `json:"level"`
	ScopeType  contract.ContainmentLevel `json:"scope_type"`
	TargetID   string                    `json:"target_id"`
	ScopeID    string                    `json:"scope_id"`
	Action     string                    `json:"action"`
	Reason     string                    `json:"reason"`
	TTLSeconds int64                     `json:"ttl_seconds"`
}

type securityContainmentReleaseRequest struct {
	Reason string `json:"reason"`
}

type securityReviewMarkSafeRequest struct {
	Reason            string            `json:"reason"`
	ProviderID        string            `json:"provider_id"`
	AlertID           string            `json:"alert_id"`
	AuditEventID      string            `json:"audit_event_id"`
	RequestID         string            `json:"request_id"`
	TrafficID         string            `json:"traffic_id"`
	ShadowReplayJobID string            `json:"shadow_replay_job_id"`
	RequestDigest     string            `json:"request_digest"`
	ResponseDigest    string            `json:"response_digest"`
	ReviewReasons     []string          `json:"review_reasons"`
	Metadata          map[string]string `json:"metadata"`
}

// GetSecuritySummary returns the MVP security gateway overview used by the no-build management UI.
func (h *Handler) GetSecuritySummary(c *gin.Context) {
	cfg := h.currentConfig()
	now := time.Now().UTC()
	providers := collectSecurityProviders(cfg)
	counts := securityProviderCounts{Total: len(providers)}
	for _, provider := range providers {
		if provider.Disabled {
			counts.Disabled++
			continue
		}
		counts.Enabled++
	}

	trafficEnabled := false
	detectionEnabled := false
	ruleCount := 0
	if cfg != nil {
		trafficEnabled = cfg.Traffic.Enabled
		detectionEnabled = cfg.Traffic.Detection.Enabled
		ruleCount = len(cfg.Traffic.Detection.Rules)
	}

	snapshot := securitypolicy.Current()
	containments := 0
	if store := h.getContainmentStore(); store != nil {
		containments = store.ActiveCount(now)
	}
	c.JSON(http.StatusOK, securitySummaryResponse{
		SchemaVersion:    "security.summary.v1",
		Mode:             snapshot.Mode,
		PolicyVersion:    snapshot.Version,
		PolicyHash:       snapshot.PolicyHash,
		PolicySnapshotID: snapshot.SnapshotID,
		SecurityPosture:  securityPosture(counts, trafficEnabled, detectionEnabled),
		Providers:        counts,
		AuditEvents:      securityaudit.Default.Len(),
		Alerts:           securityalert.DefaultStore().Count(securityalert.ListOptions{Status: securityalert.StatusOpen}),
		Containments:     containments,
		TrafficGuard: securityGuardSummary{
			TrafficEnabled:   trafficEnabled,
			DetectionEnabled: detectionEnabled,
			Rules:            ruleCount,
		},
		HostProbe:     securityHostProbeOverviewFromConfig(cfg, now),
		StreamingMode: "monitor",
		EgressMode:    "monitor",
		Redaction: contract.RedactionSummary{
			Applied:           true,
			PolicyID:          "builtin-redaction",
			ContainsSensitive: false,
		},
		UpdatedAt: now,
	})
}

// GetSecurityAudit returns the redacted security audit ring.
func (h *Handler) GetSecurityAudit(c *gin.Context) {
	events := securityaudit.Default.List(securityaudit.ListOptions{
		EventType:   strings.TrimSpace(c.Query("type")),
		Outcome:     strings.TrimSpace(c.Query("outcome")),
		Severity:    strings.TrimSpace(c.Query("severity")),
		ProviderID:  strings.TrimSpace(c.Query("provider_id")),
		RequestID:   strings.TrimSpace(c.Query("request_id")),
		TenantID:    strings.TrimSpace(c.Query("tenant_id")),
		ProjectID:   strings.TrimSpace(c.Query("project_id")),
		ClientKeyID: strings.TrimSpace(c.Query("client_key_id")),
		Resource:    strings.TrimSpace(c.Query("resource")),
		Operation:   strings.TrimSpace(c.Query("operation")),
		Limit:       parseSecurityLimit(c.Query("limit")),
	})
	c.JSON(http.StatusOK, securityListResponse{SchemaVersion: securityAuditSchemaVersion, Items: events, Total: len(events)})
}

// GetSecurityAuditByID returns a single audit event from the redacted audit ring.
func (h *Handler) GetSecurityAuditByID(c *gin.Context) {
	event, ok := securityaudit.Default.Get(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "audit event not found"})
		return
	}
	c.JSON(http.StatusOK, event)
}

type securityAlertPatchRequest struct {
	Status          string    `json:"status"`
	Reason          string    `json:"reason"`
	SilenceSeconds  int64     `json:"silence_seconds"`
	SuppressedUntil time.Time `json:"suppressed_until"`
}

// GetSecurityAlerts returns the current redacted alert queue and delivery state.
func (h *Handler) GetSecurityAlerts(c *gin.Context) {
	store := securityalert.DefaultStore()
	alerts := store.List(securityalert.ListOptions{
		Status:     strings.TrimSpace(c.Query("status")),
		Severity:   strings.TrimSpace(c.Query("severity")),
		Source:     strings.TrimSpace(c.Query("source")),
		AlertType:  strings.TrimSpace(c.Query("type")),
		AuditEvent: strings.TrimSpace(c.Query("audit_event_id")),
		Limit:      parseSecurityLimit(c.Query("limit")),
		Now:        time.Now().UTC(),
	})
	c.JSON(http.StatusOK, gin.H{
		"schema_version": "security.alerts.v1",
		"items":          alerts,
		"total":          len(alerts),
		"delivery":       securityalert.DefaultDispatcherStatus(),
	})
}

// PatchSecurityAlert acknowledges, resolves, reopens, or suppresses one alert.
func (h *Handler) PatchSecurityAlert(c *gin.Context) {
	var req securityAlertPatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "request body must be valid JSON"})
		return
	}
	alert, ok := securityalert.DefaultStore().Patch(strings.TrimSpace(c.Param("id")), securityalert.PatchOptions{
		Status:          req.Status,
		Reason:          req.Reason,
		SilenceSeconds:  req.SilenceSeconds,
		SuppressedUntil: req.SuppressedUntil,
		Now:             time.Now().UTC(),
	})
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "alert not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.alert_patch.v1", "alert": alert})
}

// GetSecurityReviewDispositions returns digest-only operator triage state.
func (h *Handler) GetSecurityReviewDispositions(c *gin.Context) {
	store := securityreview.DefaultStore()
	items := store.List(securityreview.ListOptions{
		Kind:   strings.TrimSpace(c.Query("kind")),
		Status: strings.TrimSpace(c.Query("status")),
		Limit:  parseSecurityLimit(c.Query("limit")),
	})
	c.JSON(http.StatusOK, securityListResponse{SchemaVersion: "security.review_dispositions.v1", Items: items, Total: len(items)})
}

// MarkSecurityReviewSafe records a false-positive/safe disposition for one review item.
func (h *Handler) MarkSecurityReviewSafe(c *gin.Context) {
	kind := strings.TrimSpace(c.Param("kind"))
	itemID := strings.TrimSpace(c.Param("id"))
	if kind == "" || itemID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "kind and id are required"})
		return
	}

	var req securityReviewMarkSafeRequest
	if c.Request != nil && c.Request.Body != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "request body must be valid JSON"})
			return
		}
	}
	disposition, err := securityreview.DefaultStore().MarkSafe(securityreview.Disposition{
		Kind:              kind,
		ItemID:            itemID,
		Reason:            req.Reason,
		Actor:             "management",
		ProviderID:        req.ProviderID,
		AlertID:           req.AlertID,
		AuditEventID:      req.AuditEventID,
		RequestID:         req.RequestID,
		TrafficID:         firstNonEmptySecurity(req.TrafficID, itemIDForKind(kind, itemID, "traffic")),
		ShadowReplayJobID: firstNonEmptySecurity(req.ShadowReplayJobID, itemIDForKind(kind, itemID, "shadow_replay")),
		RequestDigest:     req.RequestDigest,
		ResponseDigest:    req.ResponseDigest,
		ReviewReasons:     req.ReviewReasons,
		Metadata:          req.Metadata,
	}, securityreview.MarkOptions{Now: time.Now().UTC()})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if disposition.AlertID != "" {
		_, _ = securityalert.DefaultStore().Patch(disposition.AlertID, securityalert.PatchOptions{
			Status: securityalert.StatusResolved,
			Reason: firstNonEmptySecurity(disposition.Reason, "marked safe from security review"),
			Now:    time.Now().UTC(),
		})
	}
	h.publishReviewAudit(c, "security.review.mark_safe", contract.AuditOutcomeSuccess, disposition)
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.review_mark_safe.v1", "marked_safe": true, "disposition": disposition})
}

// GetSecurityProvidersHealth returns redacted provider health and egress metadata.
func (h *Handler) GetSecurityProvidersHealth(c *gin.Context) {
	providers := collectSecurityProviders(h.currentConfig())
	c.JSON(http.StatusOK, securityListResponse{SchemaVersion: "security.providers_health.v1", Items: providers, Total: len(providers)})
}

// GetSecurityPolicySchema returns the MVP policy schema metadata.
func (h *Handler) GetSecurityPolicySchema(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"schema_version": securityPolicySchemaVersion,
		"modes":          []string{"monitor", "enforce"},
		"pep_stages": []contract.PEPStage{
			contract.PEPStageIngressAuth,
			contract.PEPStageRequestDetector,
			contract.PEPStageRoutingProvider,
			contract.PEPStageEgressExecutor,
			contract.PEPStageResponseStream,
			contract.PEPStageManagement,
		},
		"decision_actions": []contract.DecisionAction{
			contract.DecisionActionAllow,
			contract.DecisionActionDeny,
			contract.DecisionActionMonitor,
			contract.DecisionActionRedact,
			contract.DecisionActionRewrite,
			contract.DecisionActionTerminate,
			contract.DecisionActionRequireApproval,
		},
		"streaming_modes": []string{"monitor", "buffered", "strict"},
		"containment_levels": []contract.ContainmentLevel{
			contract.ContainmentLevelClientKey,
			contract.ContainmentLevelTenant,
			contract.ContainmentLevelProviderCredential,
			contract.ContainmentLevelModel,
			contract.ContainmentLevelRoute,
			contract.ContainmentLevelGlobal,
		},
		"containment_actions": []string{
			securitycontainment.ActionDenyNewRequests,
			securitycontainment.ActionDenyEgress,
			securitycontainment.ActionSuspend,
			securitycontainment.ActionStrictMode,
			securitycontainment.ActionMonitorOnly,
		},
		"egress_defaults": gin.H{
			"deny_private_network": true,
			"deny_loopback":        true,
			"deny_metadata_ip":     true,
			"deny_unregistered":    true,
		},
		"policy_shape": gin.H{
			"version":        "string",
			"mode":           "monitor|enforce",
			"default_action": "allow|deny|monitor|redact|rewrite|terminate|require_approval",
			"policies":       "array of {id, enabled, priority, stages, match, action, audit}",
		},
		"match_fields": []string{
			"stage", "phase", "tenant_id", "project_id", "client_key_id",
			"provider_id", "credential_id", "model", "model_requested",
			"model_resolved", "route", "method", "target_host", "ip_class",
			"target_kind", "detector", "rule_id", "finding_label",
			"reason_code", "streaming", "websocket",
		},
		"match_operators": []string{"equals", "in", "contains", "prefix", "suffix", "glob", "not", "any", "all"},
		"priority":        "lower numeric priority wins; ties choose the more restrictive action; local PEP denies cannot be downgraded by policy allow/monitor rules",
	})
}

// ValidateSecurityPolicy validates and normalizes an MVP policy set.
func (h *Handler) ValidateSecurityPolicy(c *gin.Context) {
	req, ok := bindSecurityPolicyRequest(c)
	if !ok {
		return
	}
	result := securitypolicy.ValidateSource(policySourceFromRequest(req))
	c.JSON(http.StatusOK, securityPolicyValidationResponse{SchemaVersion: securityPolicySchemaVersion, Valid: result.Valid, Mode: result.Mode, Version: result.Version, PolicyHash: result.PolicyHash, Diagnostics: result.Diagnostics})
}

// SimulateSecurityPolicy returns a deterministic MVP decision trace using the supplied policy.
func (h *Handler) SimulateSecurityPolicy(c *gin.Context) {
	req, ok := bindSecurityPolicyRequest(c)
	if !ok {
		return
	}
	set, err := securitypolicy.ParseSource(policySourceFromRequest(req))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"schema_version": "security.simulation.v1", "valid": false, "diagnostics": []securitypolicy.Diagnostic{{Level: "error", Code: "parse_failed", Message: err.Error()}}})
		return
	}
	result := securitypolicy.Validate(set)
	if !result.Valid {
		c.JSON(http.StatusBadRequest, gin.H{"schema_version": "security.simulation.v1", "valid": false, "diagnostics": result.Diagnostics})
		return
	}
	target := req.EgressTarget
	var targetPtr *contract.EgressTarget
	if target.Host != "" || target.TargetKind != "" || target.ProviderID != "" || target.CredentialID != "" {
		targetPtr = &target
	}
	evaluation := securitypolicy.SimulateEvaluation(result.Set, securitypolicy.EvalInput{
		Stage:        contract.PEPStage(req.Stage),
		Decision:     req.Decision,
		EgressTarget: targetPtr,
		Envelope:     req.Context,
		Metadata:     req.Metadata,
	})
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.simulation.v1", "valid": true, "diagnostics": result.Diagnostics, "trace": evaluation.Trace, "decision": evaluation.Decision, "matched_rules": evaluation.MatchedRules, "explain": evaluation.Explain})
}

// PublishSecurityPolicy validates and atomically publishes an in-memory policy snapshot.
func (h *Handler) PublishSecurityPolicy(c *gin.Context) {
	req, ok := bindSecurityPolicyRequest(c)
	if !ok {
		return
	}
	set, err := securitypolicy.ParseSource(policySourceFromRequest(req))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"schema_version": "security.policy_publish.v1", "published": false, "diagnostics": []securitypolicy.Diagnostic{{Level: "error", Code: "parse_failed", Message: err.Error()}}})
		return
	}
	snapshot, result := securitypolicy.Publish(set)
	if !result.Valid {
		c.JSON(http.StatusBadRequest, gin.H{"schema_version": "security.policy_publish.v1", "published": false, "diagnostics": result.Diagnostics})
		return
	}
	h.publishSecurityManagementAudit(c, "security.policy.publish", contract.AuditOutcomeSuccess, &contract.PolicyDecision{
		SchemaVersion:    "security.policy_decision.v1",
		DecisionID:       "policy-publish-" + strings.TrimPrefix(snapshot.PolicyHash, "sha256:")[:12],
		Stage:            contract.PEPStageManagement,
		PEPLayer:         contract.PEPStageManagement,
		Action:           contract.DecisionActionAllow,
		Mode:             contract.EnforcementModeMonitor,
		Allowed:          true,
		Severity:         "info",
		Reason:           "policy snapshot published",
		PolicyVersion:    snapshot.Version,
		PolicyHash:       snapshot.PolicyHash,
		PolicySnapshotID: snapshot.SnapshotID,
		EvaluatedAt:      time.Now().UTC(),
	})
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.policy_publish.v1", "published": true, "snapshot": snapshot, "diagnostics": result.Diagnostics})
}

func bindSecurityPolicyRequest(c *gin.Context) (securityPolicyValidationRequest, bool) {
	var req securityPolicyValidationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, securityPolicyValidationResponse{
			SchemaVersion: securityPolicySchemaVersion,
			Valid:         false,
			Mode:          string(contract.EnforcementModeMonitor),
			Diagnostics: []securitypolicy.Diagnostic{{
				Level:   "error",
				Code:    "invalid_json",
				Message: "request body must be valid JSON",
			}},
		})
		return req, false
	}
	return req, true
}

func policySourceFromRequest(req securityPolicyValidationRequest) securitypolicy.Source {
	return securitypolicy.Source{Policy: req.Policy, YAML: req.YAML, JSON: req.JSON}
}

func (h *Handler) publishSecurityManagementAudit(c *gin.Context, operation string, outcome contract.AuditOutcome, decision *contract.PolicyDecision) {
	if c == nil || c.Request == nil {
		return
	}
	gatewayContext, _ := identity.GatewayContextFromContext(c.Request.Context())
	envelope := gatewayContext.Envelope
	now := time.Now().UTC()
	securityaudit.Default.Publish(contract.AuditEvent{
		SchemaVersion:      securityAuditSchemaVersion,
		AuditSchemaVersion: securityAuditSchemaVersion,
		EventID:            operation + "-" + redact.Fingerprint(operation+fmt.Sprintf("|%d", now.UnixNano())),
		EventType:          securityaudit.EventManagementOperation,
		RequestID:          envelope.RequestID,
		TraceID:            envelope.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           "info",
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		Decision:           decision,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Resource:           "management/security/policies",
		Operation:          operation,
	})
}

// PreviewSecurityContainment validates and previews a containment action without applying it.
func (h *Handler) PreviewSecurityContainment(c *gin.Context) {
	state, ok := h.bindContainmentPreview(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.containment_preview.v1", "would_apply": true, "containment": state})
}

// GetSecurityContainments returns active and historical gateway containment states.
func (h *Handler) GetSecurityContainments(c *gin.Context) {
	store := h.getContainmentStore()
	if store == nil {
		c.JSON(http.StatusOK, securityListResponse{SchemaVersion: "security.containments.v1", Items: []contract.ContainmentState{}, Total: 0})
		return
	}
	items := store.List(securitycontainment.ListOptions{
		Status:   strings.TrimSpace(c.Query("status")),
		Level:    strings.TrimSpace(c.Query("level")),
		TargetID: strings.TrimSpace(c.Query("target_id")),
		Action:   strings.TrimSpace(c.Query("action")),
		Limit:    parseSecurityLimit(c.Query("limit")),
		Now:      time.Now().UTC(),
	})
	c.JSON(http.StatusOK, securityListResponse{SchemaVersion: "security.containments.v1", Items: items, Total: len(items)})
}

// GetSecurityContainmentByID returns one gateway containment state.
func (h *Handler) GetSecurityContainmentByID(c *gin.Context) {
	store := h.getContainmentStore()
	if store == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "containment not found"})
		return
	}
	state, ok := store.Get(strings.TrimSpace(c.Param("id")), time.Now().UTC())
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "containment not found"})
		return
	}
	c.JSON(http.StatusOK, state)
}

// ApplySecurityContainment applies a gateway-level containment state.
func (h *Handler) ApplySecurityContainment(c *gin.Context) {
	state, ok := h.bindContainmentPreview(c)
	if !ok {
		return
	}
	state.Status = contract.ContainmentStatusActive
	state.State = contract.ContainmentStatusActive
	state.Mode = "runtime"
	state.ContainmentMode = "runtime"
	store := h.getContainmentStore()
	if store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "containment store unavailable"})
		return
	}
	applied, err := store.Apply(state)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.publishContainmentAudit(c, "security.containment.apply", contract.AuditOutcomeSuccess, applied)
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.containment_apply.v1", "applied": true, "containment": applied})
}

// ReleaseSecurityContainment releases an active gateway containment state.
func (h *Handler) ReleaseSecurityContainment(c *gin.Context) {
	var req securityContainmentReleaseRequest
	if c.Request != nil && c.Request.Body != nil {
		_ = c.ShouldBindJSON(&req)
	}
	store := h.getContainmentStore()
	if store == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "containment not found"})
		return
	}
	state, ok := store.Release(strings.TrimSpace(c.Param("id")), securitycontainment.ReleaseOptions{
		ReleasedBy:    "management",
		ReleaseReason: req.Reason,
		Now:           time.Now().UTC(),
	})
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "containment not found"})
		return
	}
	h.publishContainmentAudit(c, "security.containment.release", contract.AuditOutcomeSuccess, state)
	c.JSON(http.StatusOK, gin.H{"schema_version": "security.containment_release.v1", "released": true, "containment": state})
}

func (h *Handler) bindContainmentPreview(c *gin.Context) (contract.ContainmentState, bool) {
	var req securityContainmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "request body must be valid JSON"})
		return contract.ContainmentState{}, false
	}
	level := req.Level
	if level == "" {
		level = req.ScopeType
	}
	targetID := strings.TrimSpace(req.TargetID)
	if targetID == "" {
		targetID = strings.TrimSpace(req.ScopeID)
	}
	if level == "" || targetID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "level and target_id are required"})
		return contract.ContainmentState{}, false
	}
	now := time.Now().UTC()
	state := contract.ContainmentState{
		SchemaVersion:   "security.containment.v1",
		ContainmentID:   "preview",
		Level:           level,
		ScopeType:       level,
		TargetID:        targetID,
		ScopeID:         targetID,
		Status:          contract.ContainmentStatusActive,
		State:           contract.ContainmentStatusActive,
		Mode:            "preview",
		ContainmentMode: "preview",
		Action:          firstNonEmptySecurity(strings.TrimSpace(req.Action), securitycontainment.ActionDenyNewRequests),
		Reason:          strings.TrimSpace(req.Reason),
		CreatedBy:       "management",
		CreatedAt:       now,
		EffectiveAt:     now,
		TTLSeconds:      req.TTLSeconds,
	}
	if req.TTLSeconds > 0 {
		state.ExpiresAt = now.Add(time.Duration(req.TTLSeconds) * time.Second)
	}
	return state, true
}

func (h *Handler) getContainmentStore() securitycontainment.Store {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.containmentStore == nil {
		h.containmentStore = securitycontainment.DefaultStore()
	}
	return h.containmentStore
}

func (h *Handler) publishContainmentAudit(c *gin.Context, operation string, outcome contract.AuditOutcome, state contract.ContainmentState) {
	if c == nil || c.Request == nil {
		return
	}
	gatewayContext, _ := identity.GatewayContextFromContext(c.Request.Context())
	envelope := gatewayContext.Envelope
	now := time.Now().UTC()
	eventID := operation + "-" + redact.Fingerprint(state.ContainmentID+"|"+operation+"|"+fmt.Sprintf("%d", now.UnixNano()))
	securityaudit.Default.Publish(contract.AuditEvent{
		SchemaVersion:      securityAuditSchemaVersion,
		AuditSchemaVersion: securityAuditSchemaVersion,
		EventID:            eventID,
		EventType:          securityaudit.EventContainment,
		RequestID:          envelope.RequestID,
		TraceID:            envelope.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           containmentSeverity(state),
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		Containment:        &state,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Resource:           "management/security/containment",
		Operation:          operation,
	})
}

func (h *Handler) publishReviewAudit(c *gin.Context, operation string, outcome contract.AuditOutcome, disposition securityreview.Disposition) {
	if c == nil || c.Request == nil {
		return
	}
	gatewayContext, _ := identity.GatewayContextFromContext(c.Request.Context())
	envelope := gatewayContext.Envelope
	now := time.Now().UTC()
	eventID := operation + "-" + redact.Fingerprint(disposition.DispositionID+"|"+operation+"|"+fmt.Sprintf("%d", now.UnixNano()))
	securityaudit.Default.Publish(contract.AuditEvent{
		SchemaVersion:      securityAuditSchemaVersion,
		AuditSchemaVersion: securityAuditSchemaVersion,
		EventID:            eventID,
		EventType:          securityaudit.EventManagementOperation,
		RequestID:          firstNonEmptySecurity(disposition.RequestID, envelope.RequestID),
		TraceID:            envelope.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           "info",
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Resource:           "management/security/review/" + disposition.Kind,
		Operation:          operation,
		Metadata: contract.SecurityMetadata{
			"disposition_id": disposition.DispositionID,
			"kind":           disposition.Kind,
			"item_id":        disposition.ItemID,
			"status":         disposition.Status,
			"provider_id":    disposition.ProviderID,
			"alert_id":       disposition.AlertID,
			"audit_event_id": disposition.AuditEventID,
		},
	})
}

func (h *Handler) currentConfig() *config.Config {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cfg
}

func containmentSeverity(state contract.ContainmentState) string {
	switch state.Level {
	case contract.ContainmentLevelGlobal:
		return "critical"
	case contract.ContainmentLevelProviderCredential, contract.ContainmentLevelTenant, contract.ContainmentLevelModel, contract.ContainmentLevelRoute:
		return "high"
	default:
		return "medium"
	}
}

func firstNonEmptySecurity(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func itemIDForKind(kind, itemID, expected string) string {
	if strings.TrimSpace(kind) == expected {
		return strings.TrimSpace(itemID)
	}
	return ""
}

func collectSecurityProviders(cfg *config.Config) []securityProviderHealth {
	if cfg == nil {
		return nil
	}
	openAIProviders := cfg.OpenAICompatibleProviders()
	anthropicProviders := cfg.AnthropicCompatibleProviders()
	out := make([]securityProviderHealth, 0, len(openAIProviders)+len(anthropicProviders))
	appendProvider := func(provider config.OpenAICompatibility, providerType string) {
		providerID := strings.TrimSpace(provider.Name)
		if providerID == "" {
			providerID = providerType
		}
		baseURL := strings.TrimSpace(provider.BaseURL)
		issues := make([]string, 0, 3)
		if baseURL == "" {
			issues = append(issues, "missing_base_url")
		} else if !securityValidBaseURL(baseURL) {
			issues = append(issues, "invalid_base_url")
		}
		if len(provider.APIKeyEntries) == 0 {
			issues = append(issues, "missing_credentials")
		}
		status := "healthy"
		if provider.Disabled {
			status = "disabled"
		} else if len(issues) > 0 {
			status = "degraded"
		}
		out = append(out, securityProviderHealth{
			ProviderID:      providerID,
			ProviderType:    providerType,
			Status:          status,
			Disabled:        provider.Disabled,
			BaseURL:         securityDisplayBaseURL(baseURL),
			EgressTarget:    securityEgressTarget(providerID, baseURL),
			Models:          len(provider.Models),
			CredentialCount: len(provider.APIKeyEntries),
			Issues:          issues,
		})
	}
	for _, provider := range openAIProviders {
		appendProvider(provider, config.ProviderProtocolOpenAICompatible)
	}
	for _, provider := range anthropicProviders {
		appendProvider(provider, config.ProviderProtocolAnthropicCompatible)
	}
	return out
}

func securityDisplayBaseURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "invalid_url"
	}
	host := parsed.Hostname()
	if host == "" {
		host = parsed.Host
	}
	if port := parsed.Port(); port != "" {
		host += ":" + port
	}
	return strings.ToLower(parsed.Scheme) + "://" + host
}

func securityValidBaseURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	parsed, err := url.Parse(trimmed)
	return err == nil && parsed.Scheme != "" && parsed.Host != ""
}

func securityEgressTarget(providerID, rawURL string) contract.EgressTarget {
	target := contract.EgressTarget{TargetKind: "provider_call", ProviderID: providerID, TLSRequired: true}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return target
	}
	target.RedactedURL = securityDisplayBaseURL(trimmed)
	target.NormalizedURL = target.RedactedURL
	target.OriginalURLHash = redact.Fingerprint(target.NormalizedURL)

	parsed, err := url.Parse(trimmed)
	if err != nil {
		target.DenyReason = "invalid_url"
		return target
	}
	if parsed.Scheme != "" {
		target.Scheme = strings.ToLower(parsed.Scheme)
	}
	if target.Scheme == "http" {
		target.TLSRequired = false
	}
	hostname := parsed.Hostname()
	if hostname == "" && parsed.Host != "" {
		hostname = parsed.Host
	}
	target.Host = hostname
	target.NormalizedHost = strings.ToLower(hostname)
	target.Port = parsed.Port()
	return target
}

func parseSecurityLimit(value string) int {
	if strings.TrimSpace(value) == "" {
		return 100
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit <= 0 {
		return 100
	}
	if limit > 1000 {
		return 1000
	}
	return limit
}

func securityPosture(counts securityProviderCounts, trafficEnabled bool, detectionEnabled bool) string {
	switch {
	case counts.Enabled == 0:
		return "needs_provider"
	case trafficEnabled && detectionEnabled:
		return "monitoring"
	case trafficEnabled:
		return "traffic_only"
	default:
		return "baseline"
	}
}
