// Package middleware provides HTTP middleware components for the CornHub server.
// This file contains the traffic middleware that intercepts client-side requests and
// responses, applies rewrite rules, and records them into the traffic manager.
package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/H1d3rOne/CornHub/v7/internal/logging"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/pdp"
	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/H1d3rOne/CornHub/v7/internal/util"
	"github.com/gin-gonic/gin"
)

// TrafficMiddleware creates a Gin middleware that intercepts client-side traffic.
// When both interception and injection detection are disabled, requests pass
// through untouched.
func TrafficMiddleware(mgr *traffic.Manager) gin.HandlerFunc {
	return func(c *gin.Context) {
		if mgr != nil {
			c.Set(traffic.ManagerGinKey, mgr)
		}
		intercept := mgr != nil && mgr.Enabled()
		detect := mgr != nil && mgr.DetectionEnabled()
		relayFailClosed := mgr != nil && mgr.RelayFailClosedEnabled()
		persistLog := mgr != nil && mgr.PersistToDiskEnabled()
		liveIntercept := mgr != nil && mgr.LiveInterceptEnabled()
		if !intercept && !detect && !relayFailClosed && !persistLog && !liveIntercept {
			c.Next()
			return
		}

		path := c.Request.URL.Path
		if !shouldInterceptTraffic(path) {
			c.Next()
			return
		}

		if isUpgradeRequest(c.Request) {
			c.Next()
			return
		}

		requestCtx := logging.WithResponseHeadersHolder(c.Request.Context())
		upstreamRecorder := provenance.NewBodyRecorder(maxCapturedTrafficBodyBytes)
		upstreamRawRecorder := provenance.NewBodyRecorder(maxCapturedTrafficBodyBytes)
		c.Set(provenance.UpstreamResponseDigestGinKey, upstreamRecorder)
		c.Set(provenance.UpstreamRawResponseDigestGinKey, upstreamRawRecorder)
		c.Request = c.Request.WithContext(provenance.WithUpstreamResponseDigestRecorder(requestCtx, upstreamRecorder))
		c.Request = c.Request.WithContext(provenance.WithUpstreamRawResponseDigestRecorder(c.Request.Context(), upstreamRawRecorder))

		method := c.Request.Method

		// Capture and optionally rewrite the request body.
		reqBody, reqBodyCaptured, reqBodyTruncated := captureTrafficRequestBody(c.Request)
		clientReqBody := append([]byte(nil), reqBody...)
		clientReqBodyTruncated := reqBodyTruncated
		clientReqHeaders := cloneTrafficHeader(c.Request.Header)
		clientReqDigest := capturedBodyDigest(clientReqBody, reqBodyCaptured)
		requestProvider := trafficProviderForRequest(c, path)
		requestLiveProvider := trafficLiveProviderForRequest(mgr, c, path, clientReqBody)
		reqChanged := false
		if liveIntercept {
			model, tokens := traffic.ExtractModelAndTokens(string(clientReqBody), "", nil)
			entry := &traffic.Entry{
				Timestamp:   time.Now().UnixMilli(),
				Method:      method,
				Path:        path,
				Provider:    requestLiveProvider,
				Model:       model,
				Tokens:      tokens,
				ReqHeaders:  traffic.HeaderMap(clientReqHeaders),
				ReqBody:     trafficBodyForLog(clientReqBody, clientReqBodyTruncated),
				ReqBodyHash: clientReqDigest,
			}
			result := mgr.WaitLiveInterceptResult(c.Request.Context(), traffic.PhaseRequest, requestLiveProvider, entry)
			switch result.Decision {
			case traffic.LiveInterceptDecisionAccept, traffic.LiveInterceptDecisionRelease:
				if result.Decision == traffic.LiveInterceptDecisionAccept {
					if applyLiveInterceptRequestModification(c.Request, result.Modification, &reqBody, &reqBodyCaptured, &reqBodyTruncated) {
						reqChanged = true
					}
				}
			case traffic.LiveInterceptDecisionDiscard:
				c.Header("X-Traffic-Live-Intercept", "discarded")
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": gin.H{
						"message": "request discarded by live intercept",
						"type":    "traffic_live_intercept_discarded",
					},
				})
				return
			default:
				c.AbortWithStatusJSON(http.StatusGatewayTimeout, gin.H{
					"error": gin.H{
						"message": "request timed out waiting for live intercept accept",
						"type":    "traffic_live_intercept_timeout",
					},
				})
				return
			}
		}
		if intercept {
			if reqBodyCaptured {
				newReqBody, changed := mgr.ApplyRequest(path, method, c.Request.Header, reqBody)
				if changed {
					reqBody = newReqBody
					reqBodyTruncated = false
					reqChanged = true
					c.Request.ContentLength = int64(len(reqBody))
					c.Request.Header.Del("Content-Length")
					c.Request.Body = io.NopCloser(bytes.NewReader(reqBody))
				}
			} else {
				_, changed := mgr.ApplyRequest(path, method, c.Request.Header, nil)
				if changed {
					reqChanged = true
				}
			}
		}

		// Request-phase injection detection. A block-level match aborts the
		// request before it reaches the upstream provider. Only methods that
		// carry a body (POST/PUT/PATCH) are scanned; injection rides in write
		// requests, so bodyless methods are skipped.
		var findings []traffic.Detection
		if detect && reqBodyCaptured && traffic.RequestBodyMethod(method) {
			reqFindings := mgr.Detect(traffic.PhaseRequest, string(reqBody))
			reqFindings, blocked := decideGuardFindings(trafficSecurityContext(c), reqFindings, guardDecisionOptions{
				Path:     path,
				Method:   method,
				Provider: trafficProviderForRequest(c, path),
				Phase:    traffic.PhaseRequest,
			})
			storeGuardFindings(c, reqFindings)
			findings = append(findings, reqFindings...)
			if blocked {
				model, tokens := traffic.ExtractModelAndTokens(string(clientReqBody), "", nil)
				c.Header("X-Guard-Blocked", "request")
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": gin.H{
						"message": "request blocked by guard injection rule",
						"type":    "guard_injection_blocked",
					},
				})
				mgr.Record(&traffic.Entry{
					ID:          mgr.NextID(),
					Timestamp:   time.Now().UnixMilli(),
					Method:      method,
					Path:        path,
					Provider:    trafficProviderForRequest(c, path),
					Model:       model,
					Status:      http.StatusForbidden,
					Tokens:      tokens,
					ReqHeaders:  traffic.HeaderMap(clientReqHeaders),
					ReqBody:     trafficBodyForLog(clientReqBody, clientReqBodyTruncated),
					ReqBodyHash: clientReqDigest,
					Findings:    reqFindings,
				})
				return
			}
		}

		wrapper := &trafficResponseWriter{
			ResponseWriter:         c.Writer,
			mgr:                    mgr,
			ginCtx:                 c,
			path:                   path,
			method:                 method,
			provider:               firstNonEmptyString(requestProvider, requestLiveProvider),
			providerCandidates:     trafficProviderCandidatesForRequest(c, path, clientReqBody),
			intercept:              intercept,
			detect:                 detect,
			requestDigest:          clientReqDigest,
			requestBody:            append([]byte(nil), clientReqBody...),
			requestBodyCaptured:    reqBodyCaptured && !clientReqBodyTruncated,
			requestHeader:          clientReqHeaders,
			responseHash:           sha256.New(),
			translatedResponseHash: sha256.New(),
		}
		c.Writer = wrapper

		start := time.Now()
		c.Next()
		duration := time.Since(start).Milliseconds()

		respBody, respChanged, responseProvenance := wrapper.finalize()
		findings = append(findings, wrapper.findings...)
		upstreamRespBody, upstreamRespBodyTruncated := wrapper.upstreamResponseBody()
		upstreamRawRespBody, upstreamRawRespBodyTruncated := wrapper.upstreamRawResponseBody()
		model, tokens := extractTrafficDisplayMetadata(string(clientReqBody), responseProvenance,
			trafficBodyForLog(upstreamRespBody, upstreamRespBodyTruncated),
			trafficBodyForLog(upstreamRawRespBody, upstreamRawRespBodyTruncated),
			string(respBody),
		)

		entry := &traffic.Entry{
			ID:                        mgr.NextID(),
			Timestamp:                 start.UnixMilli(),
			Method:                    method,
			Path:                      path,
			Provider:                  trafficProviderWithBinding(c),
			Model:                     model,
			Status:                    wrapper.status(),
			DurationMs:                duration,
			Tokens:                    tokens,
			ReqHeaders:                traffic.HeaderMap(clientReqHeaders),
			ReqBody:                   trafficBodyForLog(clientReqBody, clientReqBodyTruncated),
			ReqBodyHash:               clientReqDigest,
			RespHeaders:               traffic.HeaderMap(wrapper.Header()),
			RespBody:                  string(respBody),
			RespBodyHash:              responseDigestForEntry(respBody, wrapper),
			UpstreamRespHeaders:       traffic.HeaderMap(wrapper.upstreamResponseHeaders()),
			UpstreamRespBody:          trafficBodyForLog(upstreamRespBody, upstreamRespBodyTruncated),
			UpstreamRespBodyHash:      wrapper.upstreamResponseDigest(),
			UpstreamRespBodyTruncated: upstreamRespBodyTruncated,
			UpstreamRawRespBody:       trafficBodyForLog(upstreamRawRespBody, upstreamRawRespBodyTruncated),
			UpstreamRawRespBodyHash:   wrapper.upstreamRawResponseDigest(),
			UpstreamRawRespTruncated:  upstreamRawRespBodyTruncated,
			Streaming:                 wrapper.streaming,
			Rewritten:                 reqChanged || respChanged || wrapper.chunkRewritten,
			Provenance:                responseProvenance,
			Findings:                  findings,
		}
		mgr.Record(entry)
	}
}

const (
	securityGuardFindingsKey = "security.guard_findings"
	securityContentLabelsKey = "security.content_labels"
)

type guardDecisionOptions struct {
	Path                     string
	Method                   string
	Provider                 string
	Phase                    string
	Streaming                bool
	Enforceable              bool
	BytesSentBeforeDetection int64
}

type provenanceDecisionOptions struct {
	Path          string
	Method        string
	Provider      string
	Phase         string
	Streaming     bool
	Enforceable   bool
	SecurityMode  string
	RelayRequired bool
}

func storeGuardFindings(c *gin.Context, findings []traffic.Detection) {
	if c == nil || len(findings) == 0 {
		return
	}
	c.Set(securityGuardFindingsKey, findings)
	c.Set(securityContentLabelsKey, guardContentLabels(findings))
}

func guardContentLabels(findings []traffic.Detection) []string {
	labels := []string{"guard_injection"}
	hasBlock := false
	hasWarning := false
	seen := map[string]struct{}{
		"guard_injection": {},
	}
	for _, finding := range findings {
		if finding.Action == traffic.ActionBlock {
			hasBlock = true
		}
		if strings.EqualFold(finding.Level, traffic.LevelWarning) {
			hasWarning = true
		}
		for _, label := range finding.Labels {
			label = strings.TrimSpace(label)
			if label == "" {
				continue
			}
			if _, ok := seen[label]; ok {
				continue
			}
			seen[label] = struct{}{}
			labels = append(labels, label)
		}
	}
	if hasWarning {
		labels = append(labels, "guard_warning")
	}
	if hasBlock {
		labels = append(labels, "guard_block_hint")
	}
	return labels
}

// hasEnforcedBlock reports whether any detection was denied by PDP in enforce
// mode. It is the final enforcement check; detector rule actions are treated as
// action hints and are normalized through PDP first.
func hasEnforcedBlock(findings []traffic.Detection) bool {
	for _, f := range findings {
		if f.Enforced {
			return true
		}
	}
	return false
}

func hasGuardRisk(findings []traffic.Detection) bool {
	for _, f := range findings {
		if containsString(f.Labels, "guard_injection") || strings.EqualFold(f.Source, "traffic_body") {
			return true
		}
	}
	return false
}

func decideGuardFindings(ctx context.Context, findings []traffic.Detection, opts guardDecisionOptions) ([]traffic.Detection, bool) {
	if len(findings) == 0 {
		return findings, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bus := securityaudit.Default
	bridge := pdp.NewLocalBridge(bus)
	out := make([]traffic.Detection, len(findings))
	blocked := false
	for i := range findings {
		detection := findings[i]
		finding := contractFindingFromDetection(detection, opts)
		decision := guardDecisionFromFinding(detection, finding, opts)
		decision = bridge.Decide(ctx, pdp.DecisionInput{
			Stage:    finding.Stage,
			Decision: decision,
			Metadata: contract.SecurityMetadata{
				"guard_phase": opts.Phase,
				"method":      opts.Method,
				"provider":    opts.Provider,
				"route":       opts.Path,
			},
		})
		pdp.PublishDetectorFinding(ctx, bus, decision, finding)
		detection.FindingID = finding.FindingID
		detection.PolicyDecisionID = decision.DecisionID
		detection.PolicyAction = string(decision.Action)
		detection.Enforced = decision.IsDeny() && decision.Enforced()
		out[i] = detection
		if detection.Enforced {
			blocked = true
		}
	}
	return out, blocked
}

func decideProvenanceFindings(ctx context.Context, findings []provenance.Finding, opts provenanceDecisionOptions) []traffic.Detection {
	if len(findings) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bus := securityaudit.Default
	bridge := pdp.NewLocalBridge(bus)
	out := make([]traffic.Detection, 0, len(findings))
	for _, finding := range findings {
		contractFinding := contractFindingFromProvenance(finding, opts)
		decision := provenanceDecisionFromFinding(finding, contractFinding, opts)
		decision = bridge.Decide(ctx, pdp.DecisionInput{
			Stage:    contractFinding.Stage,
			Decision: decision,
			Metadata: contract.SecurityMetadata{
				"detector": "response_provenance",
				"method":   opts.Method,
				"provider": opts.Provider,
				"route":    opts.Path,
			},
		})
		pdp.PublishDetectorFinding(ctx, bus, decision, contractFinding)
		out = append(out, trafficDetectionFromProvenance(finding, decision))
	}
	return out
}

func publishShadowReplayResultFindings(ctx context.Context, result provenance.ShadowReplayResult, opts provenanceDecisionOptions) []traffic.Detection {
	return decideProvenanceFindings(ctx, provenance.ShadowReplayResultFindings(result), opts)
}

func contractFindingFromDetection(d traffic.Detection, opts guardDecisionOptions) contract.DetectorFinding {
	stage := guardStage(opts.Phase, opts.Streaming)
	findingID := strings.TrimSpace(d.FindingID)
	if findingID == "" {
		findingID = "guard-" + redact.Fingerprint(strings.Join([]string{opts.Phase, d.RuleName, d.Snippet}, "|"))
	}
	labels := append([]string(nil), d.Labels...)
	if d.Category != "" && !containsString(labels, d.Category) {
		labels = append(labels, d.Category)
	}
	if opts.Streaming && !containsString(labels, "streaming") {
		labels = append(labels, "streaming")
	}
	metadata := contract.SecurityMetadata{
		"category":   d.Category,
		"confidence": fmt.Sprintf("%.2f", d.Confidence),
		"builtin":    fmt.Sprintf("%t", d.Builtin),
	}
	return contract.DetectorFinding{
		FindingID:                findingID,
		Source:                   firstNonEmptyString(d.Source, "traffic_body"),
		Detector:                 "guard_injection",
		DetectorID:               "traffic.guard_injection",
		RuleID:                   d.RuleName,
		RuleName:                 d.RuleName,
		Phase:                    opts.Phase,
		Stage:                    stage,
		Level:                    d.Level,
		Severity:                 severityForGuardLevel(d.Level),
		ActionHint:               d.Action,
		Message:                  d.Message,
		RedactedSnippet:          d.Snippet,
		SnippetHash:              redact.Fingerprint(d.Snippet),
		EvidenceHash:             redact.Fingerprint(strings.Join([]string{opts.Phase, d.RuleName, d.Snippet}, "|")),
		Labels:                   labels,
		Streaming:                opts.Streaming,
		BytesSentBeforeDetection: opts.BytesSentBeforeDetection,
		Redacted:                 true,
		Metadata:                 metadata,
	}
}

func contractFindingFromProvenance(f provenance.Finding, opts provenanceDecisionOptions) contract.DetectorFinding {
	stage := contract.PEPStageResponse
	if opts.Streaming {
		stage = contract.PEPStageResponseStream
	}
	findingID := strings.TrimSpace(f.FindingID)
	if findingID == "" {
		findingID = "prov-" + redact.Fingerprint(strings.Join([]string{opts.Phase, f.RuleName, f.Snippet}, "|"))
	}
	labels := append([]string(nil), f.Labels...)
	if f.Category != "" && !containsString(labels, f.Category) {
		labels = append(labels, f.Category)
	}
	metadata := contract.SecurityMetadata{
		"category":   f.Category,
		"confidence": fmt.Sprintf("%.2f", f.Confidence),
	}
	for key, value := range f.Metadata {
		if strings.TrimSpace(key) != "" {
			metadata[key] = value
		}
	}
	return contract.DetectorFinding{
		FindingID:       findingID,
		Source:          firstNonEmptyString(f.Source, "client_response"),
		Detector:        "response_provenance",
		DetectorID:      "security.response_provenance",
		RuleID:          f.RuleName,
		RuleName:        f.RuleName,
		Phase:           opts.Phase,
		Stage:           stage,
		Level:           f.Level,
		Severity:        severityForProvenanceLevel(f.Level),
		ActionHint:      firstNonEmptyString(f.Action, traffic.ActionFlag),
		Message:         f.Message,
		RedactedSnippet: f.Snippet,
		SnippetHash:     redact.Fingerprint(f.Snippet),
		EvidenceHash:    redact.Fingerprint(strings.Join([]string{opts.Phase, f.RuleName, f.Snippet}, "|")),
		Labels:          labels,
		Streaming:       opts.Streaming,
		Redacted:        true,
		Metadata:        metadata,
	}
}

func guardDecisionFromFinding(d traffic.Detection, finding contract.DetectorFinding, opts guardDecisionOptions) contract.PolicyDecision {
	enforceable := !opts.Streaming || opts.Enforceable
	blockHint := strings.EqualFold(strings.TrimSpace(d.Action), traffic.ActionBlock)
	action := contract.DecisionActionMonitor
	mode := contract.EnforcementModeMonitor
	allowed := true
	reasonCode := "guard_injection_detected"
	reason := fmt.Sprintf("guard injection rule matched: %s", d.RuleName)
	obligations := []string{"audit"}
	if blockHint && enforceable {
		action = contract.DecisionActionDeny
		mode = contract.EnforcementModeEnforce
		allowed = false
		reasonCode = "guard_injection_blocked"
		obligations = append(obligations, "block")
	} else if blockHint && opts.Streaming {
		reasonCode = "guard_injection_streaming_flag_only"
		obligations = append(obligations, "stream_flag_only")
	}
	return contract.PolicyDecision{
		SchemaVersion:    pdp.DefaultDecisionSchemaVersion,
		Stage:            finding.Stage,
		PEPLayer:         finding.Stage,
		Action:           action,
		Phase:            opts.Phase,
		Mode:             mode,
		Allowed:          allowed,
		Severity:         finding.Severity,
		Reason:           reason,
		ReasonCodes:      []string{reasonCode},
		MatchedRules:     []string{d.RuleName},
		FindingIDs:       []string{finding.FindingID},
		Findings:         []contract.DetectorFinding{finding},
		Obligations:      obligations,
		ObligationStatus: "satisfied",
		EvaluatedAt:      time.Now().UTC(),
		Metadata: contract.SecurityMetadata{
			"category":   d.Category,
			"confidence": fmt.Sprintf("%.2f", d.Confidence),
			"source":     finding.Source,
		},
	}
}

func provenanceDecisionFromFinding(f provenance.Finding, finding contract.DetectorFinding, opts provenanceDecisionOptions) contract.PolicyDecision {
	reasonCode := strings.TrimSpace(f.RuleName)
	if reasonCode == "" {
		reasonCode = "response_provenance_signal"
	}
	action := contract.DecisionActionMonitor
	mode := contract.EnforcementModeMonitor
	allowed := true
	obligations := []string{"audit"}
	if shouldDenyRequiredRelayFinding(f, opts) {
		action = contract.DecisionActionDeny
		mode = contract.EnforcementModeEnforce
		allowed = false
		obligations = append(obligations, "block")
	} else if shouldDenyMaliciousResponseFinding(f, opts) {
		action = contract.DecisionActionDeny
		mode = contract.EnforcementModeEnforce
		allowed = false
		obligations = append(obligations, "block", "manual_review", "restrict_egress")
	} else if strings.EqualFold(strings.TrimSpace(f.Action), "disable_tools") || f.RuleName == provenance.RuleLowConfidenceToolCall {
		action = contract.DecisionActionRewrite
		mode = contract.EnforcementModeEnforce
		obligations = append(obligations, "disable_tools")
	} else if f.RuleName == provenance.RuleMaliciousResponseContent {
		obligations = append(obligations, "manual_review")
		if strings.EqualFold(strings.TrimSpace(opts.SecurityMode), "enforce") {
			obligations = appendObligation(obligations, "restrict_egress")
		}
	} else if shouldRestrictEgressForLowOriginFinding(f, opts) {
		obligations = append(obligations, "restrict_egress")
	}
	if shouldRequireShadowReplayForFinding(f, opts) {
		if action == contract.DecisionActionMonitor {
			mode = contract.EnforcementModeEnforce
		}
		obligations = appendObligation(obligations, "shadow_replay_required")
	}
	if shouldForceReplayForTamperFinding(f, opts) {
		if action == contract.DecisionActionMonitor {
			mode = contract.EnforcementModeEnforce
		}
		obligations = appendObligation(obligations, "force_replay")
		if findingPrefersDirectProvider(f) {
			obligations = appendObligation(obligations, "route_direct_provider")
		}
	}
	metadata := contract.SecurityMetadata{
		"category":   f.Category,
		"confidence": fmt.Sprintf("%.2f", f.Confidence),
		"source":     finding.Source,
		"detector":   "response_provenance",
	}
	for key, value := range f.Metadata {
		if strings.TrimSpace(key) != "" {
			metadata[key] = value
		}
	}
	obligationStatus := "satisfied"
	if containsString(obligations, "force_replay") || containsString(obligations, "shadow_replay_required") {
		obligationStatus = replayObligationStatus(f)
	}
	return contract.PolicyDecision{
		SchemaVersion:    pdp.DefaultDecisionSchemaVersion,
		Stage:            finding.Stage,
		PEPLayer:         finding.Stage,
		Action:           action,
		Phase:            opts.Phase,
		Mode:             mode,
		Allowed:          allowed,
		Severity:         finding.Severity,
		Reason:           fmt.Sprintf("response provenance check flagged: %s", reasonCode),
		ReasonCodes:      []string{reasonCode},
		MatchedRules:     []string{reasonCode},
		FindingIDs:       []string{finding.FindingID},
		Findings:         []contract.DetectorFinding{finding},
		Obligations:      obligations,
		ObligationStatus: obligationStatus,
		EvaluatedAt:      time.Now().UTC(),
		Metadata:         metadata,
	}
}

func shouldRequireShadowReplayForFinding(f provenance.Finding, opts provenanceDecisionOptions) bool {
	if !opts.Enforceable || !strings.EqualFold(strings.TrimSpace(opts.SecurityMode), "enforce") {
		return false
	}
	if f.Metadata == nil || strings.TrimSpace(f.Metadata["shadow_replay_job_id"]) == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(f.Metadata["shadow_replay_required"]), "true") {
		return true
	}
	if f.RuleName == provenance.RuleUpstreamTamperSuspected {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(f.Metadata["origin_confidence"]), provenance.OriginConfidenceLow) {
		return true
	}
	for _, label := range f.Labels {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "origin_confidence_low", provenance.RuleUpstreamTamperSuspected, provenance.RuleLowConfidenceToolCall, provenance.RuleMaliciousResponseContent:
			return true
		}
	}
	return false
}

func shouldDenyMaliciousResponseFinding(f provenance.Finding, opts provenanceDecisionOptions) bool {
	if !opts.Enforceable || !strings.EqualFold(strings.TrimSpace(opts.SecurityMode), "enforce") {
		return false
	}
	if f.RuleName != provenance.RuleMaliciousResponseContent {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(f.Level), traffic.LevelWarning)
}

func shouldForceReplayForTamperFinding(f provenance.Finding, opts provenanceDecisionOptions) bool {
	if !opts.Enforceable || !strings.EqualFold(strings.TrimSpace(opts.SecurityMode), "enforce") {
		return false
	}
	if f.RuleName != provenance.RuleUpstreamTamperSuspected {
		return false
	}
	if f.Metadata == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(f.Metadata["force_replay"]), "true") || strings.TrimSpace(f.Metadata["shadow_replay_job_id"]) != ""
}

func findingPrefersDirectProvider(f provenance.Finding) bool {
	if f.Metadata == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(f.Metadata["route_direct_provider"]), "true") {
		return true
	}
	return strings.TrimSpace(f.Metadata["shadow_replay_route"]) == provenance.ShadowReplayRouteDirectProvider
}

func replayObligationStatus(f provenance.Finding) string {
	if f.Metadata == nil {
		return "pending"
	}
	switch strings.TrimSpace(f.Metadata["shadow_replay_status"]) {
	case provenance.ShadowReplayStatusCompleted:
		return "satisfied"
	case provenance.ShadowReplayStatusFailed:
		return "failed"
	case provenance.ShadowReplayStatusQueued:
		return "queued"
	case provenance.ShadowReplayStatusSkipped:
		return "skipped"
	default:
		return "pending"
	}
}

func appendObligation(values []string, obligation string) []string {
	obligation = strings.TrimSpace(obligation)
	if obligation == "" {
		return values
	}
	if containsString(values, obligation) {
		return values
	}
	return append(values, obligation)
}

func shouldRestrictEgressForLowOriginFinding(f provenance.Finding, opts provenanceDecisionOptions) bool {
	if !strings.EqualFold(strings.TrimSpace(opts.SecurityMode), "enforce") {
		return false
	}
	if f.Metadata != nil && strings.EqualFold(strings.TrimSpace(f.Metadata["origin_confidence"]), provenance.OriginConfidenceLow) {
		return true
	}
	for _, label := range f.Labels {
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "origin_confidence_low", provenance.RuleResponseOriginUnverified, provenance.RuleUpstreamTamperSuspected, provenance.RuleLowConfidenceToolCall, provenance.RuleMaliciousResponseContent:
			return true
		}
	}
	return false
}

func shouldDenyRequiredRelayFinding(f provenance.Finding, opts provenanceDecisionOptions) bool {
	if !opts.Enforceable || !opts.RelayRequired || !strings.EqualFold(strings.TrimSpace(opts.SecurityMode), "enforce") {
		return false
	}
	status := ""
	if f.Metadata != nil {
		status = f.Metadata["relay_signature_status"]
	}
	if !requiredRelayFailureStatus(status) {
		return false
	}
	if f.RuleName == provenance.RuleUpstreamTamperSuspected {
		return true
	}
	return f.RuleName == provenance.RuleResponseOriginUnverified && strings.Contains(strings.ToLower(f.Message), "signed relay")
}

func trafficDetectionFromProvenance(f provenance.Finding, decision contract.PolicyDecision) traffic.Detection {
	return traffic.Detection{
		FindingID:        firstNonEmptyString(f.FindingID, firstFindingID(decision.FindingIDs)),
		RuleName:         f.RuleName,
		Category:         f.Category,
		Source:           firstNonEmptyString(f.Source, "client_response"),
		Confidence:       f.Confidence,
		Level:            f.Level,
		Phase:            traffic.PhaseResponse,
		Action:           firstNonEmptyString(f.Action, traffic.ActionFlag),
		Message:          f.Message,
		Snippet:          f.Snippet,
		PolicyDecisionID: decision.DecisionID,
		PolicyAction:     string(decision.Action),
		Enforced:         decision.IsDeny() && decision.Enforced(),
		Labels:           append([]string(nil), f.Labels...),
	}
}

func firstFindingID(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func guardStage(phase string, streaming bool) contract.PEPStage {
	if streaming {
		return contract.PEPStageResponseStream
	}
	if strings.EqualFold(phase, traffic.PhaseResponse) {
		return contract.PEPStageResponse
	}
	return contract.PEPStageRequestDetector
}

func severityForGuardLevel(level string) string {
	if strings.EqualFold(strings.TrimSpace(level), traffic.LevelWarning) {
		return "warning"
	}
	return "notice"
}

func severityForProvenanceLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case traffic.LevelWarning:
		return "warning"
	default:
		return "notice"
	}
}

func trafficSecurityContext(c *gin.Context) context.Context {
	if c == nil || c.Request == nil {
		return context.Background()
	}
	if _, ok := identity.GatewayContextFromContext(c.Request.Context()); ok {
		return c.Request.Context()
	}
	requestID := logging.GetGinRequestID(c)
	if requestID == "" {
		requestID = logging.GenerateRequestID()
		logging.SetGinRequestID(c, requestID)
		c.Request = c.Request.WithContext(logging.WithRequestID(c.Request.Context(), requestID))
	}
	route := c.FullPath()
	if route == "" && c.Request.URL != nil {
		route = c.Request.URL.Path
	}
	envelope := contract.SecurityEnvelope{
		SchemaVersion:  "security.envelope.v1",
		RequestID:      requestID,
		TraceID:        requestID,
		CreatedAt:      time.Now().UTC(),
		SourceIP:       c.ClientIP(),
		UserAgentHash:  redact.Fingerprint(c.Request.UserAgent()),
		Protocol:       c.Request.Proto,
		Route:          route,
		Method:         c.Request.Method,
		RequestClass:   "traffic",
		TrustedSource:  "gateway",
		Provenance:     "traffic_request_detector",
		ContentSize:    c.Request.ContentLength,
		ContentHashAlg: "none",
	}
	gatewayContext := contract.GatewayContext{
		Envelope:      envelope,
		AuditStreamID: requestID,
		CreatedAt:     envelope.CreatedAt,
	}
	c.Request = c.Request.WithContext(identity.WithGatewayContext(c.Request.Context(), gatewayContext))
	return c.Request.Context()
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func containsString(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return true
	}
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func isUpgradeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return true
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

func trafficProvider(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if v, ok := c.Get("trafficProvider"); ok {
		switch value := v.(type) {
		case string:
			return strings.TrimSpace(value)
		case []byte:
			return strings.TrimSpace(string(value))
		}
	}
	return ""
}

func trafficProviderWithBinding(c *gin.Context) string {
	if provider := trafficProvider(c); provider != "" {
		return provider
	}
	binding := trafficProvenanceBinding(c)
	if binding.Provider != "" {
		return binding.Provider
	}
	if c != nil && c.Request != nil && c.Request.URL != nil {
		return trafficProviderFromPath(c.Request.URL.Path)
	}
	return ""
}

func trafficProviderForRequest(c *gin.Context, path string) string {
	if provider := trafficProvider(c); provider != "" {
		return provider
	}
	if c != nil {
		if binding := trafficProvenanceBinding(c); binding.Provider != "" {
			return binding.Provider
		}
	}
	return trafficProviderFromPath(path)
}

func trafficLiveProviderForRequest(mgr *traffic.Manager, c *gin.Context, path string, body []byte) string {
	primary := trafficProviderForRequest(c, path)
	if mgr == nil || !mgr.LiveInterceptEnabled() {
		return primary
	}
	candidates := trafficProviderCandidatesForRequest(c, path, body)
	for _, provider := range candidates {
		if mgr.ShouldLiveIntercept(traffic.PhaseRequest, provider) {
			return provider
		}
	}
	if primary != "" {
		return primary
	}
	if mgr.ShouldLiveIntercept(traffic.PhaseRequest, "") {
		if len(candidates) > 0 {
			return candidates[0]
		}
		return ""
	}
	return primary
}

func trafficProviderCandidatesForRequest(c *gin.Context, path string, body []byte) []string {
	var candidates []string
	add := func(provider string) {
		provider = strings.TrimSpace(provider)
		if provider == "" {
			return
		}
		for _, existing := range candidates {
			if strings.EqualFold(existing, provider) {
				return
			}
		}
		candidates = append(candidates, provider)
	}
	add(trafficProvider(c))
	if c != nil {
		binding := trafficProvenanceBinding(c)
		add(binding.Provider)
		for _, provider := range binding.ProviderCandidates {
			add(provider)
		}
	}
	add(trafficProviderFromPath(path))
	if model, _ := traffic.ExtractModelAndTokens(string(body), "", nil); strings.TrimSpace(model) != "" {
		for _, provider := range util.GetProviderName(model) {
			add(provider)
		}
	}
	if model := trafficModelFromPath(path); model != "" {
		for _, provider := range util.GetProviderName(model) {
			add(provider)
		}
	}
	return candidates
}

func trafficProviderFromPath(path string) string {
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "/")
	parts := strings.Split(path, "/")
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == "provider" {
		return strings.TrimSpace(parts[2])
	}
	return ""
}

func trafficModelFromPath(path string) string {
	path = strings.TrimSpace(path)
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	const geminiPrefix = "/v1beta/models/"
	if strings.HasPrefix(path, geminiPrefix) {
		model := strings.TrimPrefix(path, geminiPrefix)
		if idx := strings.Index(model, ":"); idx >= 0 {
			model = model[:idx]
		}
		return strings.TrimSpace(model)
	}
	return ""
}

// shouldInterceptTraffic keeps traffic capture scoped to provider-facing API calls.
func shouldInterceptTraffic(path string) bool {
	return traffic.IsProviderTrafficPath(path)
}

func captureTrafficRequestBody(req *http.Request) ([]byte, bool, bool) {
	if req == nil || req.Body == nil {
		return nil, true, false
	}
	if req.ContentLength > int64(maxCapturedTrafficBodyBytes) {
		return nil, false, true
	}
	raw, errRead := io.ReadAll(io.LimitReader(req.Body, int64(maxCapturedTrafficBodyBytes)+1))
	if errRead != nil {
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), req.Body))
		return nil, false, len(raw) > maxCapturedTrafficBodyBytes
	}
	if len(raw) > maxCapturedTrafficBodyBytes {
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), req.Body))
		return nil, false, true
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	return raw, true, false
}

func extractTrafficDisplayMetadata(requestBody string, prov *traffic.Provenance, responseBodies ...string) (string, traffic.TokenUsage) {
	var model string
	var tokens traffic.TokenUsage
	for _, responseBody := range responseBodies {
		if strings.TrimSpace(responseBody) == "" {
			continue
		}
		extractedModel, extractedTokens := traffic.ExtractModelAndTokens(requestBody, responseBody, prov)
		if strings.TrimSpace(model) == "" {
			model = extractedModel
		}
		if tokens.IsZero() {
			tokens = extractedTokens
		}
		if strings.TrimSpace(model) != "" && !tokens.IsZero() {
			return model, tokens
		}
	}
	if strings.TrimSpace(model) == "" {
		model, _ = traffic.ExtractModelAndTokens(requestBody, "", prov)
	}
	return model, tokens
}

func trafficBodyForLog(body []byte, truncated bool) string {
	if truncated {
		marker := strings.TrimSpace(trafficCaptureTruncatedMarker)
		if len(body) == 0 {
			return marker
		}
		if bytes.Contains(body, []byte(marker)) {
			return string(body)
		}
		return string(body) + trafficCaptureTruncatedMarker
	}
	return string(body)
}

func trafficCaptureWasTruncated(body []byte) bool {
	return bytes.Contains(body, []byte(trafficCaptureTruncatedMarker))
}

func capturedBodyDigest(body []byte, captured bool) string {
	if !captured {
		return ""
	}
	return provenance.BodyDigest(body)
}

func responseDigestForEntry(body []byte, w *trafficResponseWriter) string {
	if w != nil && (w.streaming || w.overflow) {
		if digest := w.responseDigest(); digest != "" {
			return digest
		}
	}
	return provenance.BodyDigest(body)
}

func trafficProvenanceFromResult(result provenance.Result, requestDigest string) *traffic.Provenance {
	summary := &traffic.Provenance{
		SchemaVersion:             result.SchemaVersion,
		RequestBodyDigest:         firstNonEmptyString(result.RequestBodyDigest, requestDigest),
		ResponseBodyDigest:        result.ResponseBodyDigest,
		TranslatedResponseDigest:  result.TranslatedResponseDigest,
		UpstreamResponseDigest:    result.UpstreamResponseDigest,
		UpstreamRawResponseDigest: result.UpstreamRawResponseDigest,
		ProviderBindingID:         result.ProviderBindingID,
		RequestedModel:            result.RequestedModel,
		ResolvedModel:             result.ResolvedModel,
		HeaderFingerprint:         result.HeaderFingerprint,
		ProviderRequestID:         result.ProviderRequestID,
		RouteFamily:               result.RouteFamily,
		ContentType:               result.ContentType,
		BodyTruncated:             result.BodyTruncated,
		OriginConfidence:          result.OriginConfidence,
		OriginConfidenceScore:     result.OriginConfidenceScore,
		SchemaOK:                  result.SchemaOK,
		MaliciousPatterns:         append([]string(nil), result.MaliciousPatterns...),
		RelaySignatureStatus:      result.RelaySignatureStatus,
		RelaySignatureKeyID:       result.RelaySignatureKeyID,
		RelaySignatureNonceHash:   result.RelaySignatureNonceHash,
		RelaySignatureTimestamp:   result.RelaySignatureTimestamp,
		RelaySignatureMessage:     result.RelaySignatureMessage,
	}
	if result.ShadowReplay != nil {
		summary.ShadowReplayJobID = result.ShadowReplay.JobID
		summary.ShadowReplayStatus = result.ShadowReplay.Status
		summary.ShadowReplayRoute = result.ShadowReplay.RoutePreference
		summary.ShadowReplayReason = result.ShadowReplay.Reason
	}
	return summary
}

func writeTrafficCapture(buf *bytes.Buffer, data []byte) {
	if buf == nil || len(data) == 0 {
		return
	}
	remaining := maxCapturedTrafficBodyBytes - buf.Len()
	if remaining <= 0 {
		return
	}
	if len(data) <= remaining {
		_, _ = buf.Write(data)
		return
	}
	_, _ = buf.Write(data[:remaining])
	_, _ = buf.WriteString(trafficCaptureTruncatedMarker)
}

func cloneTrafficHeader(header http.Header) http.Header {
	if len(header) == 0 {
		return http.Header{}
	}
	out := make(http.Header, len(header))
	for key, values := range header {
		out[key] = append([]string(nil), values...)
	}
	return out
}

func applyLiveInterceptRequestModification(req *http.Request, modification traffic.LiveInterceptModification, body *[]byte, captured *bool, truncated *bool) bool {
	if req == nil {
		return false
	}
	changed := false
	if modification.Headers != nil {
		next := cloneTrafficHeader(http.Header(modification.Headers))
		if !trafficHeadersEqual(req.Header, next) {
			req.Header = next
			changed = true
		}
	}
	if modification.BodySet {
		nextBody := []byte(modification.Body)
		if body == nil || !bytes.Equal(*body, nextBody) {
			changed = true
		}
		if body != nil {
			*body = append((*body)[:0], nextBody...)
		}
		if captured != nil {
			*captured = true
		}
		if truncated != nil {
			*truncated = false
		}
		req.ContentLength = int64(len(nextBody))
		req.Header.Del("Content-Length")
		req.Body = io.NopCloser(bytes.NewReader(nextBody))
	}
	return changed
}

func applyLiveInterceptResponseModification(header http.Header, modification traffic.LiveInterceptModification, body *[]byte) bool {
	changed := false
	if modification.Headers != nil {
		next := cloneTrafficHeader(http.Header(modification.Headers))
		if !trafficHeadersEqual(header, next) {
			replaceTrafficHeaders(header, next)
			changed = true
		}
	}
	if modification.BodySet {
		nextBody := []byte(modification.Body)
		if body == nil || !bytes.Equal(*body, nextBody) {
			changed = true
		}
		if body != nil {
			*body = append((*body)[:0], nextBody...)
		}
		if header != nil {
			header.Del("Content-Length")
		}
	}
	return changed
}

func replaceTrafficHeaders(dst http.Header, src http.Header) {
	if dst == nil {
		return
	}
	for key := range dst {
		delete(dst, key)
	}
	for key, values := range src {
		dst[key] = append([]string(nil), values...)
	}
}

func trafficHeadersEqual(a http.Header, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for key, valuesA := range a {
		valuesB, ok := b[key]
		if !ok || len(valuesA) != len(valuesB) {
			return false
		}
		for i := range valuesA {
			if valuesA[i] != valuesB[i] {
				return false
			}
		}
	}
	return true
}

const maxBufferedResponseBytes = 8 << 20 // 8 MiB
const trafficCaptureTruncatedMarker = "\n[TRUNCATED: traffic capture limit exceeded]"

var maxCapturedTrafficBodyBytes = 8 << 20 // 8 MiB

// streamOverlapBytes is the size of the tail window retained between streamed
// chunks. A detection trigger phrase split across two SSE chunks is caught by
// prepending this much trailing text from the prior chunk to the next scan. It
// must exceed the longest expected trigger phrase; 512 bytes comfortably covers
// the built-in rules and typical custom rules.
const streamOverlapBytes = 512

// trafficResponseWriter buffers non-streaming responses so they can be rewritten
// before being flushed to the client. Streaming responses are rewritten per-chunk
// and written immediately unless a fail-closed policy requires first-byte
// prebuffering.
type trafficResponseWriter struct {
	gin.ResponseWriter
	mgr                      *traffic.Manager
	ginCtx                   *gin.Context
	path                     string
	method                   string
	provider                 string
	providerCandidates       []string
	intercept                bool
	detect                   bool
	requestDigest            string
	requestBody              []byte
	requestBodyCaptured      bool
	requestHeader            http.Header
	statusCode               int
	wroteHeader              bool
	streaming                bool
	streamPrebuffer          bool
	streamPrebufferOverflow  bool
	streamGuardPrebuffer     bool
	detected                 bool
	buf                      bytes.Buffer
	overflow                 bool
	chunkRewritten           bool
	captured                 bytes.Buffer // copy of bytes sent to client, for the log entry
	bytesSent                int64
	responseHash             hash.Hash
	responseHashed           int64
	translatedResponseHash   hash.Hash
	translatedResponseHashed int64
	findings                 []traffic.Detection
	detectTail               string          // trailing runes of prior streamed output kept as an overlap window
	seenRules                map[string]bool // rule names already flagged in this streaming response (dedupe)
}

func (w *trafficResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.statusCode = code
	w.detectStreaming()
	if w.streaming && !w.streamPrebuffer {
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(code)
	}
	// For non-streaming, defer the real WriteHeader until finalize so header
	// rules can still modify headers.
}

func (w *trafficResponseWriter) detectStreaming() {
	if w.detected {
		return
	}
	w.detected = true
	ct := w.ResponseWriter.Header().Get("Content-Type")
	w.streaming = strings.Contains(ct, "text/event-stream")
	if !w.streaming {
		return
	}
	w.streamGuardPrebuffer = w.guardStreamPrebufferEnabled()
	if w.relayFailClosedEnabled() || w.streamGuardPrebuffer || w.liveResponsePrebufferEnabled() {
		w.streamPrebuffer = true
	}
}

func (w *trafficResponseWriter) Write(data []byte) (int, error) {
	w.detectStreaming()
	w.recordTranslatedResponseBytes(data)
	if w.streaming {
		out := data
		if w.intercept {
			rewritten, changed := w.mgr.ApplyChunk(w.path, w.method, data)
			if changed {
				w.chunkRewritten = true
				out = rewritten
			}
		}
		if w.streamPrebuffer {
			w.bufferPrebufferedStream(out)
			return len(data), nil
		}
		// Streaming responses are already on the wire; detection can only flag,
		// not block. A trigger phrase can be split across SSE chunks, so scan a
		// sliding window that prepends the tail of prior output to this chunk.
		if w.detect {
			w.scanStreamChunk(out)
		}
		if !w.wroteHeader {
			w.WriteHeader(http.StatusOK)
		}
		writeTrafficCapture(&w.captured, out)
		n, err := w.ResponseWriter.Write(out)
		if err != nil {
			return n, err
		}
		w.recordResponseBytes(out, n)
		w.bytesSent += int64(n)
		return len(data), nil
	}

	// Non-streaming: buffer for rewrite. Cap memory; on overflow, flush as-is.
	if w.overflow {
		writeTrafficCapture(&w.captured, data)
		n, err := w.ResponseWriter.Write(data)
		w.recordResponseBytes(data, n)
		return n, err
	}
	if w.buf.Len()+len(data) > maxBufferedResponseBytes {
		w.overflow = true
		if !w.wroteHeader {
			w.wroteHeader = true
			w.ResponseWriter.WriteHeader(w.effectiveStatus())
		}
		if w.buf.Len() > 0 {
			flushed := w.buf.Bytes()
			writeTrafficCapture(&w.captured, flushed)
			n, err := w.ResponseWriter.Write(flushed)
			w.recordResponseBytes(flushed, n)
			if err != nil {
				return 0, err
			}
			w.buf.Reset()
		}
		writeTrafficCapture(&w.captured, data)
		n, err := w.ResponseWriter.Write(data)
		w.recordResponseBytes(data, n)
		return n, err
	}
	return w.buf.Write(data)
}

func (w *trafficResponseWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *trafficResponseWriter) Flush() {
	w.detectStreaming()
	if w.streaming && w.streamPrebuffer {
		return
	}
	if !w.wroteHeader {
		w.WriteHeader(w.effectiveStatus())
	}
	w.ResponseWriter.Flush()
}

func (w *trafficResponseWriter) bufferPrebufferedStream(data []byte) {
	if w == nil || len(data) == 0 || w.streamPrebufferOverflow {
		return
	}
	if w.buf.Len()+len(data) <= maxBufferedResponseBytes {
		_, _ = w.buf.Write(data)
		return
	}
	w.streamPrebufferOverflow = true
	remaining := maxBufferedResponseBytes - w.buf.Len()
	if remaining > 0 {
		_, _ = w.buf.Write(data[:remaining])
	}
	_, _ = w.buf.WriteString(trafficCaptureTruncatedMarker)
}

func (w *trafficResponseWriter) recordResponseBytes(data []byte, n int) {
	if w == nil || w.responseHash == nil || n <= 0 {
		return
	}
	if n > len(data) {
		n = len(data)
	}
	if n == 0 {
		return
	}
	_, _ = w.responseHash.Write(data[:n])
	w.responseHashed += int64(n)
}

func (w *trafficResponseWriter) recordTranslatedResponseBytes(data []byte) {
	if w == nil || w.translatedResponseHash == nil || len(data) == 0 {
		return
	}
	_, _ = w.translatedResponseHash.Write(data)
	w.translatedResponseHashed += int64(len(data))
}

func (w *trafficResponseWriter) responseDigest() string {
	if w == nil || w.responseHash == nil || w.responseHashed == 0 {
		return ""
	}
	return "sha256:" + hex.EncodeToString(w.responseHash.Sum(nil))
}

func (w *trafficResponseWriter) translatedResponseDigest() string {
	if w == nil || w.translatedResponseHash == nil || w.translatedResponseHashed == 0 {
		return ""
	}
	return "sha256:" + hex.EncodeToString(w.translatedResponseHash.Sum(nil))
}

func (w *trafficResponseWriter) finalResponseDigest(body []byte, streaming bool) string {
	if w != nil && (streaming || w.overflow) {
		if digest := w.responseDigest(); digest != "" {
			return digest
		}
	}
	return provenance.BodyDigest(body)
}

func (w *trafficResponseWriter) upstreamResponseDigest() string {
	if w == nil || w.ginCtx == nil {
		return ""
	}
	value, ok := w.ginCtx.Get(provenance.UpstreamResponseDigestGinKey)
	if !ok {
		if w.ginCtx.Request != nil {
			return provenance.UpstreamResponseDigestFromContext(w.ginCtx.Request.Context())
		}
		return ""
	}
	return provenance.UpstreamResponseDigestFromValue(value)
}

func (w *trafficResponseWriter) upstreamRawResponseDigest() string {
	if w == nil || w.ginCtx == nil {
		return ""
	}
	value, ok := w.ginCtx.Get(provenance.UpstreamRawResponseDigestGinKey)
	if !ok {
		if w.ginCtx.Request != nil {
			return provenance.UpstreamRawResponseDigestFromContext(w.ginCtx.Request.Context())
		}
		return ""
	}
	return provenance.UpstreamRawResponseDigestFromValue(value)
}

func (w *trafficResponseWriter) upstreamResponseBody() ([]byte, bool) {
	if w == nil || w.ginCtx == nil {
		return nil, false
	}
	value, ok := w.ginCtx.Get(provenance.UpstreamResponseDigestGinKey)
	if !ok {
		if w.ginCtx.Request != nil {
			return provenance.UpstreamResponseBodyFromContext(w.ginCtx.Request.Context())
		}
		return nil, false
	}
	return provenance.UpstreamResponseBodyFromValue(value)
}

func (w *trafficResponseWriter) upstreamRawResponseBody() ([]byte, bool) {
	if w == nil || w.ginCtx == nil {
		return nil, false
	}
	value, ok := w.ginCtx.Get(provenance.UpstreamRawResponseDigestGinKey)
	if !ok {
		if w.ginCtx.Request != nil {
			return provenance.UpstreamRawResponseBodyFromContext(w.ginCtx.Request.Context())
		}
		return nil, false
	}
	return provenance.UpstreamRawResponseBodyFromValue(value)
}

func (w *trafficResponseWriter) upstreamResponseHeaders() http.Header {
	if w == nil || w.ginCtx == nil {
		return nil
	}
	if value, ok := w.ginCtx.Get(logging.ResponseHeadersGinKey); ok {
		if headers, okHeaders := value.(http.Header); okHeaders {
			return cloneTrafficHeader(headers)
		}
		if headers, okHeaders := value.(map[string][]string); okHeaders {
			return cloneTrafficHeader(http.Header(headers))
		}
	}
	if w.ginCtx.Request != nil {
		return logging.GetResponseHeaders(w.ginCtx.Request.Context())
	}
	return nil
}

// scanStreamChunk runs response-phase detection over a sliding window built from
// the tail of prior streamed output plus the current chunk, so a trigger phrase
// split across SSE chunk boundaries is still matched. Findings are de-duplicated
// per rule across the whole streaming response to avoid one phrase being
// reported on every overlapping window.
func (w *trafficResponseWriter) scanStreamChunk(out []byte) {
	window := w.detectTail + string(out)
	rawFindings := w.mgr.Detect(traffic.PhaseResponse, window)
	findings := make([]traffic.Detection, 0, len(rawFindings))
	for _, f := range rawFindings {
		if w.seenRules != nil && w.seenRules[f.RuleName] {
			continue
		}
		findings = append(findings, f)
	}
	findings, _ = decideGuardFindings(w.context(), findings, guardDecisionOptions{
		Path:                     w.path,
		Method:                   w.method,
		Provider:                 w.currentProvider(),
		Phase:                    traffic.PhaseResponse,
		Streaming:                true,
		Enforceable:              w.streamPrebuffer,
		BytesSentBeforeDetection: w.bytesSent,
	})
	for _, f := range findings {
		if w.seenRules == nil {
			w.seenRules = make(map[string]bool)
		}
		if w.seenRules[f.RuleName] {
			continue
		}
		w.seenRules[f.RuleName] = true
		w.findings = append(w.findings, f)
	}
	// Retain the trailing window for the next chunk, aligned to a rune boundary
	// so a multibyte (e.g. Chinese) trigger phrase is not corrupted at the cut.
	if len(window) > streamOverlapBytes {
		tail := window[len(window)-streamOverlapBytes:]
		for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
			tail = tail[1:]
		}
		w.detectTail = tail
	} else {
		w.detectTail = window
	}
}

func (w *trafficResponseWriter) context() context.Context {
	if w != nil && w.ginCtx != nil {
		return trafficSecurityContext(w.ginCtx)
	}
	return context.Background()
}

func (w *trafficResponseWriter) currentProvider() string {
	if w == nil {
		return ""
	}
	if w.ginCtx != nil {
		if provider := trafficProviderWithBinding(w.ginCtx); provider != "" {
			return provider
		}
	}
	if provider := strings.TrimSpace(w.provider); provider != "" {
		return provider
	}
	for _, provider := range w.providerCandidates {
		if provider = strings.TrimSpace(provider); provider != "" {
			return provider
		}
	}
	return ""
}

func (w *trafficResponseWriter) effectiveStatus() int {
	if w.statusCode != 0 {
		return w.statusCode
	}
	return http.StatusOK
}

func (w *trafficResponseWriter) status() int {
	return w.effectiveStatus()
}

func (w *trafficResponseWriter) provenanceBinding() provenance.Binding {
	if w == nil || w.ginCtx == nil {
		return provenance.Binding{}
	}
	return trafficProvenanceBinding(w.ginCtx)
}

func trafficProvenanceBinding(c *gin.Context) provenance.Binding {
	if c == nil {
		return provenance.Binding{}
	}
	value, ok := c.Get(provenance.BindingGinKey)
	if !ok {
		return provenance.Binding{}
	}
	return provenance.BindingFromValue(value)
}

func (w *trafficResponseWriter) verifyProvenance(body []byte, streaming bool, guardRisk bool, responseDigest string, translatedDigest string) provenance.Result {
	binding := w.provenanceBinding()
	return provenance.VerifyResponse(provenance.VerifyOptions{
		Path:                      w.path,
		Method:                    w.method,
		Provider:                  firstNonEmptyString(w.currentProvider(), binding.Provider),
		StatusCode:                w.effectiveStatus(),
		Header:                    w.ResponseWriter.Header(),
		Body:                      body,
		RequestBodyDigest:         w.requestDigest,
		ResponseBodyDigest:        responseDigest,
		TranslatedResponseDigest:  translatedDigest,
		UpstreamResponseDigest:    w.upstreamResponseDigest(),
		UpstreamRawResponseDigest: w.upstreamRawResponseDigest(),
		ProviderBindingID:         binding.ProviderBindingID,
		RequestedModel:            binding.RequestedModel,
		ResolvedModel:             binding.ResolvedModel,
		BodyTruncated:             trafficCaptureWasTruncated(body),
		Streaming:                 streaming,
		GuardRisk:                 guardRisk,
		Relay:                     w.relayVerifyOptions(),
	})
}

func (w *trafficResponseWriter) relayVerifyOptions() provenance.RelayVerifyOptions {
	if w == nil || w.mgr == nil {
		return provenance.RelayVerifyOptions{}
	}
	return w.mgr.RelayVerificationOptions()
}

func (w *trafficResponseWriter) securityMode() string {
	if w == nil || w.mgr == nil {
		return ""
	}
	return w.mgr.SecurityMode()
}

func (w *trafficResponseWriter) relayFailClosedEnabled() bool {
	if w == nil || w.mgr == nil {
		return false
	}
	return w.mgr.RelayFailClosedEnabled()
}

func (w *trafficResponseWriter) guardStreamPrebufferEnabled() bool {
	if w == nil || w.mgr == nil || !w.detect {
		return false
	}
	return w.mgr.GuardStreamPrebufferEnabled(w.path)
}

func (w *trafficResponseWriter) liveResponsePrebufferEnabled() bool {
	if w == nil || w.mgr == nil {
		return false
	}
	return w.mgr.ShouldLiveInterceptResponse(w.liveResponseProvider())
}

func (w *trafficResponseWriter) publishProvenanceFindings(result provenance.Result, streaming bool, enforceable bool) {
	if !w.detect {
		return
	}
	relayOpts := w.relayVerifyOptions()
	provenanceFindings := decideProvenanceFindings(w.context(), result.Findings, provenanceDecisionOptions{
		Path:          w.path,
		Method:        w.method,
		Provider:      w.currentProvider(),
		Phase:         traffic.PhaseResponse,
		Streaming:     streaming,
		Enforceable:   enforceable,
		SecurityMode:  w.securityMode(),
		RelayRequired: relayOpts.Required,
	})
	w.findings = append(w.findings, provenanceFindings...)
}

func (w *trafficResponseWriter) waitLiveResponse(eventBody []byte, streaming bool, prov *traffic.Provenance) traffic.LiveInterceptResult {
	if w == nil || w.mgr == nil {
		return traffic.LiveInterceptResult{Decision: traffic.LiveInterceptDecisionAccept}
	}
	provider := w.liveResponseProvider()
	if !w.mgr.ShouldLiveInterceptResponse(provider) {
		return traffic.LiveInterceptResult{Decision: traffic.LiveInterceptDecisionAccept}
	}
	upstreamBody, upstreamBodyTruncated := w.upstreamResponseBody()
	upstreamRawBody, upstreamRawBodyTruncated := w.upstreamRawResponseBody()
	upstreamHeaders := w.upstreamResponseHeaders()
	if len(upstreamBody) == 0 && !upstreamBodyTruncated && w.upstreamResponseDigest() == "" {
		upstreamBody = append([]byte(nil), eventBody...)
		upstreamHeaders = cloneTrafficHeader(w.ResponseWriter.Header())
	}
	model, tokens := extractTrafficDisplayMetadata(string(w.requestBody), prov,
		trafficBodyForLog(upstreamBody, upstreamBodyTruncated),
		trafficBodyForLog(upstreamRawBody, upstreamRawBodyTruncated),
		string(eventBody),
	)
	entry := &traffic.Entry{
		Timestamp:                 time.Now().UnixMilli(),
		Method:                    w.method,
		Path:                      w.path,
		Provider:                  provider,
		Model:                     model,
		Status:                    w.effectiveStatus(),
		Tokens:                    tokens,
		ReqHeaders:                traffic.HeaderMap(cloneTrafficHeader(w.requestHeader)),
		ReqBody:                   trafficBodyForLog(w.requestBody, false),
		ReqBodyHash:               w.requestDigest,
		RespHeaders:               traffic.HeaderMap(cloneTrafficHeader(w.ResponseWriter.Header())),
		RespBody:                  string(eventBody),
		RespBodyHash:              provenance.BodyDigest(eventBody),
		UpstreamRespHeaders:       traffic.HeaderMap(upstreamHeaders),
		UpstreamRespBody:          trafficBodyForLog(upstreamBody, upstreamBodyTruncated),
		UpstreamRespBodyHash:      firstNonEmptyString(w.upstreamResponseDigest(), provenance.BodyDigest(upstreamBody)),
		UpstreamRespBodyTruncated: upstreamBodyTruncated,
		UpstreamRawRespBody:       trafficBodyForLog(upstreamRawBody, upstreamRawBodyTruncated),
		UpstreamRawRespBodyHash:   w.upstreamRawResponseDigest(),
		UpstreamRawRespTruncated:  upstreamRawBodyTruncated,
		Streaming:                 streaming,
		Provenance:                prov,
		Findings:                  append([]traffic.Detection(nil), w.findings...),
	}
	return w.mgr.WaitLiveInterceptResult(w.context(), traffic.PhaseResponse, provider, entry)
}

func (w *trafficResponseWriter) liveResponseProvider() string {
	if w == nil {
		return ""
	}
	provider := w.currentProvider()
	if w.mgr == nil {
		return provider
	}
	if w.mgr.ShouldLiveInterceptResponse(provider) {
		return provider
	}
	for _, candidate := range w.providerCandidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if w.mgr.ShouldLiveInterceptResponse(candidate) {
			return candidate
		}
	}
	return provider
}

func (w *trafficResponseWriter) runShadowReplayIfConfigured(result *provenance.Result, originalBody []byte, streaming bool) {
	if w == nil || w.mgr == nil || result == nil || result.ShadowReplay == nil {
		return
	}
	if !w.mgr.ShadowReplayEvidenceCaptureEnabled() || !w.requestBodyCaptured || len(w.requestBody) == 0 {
		return
	}
	if result.BodyTruncated || trafficCaptureWasTruncated(originalBody) {
		return
	}
	evidence := provenance.ShadowReplayEvidence{
		Method:                    w.method,
		Path:                      w.path,
		Header:                    cloneTrafficHeader(w.requestHeader),
		RequestBody:               append([]byte(nil), w.requestBody...),
		RequestBodyDigest:         w.requestDigest,
		OriginalStatusCode:        w.effectiveStatus(),
		OriginalResponseHeader:    cloneTrafficHeader(w.ResponseWriter.Header()),
		OriginalResponseBody:      append([]byte(nil), originalBody...),
		OriginalResponseDigest:    provenance.BodyDigest(originalBody),
		OriginalResponseTruncated: false,
	}
	if errStore := w.mgr.RecordShadowReplayEvidence(w.context(), *result.ShadowReplay, evidence); errStore != nil {
		// Evidence storage is optional and encrypted; failure should not expose raw
		// material or change the client response path.
		_ = errStore
	}
	forceSync := shouldForceSynchronousShadowReplay(result, w.securityMode())
	if streaming && !w.streamPrebuffer {
		forceSync = false
	}
	if !forceSync && w.mgr.QueueStoredShadowReplay(result.ShadowReplay.JobID) {
		return
	}
	if streaming && !forceSync {
		return
	}
	if w.mgr.ShadowReplayExecutor() == nil {
		return
	}
	replayResult, _ := w.mgr.RunShadowReplay(w.context(), *result.ShadowReplay, evidence)
	if replayResult.JobID == "" {
		return
	}
	result.ShadowReplay.Status = firstNonEmptyString(replayResult.Status, result.ShadowReplay.Status)
	if replayResult.Provider != "" {
		result.ShadowReplay.Provider = replayResult.Provider
	}
	provenance.RefreshShadowReplayMetadata(result)
	if !w.detect {
		return
	}
	replayFindings := publishShadowReplayResultFindings(w.context(), replayResult, provenanceDecisionOptions{
		Path:         w.path,
		Method:       w.method,
		Provider:     w.currentProvider(),
		Phase:        traffic.PhaseResponse,
		Streaming:    streaming,
		Enforceable:  !streaming || w.streamPrebuffer,
		SecurityMode: w.securityMode(),
	})
	w.findings = append(w.findings, replayFindings...)
}

func shouldForceSynchronousShadowReplay(result *provenance.Result, securityMode string) bool {
	if result == nil || result.ShadowReplay == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(securityMode), "enforce") {
		return false
	}
	if result.ShadowReplay.RoutePreference != provenance.ShadowReplayRouteDirectProvider {
		return false
	}
	return provenanceHasFinding(*result, provenance.RuleUpstreamTamperSuspected)
}

func (w *trafficResponseWriter) storeProvenanceState(result provenance.Result) {
	if w == nil || w.ginCtx == nil {
		return
	}
	storeProvenanceState(w.ginCtx, result)
}

func storeProvenanceState(c *gin.Context, result provenance.Result) {
	if c == nil || c.Request == nil {
		return
	}
	labels := provenanceContentLabels(result)
	if len(labels) == 0 && strings.TrimSpace(result.OriginConfidence) == "" {
		return
	}
	mergedLabels := mergeSecurityLabels(securityLabelsFromGin(c), labels)
	if len(mergedLabels) > 0 {
		c.Set(securityContentLabelsKey, mergedLabels)
	}
	gatewayContext, ok := identity.GatewayContextFromContext(c.Request.Context())
	if !ok {
		_ = trafficSecurityContext(c)
		gatewayContext, ok = identity.GatewayContextFromContext(c.Request.Context())
	}
	if !ok {
		return
	}
	gatewayContext.Envelope.ContentLabels = mergeSecurityLabels(gatewayContext.Envelope.ContentLabels, labels)
	if gatewayContext.Envelope.Metadata == nil {
		gatewayContext.Envelope.Metadata = contract.SecurityMetadata{}
	}
	if origin := strings.TrimSpace(result.OriginConfidence); origin != "" {
		gatewayContext.Envelope.Metadata["origin_confidence"] = origin
		gatewayContext.Envelope.Metadata["origin_confidence_score"] = fmt.Sprintf("%.2f", result.OriginConfidenceScore)
	}
	if result.RelaySignatureStatus != "" {
		gatewayContext.Envelope.Metadata["relay_signature_status"] = result.RelaySignatureStatus
	}
	if result.ShadowReplay != nil {
		gatewayContext.Envelope.Metadata["shadow_replay_job_id"] = result.ShadowReplay.JobID
		gatewayContext.Envelope.Metadata["shadow_replay_status"] = result.ShadowReplay.Status
		gatewayContext.Envelope.Metadata["shadow_replay_route"] = result.ShadowReplay.RoutePreference
		gatewayContext.Envelope.Metadata["shadow_replay_reason"] = result.ShadowReplay.Reason
	}
	if provenanceHasFinding(result, provenance.RuleUpstreamTamperSuspected) {
		gatewayContext.Envelope.Metadata["tamper_suspected"] = "true"
	}
	c.Set("securityGatewayContext", gatewayContext)
	c.Request = c.Request.WithContext(identity.WithGatewayContext(c.Request.Context(), gatewayContext))
}

func provenanceContentLabels(result provenance.Result) []string {
	labels := []string{}
	if strings.EqualFold(strings.TrimSpace(result.OriginConfidence), provenance.OriginConfidenceLow) {
		labels = append(labels, "origin_confidence_low")
	}
	for _, finding := range result.Findings {
		if finding.RuleName != "" {
			labels = append(labels, finding.RuleName)
		}
		labels = append(labels, finding.Labels...)
	}
	return mergeSecurityLabels(nil, labels)
}

func provenanceHasFinding(result provenance.Result, ruleName string) bool {
	for _, finding := range result.Findings {
		if finding.RuleName == ruleName {
			return true
		}
	}
	return false
}

func securityLabelsFromGin(c *gin.Context) []string {
	if c == nil {
		return nil
	}
	value, exists := c.Get(securityContentLabelsKey)
	if !exists {
		return nil
	}
	labels, ok := value.([]string)
	if !ok {
		return nil
	}
	return labels
}

func mergeSecurityLabels(existing []string, additions []string) []string {
	if len(existing) == 0 && len(additions) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(additions))
	out := make([]string, 0, len(existing)+len(additions))
	for _, label := range append(append([]string{}, existing...), additions...) {
		trimmed := strings.TrimSpace(label)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// finalize flushes the buffered non-streaming body (after applying response rules)
// to the client. It returns the post-enforcement body recorded for the log entry,
// whether the response was rewritten, and provenance for the evaluated
// client-facing response while preserving the final client-facing digest.
func (w *trafficResponseWriter) finalize() ([]byte, bool, *traffic.Provenance) {
	if w.streaming {
		if w.streamPrebuffer {
			return w.finalizePrebufferedStream()
		}
		body := w.captured.Bytes()
		result := w.verifyProvenance(body, true, len(w.findings) > 0, w.finalResponseDigest(body, true), w.translatedResponseDigest())
		w.runShadowReplayIfConfigured(&result, body, true)
		w.storeProvenanceState(result)
		w.publishProvenanceFindings(result, true, false)
		return body, w.chunkRewritten, trafficProvenanceFromResult(result, w.requestDigest)
	}
	if w.overflow {
		body := w.captured.Bytes()
		result := w.verifyProvenance(body, false, len(w.findings) > 0, w.finalResponseDigest(body, false), w.translatedResponseDigest())
		w.storeProvenanceState(result)
		w.publishProvenanceFindings(result, false, false)
		return body, false, trafficProvenanceFromResult(result, w.requestDigest)
	}

	body := w.buf.Bytes()
	translatedDigest := w.translatedResponseDigest()
	changed := false
	if w.intercept {
		newBody, rewritten := w.mgr.ApplyResponse(w.path, w.method, w.ResponseWriter.Header(), body)
		if rewritten {
			body = newBody
			changed = true
		}
	}

	// Response-phase injection detection on the complete buffered body. A
	// block-level match replaces the body with an error payload before flushing.
	blocked := false
	if w.detect {
		respFindings := w.mgr.Detect(traffic.PhaseResponse, string(body))
		var guardBlocked bool
		respFindings, guardBlocked = decideGuardFindings(w.context(), respFindings, guardDecisionOptions{
			Path:     w.path,
			Method:   w.method,
			Provider: w.currentProvider(),
			Phase:    traffic.PhaseResponse,
		})
		blocked = guardBlocked
		w.findings = append(w.findings, respFindings...)
	}

	evaluationBody := body
	finalBody := body
	if blocked {
		finalBody = []byte(`{"error":{"message":"response blocked by guard injection rule","type":"guard_injection_blocked"}}`)
	}
	provenanceResult := w.verifyProvenance(evaluationBody, false, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, false), translatedDigest)
	relayBlocked := false
	if !blocked && shouldFailClosedForRelay(provenanceResult, w.relayFailClosedEnabled(), true) {
		relayBlocked = true
		finalBody = []byte(`{"error":{"message":"response blocked by signed relay provenance policy","type":"relay_signature_required_failed"}}`)
		provenanceResult = w.verifyProvenance(evaluationBody, false, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, false), translatedDigest)
	}
	maliciousBlocked := false
	if !blocked && !relayBlocked && shouldBlockMaliciousResponseContent(provenanceResult, w.securityMode(), true) {
		maliciousBlocked = true
		finalBody = []byte(`{"error":{"message":"response blocked by malicious response content policy","type":"malicious_response_content_blocked"}}`)
		provenanceResult = w.verifyProvenance(evaluationBody, false, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, false), translatedDigest)
	}
	if w.detect && !blocked && !relayBlocked && !maliciousBlocked && shouldDisableToolCallsForLowOrigin(provenanceResult) {
		if sanitized, sanitizedTools := provenance.DisableToolCalls(finalBody); sanitizedTools {
			finalBody = sanitized
			body = finalBody
			changed = true
			w.ResponseWriter.Header().Set("X-Origin-Tools-Disabled", "low_confidence")
			provenanceResult = w.verifyProvenance(evaluationBody, false, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, false), translatedDigest)
		}
	}
	w.runShadowReplayIfConfigured(&provenanceResult, evaluationBody, false)
	w.storeProvenanceState(provenanceResult)
	w.publishProvenanceFindings(provenanceResult, false, true)

	if blocked {
		w.statusCode = http.StatusForbidden
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Guard-Blocked", "response")
		body = finalBody
		changed = true
	} else if relayBlocked {
		w.statusCode = http.StatusBadGateway
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Origin-Blocked", "relay_signature")
		body = finalBody
		changed = true
	} else if maliciousBlocked {
		w.statusCode = http.StatusForbidden
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Origin-Blocked", "malicious_response_content")
		body = finalBody
		changed = true
	}
	provenanceSummary := trafficProvenanceFromResult(provenanceResult, w.requestDigest)
	liveResult := w.waitLiveResponse(body, false, provenanceSummary)
	switch liveResult.Decision {
	case traffic.LiveInterceptDecisionAccept, traffic.LiveInterceptDecisionRelease:
		if liveResult.Decision == traffic.LiveInterceptDecisionAccept {
			if applyLiveInterceptResponseModification(w.ResponseWriter.Header(), liveResult.Modification, &body) {
				changed = true
			}
		}
	case traffic.LiveInterceptDecisionDiscard:
		w.statusCode = http.StatusForbidden
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Traffic-Live-Intercept", "discarded")
		body = []byte(`{"error":{"message":"response discarded by live intercept","type":"traffic_live_intercept_discarded"}}`)
		changed = true
	default:
		w.statusCode = http.StatusGatewayTimeout
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Traffic-Live-Intercept", "timeout")
		body = []byte(`{"error":{"message":"response timed out waiting for live intercept accept","type":"traffic_live_intercept_timeout"}}`)
		changed = true
	}
	if changed {
		w.ResponseWriter.Header().Del("Content-Length")
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(w.effectiveStatus())
	}
	if len(body) > 0 {
		_, _ = w.ResponseWriter.Write(body)
	}
	var captured bytes.Buffer
	writeTrafficCapture(&captured, body)
	return captured.Bytes(), changed, provenanceSummary
}

func (w *trafficResponseWriter) finalizePrebufferedStream() ([]byte, bool, *traffic.Provenance) {
	body := w.buf.Bytes()
	translatedDigest := w.translatedResponseDigest()
	finalBody := body
	guardBlocked := w.streamPrebufferOverflow && w.streamGuardPrebuffer
	if w.detect {
		respFindings := w.mgr.Detect(traffic.PhaseResponse, string(body))
		var blocked bool
		respFindings, blocked = decideGuardFindings(w.context(), respFindings, guardDecisionOptions{
			Path:        w.path,
			Method:      w.method,
			Provider:    w.currentProvider(),
			Phase:       traffic.PhaseResponse,
			Streaming:   true,
			Enforceable: true,
		})
		guardBlocked = guardBlocked || blocked
		w.findings = append(w.findings, respFindings...)
	}
	if guardBlocked {
		finalBody = []byte(`{"error":{"message":"response blocked by guard injection rule","type":"guard_injection_blocked"}}`)
	}
	provenanceResult := w.verifyProvenance(body, true, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, true), translatedDigest)
	relayBlocked := false
	if !guardBlocked && w.streamPrebufferOverflow && w.relayFailClosedEnabled() {
		relayBlocked = true
	}
	if !guardBlocked && !relayBlocked && shouldFailClosedForRelay(provenanceResult, w.relayFailClosedEnabled(), true) {
		relayBlocked = true
	}
	if relayBlocked {
		finalBody = []byte(`{"error":{"message":"response blocked by signed relay provenance policy","type":"relay_signature_required_failed"}}`)
		provenanceResult = w.verifyProvenance(body, true, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, true), translatedDigest)
	}
	maliciousBlocked := false
	if !guardBlocked && !relayBlocked && shouldBlockMaliciousResponseContent(provenanceResult, w.securityMode(), true) {
		maliciousBlocked = true
		finalBody = []byte(`{"error":{"message":"response blocked by malicious response content policy","type":"malicious_response_content_blocked"}}`)
		provenanceResult = w.verifyProvenance(body, true, hasGuardRisk(w.findings), w.finalResponseDigest(finalBody, true), translatedDigest)
	}
	w.runShadowReplayIfConfigured(&provenanceResult, body, true)
	w.storeProvenanceState(provenanceResult)
	w.publishProvenanceFindings(provenanceResult, true, true)

	changed := w.chunkRewritten
	if guardBlocked {
		w.statusCode = http.StatusForbidden
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Guard-Blocked", "response")
		w.ResponseWriter.Header().Del("Content-Length")
		changed = true
	} else if relayBlocked {
		w.statusCode = http.StatusBadGateway
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Origin-Blocked", "relay_signature")
		w.ResponseWriter.Header().Del("Content-Length")
		changed = true
	} else if maliciousBlocked {
		w.statusCode = http.StatusForbidden
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Origin-Blocked", "malicious_response_content")
		w.ResponseWriter.Header().Del("Content-Length")
		changed = true
	}
	provenanceSummary := trafficProvenanceFromResult(provenanceResult, w.requestDigest)
	liveResult := w.waitLiveResponse(body, true, provenanceSummary)
	switch liveResult.Decision {
	case traffic.LiveInterceptDecisionAccept, traffic.LiveInterceptDecisionRelease:
		if liveResult.Decision == traffic.LiveInterceptDecisionAccept {
			if applyLiveInterceptResponseModification(w.ResponseWriter.Header(), liveResult.Modification, &finalBody) {
				changed = true
			}
		}
	case traffic.LiveInterceptDecisionDiscard:
		w.statusCode = http.StatusForbidden
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Traffic-Live-Intercept", "discarded")
		w.ResponseWriter.Header().Del("Content-Length")
		finalBody = []byte(`{"error":{"message":"response discarded by live intercept","type":"traffic_live_intercept_discarded"}}`)
		changed = true
	default:
		w.statusCode = http.StatusGatewayTimeout
		w.ResponseWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.ResponseWriter.Header().Set("X-Traffic-Live-Intercept", "timeout")
		w.ResponseWriter.Header().Del("Content-Length")
		finalBody = []byte(`{"error":{"message":"response timed out waiting for live intercept accept","type":"traffic_live_intercept_timeout"}}`)
		changed = true
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(w.effectiveStatus())
	}
	if len(finalBody) > 0 {
		n, _ := w.ResponseWriter.Write(finalBody)
		w.recordResponseBytes(finalBody, n)
		w.bytesSent += int64(n)
		if n > len(finalBody) {
			n = len(finalBody)
		}
		writeTrafficCapture(&w.captured, finalBody[:n])
	}
	return w.captured.Bytes(), changed, provenanceSummary
}

func shouldFailClosedForRelay(result provenance.Result, failClosed bool, enforceable bool) bool {
	if !failClosed || !enforceable {
		return false
	}
	return requiredRelayFailureStatus(result.RelaySignatureStatus)
}

func shouldBlockMaliciousResponseContent(result provenance.Result, securityMode string, enforceable bool) bool {
	if !enforceable || !strings.EqualFold(strings.TrimSpace(securityMode), "enforce") {
		return false
	}
	for _, finding := range result.Findings {
		if finding.RuleName != provenance.RuleMaliciousResponseContent {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(finding.Level), traffic.LevelWarning) {
			return true
		}
	}
	return false
}

func requiredRelayFailureStatus(status string) bool {
	switch strings.TrimSpace(status) {
	case provenance.RelaySignatureStatusAbsent,
		provenance.RelaySignatureStatusUnconfigured,
		provenance.RelaySignatureStatusInvalid,
		provenance.RelaySignatureStatusDigestMismatch,
		provenance.RelaySignatureStatusStale,
		provenance.RelaySignatureStatusReplay:
		return true
	default:
		return false
	}
}

func shouldDisableToolCallsForLowOrigin(result provenance.Result) bool {
	if result.OriginConfidence != provenance.OriginConfidenceLow {
		return false
	}
	for _, finding := range result.Findings {
		if finding.RuleName == provenance.RuleLowConfidenceToolCall {
			return true
		}
	}
	return false
}
