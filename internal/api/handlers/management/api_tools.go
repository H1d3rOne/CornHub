package management

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	coreauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
	"github.com/H1d3rOne/CornHub/v7/sdk/proxyutil"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

const (
	defaultAPICallTimeout          = 60 * time.Second
	defaultAPICallMaxResponseBytes = 1 << 20
	apiCallModeMonitor             = "monitor"
	apiCallModeDisabled            = "disabled"
	apiCallModeScoped              = "scoped"
	securityModeEnforce            = "enforce"
)

type apiCallRequest struct {
	AuthIndexSnake  *string           `json:"auth_index"`
	AuthIndexCamel  *string           `json:"authIndex"`
	AuthIndexPascal *string           `json:"AuthIndex"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Header          map[string]string `json:"header"`
	Data            string            `json:"data"`
}

type apiCallResponse struct {
	StatusCode int                 `json:"status_code"`
	Header     map[string][]string `json:"header"`
	Body       string              `json:"body"`
}

// APICall makes a generic HTTP request on behalf of the management API caller.
// It is protected by the management middleware.
//
// Endpoint:
//
//	POST /v0/management/api-call
//
// Authentication:
//
//	Same as other management APIs (requires a management key and remote-management rules).
//	You can provide the key via:
//	- Authorization: Bearer <key>
//	- X-Management-Key: <key>
//
// Request JSON:
//   - auth_index / authIndex / AuthIndex (optional):
//     The credential "auth_index" from API key/provider management endpoints.
//     If omitted or not found, credential-specific proxy/token substitution is skipped.
//   - method (required): HTTP method, e.g. GET, POST, PUT, PATCH, DELETE.
//   - url (required): Absolute URL including scheme and host, e.g. "https://api.example.com/v1/ping".
//   - header (optional): Request headers map.
//     Supports magic variable "$TOKEN$" which is replaced using the selected credential:
//     1) metadata.access_token
//     2) attributes.api_key
//     3) metadata.token / metadata.id_token / metadata.cookie
//     Example: {"Authorization":"Bearer $TOKEN$"}.
//     Host header overrides are rejected in security scoped/enforce mode.
//   - data (optional): Raw request body as string (useful for POST/PUT/PATCH).
//
// Proxy selection (highest priority first):
//  1. Selected credential proxy_url
//  2. Global config proxy-url
//  3. Direct connect (environment proxies are not used)
//
// Response JSON (returned with HTTP 200 when the APICall itself succeeds):
//   - status_code: Upstream HTTP status code.
//   - header: Upstream response headers.
//   - body: Upstream response body as string.
//
// Example:
//
//	curl -sS -X POST "http://127.0.0.1:8317/v0/management/api-call" \
//	  -H "Authorization: Bearer <MANAGEMENT_KEY>" \
//	  -H "Content-Type: application/json" \
//	  -d '{"auth_index":"<AUTH_INDEX>","method":"GET","url":"https://api.example.com/v1/ping","header":{"Authorization":"Bearer $TOKEN$"}}'
//
//	curl -sS -X POST "http://127.0.0.1:8317/v0/management/api-call" \
//	  -H "Authorization: Bearer 831227" \
//	  -H "Content-Type: application/json" \
//	  -d '{"auth_index":"<AUTH_INDEX>","method":"POST","url":"https://api.example.com/v1/fetchAvailableModels","header":{"Authorization":"Bearer $TOKEN$","Content-Type":"application/json","User-Agent":"cornhubapi"},"data":"{}"}'
func (h *Handler) APICall(c *gin.Context) {
	var body apiCallRequest
	if errBindJSON := c.ShouldBindJSON(&body); errBindJSON != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}

	method := strings.ToUpper(strings.TrimSpace(body.Method))
	if method == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing method"})
		return
	}

	urlStr := strings.TrimSpace(body.URL)
	if urlStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing url"})
		return
	}
	parsedURL, errParseURL := url.Parse(urlStr)
	if errParseURL != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid url"})
		return
	}

	authIndex := firstNonEmptyString(body.AuthIndexSnake, body.AuthIndexCamel, body.AuthIndexPascal)
	auth := h.authByIndex(authIndex)

	reqHeaders := make(map[string]string, len(body.Header))
	for key, value := range body.Header {
		reqHeaders[key] = value
	}

	var hostOverride string
	var tokenSubstitutionUsed bool
	for key, value := range reqHeaders {
		if strings.EqualFold(key, "host") {
			hostOverride = strings.TrimSpace(value)
		}
		if strings.Contains(value, "$TOKEN$") {
			tokenSubstitutionUsed = true
		}
	}

	securityCheck := h.evaluateAPICallSecurity(c.Request.Context(), urlStr, parsedURL, method, hostOverride, tokenSubstitutionUsed, auth)
	if !securityCheck.Allowed {
		h.publishAPICallAudit(c, securityCheck, method, 0, 0, contract.AuditOutcomeDenied)
		c.JSON(securityCheck.StatusCode, gin.H{"error": securityCheck.Error})
		return
	}

	var token string
	var tokenResolved bool
	for key, value := range reqHeaders {
		if !strings.Contains(value, "$TOKEN$") {
			continue
		}
		if !tokenResolved {
			token = tokenValueForAuth(auth)
			tokenResolved = true
		}
		if auth != nil && token == "" {
			h.publishAPICallAudit(c, securityCheck, method, 0, 0, contract.AuditOutcomeFailure)
			c.JSON(http.StatusBadRequest, gin.H{"error": "auth token not found"})
			return
		}
		if tokenSubstitutionUsed && token == "" && h.apiCallSecurityMode() == apiCallModeScoped {
			securityCheck = h.deniedAPICallSecurityCheck(urlStr, method, "token_destination_unbound", "token substitution target is not bound to the credential destination", auth)
			h.publishAPICallAudit(c, securityCheck, method, 0, 0, contract.AuditOutcomeDenied)
			c.JSON(http.StatusForbidden, gin.H{"error": "token destination is not bound"})
			return
		}
		if token == "" {
			continue
		}
		reqHeaders[key] = strings.ReplaceAll(value, "$TOKEN$", token)
	}

	var requestBody io.Reader
	if body.Data != "" {
		requestBody = strings.NewReader(body.Data)
	}

	req, errNewRequest := http.NewRequestWithContext(c.Request.Context(), method, urlStr, requestBody)
	if errNewRequest != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to build request"})
		return
	}

	for key, value := range reqHeaders {
		if strings.EqualFold(key, "host") {
			hostOverride = strings.TrimSpace(value)
			continue
		}
		req.Header.Set(key, value)
	}
	if hostOverride != "" {
		req.Host = hostOverride
	}

	httpClient := &http.Client{
		Timeout:   defaultAPICallTimeout,
		Transport: h.apiCallTransport(auth),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirectCheck := h.evaluateAPICallSecurity(req.Context(), req.URL.String(), req.URL, method, hostOverride, tokenSubstitutionUsed, auth)
			if !redirectCheck.Allowed {
				h.publishAPICallAudit(c, redirectCheck, method, 0, 0, contract.AuditOutcomeDenied)
				return egress.DeniedError{Decision: redirectCheck.Decision, Target: redirectCheck.Target}
			}
			return nil
		},
	}

	resp, errDo := httpClient.Do(req)
	if errDo != nil {
		var denied egress.DeniedError
		if errors.As(errDo, &denied) {
			c.JSON(http.StatusForbidden, gin.H{"error": "egress denied"})
			return
		}
		h.publishAPICallAudit(c, securityCheck, method, 0, 0, contract.AuditOutcomeFailure)
		log.WithError(errDo).Debug("management APICall request failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": "request failed"})
		return
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("response body close error: %v", errClose)
		}
	}()

	maxResponseBytes := h.apiCallMaxResponseBytes()
	respBody, errReadAll := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if errReadAll != nil {
		h.publishAPICallAudit(c, securityCheck, method, resp.StatusCode, 0, contract.AuditOutcomeFailure)
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to read response"})
		return
	}
	if int64(len(respBody)) > maxResponseBytes {
		h.publishAPICallAudit(c, securityCheck, method, resp.StatusCode, int64(len(respBody)), contract.AuditOutcomeFailure)
		c.JSON(http.StatusBadGateway, gin.H{"error": "response too large"})
		return
	}
	h.publishAPICallAudit(c, securityCheck, method, resp.StatusCode, int64(len(respBody)), contract.AuditOutcomeSuccess)

	c.JSON(http.StatusOK, apiCallResponse{
		StatusCode: resp.StatusCode,
		Header:     resp.Header,
		Body:       string(respBody),
	})
}

func (h *Handler) apiCallSecurityMode() string {
	if h == nil || h.cfg == nil {
		return apiCallModeMonitor
	}
	mode := strings.ToLower(strings.TrimSpace(h.cfg.Security.Mode))
	apiCallMode := strings.ToLower(strings.TrimSpace(h.cfg.Security.Management.APICallMode))
	if mode != securityModeEnforce {
		if apiCallMode == apiCallModeDisabled || apiCallMode == apiCallModeScoped {
			return apiCallMode
		}
		return apiCallModeMonitor
	}
	if apiCallMode == "" {
		return apiCallModeDisabled
	}
	switch apiCallMode {
	case apiCallModeMonitor, apiCallModeDisabled, apiCallModeScoped:
		return apiCallMode
	default:
		return apiCallModeDisabled
	}
}

func (h *Handler) apiCallMaxResponseBytes() int64 {
	if h == nil || h.cfg == nil || h.cfg.Security.Management.APICallMaxResponseBytes <= 0 {
		return defaultAPICallMaxResponseBytes
	}
	return h.cfg.Security.Management.APICallMaxResponseBytes
}

type apiCallSecurityCheck struct {
	Allowed    bool
	StatusCode int
	Error      string
	Target     contract.EgressTarget
	Decision   contract.PolicyDecision
}

func (h *Handler) evaluateAPICallSecurity(ctx context.Context, rawURL string, parsedURL *url.URL, method, hostOverride string, tokenSubstitutionUsed bool, auth *coreauth.Auth) apiCallSecurityCheck {
	mode := h.apiCallSecurityMode()
	if mode == apiCallModeDisabled {
		return h.deniedAPICallSecurityCheck(rawURL, method, "api_call_disabled", "management api-call is disabled by security policy", auth)
	}
	if mode != apiCallModeScoped {
		return h.allowedAPICallSecurityCheck(rawURL, method, auth, contract.DecisionActionMonitor, contract.EnforcementModeMonitor)
	}
	if !apiCallAllowedMethod(method) {
		return h.deniedAPICallSecurityCheck(rawURL, method, "method_not_allowed", "management api-call method is not allowed", auth)
	}
	if parsedURL == nil {
		var err error
		parsedURL, err = url.Parse(rawURL)
		if err != nil {
			return h.deniedAPICallSecurityCheck(rawURL, method, "invalid_url", "management api-call target URL is invalid", auth)
		}
	}
	if !strings.EqualFold(parsedURL.Scheme, "https") {
		return h.deniedAPICallSecurityCheck(rawURL, method, "deny_dangerous_scheme", "management api-call requires https", auth)
	}
	allowedHosts := h.apiCallAllowedHosts(auth)
	tokenDestinationBound := !tokenSubstitutionUsed || hostInAllowedHosts(parsedURL.Hostname(), h.authBoundHosts(auth))
	options := egress.EvalOptions{
		Mode:                  egress.ModeEnforce,
		TargetKind:            egress.TargetKindManagementAPICall,
		ProviderID:            authProvider(auth),
		CredentialID:          authCredentialID(auth),
		AllowedHosts:          allowedHosts,
		AllowedSchemes:        []string{"https"},
		DenyPrivateNetwork:    true,
		DenyMetadata:          true,
		DenyUnregistered:      true,
		HostHeader:            hostOverride,
		TokenSubstitutionUsed: tokenSubstitutionUsed,
		TokenDestinationBound: tokenDestinationBound,
	}
	options = egress.WithResolvedHostIPs(ctx, parsedURL.Hostname(), options)
	target, decision, err := egress.Evaluate(rawURL, options)
	if err != nil {
		return h.deniedAPICallSecurityCheck(rawURL, method, "egress_evaluate_failed", "management api-call egress evaluation failed", auth)
	}
	if decision.IsDeny() && decision.Enforced() {
		return apiCallSecurityCheck{Allowed: false, StatusCode: http.StatusForbidden, Error: decision.Reason, Target: target, Decision: decision}
	}
	return apiCallSecurityCheck{Allowed: true, StatusCode: http.StatusOK, Target: target, Decision: decision}
}

func (h *Handler) allowedAPICallSecurityCheck(rawURL, method string, auth *coreauth.Auth, action contract.DecisionAction, mode contract.EnforcementMode) apiCallSecurityCheck {
	target := egress.NormalizeTarget(rawURL, egress.EvalOptions{TargetKind: egress.TargetKindManagementAPICall, ProviderID: authProvider(auth), CredentialID: authCredentialID(auth)})
	decision := contract.PolicyDecision{
		SchemaVersion: egress.DefaultDecisionSchemaVersion,
		DecisionID:    "api-call-" + redact.Fingerprint(rawURL+"|"+method+"|allow"),
		Stage:         contract.PEPStageManagement,
		PEPLayer:      contract.PEPStageManagement,
		Action:        action,
		Mode:          mode,
		Allowed:       true,
		Severity:      "info",
		Reason:        "management api-call permitted",
		EvaluatedAt:   time.Now().UTC(),
	}
	target.DecisionID = decision.DecisionID
	return apiCallSecurityCheck{Allowed: true, StatusCode: http.StatusOK, Target: target, Decision: decision}
}

func (h *Handler) deniedAPICallSecurityCheck(rawURL, method, reasonCode, reason string, auth *coreauth.Auth) apiCallSecurityCheck {
	target := egress.NormalizeTarget(rawURL, egress.EvalOptions{TargetKind: egress.TargetKindManagementAPICall, ProviderID: authProvider(auth), CredentialID: authCredentialID(auth)})
	target.DenyReason = reasonCode
	decision := contract.PolicyDecision{
		SchemaVersion: egress.DefaultDecisionSchemaVersion,
		DecisionID:    "api-call-" + redact.Fingerprint(rawURL+"|"+method+"|"+reasonCode),
		Stage:         contract.PEPStageManagement,
		PEPLayer:      contract.PEPStageManagement,
		Action:        contract.DecisionActionDeny,
		Mode:          contract.EnforcementModeEnforce,
		Allowed:       false,
		Severity:      "high",
		Reason:        reason,
		ReasonCodes:   []string{reasonCode},
		EvaluatedAt:   time.Now().UTC(),
	}
	target.DecisionID = decision.DecisionID
	return apiCallSecurityCheck{Allowed: false, StatusCode: http.StatusForbidden, Error: reason, Target: target, Decision: decision}
}

func (h *Handler) publishAPICallAudit(c *gin.Context, check apiCallSecurityCheck, method string, upstreamStatus int, responseSize int64, outcome contract.AuditOutcome) {
	if check.Decision.DecisionID == "" {
		return
	}
	gatewayContext, _ := identity.GatewayContextFromContext(c.Request.Context())
	envelope := gatewayContext.Envelope
	now := time.Now().UTC()
	severity := "info"
	eventType := "management_operation"
	operation := "api_call.invoke"
	if !check.Allowed || outcome == contract.AuditOutcomeDenied {
		severity = "warning"
		eventType = "egress_denied"
		operation = "egress.evaluate"
	}
	metadata := contract.SecurityMetadata{
		"method":        method,
		"api_call_mode": h.apiCallSecurityMode(),
	}
	if upstreamStatus > 0 {
		metadata["upstream_status"] = fmt.Sprintf("%d", upstreamStatus)
	}
	if responseSize > 0 {
		metadata["response_size"] = fmt.Sprintf("%d", responseSize)
	}
	event := contract.AuditEvent{
		SchemaVersion:      "security.audit.v1",
		AuditSchemaVersion: "security.audit.v1",
		EventID:            "api-call-" + redact.Fingerprint(check.Decision.DecisionID+fmt.Sprintf("|%d", now.UnixNano())),
		EventType:          eventType,
		RequestID:          envelope.RequestID,
		TraceID:            envelope.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           severity,
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		Decision:           &check.Decision,
		EgressTarget:       &check.Target,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Resource:           "management/api-call",
		Operation:          operation,
		Metadata:           metadata,
	}
	securityaudit.Default.Publish(event)
}

func apiCallAllowedMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodPost:
		return true
	default:
		return false
	}
}

func (h *Handler) apiCallAllowedHosts(auth *coreauth.Auth) []string {
	hosts := append([]string{}, h.authBoundHosts(auth)...)
	if h != nil && h.cfg != nil {
		hosts = append(hosts, h.cfg.Security.Egress.AllowedHosts...)
	}
	return uniqueStrings(hosts)
}

func (h *Handler) authBoundHosts(auth *coreauth.Auth) []string {
	if auth == nil {
		return nil
	}
	var hosts []string
	if auth.Attributes != nil {
		hosts = appendHostFromURL(hosts, auth.Attributes["base_url"])
	}
	if baseURL := baseURLFromAPIKeyConfig(h.cfg, auth); baseURL != "" {
		hosts = appendHostFromURL(hosts, baseURL)
	}
	return uniqueStrings(hosts)
}

func hostInAllowedHosts(host string, allowedHosts []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, allowedHost := range allowedHosts {
		if host == strings.ToLower(strings.TrimSpace(allowedHost)) {
			return true
		}
	}
	return false
}

func appendHostFromURL(hosts []string, rawURL string) []string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return hosts
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return hosts
	}
	if host := parsed.Hostname(); host != "" {
		hosts = append(hosts, host)
	}
	return hosts
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	return out
}

func authProvider(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	return strings.TrimSpace(auth.Provider)
}

func authCredentialID(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	auth.EnsureIndex()
	return strings.TrimSpace(auth.Index)
}

func baseURLFromAPIKeyConfig(cfg *config.Config, auth *coreauth.Auth) string {
	if cfg == nil || auth == nil {
		return ""
	}
	authKind, authAccount := auth.AccountInfo()
	if !strings.EqualFold(strings.TrimSpace(authKind), "api_key") {
		return ""
	}
	attrs := auth.Attributes
	compatName := ""
	providerKey := ""
	if len(attrs) > 0 {
		compatName = strings.TrimSpace(attrs["compat_name"])
		providerKey = strings.TrimSpace(attrs["provider_key"])
	}
	if compatName != "" || strings.EqualFold(strings.TrimSpace(auth.Provider), "openai-compatibility") {
		return resolveOpenAICompatAPIKeyBaseURL(cfg, strings.TrimSpace(authAccount), providerKey, compatName, auth.Provider)
	}
	switch strings.ToLower(strings.TrimSpace(auth.Provider)) {
	case "gemini":
		if entry := resolveAPIKeyConfig(cfg.GeminiKey, auth); entry != nil {
			return strings.TrimSpace((*entry).GetBaseURL())
		}
	case "claude":
		if entry := resolveAPIKeyConfig(cfg.ClaudeKey, auth); entry != nil {
			return strings.TrimSpace((*entry).GetBaseURL())
		}
	case "codex":
		if entry := resolveAPIKeyConfig(cfg.CodexKey, auth); entry != nil {
			return strings.TrimSpace((*entry).GetBaseURL())
		}
	}
	return ""
}

func resolveOpenAICompatAPIKeyBaseURL(cfg *config.Config, apiKey, providerKey, compatName, provider string) string {
	apiKey = strings.TrimSpace(apiKey)
	if cfg == nil || apiKey == "" {
		return ""
	}
	candidates := make([]string, 0, 3)
	if v := strings.TrimSpace(compatName); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(providerKey); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(provider); v != "" {
		candidates = append(candidates, v)
	}
	for i := range cfg.OpenAICompatibility {
		compat := &cfg.OpenAICompatibility[i]
		if compat.Disabled {
			continue
		}
		for _, candidate := range candidates {
			if candidate != "" && strings.EqualFold(strings.TrimSpace(candidate), compat.Name) {
				for j := range compat.APIKeyEntries {
					entry := &compat.APIKeyEntries[j]
					if strings.EqualFold(strings.TrimSpace(entry.APIKey), apiKey) {
						return strings.TrimSpace(compat.BaseURL)
					}
				}
				return ""
			}
		}
	}
	return ""
}

func firstNonEmptyString(values ...*string) string {
	for _, v := range values {
		if v == nil {
			continue
		}
		if out := strings.TrimSpace(*v); out != "" {
			return out
		}
	}
	return ""
}

func tokenValueForAuth(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if v := tokenValueFromMetadata(auth.Metadata); v != "" {
		return v
	}
	if auth.Attributes != nil {
		if v := strings.TrimSpace(auth.Attributes["api_key"]); v != "" {
			return v
		}
	}
	return ""
}

func tokenValueFromMetadata(metadata map[string]any) string {
	if len(metadata) == 0 {
		return ""
	}
	if v, ok := metadata["accessToken"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := metadata["access_token"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if tokenRaw, ok := metadata["token"]; ok && tokenRaw != nil {
		switch typed := tokenRaw.(type) {
		case string:
			if v := strings.TrimSpace(typed); v != "" {
				return v
			}
		case map[string]any:
			if v, ok := typed["access_token"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
			if v, ok := typed["accessToken"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		case map[string]string:
			if v := strings.TrimSpace(typed["access_token"]); v != "" {
				return v
			}
			if v := strings.TrimSpace(typed["accessToken"]); v != "" {
				return v
			}
		}
	}
	if v, ok := metadata["token"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := metadata["id_token"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := metadata["cookie"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

func (h *Handler) authByIndex(authIndex string) *coreauth.Auth {
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" || h == nil || h.authManager == nil {
		return nil
	}
	auths := h.authManager.List()
	for _, auth := range auths {
		if auth == nil {
			continue
		}
		auth.EnsureIndex()
		if auth.Index == authIndex {
			return auth
		}
	}
	return nil
}

func (h *Handler) apiCallTransport(auth *coreauth.Auth) http.RoundTripper {
	var proxyCandidates []string
	if auth != nil {
		if proxyStr := strings.TrimSpace(auth.ProxyURL); proxyStr != "" {
			proxyCandidates = append(proxyCandidates, proxyStr)
		}
		if h != nil && h.cfg != nil {
			if proxyStr := strings.TrimSpace(proxyURLFromAPIKeyConfig(h.cfg, auth)); proxyStr != "" {
				proxyCandidates = append(proxyCandidates, proxyStr)
			}
		}
	}
	if h != nil && h.cfg != nil {
		if proxyStr := strings.TrimSpace(h.cfg.ProxyURL); proxyStr != "" {
			proxyCandidates = append(proxyCandidates, proxyStr)
		}
	}

	for _, proxyStr := range proxyCandidates {
		if transport := buildProxyTransport(proxyStr); transport != nil {
			return transport
		}
	}

	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok || transport == nil {
		return &http.Transport{Proxy: nil}
	}
	clone := transport.Clone()
	clone.Proxy = nil
	return clone
}

type apiKeyConfigEntry interface {
	GetAPIKey() string
	GetBaseURL() string
}

func resolveAPIKeyConfig[T apiKeyConfigEntry](entries []T, auth *coreauth.Auth) *T {
	if auth == nil || len(entries) == 0 {
		return nil
	}
	attrKey, attrBase := "", ""
	if auth.Attributes != nil {
		attrKey = strings.TrimSpace(auth.Attributes["api_key"])
		attrBase = strings.TrimSpace(auth.Attributes["base_url"])
	}
	for i := range entries {
		entry := &entries[i]
		cfgKey := strings.TrimSpace((*entry).GetAPIKey())
		cfgBase := strings.TrimSpace((*entry).GetBaseURL())
		if attrKey != "" && attrBase != "" {
			if strings.EqualFold(cfgKey, attrKey) && strings.EqualFold(cfgBase, attrBase) {
				return entry
			}
			continue
		}
		if attrKey != "" && strings.EqualFold(cfgKey, attrKey) {
			if cfgBase == "" || strings.EqualFold(cfgBase, attrBase) {
				return entry
			}
		}
		if attrKey == "" && attrBase != "" && strings.EqualFold(cfgBase, attrBase) {
			return entry
		}
	}
	if attrKey != "" {
		for i := range entries {
			entry := &entries[i]
			if strings.EqualFold(strings.TrimSpace((*entry).GetAPIKey()), attrKey) {
				return entry
			}
		}
	}
	return nil
}

func proxyURLFromAPIKeyConfig(cfg *config.Config, auth *coreauth.Auth) string {
	if cfg == nil || auth == nil {
		return ""
	}
	authKind, authAccount := auth.AccountInfo()
	if !strings.EqualFold(strings.TrimSpace(authKind), "api_key") {
		return ""
	}

	attrs := auth.Attributes
	compatName := ""
	providerKey := ""
	if len(attrs) > 0 {
		compatName = strings.TrimSpace(attrs["compat_name"])
		providerKey = strings.TrimSpace(attrs["provider_key"])
	}
	if compatName != "" || strings.EqualFold(strings.TrimSpace(auth.Provider), "openai-compatibility") {
		return resolveOpenAICompatAPIKeyProxyURL(cfg, auth, strings.TrimSpace(authAccount), providerKey, compatName)
	}

	switch strings.ToLower(strings.TrimSpace(auth.Provider)) {
	case "gemini":
		if entry := resolveAPIKeyConfig(cfg.GeminiKey, auth); entry != nil {
			return strings.TrimSpace(entry.ProxyURL)
		}
	case "claude":
		if entry := resolveAPIKeyConfig(cfg.ClaudeKey, auth); entry != nil {
			return strings.TrimSpace(entry.ProxyURL)
		}
	case "codex":
		if entry := resolveAPIKeyConfig(cfg.CodexKey, auth); entry != nil {
			return strings.TrimSpace(entry.ProxyURL)
		}
	}
	return ""
}

func resolveOpenAICompatAPIKeyProxyURL(cfg *config.Config, auth *coreauth.Auth, apiKey, providerKey, compatName string) string {
	if cfg == nil || auth == nil {
		return ""
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return ""
	}
	candidates := make([]string, 0, 3)
	if v := strings.TrimSpace(compatName); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(providerKey); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(auth.Provider); v != "" {
		candidates = append(candidates, v)
	}

	for i := range cfg.OpenAICompatibility {
		compat := &cfg.OpenAICompatibility[i]
		if compat.Disabled {
			continue
		}
		for _, candidate := range candidates {
			if candidate != "" && strings.EqualFold(strings.TrimSpace(candidate), compat.Name) {
				for j := range compat.APIKeyEntries {
					entry := &compat.APIKeyEntries[j]
					if strings.EqualFold(strings.TrimSpace(entry.APIKey), apiKey) {
						return strings.TrimSpace(entry.ProxyURL)
					}
				}
				return ""
			}
		}
	}
	return ""
}

func buildProxyTransport(proxyStr string) *http.Transport {
	transport, _, errBuild := proxyutil.BuildHTTPTransport(proxyStr)
	if errBuild != nil {
		log.WithError(errBuild).Debug("build proxy transport failed")
		return nil
	}
	return transport
}
