// Package management provides the management API handlers and middleware
// for configuring the server.
package management

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/access"
	"github.com/H1d3rOne/CornHub/v7/internal/buildinfo"
	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/logging"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	securitycontainment "github.com/H1d3rOne/CornHub/v7/internal/security/containment"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	sdkaccess "github.com/H1d3rOne/CornHub/v7/sdk/access"
	coreauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

type attemptInfo struct {
	count        int
	blockedUntil time.Time
	lastActivity time.Time // track last activity for cleanup
}

// attemptCleanupInterval controls how often stale IP entries are purged
const attemptCleanupInterval = 1 * time.Hour

// attemptMaxIdleTime controls how long an IP can be idle before cleanup
const attemptMaxIdleTime = 2 * time.Hour

// Handler aggregates config reference, persistence path and helpers.
type Handler struct {
	cfg                 *config.Config
	configFilePath      string
	mu                  sync.Mutex
	attemptsMu          sync.Mutex
	failedAttempts      map[string]*attemptInfo // keyed by client IP
	authManager         *coreauth.Manager
	accessManager       *sdkaccess.Manager
	localPassword       string
	allowRemoteOverride bool
	envSecret           string
	logDir              string
	traffic             *traffic.Manager
	containmentStore    securitycontainment.Store
}

// NewHandler creates a new management handler instance.
func NewHandler(cfg *config.Config, configFilePath string, manager *coreauth.Manager) *Handler {
	envSecret, _ := os.LookupEnv("MANAGEMENT_PASSWORD")
	envSecret = strings.TrimSpace(envSecret)

	h := &Handler{
		cfg:                 cfg,
		configFilePath:      configFilePath,
		failedAttempts:      make(map[string]*attemptInfo),
		authManager:         manager,
		allowRemoteOverride: envSecret != "",
		envSecret:           envSecret,
		containmentStore:    securitycontainment.DefaultStore(),
	}
	h.startAttemptCleanup()
	return h
}

// startAttemptCleanup launches a background goroutine that periodically
// removes stale IP entries from failedAttempts to prevent memory leaks.
func (h *Handler) startAttemptCleanup() {
	go func() {
		ticker := time.NewTicker(attemptCleanupInterval)
		defer ticker.Stop()
		for range ticker.C {
			h.purgeStaleAttempts()
		}
	}()
}

// purgeStaleAttempts removes IP entries that have been idle beyond attemptMaxIdleTime
// and whose ban (if any) has expired.
func (h *Handler) purgeStaleAttempts() {
	now := time.Now()
	h.attemptsMu.Lock()
	defer h.attemptsMu.Unlock()
	for ip, ai := range h.failedAttempts {
		// Skip if still banned
		if !ai.blockedUntil.IsZero() && now.Before(ai.blockedUntil) {
			continue
		}
		// Remove if idle too long
		if now.Sub(ai.lastActivity) > attemptMaxIdleTime {
			delete(h.failedAttempts, ip)
		}
	}
}

// NewHandler creates a new management handler instance.
func NewHandlerWithoutConfigFilePath(cfg *config.Config, manager *coreauth.Manager) *Handler {
	return NewHandler(cfg, "", manager)
}

// SetConfig updates the in-memory config reference when the server hot-reloads.
func (h *Handler) SetConfig(cfg *config.Config) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.cfg = cfg
	h.mu.Unlock()
}

// SetAuthManager updates the auth manager reference used by management endpoints.
func (h *Handler) SetAuthManager(manager *coreauth.Manager) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.authManager = manager
	h.mu.Unlock()
}

// SetAccessManager wires the request authentication manager so the handler can
// refresh inbound API key providers when the access api-keys list changes.
func (h *Handler) SetAccessManager(manager *sdkaccess.Manager) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.accessManager = manager
	h.mu.Unlock()
}

// SetLocalPassword configures the runtime-local password accepted for localhost requests.
func (h *Handler) SetLocalPassword(password string) { h.localPassword = password }

// SetTrafficManager wires the traffic manager used by the traffic endpoints.
func (h *Handler) SetTrafficManager(mgr *traffic.Manager) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.traffic = mgr
	h.mu.Unlock()
}

// refreshAccessProviders rebuilds the inbound request-authentication providers
// after the access api-keys list changes, so newly added keys are accepted and
// removed keys are rejected without requiring a server restart.
func (h *Handler) refreshAccessProviders() {
	if h == nil {
		return
	}
	h.mu.Lock()
	manager := h.accessManager
	cfg := h.cfg
	h.mu.Unlock()
	if manager == nil || cfg == nil {
		return
	}
	// ApplyAccessProviders already logs reconcile failures internally.
	_, _ = access.ApplyAccessProviders(manager, cfg, cfg)
}

// SetLogDirectory updates the directory where main.log should be looked up.
func (h *Handler) SetLogDirectory(dir string) {
	if dir == "" {
		return
	}
	if !filepath.IsAbs(dir) {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
	}
	h.logDir = dir
	if store, err := securitycontainment.NewFileStore(filepath.Join(dir, "security-containment.jsonl")); err == nil {
		h.mu.Lock()
		h.containmentStore = store
		h.mu.Unlock()
		securitycontainment.SetDefaultStore(store)
	}
}

// Middleware enforces access control for management endpoints.
// All requests (local and remote) require a valid management key.
// Additionally, remote access requires allow-remote-management=true.
func (h *Handler) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		stripManagementSecurityReservedHeaders(c.Request)
		c.Header("X-CPA-VERSION", buildinfo.Version)
		c.Header("X-CPA-COMMIT", buildinfo.Commit)
		c.Header("X-CPA-BUILD-DATE", buildinfo.BuildDate)

		clientIP := c.ClientIP()
		localClient := clientIP == "127.0.0.1" || clientIP == "::1"

		// Accept either Authorization: Bearer <key> or X-Management-Key
		var provided string
		if ah := c.GetHeader("Authorization"); ah != "" {
			parts := strings.SplitN(ah, " ", 2)
			if len(parts) == 2 && strings.ToLower(parts[0]) == "bearer" {
				provided = parts[1]
			} else {
				provided = ah
			}
		}
		if provided == "" {
			provided = c.GetHeader("X-Management-Key")
		}

		allowed, statusCode, errMsg := h.AuthenticateManagementKey(clientIP, localClient, provided)
		if !allowed {
			h.publishManagementAuthAudit(c, clientIP, localClient, provided, statusCode, errMsg)
			c.AbortWithStatusJSON(statusCode, gin.H{"error": errMsg})
			return
		}
		h.attachManagementSecurityContext(c, clientIP, localClient, provided)
		c.Next()
		h.publishManagementOperationAudit(c)
	}
}

func stripManagementSecurityReservedHeaders(req *http.Request) {
	if req == nil {
		return
	}
	for name := range req.Header {
		if identity.ReservedHeader(name) {
			delete(req.Header, name)
		}
	}
}

func (h *Handler) attachManagementSecurityContext(c *gin.Context, clientIP string, localClient bool, provided string) contract.GatewayContext {
	gatewayContext := h.buildManagementGatewayContext(c, clientIP, localClient, provided, "management_auth")
	if c == nil || c.Request == nil {
		return gatewayContext
	}
	c.Set("securityGatewayContext", gatewayContext)
	c.Request = c.Request.WithContext(identity.WithGatewayContext(c.Request.Context(), gatewayContext))
	return gatewayContext
}

func (h *Handler) buildManagementGatewayContext(c *gin.Context, clientIP string, localClient bool, provided string, provenance string) contract.GatewayContext {
	now := time.Now().UTC()
	requestID := logging.GetGinRequestID(c)
	if requestID == "" {
		requestID = logging.GenerateRequestID()
		logging.SetGinRequestID(c, requestID)
	}
	route := ""
	method := ""
	protocol := ""
	userAgent := ""
	contentLength := int64(0)
	if c != nil && c.Request != nil {
		method = c.Request.Method
		protocol = c.Request.Proto
		userAgent = c.Request.UserAgent()
		contentLength = c.Request.ContentLength
		route = c.FullPath()
		if route == "" && c.Request.URL != nil {
			route = c.Request.URL.Path
		}
		c.Request = c.Request.WithContext(logging.WithRequestID(c.Request.Context(), requestID))
	}
	principalID := ""
	if strings.TrimSpace(provided) != "" {
		principalID = redact.Fingerprint(provided)
	}
	if strings.TrimSpace(clientIP) == "" && c != nil {
		clientIP = c.ClientIP()
	}
	metadata := contract.SecurityMetadata{
		"local_client":  strconv.FormatBool(localClient),
		"security_mode": h.securityMode(),
	}
	envelope := contract.SecurityEnvelope{
		SchemaVersion:    "security.envelope.v1",
		RequestID:        requestID,
		TraceID:          requestID,
		CreatedAt:        now,
		PrincipalID:      principalID,
		ActorID:          principalID,
		ClientKeyID:      principalID,
		AccessProvider:   "management",
		SourceIP:         clientIP,
		SourceIPClass:    managementSourceIPClass(clientIP),
		UserAgentHash:    redact.Fingerprint(userAgent),
		Protocol:         protocol,
		Route:            route,
		Method:           method,
		RequestClass:     "management",
		ManagementAction: managementAction(method, route),
		TrustedSource:    "gateway",
		Provenance:       provenance,
		ContentSize:      contentLength,
		ContentHashAlg:   "none",
		Metadata:         metadata,
	}
	return contract.GatewayContext{
		Envelope:      envelope,
		AuditStreamID: requestID,
		CreatedAt:     now,
	}
}

func (h *Handler) publishManagementAuthAudit(c *gin.Context, clientIP string, localClient bool, provided string, statusCode int, message string) {
	gatewayContext := h.buildManagementGatewayContext(c, clientIP, localClient, provided, "management_auth_denied")
	envelope := gatewayContext.Envelope
	now := time.Now().UTC()
	decision := contract.PolicyDecision{
		SchemaVersion: "security.policy_decision.v1",
		DecisionID:    "management-auth-" + redact.Fingerprint(envelope.RequestID+"|denied"),
		Stage:         contract.PEPStageManagement,
		PEPLayer:      contract.PEPStageManagement,
		Action:        contract.DecisionActionDeny,
		Mode:          h.auditEnforcementMode(),
		Allowed:       false,
		Severity:      "high",
		Reason:        message,
		ReasonCodes:   []string{"management_auth_denied"},
		EvaluatedAt:   now,
	}
	securityaudit.Default.Publish(contract.AuditEvent{
		SchemaVersion:      securityAuditSchemaVersion,
		AuditSchemaVersion: securityAuditSchemaVersion,
		EventID:            "management-auth-" + redact.Fingerprint(envelope.RequestID+fmt.Sprintf("|%d", now.UnixNano())),
		EventType:          securityaudit.EventManagementOperation,
		RequestID:          envelope.RequestID,
		TraceID:            envelope.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           "warning",
		Outcome:            contract.AuditOutcomeDenied,
		FinalOutcome:       string(contract.AuditOutcomeDenied),
		Context:            &envelope,
		Decision:           &decision,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Resource:           envelope.Route,
		Operation:          "management.auth",
		Metadata: contract.SecurityMetadata{
			"http_status": fmt.Sprintf("%d", statusCode),
		},
	})
}

func (h *Handler) publishManagementOperationAudit(c *gin.Context) {
	if c == nil || c.Request == nil {
		return
	}
	gatewayContext, ok := identity.GatewayContextFromContext(c.Request.Context())
	if !ok {
		return
	}
	envelope := gatewayContext.Envelope
	now := time.Now().UTC()
	statusCode := c.Writer.Status()
	outcome := contract.AuditOutcomeSuccess
	if statusCode >= http.StatusBadRequest {
		outcome = contract.AuditOutcomeFailure
	}
	securityaudit.Default.Publish(contract.AuditEvent{
		SchemaVersion:      securityAuditSchemaVersion,
		AuditSchemaVersion: securityAuditSchemaVersion,
		EventID:            "management-operation-" + redact.Fingerprint(envelope.RequestID+fmt.Sprintf("|%d", now.UnixNano())),
		EventType:          securityaudit.EventManagementOperation,
		RequestID:          envelope.RequestID,
		TraceID:            envelope.TraceID,
		Timestamp:          now,
		EventTime:          now,
		Severity:           managementAuditSeverityForStatus(statusCode),
		Outcome:            outcome,
		FinalOutcome:       string(outcome),
		Context:            &envelope,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
		Resource:           envelope.Route,
		Operation:          envelope.ManagementAction,
		Metadata: contract.SecurityMetadata{
			"http_status":   fmt.Sprintf("%d", statusCode),
			"security_mode": h.securityMode(),
		},
	})
}

func (h *Handler) securityMode() string {
	if h == nil {
		return "monitor"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == nil || strings.TrimSpace(h.cfg.Security.Mode) == "" {
		return "monitor"
	}
	return strings.ToLower(strings.TrimSpace(h.cfg.Security.Mode))
}

func (h *Handler) auditEnforcementMode() contract.EnforcementMode {
	if h.securityMode() == securityModeEnforce {
		return contract.EnforcementModeEnforce
	}
	return contract.EnforcementModeMonitor
}

func managementAction(method, route string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	route = strings.TrimSpace(route)
	if method == "" {
		method = "REQUEST"
	}
	if route == "" {
		return "management." + strings.ToLower(method)
	}
	normalizedRoute := strings.Trim(route, "/")
	normalizedRoute = strings.ReplaceAll(normalizedRoute, "/", ".")
	normalizedRoute = strings.ReplaceAll(normalizedRoute, ":", "")
	normalizedRoute = strings.ReplaceAll(normalizedRoute, "-", "_")
	if normalizedRoute == "" {
		normalizedRoute = "root"
	}
	return "management." + strings.ToLower(method) + "." + normalizedRoute
}

func managementSourceIPClass(rawIP string) string {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return "unknown"
	}
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsPrivate() {
		return "private"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "link_local"
	}
	if ip.IsMulticast() {
		return "multicast"
	}
	return "public"
}

func managementAuditSeverityForStatus(statusCode int) string {
	switch {
	case statusCode >= http.StatusInternalServerError:
		return "high"
	case statusCode >= http.StatusBadRequest:
		return "medium"
	default:
		return "info"
	}
}

// AuthenticateManagementKey verifies the provided management key for the given client.
// It mirrors the behaviour of Middleware() so non-HTTP callers can reuse the same logic.
func (h *Handler) AuthenticateManagementKey(clientIP string, localClient bool, provided string) (bool, int, string) {
	const maxFailures = 5
	const banDuration = 30 * time.Minute

	if h == nil {
		return false, http.StatusForbidden, "remote management disabled"
	}

	cfg := h.cfg
	var (
		allowRemote bool
		secretHash  string
	)
	if cfg != nil {
		allowRemote = cfg.RemoteManagement.AllowRemote
		secretHash = cfg.RemoteManagement.SecretKey
	}
	if h.allowRemoteOverride {
		allowRemote = true
	}
	envSecret := h.envSecret

	now := time.Now()
	h.attemptsMu.Lock()
	ai := h.failedAttempts[clientIP]
	if ai != nil && !ai.blockedUntil.IsZero() {
		if now.Before(ai.blockedUntil) {
			remaining := ai.blockedUntil.Sub(now).Round(time.Second)
			h.attemptsMu.Unlock()
			return false, http.StatusForbidden, fmt.Sprintf("IP banned due to too many failed attempts. Try again in %s", remaining)
		}
		// Ban expired, reset state
		ai.blockedUntil = time.Time{}
		ai.count = 0
	}
	h.attemptsMu.Unlock()

	if !localClient && !allowRemote {
		return false, http.StatusForbidden, "remote management disabled"
	}

	fail := func() {
		h.attemptsMu.Lock()
		aip := h.failedAttempts[clientIP]
		if aip == nil {
			aip = &attemptInfo{}
			h.failedAttempts[clientIP] = aip
		}
		aip.count++
		aip.lastActivity = time.Now()
		if aip.count >= maxFailures {
			aip.blockedUntil = time.Now().Add(banDuration)
			aip.count = 0
		}
		h.attemptsMu.Unlock()
	}

	reset := func() {
		h.attemptsMu.Lock()
		if ai := h.failedAttempts[clientIP]; ai != nil {
			ai.count = 0
			ai.blockedUntil = time.Time{}
		}
		h.attemptsMu.Unlock()
	}

	if secretHash == "" && envSecret == "" {
		return false, http.StatusForbidden, "remote management key not set"
	}

	if provided == "" {
		fail()
		return false, http.StatusUnauthorized, "missing management key"
	}

	if localClient {
		if lp := h.localPassword; lp != "" {
			if subtle.ConstantTimeCompare([]byte(provided), []byte(lp)) == 1 {
				reset()
				return true, 0, ""
			}
		}
	}

	if envSecret != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(envSecret)) == 1 {
		reset()
		return true, 0, ""
	}

	if secretHash == "" || bcrypt.CompareHashAndPassword([]byte(secretHash), []byte(provided)) != nil {
		fail()
		return false, http.StatusUnauthorized, "invalid management key"
	}

	reset()

	return true, 0, ""
}

// persist saves the current in-memory config to disk.
func (h *Handler) persist(c *gin.Context) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.persistLocked(c)
}

// persistLocked saves the current in-memory config to disk.
// It expects the caller to hold h.mu.
func (h *Handler) persistLocked(c *gin.Context) bool {
	// Preserve comments when writing
	if err := config.SaveConfigPreserveComments(h.configFilePath, h.cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to save config: %v", err)})
		return false
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
	return true
}

// Helper methods for simple types
func (h *Handler) updateBoolField(c *gin.Context, set func(bool)) {
	var body struct {
		Value *bool `json:"value"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	set(*body.Value)
	h.persist(c)
}

func (h *Handler) updateIntField(c *gin.Context, set func(int)) {
	var body struct {
		Value *int `json:"value"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	set(*body.Value)
	h.persist(c)
}

func (h *Handler) updateStringField(c *gin.Context, set func(string)) {
	var body struct {
		Value *string `json:"value"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	set(*body.Value)
	h.persist(c)
}
