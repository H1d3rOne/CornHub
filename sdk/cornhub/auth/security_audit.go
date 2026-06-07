package auth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/logging"
	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/google/uuid"
)

const providerAttemptSchemaVersion = "security.provider_attempt.v1"

type providerAttemptAudit struct {
	requestID      string
	traceID        string
	startedAt      time.Time
	envelope       contract.SecurityEnvelope
	attempt        contract.ProviderAttempt
	resource       string
	operation      string
	origin         string
	credentialKind string
	published      bool
}

func newProviderAttemptAudit(ctx context.Context, auth *Auth, provider, operation, routeModel, upstreamModel, endpoint string, streaming, websocket bool, attemptIndex int) providerAttemptAudit {
	now := time.Now().UTC()
	envelope, requestID, traceID := providerAttemptEnvelope(ctx, auth, provider, routeModel, upstreamModel, endpoint, streaming, websocket)
	attemptID := "provider-attempt-" + uuid.NewString()
	credentialHash := providerAttemptCredentialHash(auth)
	providerType := providerAttemptProviderType(provider, auth)
	credentialKind := providerAttemptCredentialKind(auth)
	attempt := contract.ProviderAttempt{
		SchemaVersion:              providerAttemptSchemaVersion,
		RequestID:                  requestID,
		TraceID:                    traceID,
		AttemptID:                  attemptID,
		AttemptIndex:               attemptIndex,
		FinalAttempt:               true,
		ProviderID:                 strings.TrimSpace(provider),
		Provider:                   strings.TrimSpace(provider),
		ProviderType:               providerType,
		ProviderCredentialIDOrHash: credentialHash,
		CredentialID:               credentialHash,
		Model:                      strings.TrimSpace(upstreamModel),
		ModelRequested:             strings.TrimSpace(routeModel),
		ModelResolved:              strings.TrimSpace(upstreamModel),
		Endpoint:                   providerAttemptEndpoint(endpoint, auth),
		Method:                     http.MethodPost,
		StreamingOrWS:              streaming || websocket,
		Stream:                     streaming,
		WebSocket:                  websocket,
		StartedAt:                  now,
		Metadata:                   contract.SecurityMetadata{},
	}
	if attempt.Endpoint != "" {
		if parsed, err := url.Parse(attempt.Endpoint); err == nil {
			attempt.EgressHost = parsed.Hostname()
			if parsed.Port() != "" {
				attempt.EgressPortOrScheme = parsed.Port()
			} else {
				attempt.EgressPortOrScheme = parsed.Scheme
			}
		}
	}
	if attempt.CredentialID == "" {
		attempt.CredentialID = authIDOrHash(auth)
	}
	if attempt.ProviderCredentialIDOrHash == "" {
		attempt.ProviderCredentialIDOrHash = attempt.CredentialID
	}
	if attempt.Model == "" {
		attempt.Model = attempt.ModelRequested
	}
	if attempt.ModelResolved == "" {
		attempt.ModelResolved = attempt.ModelRequested
	}
	if envelope.RequestID == "" {
		envelope.RequestID = requestID
	}
	if envelope.TraceID == "" {
		envelope.TraceID = traceID
	}
	envelope.ProviderID = attempt.ProviderID
	envelope.CredentialID = attempt.CredentialID
	envelope.AuthIndex = attempt.ProviderCredentialIDOrHash
	envelope.ModelRequested = attempt.ModelRequested
	envelope.ModelResolved = attempt.ModelResolved
	envelope.Streaming = streaming
	envelope.WebSocket = websocket
	if attempt.Endpoint != "" {
		envelope.EgressTarget = attempt.Endpoint
	}
	if envelope.AccessProvider == "" {
		envelope.AccessProvider = attempt.ProviderID
	}
	if envelope.Protocol == "" {
		envelope.Protocol = attempt.ProviderType
	}
	if envelope.RequestClass == "" {
		envelope.RequestClass = operation
	}
	if envelope.TrustedSource == "" {
		envelope.TrustedSource = "gateway"
	}
	if envelope.Provenance == "" {
		envelope.Provenance = "provider_attempt"
	}
	if envelope.ContentHashAlg == "" {
		envelope.ContentHashAlg = "none"
	}
	if envelope.CreatedAt.IsZero() {
		envelope.CreatedAt = now
	}
	return providerAttemptAudit{
		requestID:      requestID,
		traceID:        traceID,
		startedAt:      now,
		envelope:       envelope,
		attempt:        attempt,
		resource:       "provider/" + strings.TrimSpace(provider),
		operation:      operation,
		origin:         provider,
		credentialKind: credentialKind,
	}
}

func (a *providerAttemptAudit) finish(ctx context.Context, err error, statusCode int) {
	if a.published {
		return
	}
	event := contract.AuditEvent{
		SchemaVersion:      securityaudit.SchemaVersion,
		AuditSchemaVersion: securityaudit.SchemaVersion,
		EventID:            "audit-" + logging.GenerateRequestID(),
		EventType:          securityaudit.EventProviderAttempt,
		RequestID:          a.requestID,
		TraceID:            a.traceID,
		Timestamp:          time.Now().UTC(),
		Context:            &a.envelope,
		ProviderAttempt:    a.buildAttempt(ctx, err, statusCode),
		Resource:           a.resource,
		Operation:          a.operation,
		RedactionStatus:    "redacted",
		RawAvailable:       false,
	}
	if err == nil && statusCode == 0 {
		statusCode = http.StatusOK
	}
	if statusCode > 0 {
		event.ProviderAttempt.StatusCode = statusCode
	}
	outcome, finalOutcome, severity, errorCode, errorClass, redactedMessage := providerAttemptOutcome(ctx, err, statusCode)
	event.Outcome = outcome
	event.FinalOutcome = finalOutcome
	event.Severity = severity
	event.ErrorCode = errorCode
	event.ErrorClass = errorClass
	event.RedactedErrorMessage = redactedMessage
	if event.ProviderAttempt != nil {
		event.ProviderAttempt.StatusCode = statusCode
		event.ProviderAttempt.Outcome = finalOutcome
		event.ProviderAttempt.ErrorCode = errorCode
		event.ProviderAttempt.ErrorClass = errorClass
		event.ProviderAttempt.RedactedErrorMessage = redactedMessage
		event.ProviderAttempt.CompletedAt = time.Now().UTC()
		event.ProviderAttempt.LatencyMs = time.Since(a.startedAt).Milliseconds()
		if event.ProviderAttempt.Metadata == nil {
			event.ProviderAttempt.Metadata = contract.SecurityMetadata{}
		}
		event.ProviderAttempt.Metadata["provider_type"] = event.ProviderAttempt.ProviderType
		event.ProviderAttempt.Metadata["credential_kind"] = a.credentialKind
	}
	securityaudit.Default.Publish(event)
	a.published = true
}

func (a providerAttemptAudit) buildAttempt(ctx context.Context, err error, statusCode int) *contract.ProviderAttempt {
	attempt := a.attempt
	attempt.CompletedAt = time.Now().UTC()
	attempt.LatencyMs = time.Since(a.startedAt).Milliseconds()
	if err == nil && statusCode == 0 {
		statusCode = http.StatusOK
	}
	attempt.StatusCode = statusCode
	_, finalOutcome, _, errorCode, errorClass, redactedMessage := providerAttemptOutcome(ctx, err, statusCode)
	attempt.Outcome = finalOutcome
	attempt.ErrorCode = errorCode
	attempt.ErrorClass = errorClass
	attempt.RedactedErrorMessage = redactedMessage
	if attempt.Metadata == nil {
		attempt.Metadata = contract.SecurityMetadata{}
	}
	attempt.Metadata["provider_type"] = attempt.ProviderType
	attempt.Metadata["credential_kind"] = a.credentialKind
	return &attempt
}

func providerAttemptEnvelope(ctx context.Context, auth *Auth, provider, routeModel, upstreamModel, endpoint string, streaming, websocket bool) (contract.SecurityEnvelope, string, string) {
	now := time.Now().UTC()
	requestID := ""
	traceID := ""
	gatewayContext, ok := identity.GatewayContextFromContext(ctx)
	if ok {
		requestID = strings.TrimSpace(gatewayContext.Envelope.RequestID)
		traceID = strings.TrimSpace(gatewayContext.Envelope.TraceID)
	}
	if requestID == "" {
		requestID = strings.TrimSpace(logging.GetRequestID(ctx))
	}
	if requestID == "" {
		requestID = logging.GenerateRequestID()
	}
	if traceID == "" {
		traceID = requestID
	}
	envelope := contract.SecurityEnvelope{
		SchemaVersion:  "security.envelope.v1",
		RequestID:      requestID,
		TraceID:        traceID,
		CreatedAt:      now,
		ProviderID:     strings.TrimSpace(provider),
		TrustedSource:  "gateway",
		Provenance:     "provider_attempt",
		ModelRequested: strings.TrimSpace(routeModel),
		ModelResolved:  strings.TrimSpace(upstreamModel),
		Streaming:      streaming,
		WebSocket:      websocket,
		RequestClass:   "provider_attempt",
		ContentHashAlg: "none",
	}
	if gatewayContext.Envelope.RequestID != "" {
		envelope = gatewayContext.Envelope
		if envelope.RequestID == "" {
			envelope.RequestID = requestID
		}
		if envelope.TraceID == "" {
			envelope.TraceID = traceID
		}
		if envelope.CreatedAt.IsZero() {
			envelope.CreatedAt = now
		}
		if envelope.TrustedSource == "" {
			envelope.TrustedSource = "gateway"
		}
		if envelope.Provenance == "" {
			envelope.Provenance = "provider_attempt"
		}
		if envelope.ContentHashAlg == "" {
			envelope.ContentHashAlg = "none"
		}
	}
	if strings.TrimSpace(endpoint) != "" {
		envelope.EgressTarget = endpoint
	}
	if envelope.ProviderID == "" {
		envelope.ProviderID = strings.TrimSpace(provider)
	}
	if envelope.ModelRequested == "" {
		envelope.ModelRequested = strings.TrimSpace(routeModel)
	}
	if envelope.ModelResolved == "" {
		envelope.ModelResolved = strings.TrimSpace(upstreamModel)
	}
	if envelope.Streaming != streaming {
		envelope.Streaming = envelope.Streaming || streaming
	}
	if envelope.WebSocket != websocket {
		envelope.WebSocket = envelope.WebSocket || websocket
	}
	if envelope.RequestClass == "" {
		envelope.RequestClass = "provider_attempt"
	}
	if auth != nil {
		if envelope.AccessProvider == "" {
			envelope.AccessProvider = strings.TrimSpace(auth.Provider)
		}
		if envelope.CredentialID == "" {
			envelope.CredentialID = providerAttemptCredentialHash(auth)
		}
		if envelope.AuthIndex == "" {
			envelope.AuthIndex = providerAttemptCredentialHash(auth)
		}
	}
	return envelope, requestID, traceID
}

func providerAttemptOutcome(ctx context.Context, err error, statusCode int) (contract.AuditOutcome, string, string, string, string, string) {
	if err == nil && statusCode < http.StatusBadRequest {
		return contract.AuditOutcomeSuccess, "success", "info", "", "", ""
	}
	if err == nil && statusCode >= http.StatusBadRequest {
		err = &Error{Code: "http_error", Message: http.StatusText(statusCode), HTTPStatus: statusCode}
	}
	if statusCode == 0 {
		statusCode = statusCodeFromError(err)
	}
	errorCode := ""
	errorClass := "upstream_error"
	var authErr *Error
	if errors.As(err, &authErr) && authErr != nil {
		if strings.TrimSpace(authErr.Code) != "" {
			errorCode = authErr.Code
		}
		if statusCode == 0 {
			statusCode = authErr.HTTPStatus
		}
	}
	if statusCode > 0 {
		errorClass = "http_error"
		errorCode = "http_" + strconv.Itoa(statusCode)
	}
	finalOutcome := "upstream_error"
	severity := providerAttemptSeverity(statusCode, err, ctx)
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		finalOutcome = "canceled"
		errorClass = "context"
		errorCode = "context_canceled"
		if errors.Is(err, context.DeadlineExceeded) {
			finalOutcome = "timeout"
			errorCode = "context_deadline_exceeded"
		}
		if severity == "" {
			severity = "medium"
		}
	case statusCode == http.StatusUnauthorized:
		finalOutcome = "unauthorized"
	case statusCode == http.StatusTooManyRequests:
		finalOutcome = "rate_limited"
	case statusCode >= http.StatusInternalServerError:
		finalOutcome = "upstream_error"
	case statusCode >= http.StatusBadRequest:
		finalOutcome = "upstream_error"
	}
	if severity == "" {
		severity = "medium"
	}
	return contract.AuditOutcomeFailure, finalOutcome, severity, errorCode, errorClass, redact.Text(err.Error())
}

func providerAttemptSeverity(statusCode int, err error, ctx context.Context) string {
	switch {
	case err == nil:
		return "info"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "medium"
	case statusCode >= http.StatusInternalServerError:
		return "high"
	case statusCode >= http.StatusBadRequest:
		return "medium"
	case strings.EqualFold(strings.TrimSpace(ctxErrString(ctx)), "context canceled"):
		return "medium"
	default:
		return "medium"
	}
}

func ctxErrString(ctx context.Context) string {
	if ctx == nil || ctx.Err() == nil {
		return ""
	}
	return ctx.Err().Error()
}

func providerAttemptEndpoint(endpoint string, auth *Auth) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint != "" {
		return endpoint
	}
	if auth == nil || auth.Attributes == nil {
		return ""
	}
	return strings.TrimSpace(auth.Attributes["base_url"])
}

func providerAttemptBaseURL(auth *Auth) string {
	if auth == nil || auth.Attributes == nil {
		return ""
	}
	return strings.TrimSpace(auth.Attributes["base_url"])
}

func providerAttemptProviderType(provider string, auth *Auth) string {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" && auth != nil {
		provider = strings.ToLower(strings.TrimSpace(auth.Provider))
	}
	if auth != nil {
		if auth.Attributes != nil {
			if strings.TrimSpace(auth.Attributes["compat_name"]) != "" || strings.TrimSpace(auth.Attributes["provider_key"]) != "" {
				return "openai"
			}
		}
		if strings.EqualFold(strings.TrimSpace(auth.Provider), "openai-compatibility") {
			return "openai"
		}
	}
	if strings.Contains(provider, "openai") {
		return "openai"
	}
	return provider
}

func providerAttemptCredentialHash(auth *Auth) string {
	if auth == nil {
		return ""
	}
	index := strings.TrimSpace(auth.Index)
	if index == "" && auth.Attributes != nil {
		if raw := strings.TrimSpace(auth.Attributes["api_key"]); raw != "" {
			index = redact.Fingerprint(raw)
		}
	}
	if index == "" {
		index = authIDOrHash(auth)
	}
	if index == "" {
		return ""
	}
	if strings.HasPrefix(index, "sha256:") {
		return index
	}
	return "sha256:" + index
}

func authIDOrHash(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if id := strings.TrimSpace(auth.ID); id != "" {
		return redact.Fingerprint(id)
	}
	return ""
}

func providerAttemptCredentialKind(auth *Auth) string {
	if auth == nil {
		return ""
	}
	kind, _ := auth.AccountInfo()
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "oauth":
		return "oauth"
	case "api_key":
		return "key"
	default:
		return ""
	}
}

func requestURLString(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return req.URL.String()
}
