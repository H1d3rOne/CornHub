package management

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

const (
	trafficManagementSchemaVersion = "traffic.management.v1"
	trafficLiveInterceptSchema     = "traffic.live_intercept.v1"
	trafficCaptureTruncatedMarker  = "[TRUNCATED: traffic capture limit exceeded]"
)

type trafficEntriesView struct {
	SchemaVersion string             `json:"schema_version"`
	Entries       []trafficEntryView `json:"entries"`
}

type trafficLiveInterceptEventsView struct {
	SchemaVersion string                          `json:"schema_version"`
	Events        []trafficLiveInterceptEventView `json:"events"`
}

type trafficLiveInterceptEventView struct {
	ID        uint64           `json:"id"`
	Phase     string           `json:"phase"`
	Provider  string           `json:"provider,omitempty"`
	CreatedAt int64            `json:"created_at"`
	Entry     trafficEntryView `json:"entry"`
}

type trafficEntryView struct {
	SchemaVersion  string              `json:"schema_version,omitempty"`
	ID             uint64              `json:"id"`
	Timestamp      int64               `json:"timestamp"`
	Method         string              `json:"method"`
	Path           string              `json:"path"`
	Provider       string              `json:"provider,omitempty"`
	Model          string              `json:"model,omitempty"`
	Status         int                 `json:"status"`
	DurationMs     int64               `json:"duration-ms,omitempty"`
	Tokens         *traffic.TokenUsage `json:"tokens,omitempty"`
	ReqHeaders     map[string][]string `json:"req-headers,omitempty"`
	RequestBody    trafficBodyView     `json:"request_body"`
	RequestSource  string              `json:"request_source,omitempty"`
	RespHeaders    map[string][]string `json:"resp-headers,omitempty"`
	ResponseBody   trafficBodyView     `json:"response_body"`
	ResponseSource string              `json:"response_source,omitempty"`
	Streaming      bool                `json:"streaming,omitempty"`
	Rewritten      bool                `json:"rewritten,omitempty"`
	Provenance     *traffic.Provenance `json:"provenance,omitempty"`
	Findings       []traffic.Detection `json:"findings,omitempty"`
}

type trafficBodyView struct {
	BodyDigest string `json:"body_digest,omitempty"`
	BodyBytes  int    `json:"body_bytes,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Text       string `json:"text,omitempty"`
}

var trafficSensitivePathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:/Users|/home)/[^\s"'<>]*(?:\.ssh|\.env|id_rsa|id_ed25519|credentials|secrets?)[^\s"'<>]*`),
	regexp.MustCompile(`(?i)/root/[^\s"'<>]*(?:\.ssh|\.env|id_rsa|id_ed25519|credentials|secrets?)[^\s"'<>]*`),
	regexp.MustCompile(`(?i)[A-Za-z]:\\Users\\[^\s"'<>]*(?:\\.ssh|\\.env|id_rsa|id_ed25519|credentials|secrets?)[^\s"'<>]*`),
}

// GetTrafficEnabled returns whether traffic interception is enabled.
func (h *Handler) GetTrafficEnabled(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"traffic-enabled": h.cfg.Traffic.Enabled})
}

// PutTrafficEnabled toggles traffic interception and persists the change.
func (h *Handler) PutTrafficEnabled(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	var body struct {
		Value *bool `json:"value"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	h.mu.Lock()
	h.cfg.Traffic.Enabled = *body.Value
	if h.traffic != nil {
		h.traffic.SetEnabled(*body.Value)
	}
	h.mu.Unlock()
	h.persist(c)
}

// GetTrafficRules returns the configured rewrite rules.
func (h *Handler) GetTrafficRules(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	rules := h.cfg.Traffic.Rules
	if rules == nil {
		rules = []traffic.Rule{}
	}
	c.JSON(http.StatusOK, gin.H{"traffic-rules": rules})
}

// PutTrafficRules replaces the rewrite rules, applies them at runtime, and persists.
func (h *Handler) PutTrafficRules(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	var body struct {
		Rules []traffic.Rule `json:"rules"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	h.mu.Lock()
	h.cfg.Traffic.Rules = body.Rules
	if h.traffic != nil {
		h.traffic.SetRules(body.Rules)
	}
	h.mu.Unlock()
	h.persist(c)
}

// GetTrafficLiveIntercept returns the operator-driven live intercept settings.
func (h *Handler) GetTrafficLiveIntercept(c *gin.Context) {
	settings := traffic.LiveInterceptSettings{}
	if h != nil && h.traffic != nil {
		settings = h.traffic.LiveInterceptSettings()
	} else if h != nil && h.cfg != nil {
		settings = traffic.NormalizeLiveInterceptSettings(h.cfg.Traffic.LiveIntercept)
	} else {
		settings = traffic.NormalizeLiveInterceptSettings(settings)
	}
	c.JSON(http.StatusOK, settings)
}

// PutTrafficLiveIntercept updates the live intercept settings at runtime.
func (h *Handler) PutTrafficLiveIntercept(c *gin.Context) {
	if h == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	current := traffic.LiveInterceptSettings{}
	if h.traffic != nil {
		current = h.traffic.LiveInterceptSettings()
	} else if h.cfg != nil {
		current = traffic.NormalizeLiveInterceptSettings(h.cfg.Traffic.LiveIntercept)
	}
	var body struct {
		Enabled                *bool    `json:"enabled"`
		Providers              []string `json:"providers"`
		Provider               string   `json:"provider"`
		InterceptRequest       *bool    `json:"intercept_request"`
		InterceptRequestCamel  *bool    `json:"interceptRequest"`
		InterceptResponse      *bool    `json:"intercept_response"`
		InterceptResponseCamel *bool    `json:"interceptResponse"`
		TimeoutSeconds         int      `json:"timeout_seconds"`
		Timeout                int      `json:"timeout"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	settings := current
	if body.Enabled != nil {
		settings.Enabled = *body.Enabled
	}
	if body.Providers != nil {
		settings.Providers = body.Providers
	} else if strings.TrimSpace(body.Provider) != "" {
		settings.Providers = trafficLiveProviderListFromString(body.Provider)
	}
	if body.InterceptRequest != nil {
		settings.InterceptRequest = *body.InterceptRequest
	} else if body.InterceptRequestCamel != nil {
		settings.InterceptRequest = *body.InterceptRequestCamel
	}
	if body.InterceptResponse != nil {
		settings.InterceptResponse = *body.InterceptResponse
	} else if body.InterceptResponseCamel != nil {
		settings.InterceptResponse = *body.InterceptResponseCamel
	}
	if body.TimeoutSeconds > 0 {
		settings.TimeoutSeconds = body.TimeoutSeconds
	} else if body.Timeout > 0 {
		settings.TimeoutSeconds = body.Timeout
	}
	settings = traffic.NormalizeLiveInterceptSettings(settings)

	h.mu.Lock()
	if h.cfg != nil {
		h.cfg.Traffic.LiveIntercept = settings
	}
	if h.traffic != nil {
		h.traffic.SetLiveInterceptSettings(settings)
	}
	if strings.TrimSpace(h.configFilePath) != "" {
		ok := h.persistLocked(c)
		h.mu.Unlock()
		if !ok {
			return
		}
		return
	}
	h.mu.Unlock()
	c.JSON(http.StatusOK, settings)
}

// GetTrafficLiveInterceptEvents returns pending live intercept events.
func (h *Handler) GetTrafficLiveInterceptEvents(c *gin.Context) {
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusOK, trafficLiveInterceptEventsView{
			SchemaVersion: trafficLiveInterceptSchema,
			Events:        []trafficLiveInterceptEventView{},
		})
		return
	}
	limit := 100
	if v := c.Query("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	var after uint64
	if v := c.Query("after"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			after = n
		}
	}
	events := h.traffic.LiveInterceptEvents(after, limit)
	views := make([]trafficLiveInterceptEventView, 0, len(events))
	for _, event := range events {
		entry := trafficEntryToRawView(event.Entry, false)
		views = append(views, trafficLiveInterceptEventView{
			ID:        event.ID,
			Phase:     event.Phase,
			Provider:  event.Provider,
			CreatedAt: event.CreatedAt,
			Entry:     entry,
		})
	}
	c.JSON(http.StatusOK, trafficLiveInterceptEventsView{
		SchemaVersion: trafficLiveInterceptSchema,
		Events:        views,
	})
}

// PostTrafficLiveInterceptAccept releases one pending live intercept event.
func (h *Handler) PostTrafficLiveInterceptAccept(c *gin.Context) {
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	modification, ok := trafficLiveInterceptModificationFromRequest(c)
	if !ok {
		return
	}
	if !h.traffic.AcceptLiveInterceptEventWithModification(id, modification) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// PostTrafficLiveInterceptDiscard blocks one pending live intercept event.
func (h *Handler) PostTrafficLiveInterceptDiscard(c *gin.Context) {
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	if !h.traffic.DiscardLiveInterceptEvent(id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// GetTraffic returns captured traffic entries.
func (h *Handler) GetTraffic(c *gin.Context) {
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusOK, trafficEntriesView{
			SchemaVersion: trafficManagementSchemaVersion,
			Entries:       []trafficEntryView{},
		})
		return
	}
	limit := 0
	if v := c.Query("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	var after uint64
	if v := c.Query("after"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			after = n
		}
	}
	sourceEntries := h.traffic.Entries(0, after)
	if trafficHistoryRequested(c) {
		sourceEntries = h.traffic.PersistedEntries(limit, after)
	}
	entries := filterProviderTrafficEntries(sourceEntries, limit)
	securityMeta := includeTrafficSecurityMeta(c)
	views := make([]trafficEntryView, 0, len(entries))
	for _, entry := range entries {
		if securityMeta {
			views = append(views, trafficEntryToSecurityView(entry, false))
			continue
		}
		views = append(views, trafficEntryToRawView(entry, false))
	}
	c.JSON(http.StatusOK, trafficEntriesView{
		SchemaVersion: trafficManagementSchemaVersion,
		Entries:       views,
	})
}

func trafficLiveProviderListFromString(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make([]string, 0)
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\t' || r == ' '
	}) {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func trafficLiveInterceptModificationFromRequest(c *gin.Context) (traffic.LiveInterceptModification, bool) {
	var modification traffic.LiveInterceptModification
	if c == nil || c.Request == nil || c.Request.Body == nil {
		return modification, true
	}
	raw, err := c.GetRawData()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return modification, false
	}
	if strings.TrimSpace(string(raw)) == "" {
		return modification, true
	}
	var body struct {
		Headers json.RawMessage `json:"headers"`
		Body    string          `json:"body"`
		BodySet bool            `json:"body_set"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return modification, false
	}
	if len(body.Headers) > 0 && strings.TrimSpace(string(body.Headers)) != "null" {
		headers, ok := trafficLiveInterceptHeadersFromJSON(c, body.Headers)
		if !ok {
			return modification, false
		}
		modification.Headers = headers
	}
	modification.Body = body.Body
	modification.BodySet = body.BodySet
	return modification, true
}

func trafficLiveInterceptHeadersFromJSON(c *gin.Context, raw json.RawMessage) (map[string][]string, bool) {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "headers must be a JSON object"})
		return nil, false
	}
	headers := make(map[string][]string, len(parsed))
	for key, value := range parsed {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		switch typed := value.(type) {
		case nil:
			headers[key] = []string{}
		case string:
			headers[key] = []string{typed}
		case []any:
			values := make([]string, 0, len(typed))
			for _, item := range typed {
				if item == nil {
					continue
				}
				values = append(values, fmt.Sprint(item))
			}
			headers[key] = values
		default:
			headers[key] = []string{fmt.Sprint(typed)}
		}
	}
	return headers, true
}

// GetTrafficByID returns a single captured entry by ID.
func (h *Handler) GetTrafficByID(c *gin.Context) {
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	entry := h.traffic.Get(id)
	if entry == nil || !traffic.IsProviderTrafficEntry(entry) {
		entry = h.traffic.GetPersisted(id)
	}
	if !traffic.IsProviderTrafficEntry(entry) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if includeTrafficSecurityMeta(c) {
		c.JSON(http.StatusOK, trafficEntryToSecurityView(entry, true))
		return
	}
	c.JSON(http.StatusOK, trafficEntryToRawView(entry, true))
}

// DeleteTraffic clears all captured in-memory entries.
func (h *Handler) DeleteTraffic(c *gin.Context) {
	if h != nil && h.traffic != nil {
		h.traffic.Clear()
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func filterProviderTrafficEntries(entries []*traffic.Entry, limit int) []*traffic.Entry {
	if len(entries) == 0 {
		return []*traffic.Entry{}
	}
	out := make([]*traffic.Entry, 0, len(entries))
	for _, entry := range entries {
		if !traffic.IsProviderTrafficEntry(entry) {
			continue
		}
		out = append(out, entry)
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func includeTrafficSecurityMeta(c *gin.Context) bool {
	if c == nil {
		return false
	}
	value := strings.TrimSpace(c.Query("include_security_meta"))
	if value == "" {
		return false
	}
	include, err := strconv.ParseBool(value)
	return err == nil && include
}

func trafficHistoryRequested(c *gin.Context) bool {
	if c == nil {
		return false
	}
	source := strings.ToLower(strings.TrimSpace(c.Query("source")))
	if source == "history" || source == "persisted" || source == "disk" {
		return true
	}
	value := strings.TrimSpace(c.Query("history"))
	if value == "" {
		return false
	}
	include, err := strconv.ParseBool(value)
	return err == nil && include
}

func trafficEntryToRawView(entry *traffic.Entry, detail bool) trafficEntryView {
	if entry == nil {
		return trafficEntryView{}
	}
	respBodyText, respHeaders := trafficUpstreamResponse(entry)
	provider := trafficEntryProvider(entry)
	model, tokens := trafficEntryModelAndTokens(entry, respBodyText)
	view := trafficEntryView{
		ID:           entry.ID,
		Timestamp:    entry.Timestamp,
		Method:       entry.Method,
		Path:         entry.Path,
		Provider:     provider,
		Model:        trafficRedactedText(model),
		Status:       entry.Status,
		DurationMs:   entry.DurationMs,
		Tokens:       trafficTokenUsagePtr(tokens),
		ReqHeaders:   trafficCloneHeaders(entry.ReqHeaders),
		RequestBody:  trafficRawBodyToView(entry.ReqBody),
		RespHeaders:  trafficCloneHeaders(respHeaders),
		ResponseBody: trafficRawBodyToView(respBodyText),
	}
	if detail {
		view.SchemaVersion = trafficManagementSchemaVersion
	}
	return view
}

func trafficEntryToSecurityView(entry *traffic.Entry, detail bool) trafficEntryView {
	if entry == nil {
		return trafficEntryView{}
	}
	reqBody := trafficDigestBodyToView(entry.ReqBody, entry.ReqBodyHash)
	respBodyText, respBodyDigest, respHeaders, responseSource := trafficResponseEvidence(entry)
	respBody := trafficDigestBodyToView(respBodyText, respBodyDigest)
	model, tokens := trafficEntryModelAndTokens(entry, respBodyText)
	view := trafficEntryView{
		ID:             entry.ID,
		Timestamp:      entry.Timestamp,
		Method:         entry.Method,
		Path:           trafficRedactedPath(entry.Path),
		Provider:       trafficEntryProvider(entry),
		Model:          trafficRedactedText(model),
		Status:         entry.Status,
		DurationMs:     entry.DurationMs,
		Tokens:         trafficTokenUsagePtr(tokens),
		ReqHeaders:     trafficRedactedHeaders(entry.ReqHeaders),
		RequestBody:    reqBody,
		RequestSource:  "client_original",
		RespHeaders:    trafficRedactedHeaders(respHeaders),
		ResponseBody:   respBody,
		ResponseSource: responseSource,
		Streaming:      entry.Streaming,
		Rewritten:      entry.Rewritten,
		Provenance:     trafficRedactedProvenance(entry.Provenance),
		Findings:       trafficRedactedFindings(entry.Findings),
	}
	if detail {
		view.SchemaVersion = trafficManagementSchemaVersion
	}
	return view
}

func trafficEntryProvider(entry *traffic.Entry) string {
	if entry == nil {
		return ""
	}
	provider := strings.TrimSpace(entry.Provider)
	if provider == "" && entry.Provenance != nil {
		provider = trafficProviderFromBindingID(entry.Provenance.ProviderBindingID)
	}
	return trafficRedactedText(provider)
}

func trafficProviderFromBindingID(bindingID string) string {
	bindingID = strings.TrimSpace(bindingID)
	if bindingID == "" {
		return ""
	}
	if before, _, ok := strings.Cut(bindingID, ":auth:"); ok {
		return strings.TrimSpace(before)
	}
	return ""
}

func trafficEntryModelAndTokens(entry *traffic.Entry, responseBody string) (string, traffic.TokenUsage) {
	if entry == nil {
		return "", traffic.TokenUsage{}
	}
	model := entry.Model
	tokens := entry.Tokens
	if strings.TrimSpace(model) == "" || tokens.IsZero() {
		responseBodies := []string{
			responseBody,
			entry.UpstreamRespBody,
			entry.UpstreamRawRespBody,
			entry.RespBody,
		}
		seen := make(map[string]struct{}, len(responseBodies))
		for _, body := range responseBodies {
			if strings.TrimSpace(body) == "" {
				continue
			}
			if _, ok := seen[body]; ok {
				continue
			}
			seen[body] = struct{}{}
			extractedModel, extractedTokens := traffic.ExtractModelAndTokens(entry.ReqBody, body, entry.Provenance)
			if strings.TrimSpace(model) == "" {
				model = extractedModel
			}
			if tokens.IsZero() {
				tokens = extractedTokens
			}
			if strings.TrimSpace(model) != "" && !tokens.IsZero() {
				break
			}
		}
		if strings.TrimSpace(model) == "" {
			extractedModel, _ := traffic.ExtractModelAndTokens(entry.ReqBody, "", entry.Provenance)
			model = extractedModel
		}
	}
	return model, tokens
}

func trafficTokenUsagePtr(tokens traffic.TokenUsage) *traffic.TokenUsage {
	if tokens.IsZero() {
		return nil
	}
	out := tokens
	return &out
}

func trafficUpstreamResponse(entry *traffic.Entry) (string, map[string][]string) {
	if entry == nil {
		return "", nil
	}
	if entry.UpstreamRespBody != "" || len(entry.UpstreamRespHeaders) > 0 || entry.UpstreamRespBodyHash != "" {
		return entry.UpstreamRespBody, entry.UpstreamRespHeaders
	}
	if entry.UpstreamRawRespBody != "" || entry.UpstreamRawRespBodyHash != "" {
		return entry.UpstreamRawRespBody, entry.UpstreamRespHeaders
	}
	return "", nil
}

func trafficResponseEvidence(entry *traffic.Entry) (string, string, map[string][]string, string) {
	if entry == nil {
		return "", "", nil, ""
	}
	if entry.UpstreamRespBody != "" {
		return entry.UpstreamRespBody, entry.UpstreamRespBodyHash, entry.UpstreamRespHeaders, "upstream_original"
	}
	if entry.UpstreamRawRespBody != "" {
		return entry.UpstreamRawRespBody, entry.UpstreamRawRespBodyHash, entry.UpstreamRespHeaders, "upstream_raw_original"
	}
	if entry.UpstreamRespBodyHash != "" || len(entry.UpstreamRespHeaders) > 0 {
		return entry.UpstreamRespBody, entry.UpstreamRespBodyHash, entry.UpstreamRespHeaders, "upstream_original"
	}
	if entry.UpstreamRawRespBodyHash != "" {
		return entry.UpstreamRawRespBody, entry.UpstreamRawRespBodyHash, entry.UpstreamRespHeaders, "upstream_raw_original"
	}
	return entry.RespBody, entry.RespBodyHash, entry.RespHeaders, "client_processed_fallback"
}

func trafficRawBodyToView(body string) trafficBodyView {
	return trafficBodyView{
		Truncated: trafficBodyTruncated(body),
		Text:      body,
	}
}

func trafficDigestBodyToView(body string, digest string) trafficBodyView {
	truncated := trafficBodyTruncated(body)
	if digest == "" && body != "" && !truncated {
		digest = provenance.BodyDigest([]byte(body))
	}
	return trafficBodyView{
		BodyDigest: digest,
		BodyBytes:  len(body),
		Truncated:  truncated,
	}
}

func trafficCloneHeaders(headers map[string][]string) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string][]string, len(headers))
	for name, values := range headers {
		out[name] = append([]string(nil), values...)
	}
	return out
}

func trafficBodyTruncated(body string) bool {
	return strings.Contains(body, trafficCaptureTruncatedMarker)
}

func trafficRedactedPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	return trafficRedactedText(redact.URLQuery(path))
}

func trafficRedactedHeaders(headers map[string][]string) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	httpHeaders := make(http.Header, len(headers))
	for name, values := range headers {
		httpHeaders[name] = append([]string(nil), values...)
	}
	redacted := redact.Headers(httpHeaders)
	out := make(map[string][]string, len(redacted))
	for name, values := range redacted {
		copied := make([]string, 0, len(values))
		for _, value := range values {
			copied = append(copied, trafficRedactedText(value))
		}
		out[name] = copied
	}
	return out
}

func trafficRedactedFindings(findings []traffic.Detection) []traffic.Detection {
	if len(findings) == 0 {
		return nil
	}
	out := make([]traffic.Detection, 0, len(findings))
	for _, finding := range findings {
		finding.Message = trafficRedactedText(finding.Message)
		finding.Snippet = ""
		out = append(out, finding)
	}
	return out
}

func trafficRedactedProvenance(in *traffic.Provenance) *traffic.Provenance {
	if in == nil {
		return nil
	}
	out := *in
	out.ProviderBindingID = trafficRedactedText(out.ProviderBindingID)
	out.RequestedModel = trafficRedactedText(out.RequestedModel)
	out.ResolvedModel = trafficRedactedText(out.ResolvedModel)
	out.ProviderRequestID = trafficRedactedText(out.ProviderRequestID)
	out.RelaySignatureMessage = trafficRedactedText(out.RelaySignatureMessage)
	out.ShadowReplayReason = trafficRedactedText(out.ShadowReplayReason)
	return &out
}

func trafficRedactedText(input string) string {
	if input == "" {
		return ""
	}
	out := redact.Text(input)
	for _, pattern := range trafficSensitivePathPatterns {
		out = pattern.ReplaceAllString(out, redact.Mask)
	}
	return out
}
