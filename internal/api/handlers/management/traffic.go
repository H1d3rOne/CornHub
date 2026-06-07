package management

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

const (
	trafficManagementSchemaVersion = "traffic.management.v1"
	trafficCaptureTruncatedMarker  = "[TRUNCATED: traffic capture limit exceeded]"
	trafficRawBodyMaxBytes         = 64 << 10
)

type trafficEntriesView struct {
	SchemaVersion string             `json:"schema_version"`
	RawIncluded   bool               `json:"raw_included"`
	Entries       []trafficEntryView `json:"entries"`
}

type trafficEntryView struct {
	SchemaVersion string              `json:"schema_version,omitempty"`
	ID            uint64              `json:"id"`
	Timestamp     int64               `json:"timestamp"`
	Method        string              `json:"method"`
	Path          string              `json:"path"`
	Provider      string              `json:"provider,omitempty"`
	Status        int                 `json:"status"`
	DurationMs    int64               `json:"duration-ms"`
	ReqHeaders    map[string][]string `json:"req-headers,omitempty"`
	RequestBody   trafficBodyView     `json:"request_body"`
	RespHeaders   map[string][]string `json:"resp-headers,omitempty"`
	ResponseBody  trafficBodyView     `json:"response_body"`
	Streaming     bool                `json:"streaming"`
	Rewritten     bool                `json:"rewritten"`
	RawAvailable  bool                `json:"raw_available"`
	RawIncluded   bool                `json:"raw_included"`
	Provenance    *traffic.Provenance `json:"provenance,omitempty"`
	Findings      []traffic.Detection `json:"findings,omitempty"`
}

type trafficBodyView struct {
	BodyDigest   string `json:"body_digest,omitempty"`
	BodyBytes    int    `json:"body_bytes"`
	Truncated    bool   `json:"truncated"`
	RawAvailable bool   `json:"raw_available"`
	RawIncluded  bool   `json:"raw_included"`
	RawRedacted  bool   `json:"raw_redacted,omitempty"`
	RawTruncated bool   `json:"raw_truncated,omitempty"`
	Text         string `json:"text,omitempty"`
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

// GetTraffic returns captured traffic entries.
func (h *Handler) GetTraffic(c *gin.Context) {
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusOK, trafficEntriesView{
			SchemaVersion: trafficManagementSchemaVersion,
			RawIncluded:   false,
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
	entries := h.traffic.Entries(limit, after)
	if entries == nil {
		entries = []*traffic.Entry{}
	}
	includeRaw := includeRawTraffic(c)
	views := make([]trafficEntryView, 0, len(entries))
	for _, entry := range entries {
		views = append(views, trafficEntryToView(entry, includeRaw, false))
	}
	c.JSON(http.StatusOK, trafficEntriesView{
		SchemaVersion: trafficManagementSchemaVersion,
		RawIncluded:   includeRaw,
		Entries:       views,
	})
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
	if entry == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, trafficEntryToView(entry, includeRawTraffic(c), true))
}

// DeleteTraffic clears all captured in-memory entries.
func (h *Handler) DeleteTraffic(c *gin.Context) {
	if h != nil && h.traffic != nil {
		h.traffic.Clear()
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func includeRawTraffic(c *gin.Context) bool {
	if c == nil {
		return false
	}
	value := strings.TrimSpace(c.Query("include_raw"))
	if value == "" {
		return false
	}
	include, err := strconv.ParseBool(value)
	return err == nil && include
}

func trafficEntryToView(entry *traffic.Entry, includeRaw bool, detail bool) trafficEntryView {
	if entry == nil {
		return trafficEntryView{}
	}
	reqBody := trafficBodyToView(entry.ReqBody, entry.ReqBodyHash, includeRaw)
	respBody := trafficBodyToView(entry.RespBody, entry.RespBodyHash, includeRaw)
	rawAvailable := includeRaw && (reqBody.BodyBytes > 0 || respBody.BodyBytes > 0)
	view := trafficEntryView{
		ID:           entry.ID,
		Timestamp:    entry.Timestamp,
		Method:       entry.Method,
		Path:         trafficRedactedPath(entry.Path),
		Provider:     trafficRedactedText(entry.Provider),
		Status:       entry.Status,
		DurationMs:   entry.DurationMs,
		ReqHeaders:   trafficRedactedHeaders(entry.ReqHeaders),
		RequestBody:  reqBody,
		RespHeaders:  trafficRedactedHeaders(entry.RespHeaders),
		ResponseBody: respBody,
		Streaming:    entry.Streaming,
		Rewritten:    entry.Rewritten,
		RawAvailable: rawAvailable,
		RawIncluded:  includeRaw && rawAvailable,
		Provenance:   trafficRedactedProvenance(entry.Provenance),
		Findings:     trafficRedactedFindings(entry.Findings),
	}
	if detail {
		view.SchemaVersion = trafficManagementSchemaVersion
	}
	return view
}

func trafficBodyToView(body string, digest string, includeRaw bool) trafficBodyView {
	truncated := trafficBodyTruncated(body)
	if digest == "" && body != "" && !truncated {
		digest = provenance.BodyDigest([]byte(body))
	}
	view := trafficBodyView{
		BodyDigest:   digest,
		BodyBytes:    len(body),
		Truncated:    truncated,
		RawAvailable: includeRaw && body != "",
		RawIncluded:  includeRaw && body != "",
	}
	if includeRaw && body != "" {
		redacted := trafficRedactedText(body)
		view.Text, view.RawTruncated = trafficBoundedText(redacted, trafficRawBodyMaxBytes)
		view.RawRedacted = view.Text != body || view.RawTruncated
	}
	return view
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

func trafficBoundedText(input string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(input) <= maxBytes {
		return input, false
	}
	out := input[:maxBytes]
	for !utf8.ValidString(out) && len(out) > 0 {
		out = out[:len(out)-1]
	}
	return out + "…", true
}
