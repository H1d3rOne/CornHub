package management

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

// guardInjectionMatch is a single passive-scan hit tied to a captured entry.
type guardInjectionMatch struct {
	EntryID    uint64  `json:"entry_id"`
	Timestamp  int64   `json:"timestamp"`
	Method     string  `json:"method"`
	Path       string  `json:"path"`
	FindingID  string  `json:"finding_id,omitempty"`
	RuleName   string  `json:"rule_name"`
	Category   string  `json:"category,omitempty"`
	Source     string  `json:"source,omitempty"`
	Confidence float64 `json:"confidence,omitempty"`
	Level      string  `json:"level"`
	Phase      string  `json:"phase"`
	Action     string  `json:"action"`
	Message    string  `json:"message,omitempty"`
	Snippet    string  `json:"snippet,omitempty"`
	Builtin    bool    `json:"builtin"`
	// Streaming is true when the originating response was streamed. Streaming
	// findings are flag-only unless an enforce-mode prebuffer policy blocked
	// the response before first-byte delivery.
	Streaming bool `json:"streaming"`
}

type guardInjectionScanResponse struct {
	Enabled          bool                  `json:"enabled"`
	ScannedEntries   int                   `json:"scanned_entries"`
	BuiltinRuleCount int                   `json:"builtin_rule_count"`
	CustomRuleCount  int                   `json:"custom_rule_count"`
	Total            int                   `json:"total"`
	Limit            int                   `json:"limit,omitempty"`
	Offset           int                   `json:"offset,omitempty"`
	Matches          []guardInjectionMatch `json:"matches"`
}

// GetGuardInjectionScan passively scans the already-captured traffic entries for
// prompt/context-injection patterns. It does not capture new traffic; it reuses
// whatever the traffic manager has recorded so operators can review relay
// providers after the fact.
//
// Query params:
//
//	rule=<name>   exact rule_name filter (optional)
//	phase=request|response
//	level=notice|warning|critical
//	streaming=true|false   keep only matches whose entry was streamed (or not)
//	limit=<n>     pagination, 0 = all
//	offset=<n>    pagination start index
func (h *Handler) GetGuardInjectionScan(c *gin.Context) {
	resp := guardInjectionScanResponse{Matches: []guardInjectionMatch{}}
	resp.BuiltinRuleCount = len(traffic.BuiltinDetectionRules())
	if h == nil || h.traffic == nil {
		c.JSON(http.StatusOK, resp)
		return
	}
	resp.Enabled = h.traffic.DetectionEnabled()
	resp.CustomRuleCount = len(h.traffic.DetectionRules())

	ruleFilter := strings.TrimSpace(c.Query("rule"))
	phaseFilter := strings.ToLower(strings.TrimSpace(c.Query("phase")))
	levelFilter := strings.ToLower(strings.TrimSpace(c.Query("level")))
	streamingFilter := strings.ToLower(strings.TrimSpace(c.Query("streaming"))) // "", "true", "false"
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	if limit < 0 {
		limit = 0
	}
	if offset < 0 {
		offset = 0
	}

	entries := h.traffic.Entries(0, 0)
	resp.ScannedEntries = len(entries)
	all := make([]guardInjectionMatch, 0)
	for _, e := range entries {
		if e == nil {
			continue
		}
		if streamingFilter == "true" && !e.Streaming {
			continue
		}
		if streamingFilter == "false" && e.Streaming {
			continue
		}
		// Request-phase scan only on body-carrying methods (POST/PUT/PATCH);
		// injection lives in write-request payloads.
		if traffic.RequestBodyMethod(e.Method) {
			for _, d := range h.traffic.Detect(traffic.PhaseRequest, e.ReqBody) {
				if !matchPasses(d, ruleFilter, phaseFilter, levelFilter) {
					continue
				}
				all = append(all, injectionMatch(e, d))
			}
		}
		for _, d := range h.traffic.Detect(traffic.PhaseResponse, e.RespBody) {
			if !matchPasses(d, ruleFilter, phaseFilter, levelFilter) {
				continue
			}
			all = append(all, injectionMatch(e, d))
		}
	}
	resp.Total = len(all)
	resp.Limit = limit
	resp.Offset = offset
	if offset >= len(all) {
		c.JSON(http.StatusOK, resp)
		return
	}
	page := all[offset:]
	if limit > 0 && len(page) > limit {
		page = page[:limit]
	}
	resp.Matches = page
	c.JSON(http.StatusOK, resp)
}

func matchPasses(d traffic.Detection, ruleFilter, phaseFilter, levelFilter string) bool {
	if ruleFilter != "" && d.RuleName != ruleFilter {
		return false
	}
	if phaseFilter != "" && strings.ToLower(d.Phase) != phaseFilter {
		return false
	}
	if levelFilter != "" && strings.ToLower(d.Level) != levelFilter {
		return false
	}
	return true
}

func injectionMatch(e *traffic.Entry, d traffic.Detection) guardInjectionMatch {
	return guardInjectionMatch{
		EntryID:    e.ID,
		Timestamp:  e.Timestamp,
		Method:     e.Method,
		Path:       e.Path,
		FindingID:  d.FindingID,
		RuleName:   d.RuleName,
		Category:   d.Category,
		Source:     d.Source,
		Confidence: d.Confidence,
		Level:      d.Level,
		Phase:      d.Phase,
		Action:     d.Action,
		Message:    d.Message,
		Snippet:    d.Snippet,
		Builtin:    d.Builtin,
		Streaming:  e.Streaming,
	}
}

// GetGuardInjectionEnabled reports whether real-time injection detection is on.
func (h *Handler) GetGuardInjectionEnabled(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"injection-enabled": h.cfg.Traffic.Detection.Enabled})
}

// PutGuardInjectionEnabled toggles real-time injection detection and persists it.
func (h *Handler) PutGuardInjectionEnabled(c *gin.Context) {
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
	h.cfg.Traffic.Detection.Enabled = *body.Value
	if h.traffic != nil {
		h.traffic.SetDetection(*body.Value, h.cfg.Traffic.Detection.Rules)
	}
	h.mu.Unlock()
	h.persist(c)
}

// GetGuardInjectionRules returns the built-in (read-only) and custom detection rules.
func (h *Handler) GetGuardInjectionRules(c *gin.Context) {
	builtin := traffic.BuiltinDetectionRules()
	var custom []traffic.DetectionRule
	if h != nil && h.cfg != nil {
		custom = h.cfg.Traffic.Detection.Rules
	}
	if custom == nil {
		custom = []traffic.DetectionRule{}
	}
	c.JSON(http.StatusOK, gin.H{"builtin-rules": builtin, "custom-rules": custom})
}

// PutGuardInjectionRules replaces the custom detection rules, applies them at
// runtime, and persists. Built-in rules are never stored in config.
func (h *Handler) PutGuardInjectionRules(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	var body struct {
		Rules []traffic.DetectionRule `json:"rules"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	h.mu.Lock()
	h.cfg.Traffic.Detection.Rules = body.Rules
	if h.traffic != nil {
		h.traffic.SetDetection(h.cfg.Traffic.Detection.Enabled, body.Rules)
	}
	h.mu.Unlock()
	h.persist(c)
}
