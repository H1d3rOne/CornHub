package management

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/traffic"
)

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
		c.JSON(http.StatusOK, gin.H{"entries": []any{}})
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
	c.JSON(http.StatusOK, gin.H{"entries": entries})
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
	c.JSON(http.StatusOK, entry)
}

// DeleteTraffic clears all captured in-memory entries.
func (h *Handler) DeleteTraffic(c *gin.Context) {
	if h != nil && h.traffic != nil {
		h.traffic.Clear()
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}
