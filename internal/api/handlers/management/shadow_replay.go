package management

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/gin-gonic/gin"
)

const (
	shadowReplayResultsSchemaVersion = "security.shadow_replay_results.v1"
	shadowReplayStatusSchemaVersion  = "security.shadow_replay_status.v1"
	shadowReplayTriggerSchemaVersion = "security.shadow_replay_trigger.v1"
)

type shadowReplayStatusResponse struct {
	SchemaVersion string                        `json:"schema_version"`
	Status        traffic.ShadowReplayJobStatus `json:"status"`
}

// GetSecurityShadowReplayResults returns persisted digest-only shadow replay results.
func (h *Handler) GetSecurityShadowReplayResults(c *gin.Context) {
	store := h.shadowReplayResultStore()
	if store == nil {
		c.JSON(http.StatusOK, securityListResponse{SchemaVersion: shadowReplayResultsSchemaVersion, Items: []provenance.ShadowReplayResult{}, Total: 0})
		return
	}
	opts := provenance.ShadowReplayResultListOptions{
		Limit:  parseSecurityLimit(c.Query("limit")),
		Status: strings.TrimSpace(c.Query("status")),
	}
	if raw := strings.TrimSpace(c.Query("diverged")); raw != "" {
		value, errParse := strconv.ParseBool(raw)
		if errParse != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid diverged", "message": errParse.Error()})
			return
		}
		opts.Diverged = &value
	}
	results, errList := store.List(c.Request.Context(), opts)
	if errList != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "shadow_replay_results_unavailable", "message": errList.Error()})
		return
	}
	if results == nil {
		results = []provenance.ShadowReplayResult{}
	}
	c.JSON(http.StatusOK, securityListResponse{SchemaVersion: shadowReplayResultsSchemaVersion, Items: results, Total: len(results)})
}

// GetSecurityShadowReplayResult returns the newest persisted result for one shadow replay job.
func (h *Handler) GetSecurityShadowReplayResult(c *gin.Context) {
	store := h.shadowReplayResultStore()
	if store == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "shadow replay result not found"})
		return
	}
	jobID := strings.TrimSpace(c.Param("job_id"))
	if jobID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job id"})
		return
	}
	result, ok, errGet := store.Get(c.Request.Context(), jobID)
	if errGet != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "shadow_replay_result_unavailable", "message": errGet.Error()})
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "shadow replay result not found"})
		return
	}
	c.JSON(http.StatusOK, result)
}

// GetSecurityShadowReplayStatus returns digest-only replay evidence and result
// availability for one job id.
func (h *Handler) GetSecurityShadowReplayStatus(c *gin.Context) {
	mgr := h.shadowReplayTrafficManager()
	if mgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "shadow_replay_unavailable"})
		return
	}
	jobID := strings.TrimSpace(c.Param("job_id"))
	if jobID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job id"})
		return
	}
	status, errStatus := mgr.ShadowReplayJobStatus(c.Request.Context(), jobID)
	if errStatus != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "shadow_replay_status_unavailable", "message": errStatus.Error()})
		return
	}
	c.JSON(http.StatusOK, shadowReplayStatusResponse{SchemaVersion: shadowReplayStatusSchemaVersion, Status: status})
}

// PostSecurityShadowReplayResultReplay triggers a stored-evidence replay for one job.
func (h *Handler) PostSecurityShadowReplayResultReplay(c *gin.Context) {
	mgr := h.shadowReplayTrafficManager()
	if mgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "shadow_replay_unavailable"})
		return
	}
	jobID := strings.TrimSpace(c.Param("job_id"))
	if jobID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job id"})
		return
	}
	async := mgr.ShadowReplayAsyncEnabled()
	if raw := strings.TrimSpace(c.Query("async")); raw != "" {
		value, errParse := strconv.ParseBool(raw)
		if errParse != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid async", "message": errParse.Error()})
			return
		}
		async = value
	}
	if async {
		if !mgr.QueueStoredShadowReplay(jobID) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "shadow_replay_queue_unavailable"})
			return
		}
		c.JSON(http.StatusAccepted, gin.H{
			"schema_version": shadowReplayTriggerSchemaVersion,
			"job_id":         jobID,
			"status":         provenance.ShadowReplayStatusQueued,
		})
		return
	}
	result, ok, errRun := mgr.RunStoredShadowReplay(c.Request.Context(), jobID)
	if errRun != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "shadow_replay_failed", "message": errRun.Error()})
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "shadow replay evidence not found"})
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) shadowReplayTrafficManager() *traffic.Manager {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	mgr := h.traffic
	h.mu.Unlock()
	return mgr
}

func (h *Handler) shadowReplayResultStore() provenance.ShadowReplayResultStore {
	mgr := h.shadowReplayTrafficManager()
	if mgr == nil {
		return nil
	}
	return mgr.ShadowReplayResultStore()
}
