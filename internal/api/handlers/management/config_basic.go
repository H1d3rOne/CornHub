package management

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	"github.com/H1d3rOne/CornHub/v7/internal/traffic"
	"github.com/H1d3rOne/CornHub/v7/internal/util"
	sdkconfig "github.com/H1d3rOne/CornHub/v7/sdk/config"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

const (
	latestReleaseURL       = "https://api.github.com/repos/H1d3rOne/CornHub/releases/latest"
	latestReleaseUserAgent = "CornHub"
)

func (h *Handler) GetConfig(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(200, gin.H{})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	payload, err := redactedConfigSettingsPayload(h.cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "config_marshal_failed", "message": err.Error()})
		return
	}
	c.JSON(http.StatusOK, payload)
}

func configSettingsPayload(cfg *config.Config) (map[string]any, error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any)
	if err = json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	out["host"] = cfg.Host
	out["port"] = cfg.Port
	out["remote-management"] = map[string]any{
		"allow-remote":              cfg.RemoteManagement.AllowRemote,
		"disable-control-panel":     cfg.RemoteManagement.DisableControlPanel,
		"disable-auto-update-panel": cfg.RemoteManagement.DisableAutoUpdatePanel,
		"panel-github-repository":   cfg.RemoteManagement.PanelGitHubRepository,
	}
	return out, nil
}

func redactedConfigSettingsPayload(cfg *config.Config) (map[string]any, error) {
	out, err := configSettingsPayload(cfg)
	if err != nil {
		return nil, err
	}
	redacted, ok := redactGenericConfigSecrets(out).(map[string]any)
	if ok {
		out = redacted
	}
	redactShadowReplayRouteHeaders(out)
	return out, nil
}

func redactShadowReplayRouteHeaders(out map[string]any) {
	security, ok := out["security"].(map[string]any)
	if !ok {
		return
	}
	shadowReplay, ok := security["shadow-replay"].(map[string]any)
	if !ok {
		return
	}
	routes, ok := shadowReplay["routes"].([]any)
	if !ok {
		return
	}
	for _, item := range routes {
		route, ok := item.(map[string]any)
		if !ok {
			continue
		}
		headers, ok := route["headers"].(map[string]any)
		if !ok {
			continue
		}
		for name := range headers {
			headers[name] = redact.Mask
		}
	}
}

var configPatchAllowedKeys = map[string]struct{}{
	"host":                                {},
	"port":                                {},
	"tls":                                 {},
	"remote-management":                   {},
	"debug":                               {},
	"pprof":                               {},
	"commercial-mode":                     {},
	"logging-to-file":                     {},
	"logs-max-total-size-mb":              {},
	"error-logs-max-files":                {},
	"usage-statistics-enabled":            {},
	"redis-usage-queue-retention-seconds": {},
	"disable-cooling":                     {},
	"request-retry":                       {},
	"max-retry-credentials":               {},
	"max-retry-interval":                  {},
	"routing":                             {},
	"ws-auth":                             {},
	"antigravity-signature-cache-enabled": {},
	"antigravity-signature-bypass-strict": {},
	"proxy-url":                           {},
	"proxy-pool":                          {},
	"disable-image-generation":            {},
	"gpt-image-2-base-model":              {},
	"enable-gemini-cli-endpoint":          {},
	"force-model-prefix":                  {},
	"request-log":                         {},
	"passthrough-headers":                 {},
	"streaming":                           {},
	"security":                            {},
	"nonstream-keepalive-interval":        {},
	"codex-header-defaults":               {},
	"claude-header-defaults":              {},
	"oauth-excluded-models":               {},
	"oauth-model-alias":                   {},
	"payload":                             {},
}

// PutConfig applies a partial, allowlisted config update from the Settings UI.
// Raw config.yaml editing stays available through PutConfigYAML.
func (h *Handler) PutConfig(c *gin.Context) {
	if h == nil || h.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "configuration unavailable"})
		return
	}
	var patch map[string]json.RawMessage
	dec := json.NewDecoder(c.Request.Body)
	if err := dec.Decode(&patch); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body", "message": err.Error()})
		return
	}
	if len(patch) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "empty patch"})
		return
	}
	for key := range patch {
		if _, ok := configPatchAllowedKeys[key]; !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported config field", "field": key})
			return
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	merged, err := configSettingsPayload(h.cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "config_marshal_failed", "message": err.Error()})
		return
	}
	remoteManagement := h.cfg.RemoteManagement
	securityConfig := h.cfg.Security
	for key, raw := range patch {
		if key == "remote-management" {
			if errApply := applyRemoteManagementPatch(&remoteManagement, raw); errApply != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid remote-management", "message": errApply.Error()})
				return
			}
			delete(patch, key)
			continue
		}
		if key == "security" {
			if errApply := applySecurityPatch(&securityConfig, raw); errApply != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid security", "message": errApply.Error()})
				return
			}
			delete(patch, key)
			continue
		}
		var value any
		if errUnmarshal := json.Unmarshal(raw, &value); errUnmarshal != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid config field", "field": key, "message": errUnmarshal.Error()})
			return
		}
		mergeConfigJSONValue(merged, key, value)
	}

	data, err := json.Marshal(merged)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "config_marshal_failed", "message": err.Error()})
		return
	}
	updated := *h.cfg
	if err = json.Unmarshal(data, &updated); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid config", "message": err.Error()})
		return
	}
	updated.Host = h.cfg.Host
	updated.Port = h.cfg.Port
	updated.RemoteManagement = remoteManagement
	updated.Security = securityConfig
	if raw, ok := patch["host"]; ok {
		if err = json.Unmarshal(raw, &updated.Host); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid host", "message": err.Error()})
			return
		}
	}
	if raw, ok := patch["port"]; ok {
		if err = json.Unmarshal(raw, &updated.Port); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid port", "message": err.Error()})
			return
		}
	}
	if _, ok := patch["proxy-pool"]; ok {
		proxyPool, errNormalize := normalizeProxyPoolEntries(updated.ProxyPool)
		if errNormalize != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy-pool", "message": errNormalize.Error()})
			return
		}
		updated.ProxyPool = proxyPool
	}
	updated.SanitizeProxyPool()
	updated.SanitizeSecurityConfig()
	if err = validateConfigSettings(&updated); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid config", "message": err.Error()})
		return
	}
	*h.cfg = updated
	if h.traffic != nil {
		h.traffic.SetConfig(trafficRuntimeConfigFromConfig(h.cfg), h.logDir)
		h.traffic.SetDetection(h.cfg.Traffic.Detection.Enabled, h.cfg.Traffic.Detection.Rules)
	}
	if !h.persistLocked(c) {
		return
	}
}

func trafficRuntimeConfigFromConfig(cfg *config.Config) traffic.Config {
	if cfg == nil {
		return traffic.Config{}
	}
	keys := make([]traffic.RelayPublicKey, 0, len(cfg.Security.Relay.PublicKeys))
	for _, key := range cfg.Security.Relay.PublicKeys {
		keys = append(keys, traffic.RelayPublicKey{KeyID: key.KeyID, PublicKey: key.PublicKey})
	}
	return traffic.Config{
		Enabled:       cfg.Traffic.Enabled,
		MaxEntries:    cfg.Traffic.MaxEntries,
		PersistToDisk: cfg.Traffic.PersistToDisk,
		Rules:         cfg.Traffic.Rules,
		LiveIntercept: cfg.Traffic.LiveIntercept,
		SecurityMode:  cfg.Security.Mode,
		RelayVerification: traffic.RelayVerificationConfig{
			Required:            cfg.Security.Relay.Required,
			MaxClockSkewSeconds: cfg.Security.Relay.MaxClockSkewSeconds,
			NonceWindowSeconds:  cfg.Security.Relay.NonceWindowSeconds,
			PublicKeys:          keys,
		},
		ShadowReplay: traffic.ShadowReplayConfig{
			Enabled:         cfg.Security.ShadowReplay.Enabled,
			CaptureEvidence: cfg.Security.ShadowReplay.CaptureEvidence,
			PersistResults:  cfg.Security.ShadowReplay.PersistResults,
			ResultPath:      cfg.Security.ShadowReplay.ResultPath,
			PersistEvidence: cfg.Security.ShadowReplay.PersistEvidence,
			EvidencePath:    cfg.Security.ShadowReplay.EvidencePath,
			EvidenceKey:     cfg.Security.ShadowReplay.EvidenceKeyMaterial(),
			AsyncWorkers:    cfg.Security.ShadowReplay.AsyncWorkers,
			Routes:          cfg.Security.ShadowReplay.HTTPRoutes(),
			Transport:       egress.WrapRoundTripper(nil, managementShadowReplayEgressOptions(cfg)),
		},
	}
}

func managementShadowReplayEgressOptions(cfg *config.Config) egress.EvalOptions {
	routes := cfg.Security.ShadowReplay.HTTPRoutes()
	opts := egress.ProviderEvalOptions(cfg, nil, egress.TargetKindProviderCall)
	opts.ProviderID = "shadow_replay"
	opts.AllowedHosts = append(opts.AllowedHosts, provenance.ShadowReplayHTTPRouteHosts(routes)...)
	return opts
}

func mergeConfigJSONValue(dst map[string]any, key string, value any) {
	valueMap, valueIsMap := value.(map[string]any)
	if current, ok := dst[key].(map[string]any); ok && valueIsMap {
		for nestedKey, nestedValue := range valueMap {
			mergeConfigJSONValue(current, nestedKey, nestedValue)
		}
		return
	}
	dst[key] = value
}

func applyRemoteManagementPatch(rm *config.RemoteManagement, raw json.RawMessage) error {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		return err
	}
	for key, value := range patch {
		switch key {
		case "allow-remote":
			if err := json.Unmarshal(value, &rm.AllowRemote); err != nil {
				return err
			}
		case "disable-control-panel":
			if err := json.Unmarshal(value, &rm.DisableControlPanel); err != nil {
				return err
			}
		case "disable-auto-update-panel":
			if err := json.Unmarshal(value, &rm.DisableAutoUpdatePanel); err != nil {
				return err
			}
		case "panel-github-repository":
			if err := json.Unmarshal(value, &rm.PanelGitHubRepository); err != nil {
				return err
			}
		case "secret-key":
			return fmt.Errorf("secret-key is not editable from structured settings")
		default:
			return fmt.Errorf("unsupported field %q", key)
		}
	}
	return nil
}

func applySecurityPatch(sec *config.SecurityConfig, raw json.RawMessage) error {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		return err
	}
	for key, value := range patch {
		switch key {
		case "host-probe":
			if err := applyHostProbePatch(&sec.HostProbe, value); err != nil {
				return fmt.Errorf("host-probe: %w", err)
			}
		case "alerts":
			if err := applySecurityAlertsPatch(&sec.Alerts, value); err != nil {
				return fmt.Errorf("alerts: %w", err)
			}
		case "management":
			if err := applySecurityManagementPatch(&sec.Management, value); err != nil {
				return fmt.Errorf("management: %w", err)
			}
		default:
			return fmt.Errorf("unsupported field %q", key)
		}
	}
	return nil
}

func applySecurityManagementPatch(management *config.SecurityManagementConfig, raw json.RawMessage) error {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		return err
	}
	for key, value := range patch {
		var err error
		switch key {
		case "api-call-mode":
			err = json.Unmarshal(value, &management.APICallMode)
		case "api-call-max-response-bytes":
			err = json.Unmarshal(value, &management.APICallMaxResponseBytes)
		case "allow-raw-config-export":
			err = json.Unmarshal(value, &management.AllowRawConfigExport)
		default:
			return fmt.Errorf("unsupported field %q", key)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func applyHostProbePatch(probe *config.SecurityHostProbeConfig, raw json.RawMessage) error {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		return err
	}
	for key, value := range patch {
		var err error
		switch key {
		case "enabled":
			err = json.Unmarshal(value, &probe.Enabled)
		case "interval-seconds":
			err = json.Unmarshal(value, &probe.IntervalSeconds)
		case "command-timeout-seconds":
			err = json.Unmarshal(value, &probe.CommandTimeoutSeconds)
		case "deny-private-network":
			err = json.Unmarshal(value, &probe.DenyPrivateNetwork)
		case "deny-metadata":
			err = json.Unmarshal(value, &probe.DenyMetadata)
		case "deny-unregistered":
			err = json.Unmarshal(value, &probe.DenyUnregistered)
		case "allowed-hosts":
			err = json.Unmarshal(value, &probe.AllowedHosts)
		case "allowed-processes":
			err = json.Unmarshal(value, &probe.AllowedProcesses)
		case "high-risk-processes":
			err = json.Unmarshal(value, &probe.HighRiskProcesses)
		case "inspect-process-args":
			err = json.Unmarshal(value, &probe.InspectProcessArgs)
		case "alert-sound":
			err = json.Unmarshal(value, &probe.AlertSound)
		case "alert-sound-cooldown-seconds":
			err = json.Unmarshal(value, &probe.AlertSoundCooldownSeconds)
		case "max-events":
			err = json.Unmarshal(value, &probe.MaxEvents)
		case "dedupe-seconds":
			err = json.Unmarshal(value, &probe.DedupeSeconds)
		default:
			return fmt.Errorf("unsupported field %q", key)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func applySecurityAlertsPatch(alerts *config.SecurityAlertsConfig, raw json.RawMessage) error {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		return err
	}
	for key, value := range patch {
		var err error
		switch key {
		case "max-events":
			err = json.Unmarshal(value, &alerts.MaxEvents)
		case "webhook":
			err = applySecurityAlertWebhookPatch(&alerts.Webhook, value)
		default:
			return fmt.Errorf("unsupported field %q", key)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func applySecurityAlertWebhookPatch(webhook *config.SecurityAlertWebhookConfig, raw json.RawMessage) error {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil {
		return err
	}
	for key, value := range patch {
		var err error
		switch key {
		case "enabled":
			err = json.Unmarshal(value, &webhook.Enabled)
		case "url":
			err = json.Unmarshal(value, &webhook.URL)
		case "cooldown-seconds":
			err = json.Unmarshal(value, &webhook.CooldownSeconds)
		default:
			return fmt.Errorf("unsupported field %q", key)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func validateConfigSettings(cfg *config.Config) error {
	if cfg.Port < 0 || cfg.Port > 65535 {
		return fmt.Errorf("port must be between 0 and 65535")
	}
	if cfg.LogsMaxTotalSizeMB < 0 {
		return fmt.Errorf("logs-max-total-size-mb must be >= 0")
	}
	if cfg.ErrorLogsMaxFiles < 0 {
		return fmt.Errorf("error-logs-max-files must be >= 0")
	}
	if cfg.RedisUsageQueueRetentionSeconds < 0 {
		return fmt.Errorf("redis-usage-queue-retention-seconds must be >= 0")
	}
	if cfg.RequestRetry < 0 {
		return fmt.Errorf("request-retry must be >= 0")
	}
	if cfg.MaxRetryCredentials < 0 {
		return fmt.Errorf("max-retry-credentials must be >= 0")
	}
	if cfg.MaxRetryInterval < 0 {
		return fmt.Errorf("max-retry-interval must be >= 0")
	}
	if cfg.NonStreamKeepAliveInterval < 0 {
		return fmt.Errorf("nonstream-keepalive-interval must be >= 0")
	}
	if cfg.Streaming.KeepAliveSeconds < 0 {
		return fmt.Errorf("streaming.keepalive-seconds must be >= 0")
	}
	if cfg.Streaming.BootstrapRetries < 0 {
		return fmt.Errorf("streaming.bootstrap-retries must be >= 0")
	}
	if _, ok := normalizeRoutingStrategy(cfg.Routing.Strategy); !ok {
		return fmt.Errorf("invalid routing.strategy")
	}
	return nil
}

type releaseInfo struct {
	TagName string `json:"tag_name"`
	Name    string `json:"name"`
}

// GetLatestVersion returns the latest release version from GitHub without downloading assets.
func (h *Handler) GetLatestVersion(c *gin.Context) {
	client := &http.Client{Timeout: 10 * time.Second}
	proxyURL := ""
	if h != nil && h.cfg != nil {
		proxyURL = strings.TrimSpace(h.cfg.ProxyURL)
	}
	if proxyURL != "" {
		sdkCfg := &sdkconfig.SDKConfig{ProxyURL: proxyURL}
		util.SetProxy(sdkCfg, client)
	}
	client.Transport = egress.WrapRoundTripper(client.Transport, h.latestReleaseEgressOptions())

	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, latestReleaseURL, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "request_create_failed", "message": err.Error()})
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", latestReleaseUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "request_failed", "message": err.Error()})
		return
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.WithError(errClose).Debug("failed to close latest version response body")
		}
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		c.JSON(http.StatusBadGateway, gin.H{"error": "unexpected_status", "message": fmt.Sprintf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))})
		return
	}

	var info releaseInfo
	if errDecode := json.NewDecoder(resp.Body).Decode(&info); errDecode != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "decode_failed", "message": errDecode.Error()})
		return
	}

	version := strings.TrimSpace(info.TagName)
	if version == "" {
		version = strings.TrimSpace(info.Name)
	}
	if version == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "invalid_response", "message": "missing release version"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"latest-version": version})
}

func (h *Handler) latestReleaseEgressOptions() egress.EvalOptions {
	var cfg *config.Config
	if h != nil {
		cfg = h.cfg
	}
	mode := egress.ModeMonitor
	if cfg != nil && strings.EqualFold(strings.TrimSpace(cfg.Security.Mode), "enforce") {
		mode = egress.ModeEnforce
	}
	opts := egress.EvalOptions{
		Mode:           mode,
		TargetKind:     egress.TargetKindManagementAPICall,
		ProviderID:     "management_latest_release",
		AllowedHosts:   []string{"api.github.com"},
		AllowedSchemes: []string{"https"},
		DenyPrivateNetwork: cfg != nil &&
			cfg.Security.Egress.DenyPrivateNetwork,
		DenyMetadata: cfg != nil && cfg.Security.Egress.DenyMetadata,
		DenyUnregistered: cfg != nil &&
			cfg.Security.Egress.DenyUnregistered,
	}
	if cfg != nil {
		opts.AllowedHosts = append(opts.AllowedHosts, cfg.Security.Egress.AllowedHosts...)
		if len(cfg.Security.Egress.AllowedSchemes) > 0 {
			opts.AllowedSchemes = cfg.Security.Egress.AllowedSchemes
		}
		opts.ProxyURL, opts.ProxyRef, opts.ViaProxy = egress.ProviderProxyInfo(cfg, nil)
	}
	return opts
}

func WriteConfig(path string, data []byte) error {
	data = config.NormalizeCommentIndentation(data)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, errWrite := f.Write(data); errWrite != nil {
		_ = f.Close()
		return errWrite
	}
	if errSync := f.Sync(); errSync != nil {
		_ = f.Close()
		return errSync
	}
	return f.Close()
}

func (h *Handler) PutConfigYAML(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_yaml", "message": "cannot read request body"})
		return
	}
	var cfg config.Config
	if err = yaml.Unmarshal(body, &cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_yaml", "message": err.Error()})
		return
	}
	// Validate config using LoadConfigOptional with optional=false to enforce parsing
	tmpDir := filepath.Dir(h.configFilePath)
	tmpFile, err := os.CreateTemp(tmpDir, "config-validate-*.yaml")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "write_failed", "message": err.Error()})
		return
	}
	tempFile := tmpFile.Name()
	if _, errWrite := tmpFile.Write(body); errWrite != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tempFile)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "write_failed", "message": errWrite.Error()})
		return
	}
	if errClose := tmpFile.Close(); errClose != nil {
		_ = os.Remove(tempFile)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "write_failed", "message": errClose.Error()})
		return
	}
	defer func() {
		_ = os.Remove(tempFile)
	}()
	_, err = config.LoadConfigOptional(tempFile, false)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "invalid_config", "message": err.Error()})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if WriteConfig(h.configFilePath, body) != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "write_failed", "message": "failed to write config"})
		return
	}
	// Reload into handler to keep memory in sync
	newCfg, err := config.LoadConfig(h.configFilePath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "reload_failed", "message": err.Error()})
		return
	}
	h.cfg = newCfg
	if h.traffic != nil {
		h.traffic.SetConfig(trafficRuntimeConfigFromConfig(h.cfg), h.logDir)
		h.traffic.SetDetection(h.cfg.Traffic.Detection.Enabled, h.cfg.Traffic.Detection.Rules)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "changed": []string{"config"}})
}

// GetConfigYAML returns the raw config.yaml file bytes without re-encoding.
// It preserves comments and original formatting/styles.
func (h *Handler) GetConfigYAML(c *gin.Context) {
	if h != nil && h.cfg != nil {
		h.mu.Lock()
		enforce := strings.EqualFold(strings.TrimSpace(h.cfg.Security.Mode), "enforce")
		allowed := h.cfg.Security.Management.AllowRawConfigExport
		h.mu.Unlock()
		if enforce && !allowed {
			c.JSON(http.StatusForbidden, gin.H{"error": "raw_config_export_disabled", "message": "raw config export is disabled while security.mode=enforce"})
			return
		}
	}
	data, err := os.ReadFile(h.configFilePath)
	if err != nil {
		if os.IsNotExist(err) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found", "message": "config file not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "read_failed", "message": err.Error()})
		return
	}
	c.Header("Content-Type", "application/yaml; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	// Write raw bytes as-is
	_, _ = c.Writer.Write(data)
}

// Debug
func (h *Handler) GetDebug(c *gin.Context) { c.JSON(200, gin.H{"debug": h.cfg.Debug}) }
func (h *Handler) PutDebug(c *gin.Context) { h.updateBoolField(c, func(v bool) { h.cfg.Debug = v }) }

// UsageStatisticsEnabled
func (h *Handler) GetUsageStatisticsEnabled(c *gin.Context) {
	c.JSON(200, gin.H{"usage-statistics-enabled": h.cfg.UsageStatisticsEnabled})
}
func (h *Handler) PutUsageStatisticsEnabled(c *gin.Context) {
	h.updateBoolField(c, func(v bool) { h.cfg.UsageStatisticsEnabled = v })
}

// UsageStatisticsEnabled
func (h *Handler) GetLoggingToFile(c *gin.Context) {
	c.JSON(200, gin.H{"logging-to-file": h.cfg.LoggingToFile})
}
func (h *Handler) PutLoggingToFile(c *gin.Context) {
	h.updateBoolField(c, func(v bool) { h.cfg.LoggingToFile = v })
}

// LogsMaxTotalSizeMB
func (h *Handler) GetLogsMaxTotalSizeMB(c *gin.Context) {
	c.JSON(200, gin.H{"logs-max-total-size-mb": h.cfg.LogsMaxTotalSizeMB})
}
func (h *Handler) PutLogsMaxTotalSizeMB(c *gin.Context) {
	var body struct {
		Value *int `json:"value"`
	}
	if errBindJSON := c.ShouldBindJSON(&body); errBindJSON != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	value := *body.Value
	if value < 0 {
		value = 0
	}
	h.cfg.LogsMaxTotalSizeMB = value
	h.persist(c)
}

// ErrorLogsMaxFiles
func (h *Handler) GetErrorLogsMaxFiles(c *gin.Context) {
	c.JSON(200, gin.H{"error-logs-max-files": h.cfg.ErrorLogsMaxFiles})
}
func (h *Handler) PutErrorLogsMaxFiles(c *gin.Context) {
	var body struct {
		Value *int `json:"value"`
	}
	if errBindJSON := c.ShouldBindJSON(&body); errBindJSON != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	value := *body.Value
	if value < 0 {
		value = 10
	}
	h.cfg.ErrorLogsMaxFiles = value
	h.persist(c)
}

// Request log
func (h *Handler) GetRequestLog(c *gin.Context) { c.JSON(200, gin.H{"request-log": h.cfg.RequestLog}) }
func (h *Handler) PutRequestLog(c *gin.Context) {
	h.updateBoolField(c, func(v bool) { h.cfg.RequestLog = v })
}

// Websocket auth
func (h *Handler) GetWebsocketAuth(c *gin.Context) {
	c.JSON(200, gin.H{"ws-auth": h.cfg.WebsocketAuth})
}
func (h *Handler) PutWebsocketAuth(c *gin.Context) {
	h.updateBoolField(c, func(v bool) { h.cfg.WebsocketAuth = v })
}

// Request retry
func (h *Handler) GetRequestRetry(c *gin.Context) {
	c.JSON(200, gin.H{"request-retry": h.cfg.RequestRetry})
}
func (h *Handler) PutRequestRetry(c *gin.Context) {
	h.updateIntField(c, func(v int) { h.cfg.RequestRetry = v })
}

// Max retry interval
func (h *Handler) GetMaxRetryInterval(c *gin.Context) {
	c.JSON(200, gin.H{"max-retry-interval": h.cfg.MaxRetryInterval})
}
func (h *Handler) PutMaxRetryInterval(c *gin.Context) {
	h.updateIntField(c, func(v int) { h.cfg.MaxRetryInterval = v })
}

// ForceModelPrefix
func (h *Handler) GetForceModelPrefix(c *gin.Context) {
	c.JSON(200, gin.H{"force-model-prefix": h.cfg.ForceModelPrefix})
}
func (h *Handler) PutForceModelPrefix(c *gin.Context) {
	h.updateBoolField(c, func(v bool) { h.cfg.ForceModelPrefix = v })
}

func normalizeRoutingStrategy(strategy string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(strategy))
	switch normalized {
	case "", "round-robin", "roundrobin", "rr":
		return "round-robin", true
	case "fill-first", "fillfirst", "ff":
		return "fill-first", true
	default:
		return "", false
	}
}

// RoutingStrategy
func (h *Handler) GetRoutingStrategy(c *gin.Context) {
	strategy, ok := normalizeRoutingStrategy(h.cfg.Routing.Strategy)
	if !ok {
		c.JSON(200, gin.H{"strategy": strings.TrimSpace(h.cfg.Routing.Strategy)})
		return
	}
	c.JSON(200, gin.H{"strategy": strategy})
}
func (h *Handler) PutRoutingStrategy(c *gin.Context) {
	var body struct {
		Value *string `json:"value"`
	}
	if errBindJSON := c.ShouldBindJSON(&body); errBindJSON != nil || body.Value == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	normalized, ok := normalizeRoutingStrategy(*body.Value)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid strategy"})
		return
	}
	h.cfg.Routing.Strategy = normalized
	h.persist(c)
}

// Proxy URL
func (h *Handler) GetProxyURL(c *gin.Context) { c.JSON(200, gin.H{"proxy-url": h.cfg.ProxyURL}) }
func (h *Handler) PutProxyURL(c *gin.Context) {
	h.updateStringField(c, func(v string) { h.cfg.ProxyURL = v })
}
func (h *Handler) DeleteProxyURL(c *gin.Context) {
	h.cfg.ProxyURL = ""
	h.persist(c)
}
