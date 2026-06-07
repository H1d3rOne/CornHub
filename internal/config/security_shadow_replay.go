package config

import (
	"net/http"
	"os"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

// SecurityShadowReplayConfig configures operator-controlled shadow replay.
// Jobs and results remain digest-only; route headers are used only by the
// runtime executor and are never copied into replay jobs or results.
type SecurityShadowReplayConfig struct {
	Enabled         bool                              `yaml:"enabled" json:"enabled"`
	CaptureEvidence bool                              `yaml:"capture-evidence" json:"capture-evidence"`
	PersistResults  bool                              `yaml:"persist-results" json:"persist-results"`
	ResultPath      string                            `yaml:"result-path,omitempty" json:"result-path,omitempty"`
	PersistEvidence bool                              `yaml:"persist-evidence" json:"persist-evidence"`
	EvidencePath    string                            `yaml:"evidence-path,omitempty" json:"evidence-path,omitempty"`
	EvidenceKeyEnv  string                            `yaml:"evidence-key-env,omitempty" json:"evidence-key-env,omitempty"`
	AsyncWorkers    int                               `yaml:"async-workers,omitempty" json:"async-workers,omitempty"`
	Routes          []SecurityShadowReplayRouteConfig `yaml:"routes" json:"routes"`
}

// SecurityShadowReplayRouteConfig describes one explicit HTTP replay target.
type SecurityShadowReplayRouteConfig struct {
	Route                 string            `yaml:"route" json:"route"`
	Endpoint              string            `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	BaseURL               string            `yaml:"base-url,omitempty" json:"base-url,omitempty"`
	Path                  string            `yaml:"path,omitempty" json:"path,omitempty"`
	Provider              string            `yaml:"provider,omitempty" json:"provider,omitempty"`
	Headers               map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	ForwardRequestHeaders []string          `yaml:"forward-request-headers,omitempty" json:"forward-request-headers,omitempty"`
	MaxResponseBytes      int64             `yaml:"max-response-bytes,omitempty" json:"max-response-bytes,omitempty"`
}

// SanitizeSecurityConfig trims and normalizes security gateway runtime config.
func (cfg *Config) SanitizeSecurityConfig() {
	if cfg == nil {
		return
	}
	cfg.Security.Mode = strings.ToLower(strings.TrimSpace(cfg.Security.Mode))
	cfg.Security.Management = sanitizeSecurityManagementConfig(cfg.Security.Management)
	cfg.Security.HostProbe = sanitizeSecurityHostProbeConfig(cfg.Security.HostProbe)
	cfg.Security.Alerts = sanitizeSecurityAlertsConfig(cfg.Security.Alerts)
	cfg.Security.ShadowReplay.ResultPath = strings.TrimSpace(cfg.Security.ShadowReplay.ResultPath)
	cfg.Security.ShadowReplay.EvidencePath = strings.TrimSpace(cfg.Security.ShadowReplay.EvidencePath)
	cfg.Security.ShadowReplay.EvidenceKeyEnv = strings.TrimSpace(cfg.Security.ShadowReplay.EvidenceKeyEnv)
	cfg.Security.ShadowReplay.AsyncWorkers = sanitizeShadowReplayAsyncWorkers(cfg.Security.ShadowReplay.AsyncWorkers)
	cfg.Security.ShadowReplay.Routes = sanitizeShadowReplayRoutes(cfg.Security.ShadowReplay.Routes)
}

// HTTPRoutes converts sanitized config routes into executor routes.
func (cfg SecurityShadowReplayConfig) HTTPRoutes() []provenance.ShadowReplayHTTPRoute {
	if len(cfg.Routes) == 0 {
		return nil
	}
	routes := make([]provenance.ShadowReplayHTTPRoute, 0, len(cfg.Routes))
	for _, route := range cfg.Routes {
		header := http.Header{}
		for key, value := range route.Headers {
			key = strings.TrimSpace(key)
			value = strings.TrimSpace(value)
			if key == "" || value == "" {
				continue
			}
			header.Set(key, value)
		}
		routes = append(routes, provenance.ShadowReplayHTTPRoute{
			Route:                 route.Route,
			Endpoint:              route.Endpoint,
			BaseURL:               route.BaseURL,
			Path:                  route.Path,
			Provider:              route.Provider,
			Header:                header,
			ForwardRequestHeaders: append([]string(nil), route.ForwardRequestHeaders...),
			MaxResponseBytes:      route.MaxResponseBytes,
		})
	}
	return routes
}

// EvidenceKeyMaterial resolves the configured raw evidence encryption key.
// Management config exposes only the environment variable name, not the secret.
func (cfg SecurityShadowReplayConfig) EvidenceKeyMaterial() string {
	keyEnv := strings.TrimSpace(cfg.EvidenceKeyEnv)
	if keyEnv == "" {
		return ""
	}
	return os.Getenv(keyEnv)
}

func sanitizeShadowReplayRoutes(routes []SecurityShadowReplayRouteConfig) []SecurityShadowReplayRouteConfig {
	if len(routes) == 0 {
		return nil
	}
	out := make([]SecurityShadowReplayRouteConfig, 0, len(routes))
	for _, route := range routes {
		route.Route = normalizeShadowReplayRoute(route.Route)
		route.Endpoint = strings.TrimSpace(route.Endpoint)
		route.BaseURL = strings.TrimSpace(route.BaseURL)
		route.Path = strings.TrimSpace(route.Path)
		route.Provider = strings.TrimSpace(route.Provider)
		route.Headers = NormalizeHeaders(route.Headers)
		route.ForwardRequestHeaders = sanitizeShadowReplayForwardHeaders(route.ForwardRequestHeaders)
		route.MaxResponseBytes = sanitizeShadowReplayMaxResponseBytes(route.MaxResponseBytes)
		if route.Route == "" || (route.Endpoint == "" && route.BaseURL == "") {
			continue
		}
		out = append(out, route)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeShadowReplayRoute(route string) string {
	switch strings.ToLower(strings.TrimSpace(route)) {
	case provenance.ShadowReplayRouteDirectProvider, "direct-provider", "direct":
		return provenance.ShadowReplayRouteDirectProvider
	case provenance.ShadowReplayRouteTrustedBackup, "trusted-backup", "backup":
		return provenance.ShadowReplayRouteTrustedBackup
	default:
		return strings.TrimSpace(route)
	}
}

func sanitizeShadowReplayAsyncWorkers(workers int) int {
	if workers <= 0 {
		return 0
	}
	if workers > 8 {
		return 8
	}
	return workers
}

func sanitizeShadowReplayForwardHeaders(headers []string) []string {
	if len(headers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(headers))
	out := make([]string, 0, len(headers))
	for _, header := range headers {
		header = http.CanonicalHeaderKey(strings.TrimSpace(header))
		if header == "" || redact.HeaderNameSensitive(header) {
			continue
		}
		key := strings.ToLower(header)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, header)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeShadowReplayMaxResponseBytes(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return 0
	}
	if maxBytes > provenance.MaxShadowReplayMaxResponseBytes {
		return provenance.MaxShadowReplayMaxResponseBytes
	}
	return maxBytes
}

func sanitizeSecurityManagementConfig(cfg SecurityManagementConfig) SecurityManagementConfig {
	cfg.APICallMode = strings.ToLower(strings.TrimSpace(cfg.APICallMode))
	if cfg.APICallMaxResponseBytes < 0 {
		cfg.APICallMaxResponseBytes = 0
	}
	return cfg
}

func sanitizeSecurityHostProbeConfig(cfg SecurityHostProbeConfig) SecurityHostProbeConfig {
	if cfg.IntervalSeconds <= 0 {
		cfg.IntervalSeconds = 60
	} else if cfg.IntervalSeconds > 3600 {
		cfg.IntervalSeconds = 3600
	}
	if cfg.CommandTimeoutSeconds <= 0 {
		cfg.CommandTimeoutSeconds = 3
	} else if cfg.CommandTimeoutSeconds > 30 {
		cfg.CommandTimeoutSeconds = 30
	}
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = 64
	} else if cfg.MaxEvents > 4096 {
		cfg.MaxEvents = 4096
	}
	if cfg.DedupeSeconds <= 0 {
		cfg.DedupeSeconds = 600
	} else if cfg.DedupeSeconds > 86400 {
		cfg.DedupeSeconds = 86400
	}
	if cfg.AlertSoundCooldownSeconds <= 0 {
		cfg.AlertSoundCooldownSeconds = 30
	} else if cfg.AlertSoundCooldownSeconds > 3600 {
		cfg.AlertSoundCooldownSeconds = 3600
	}
	cfg.AllowedHosts = sanitizeSecurityStringList(cfg.AllowedHosts, true)
	cfg.AllowedProcesses = sanitizeSecurityStringList(cfg.AllowedProcesses, true)
	cfg.HighRiskProcesses = sanitizeSecurityStringList(cfg.HighRiskProcesses, true)
	return cfg
}

func sanitizeSecurityAlertsConfig(cfg SecurityAlertsConfig) SecurityAlertsConfig {
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = 1024
	} else if cfg.MaxEvents > 10000 {
		cfg.MaxEvents = 10000
	}
	cfg.Webhook.URL = strings.TrimSpace(cfg.Webhook.URL)
	if cfg.Webhook.CooldownSeconds <= 0 {
		cfg.Webhook.CooldownSeconds = 30
	} else if cfg.Webhook.CooldownSeconds > 3600 {
		cfg.Webhook.CooldownSeconds = 3600
	}
	return cfg
}

func sanitizeSecurityStringList(values []string, lower bool) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if lower {
			value = strings.ToLower(value)
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
