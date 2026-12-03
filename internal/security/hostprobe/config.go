package hostprobe

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
)

var defaultHighRiskProcesses = []string{
	"bash",
	"sh",
	"zsh",
	"fish",
	"curl",
	"wget",
	"nc",
	"ncat",
	"netcat",
	"socat",
	"telnet",
	"ssh",
	"scp",
	"sftp",
	"rsync",
	"python",
	"python3",
	"node",
	"ruby",
	"perl",
	"php",
	"osascript",
	"powershell",
	"pwsh",
}

// FromConfig converts the server security configuration into host-probe runtime
// config. Provider hosts and security.egress.allowed-hosts are included in the
// effective host allowlist so the probe focuses on process-level surprises.
func FromConfig(serverCfg *config.Config) Config {
	out := Config{
		Interval:       DefaultInterval,
		CommandTimeout: DefaultCommandTimeout,
		MaxEvents:      DefaultMaxEvents,
		DedupeWindow:   DefaultDedupeWindow,
		AlertCooldown:  DefaultAlertCooldown,
	}
	out.AllowedProcesses = currentProcessNames()
	out.HighRiskProcesses = append([]string(nil), defaultHighRiskProcesses...)
	if serverCfg == nil {
		return normalizeConfig(out)
	}

	hostCfg := serverCfg.Security.HostProbe
	out.Enabled = hostCfg.Enabled
	if hostCfg.IntervalSeconds > 0 {
		out.Interval = time.Duration(hostCfg.IntervalSeconds) * time.Second
	}
	if hostCfg.CommandTimeoutSeconds > 0 {
		out.CommandTimeout = time.Duration(hostCfg.CommandTimeoutSeconds) * time.Second
	}
	if hostCfg.MaxEvents > 0 {
		out.MaxEvents = hostCfg.MaxEvents
	}
	if hostCfg.DedupeSeconds > 0 {
		out.DedupeWindow = time.Duration(hostCfg.DedupeSeconds) * time.Second
	}
	if hostCfg.AlertSoundCooldownSeconds > 0 {
		out.AlertCooldown = time.Duration(hostCfg.AlertSoundCooldownSeconds) * time.Second
	}
	out.DenyPrivateNetwork = hostCfg.DenyPrivateNetwork || serverCfg.Security.Egress.DenyPrivateNetwork
	out.DenyMetadata = hostCfg.DenyMetadata || serverCfg.Security.Egress.DenyMetadata
	out.DenyUnregistered = hostCfg.DenyUnregistered || serverCfg.Security.Egress.DenyUnregistered
	out.InspectProcessArgs = hostCfg.InspectProcessArgs
	out.AlertSound = hostCfg.AlertSound
	out.AllowedHosts = append(out.AllowedHosts, serverCfg.Security.Egress.AllowedHosts...)
	out.AllowedHosts = append(out.AllowedHosts, hostCfg.AllowedHosts...)
	out.AllowedHosts = append(out.AllowedHosts, configuredProviderHosts(serverCfg)...)
	out.AllowedProcesses = append(out.AllowedProcesses, hostCfg.AllowedProcesses...)
	if len(hostCfg.HighRiskProcesses) > 0 {
		out.HighRiskProcesses = hostCfg.HighRiskProcesses
	}
	return normalizeConfig(out)
}

func normalizeConfig(cfg Config) Config {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.CommandTimeout <= 0 {
		cfg.CommandTimeout = DefaultCommandTimeout
	}
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = DefaultMaxEvents
	}
	if cfg.DedupeWindow <= 0 {
		cfg.DedupeWindow = DefaultDedupeWindow
	}
	if cfg.AlertCooldown <= 0 {
		cfg.AlertCooldown = DefaultAlertCooldown
	}
	cfg.AllowedHosts = normalizeList(cfg.AllowedHosts, normalizeHost)
	cfg.AllowedProcesses = normalizeList(cfg.AllowedProcesses, normalizeProcessName)
	cfg.HighRiskProcesses = normalizeList(cfg.HighRiskProcesses, normalizeProcessName)
	return cfg
}

func configuredProviderHosts(serverCfg *config.Config) []string {
	if serverCfg == nil {
		return nil
	}
	var out []string
	addURL := func(rawURL string) {
		if host := normalizeHost(rawURL); host != "" {
			out = append(out, host)
		}
	}
	for _, provider := range serverCfg.OpenAICompatibleProviders() {
		if provider.Disabled {
			continue
		}
		addURL(provider.BaseURL)
	}
	for _, provider := range serverCfg.AnthropicCompatibleProviders() {
		if provider.Disabled {
			continue
		}
		addURL(provider.BaseURL)
	}
	for _, key := range serverCfg.GeminiKey {
		addURL(key.BaseURL)
	}
	for _, key := range serverCfg.CodexKey {
		addURL(key.BaseURL)
	}
	for _, key := range serverCfg.ClaudeKey {
		addURL(key.BaseURL)
	}
	for _, key := range serverCfg.VertexCompatAPIKey {
		addURL(key.BaseURL)
	}
	addURL(serverCfg.AmpCode.UpstreamURL)
	for _, route := range serverCfg.Security.ShadowReplay.Routes {
		addURL(route.Endpoint)
		addURL(route.BaseURL)
	}
	return out
}

func currentProcessNames() []string {
	var out []string
	add := func(value string) {
		if name := normalizeProcessName(value); name != "" {
			out = append(out, name)
		}
	}
	add(os.Args[0])
	if exe, err := os.Executable(); err == nil {
		add(exe)
	}
	add("cornhub")
	return normalizeList(out, normalizeProcessName)
}

func normalizeList(values []string, normalize func(string) string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = normalize(value)
		if value == "" {
			continue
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

func normalizeProcessName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = filepath.Base(value)
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.Trim(value, "[]")
	if value == "" || value == "*" || value == "*.*" {
		return ""
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		return strings.Trim(parsed.Hostname(), "[]")
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(strings.ToLower(host), "[]")
	}
	if strings.Count(value, ":") == 1 {
		parts := strings.SplitN(value, ":", 2)
		if parts[0] != "" && parts[1] != "" {
			return strings.Trim(parts[0], "[]")
		}
	}
	return value
}
