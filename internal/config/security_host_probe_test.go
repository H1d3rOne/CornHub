package config

import "testing"

func TestParseConfigBytesSecurityHostProbe(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte(`security:
  mode: enforce
  host-probe:
    enabled: true
    interval-seconds: 0
    command-timeout-seconds: 99
    deny-private-network: true
    allowed-hosts: [" Example.COM ", "example.com"]
    allowed-processes: [" Curl ", "curl"]
    high-risk-processes: [" Python3 "]
    inspect-process-args: true
    alert-sound: true
    alert-sound-cooldown-seconds: 0
    max-events: 0
    dedupe-seconds: 0
`))
	if err != nil {
		t.Fatalf("ParseConfigBytes returned error: %v", err)
	}
	probe := cfg.Security.HostProbe
	if !probe.Enabled || !probe.DenyPrivateNetwork {
		t.Fatalf("unexpected probe booleans: %+v", probe)
	}
	if !probe.InspectProcessArgs {
		t.Fatalf("inspect-process-args = false, want true")
	}
	if !probe.AlertSound {
		t.Fatalf("alert-sound = false, want true")
	}
	if probe.IntervalSeconds != 60 {
		t.Fatalf("interval = %d, want 60", probe.IntervalSeconds)
	}
	if probe.CommandTimeoutSeconds != 30 {
		t.Fatalf("timeout = %d, want 30", probe.CommandTimeoutSeconds)
	}
	if probe.MaxEvents != 64 || probe.DedupeSeconds != 600 {
		t.Fatalf("limits = max %d dedupe %d", probe.MaxEvents, probe.DedupeSeconds)
	}
	if probe.AlertSoundCooldownSeconds != 30 {
		t.Fatalf("alert cooldown = %d, want 30", probe.AlertSoundCooldownSeconds)
	}
	if len(probe.AllowedHosts) != 1 || probe.AllowedHosts[0] != "example.com" {
		t.Fatalf("allowed hosts = %+v", probe.AllowedHosts)
	}
	if len(probe.AllowedProcesses) != 1 || probe.AllowedProcesses[0] != "curl" {
		t.Fatalf("allowed processes = %+v", probe.AllowedProcesses)
	}
	if len(probe.HighRiskProcesses) != 1 || probe.HighRiskProcesses[0] != "python3" {
		t.Fatalf("high risk processes = %+v", probe.HighRiskProcesses)
	}
}

func TestParseConfigBytesSecurityAlerts(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte(`security:
  alerts:
    max-events: 99999
    webhook:
      enabled: true
      url: " https://alerts.example.test/hook?token=secret "
      cooldown-seconds: 0
`))
	if err != nil {
		t.Fatalf("ParseConfigBytes returned error: %v", err)
	}
	alerts := cfg.Security.Alerts
	if alerts.MaxEvents != 10000 {
		t.Fatalf("max-events = %d, want 10000", alerts.MaxEvents)
	}
	if !alerts.Webhook.Enabled {
		t.Fatalf("webhook enabled = false, want true")
	}
	if alerts.Webhook.URL != "https://alerts.example.test/hook?token=secret" {
		t.Fatalf("webhook url = %q", alerts.Webhook.URL)
	}
	if alerts.Webhook.CooldownSeconds != 30 {
		t.Fatalf("cooldown = %d, want 30", alerts.Webhook.CooldownSeconds)
	}
}
