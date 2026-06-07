package config

import (
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
)

func TestParseConfigBytesSecurityShadowReplay(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte(`
security:
  mode: " EnForce "
  shadow-replay:
    enabled: true
    capture-evidence: true
    persist-results: true
    result-path: " /tmp/shadow-results.jsonl "
    persist-evidence: true
    evidence-path: " /tmp/shadow-evidence "
    evidence-key-env: " SHADOW_REPLAY_EVIDENCE_KEY "
    async-workers: 99
    routes:
      - route: "direct-provider"
        base-url: " https://direct.example.invalid "
        path: " /v1/chat/completions "
        provider: " direct-provider "
        headers:
          Authorization: " Bearer route-secret "
          Content-Type: " application/json "
        forward-request-headers: [" Content-Type ", "Authorization", "Cookie", "Accept", "accept"]
        max-response-bytes: 999999999
      - route: "trusted-backup"
        endpoint: " https://backup.example.invalid/replay "
      - route: ""
        base-url: "https://ignored.example.invalid"
`))
	if err != nil {
		t.Fatalf("ParseConfigBytes returned error: %v", err)
	}
	if cfg.Security.Mode != "enforce" {
		t.Fatalf("security mode = %q, want enforce", cfg.Security.Mode)
	}
	shadow := cfg.Security.ShadowReplay
	if !shadow.Enabled || !shadow.CaptureEvidence || !shadow.PersistResults || !shadow.PersistEvidence {
		t.Fatalf("shadow replay flags not parsed: %#v", shadow)
	}
	if shadow.ResultPath != "/tmp/shadow-results.jsonl" {
		t.Fatalf("result path = %q", shadow.ResultPath)
	}
	if shadow.EvidencePath != "/tmp/shadow-evidence" || shadow.EvidenceKeyEnv != "SHADOW_REPLAY_EVIDENCE_KEY" || shadow.AsyncWorkers != 8 {
		t.Fatalf("evidence/worker config not sanitized: %#v", shadow)
	}
	if len(shadow.Routes) != 2 {
		t.Fatalf("routes = %d, want 2: %#v", len(shadow.Routes), shadow.Routes)
	}
	if shadow.Routes[0].Route != provenance.ShadowReplayRouteDirectProvider {
		t.Fatalf("direct route = %q", shadow.Routes[0].Route)
	}
	if got := shadow.Routes[0].ForwardRequestHeaders; len(got) != 2 || got[0] != "Content-Type" || got[1] != "Accept" {
		t.Fatalf("forward headers = %#v, want Content-Type/Accept only", got)
	}
	if shadow.Routes[0].MaxResponseBytes != provenance.MaxShadowReplayMaxResponseBytes {
		t.Fatalf("max response bytes = %d", shadow.Routes[0].MaxResponseBytes)
	}

	routes := shadow.HTTPRoutes()
	if len(routes) != 2 {
		t.Fatalf("HTTPRoutes = %d, want 2", len(routes))
	}
	if got := routes[0].Header.Get("Authorization"); got != "Bearer route-secret" {
		t.Fatalf("route Authorization header = %q", got)
	}
	if got := routes[0].Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("route Content-Type header = %q", got)
	}
	if routes[1].Route != provenance.ShadowReplayRouteTrustedBackup || routes[1].Endpoint != "https://backup.example.invalid/replay" {
		t.Fatalf("trusted backup route not converted: %#v", routes[1])
	}
}
