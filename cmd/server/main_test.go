package main

import (
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
)

func TestAntigravityVersionEgressOptionsAllowUpdaterHost(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{
		Security: config.SecurityConfig{
			Mode: "enforce",
			Egress: config.SecurityEgressConfig{
				DenyPrivateNetwork: true,
				DenyMetadata:       true,
				DenyUnregistered:   true,
				AllowedSchemes:     []string{"https"},
			},
		},
	}

	opts := antigravityVersionEgressOptions(cfg)
	target, decision, err := egress.Evaluate("https://antigravity-auto-updater-974169037036.us-central1.run.app/releases", opts)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if decision.IsDeny() || !decision.Allowed {
		t.Fatalf("expected updater host to be allowed, got %#v", decision)
	}
	if target.AllowlistRule == "" {
		t.Fatal("expected updater host allowlist rule")
	}
	if opts.ProviderID != "antigravity_version" {
		t.Fatalf("provider id = %q, want antigravity_version", opts.ProviderID)
	}
}
