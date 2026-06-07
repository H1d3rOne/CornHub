package management

import (
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
)

func TestLatestReleaseEgressOptionsAllowGitHubAPI(t *testing.T) {
	t.Parallel()

	h := &Handler{
		cfg: &config.Config{
			Security: config.SecurityConfig{
				Mode: "enforce",
				Egress: config.SecurityEgressConfig{
					DenyPrivateNetwork: true,
					DenyMetadata:       true,
					DenyUnregistered:   true,
					AllowedSchemes:     []string{"https"},
				},
			},
		},
	}

	opts := h.latestReleaseEgressOptions()
	target, decision, err := egress.Evaluate(latestReleaseURL, opts)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if decision.IsDeny() || !decision.Allowed {
		t.Fatalf("expected latest release endpoint to be allowed, got %#v", decision)
	}
	if target.TargetKind != egress.TargetKindManagementAPICall {
		t.Fatalf("target kind = %q, want %q", target.TargetKind, egress.TargetKindManagementAPICall)
	}
	if target.AllowlistRule == "" {
		t.Fatal("expected latest release allowlist rule")
	}
}
