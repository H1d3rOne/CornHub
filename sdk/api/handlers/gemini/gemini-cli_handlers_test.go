package gemini

import (
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"github.com/H1d3rOne/CornHub/v7/sdk/api/handlers"
)

func TestGeminiCLIEndpointEgressOptionsUseFullConfig(t *testing.T) {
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
	handler := NewGeminiCLIAPIHandler(handlers.NewBaseAPIHandlersWithConfig(cfg, nil))

	opts := handler.geminiCLIEndpointEgressOptions()
	if opts.Mode != egress.ModeEnforce {
		t.Fatalf("mode = %q, want enforce", opts.Mode)
	}
	if opts.ProviderID != "gemini_cli_endpoint" {
		t.Fatalf("provider id = %q, want gemini_cli_endpoint", opts.ProviderID)
	}
	if !containsHost(opts.AllowedHosts, "cloudcode-pa.googleapis.com") {
		t.Fatalf("cloudcode host missing from allowlist: %#v", opts.AllowedHosts)
	}
}

func containsHost(hosts []string, want string) bool {
	for _, host := range hosts {
		if host == want {
			return true
		}
	}
	return false
}
