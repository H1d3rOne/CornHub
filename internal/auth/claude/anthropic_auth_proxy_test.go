package claude

import (
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"golang.org/x/net/proxy"
)

func TestNewClaudeAuthWithProxyURL_OverrideDirectTakesPrecedence(t *testing.T) {
	cfg := &config.Config{SDKConfig: config.SDKConfig{ProxyURL: "socks5://proxy.example.com:1080"}}
	auth := NewClaudeAuthWithProxyURL(cfg, "direct")

	wrapped, ok := auth.httpClient.Transport.(*egress.RoundTripper)
	if !ok || wrapped == nil {
		t.Fatalf("expected egress.RoundTripper, got %T", auth.httpClient.Transport)
	}
	if wrapped.Options.ProviderID != "claude_auth" {
		t.Fatalf("provider id = %q, want claude_auth", wrapped.Options.ProviderID)
	}
	transport, ok := wrapped.Base.(*utlsRoundTripper)
	if !ok || transport == nil {
		t.Fatalf("expected utlsRoundTripper base, got %T", wrapped.Base)
	}
	if transport.dialer != proxy.Direct {
		t.Fatalf("expected proxy.Direct, got %T", transport.dialer)
	}
}

func TestNewClaudeAuthWithProxyURL_OverrideProxyAppliedWithoutConfig(t *testing.T) {
	auth := NewClaudeAuthWithProxyURL(nil, "socks5://proxy.example.com:1080")

	wrapped, ok := auth.httpClient.Transport.(*egress.RoundTripper)
	if !ok || wrapped == nil {
		t.Fatalf("expected egress.RoundTripper, got %T", auth.httpClient.Transport)
	}
	transport, ok := wrapped.Base.(*utlsRoundTripper)
	if !ok || transport == nil {
		t.Fatalf("expected utlsRoundTripper base, got %T", wrapped.Base)
	}
	if transport.dialer == proxy.Direct {
		t.Fatalf("expected proxy dialer, got %T", transport.dialer)
	}
}
