package kimi

import (
	"net/http"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
)

func TestNewDeviceFlowClientWithDeviceIDAndProxyURL_OverrideDirectDisablesProxy(t *testing.T) {
	cfg := &config.Config{SDKConfig: config.SDKConfig{ProxyURL: "http://proxy.example.com:8080"}}
	client := NewDeviceFlowClientWithDeviceIDAndProxyURL(cfg, "device-1", "direct")

	wrapped, ok := client.httpClient.Transport.(*egress.RoundTripper)
	if !ok || wrapped == nil {
		t.Fatalf("expected egress.RoundTripper, got %T", client.httpClient.Transport)
	}
	if wrapped.Options.ProviderID != "kimi_auth" {
		t.Fatalf("provider id = %q, want kimi_auth", wrapped.Options.ProviderID)
	}
	transport, ok := wrapped.Base.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("expected http.Transport base, got %T", wrapped.Base)
	}
	if transport.Proxy != nil {
		t.Fatal("expected direct transport to disable proxy function")
	}
}

func TestNewDeviceFlowClientWithDeviceIDAndProxyURL_OverrideProxyTakesPrecedence(t *testing.T) {
	cfg := &config.Config{SDKConfig: config.SDKConfig{ProxyURL: "http://global.example.com:8080"}}
	client := NewDeviceFlowClientWithDeviceIDAndProxyURL(cfg, "device-1", "http://override.example.com:8081")

	wrapped, ok := client.httpClient.Transport.(*egress.RoundTripper)
	if !ok || wrapped == nil {
		t.Fatalf("expected egress.RoundTripper, got %T", client.httpClient.Transport)
	}
	transport, ok := wrapped.Base.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("expected http.Transport base, got %T", wrapped.Base)
	}
	req, errReq := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if errReq != nil {
		t.Fatalf("new request: %v", errReq)
	}
	proxyURL, errProxy := transport.Proxy(req)
	if errProxy != nil {
		t.Fatalf("proxy func: %v", errProxy)
	}
	if proxyURL == nil || proxyURL.String() != "http://override.example.com:8081" {
		t.Fatalf("proxy URL = %v, want http://override.example.com:8081", proxyURL)
	}
}
