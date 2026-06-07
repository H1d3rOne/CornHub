package helps

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	sdkconfig "github.com/H1d3rOne/CornHub/v7/sdk/config"
	cornhubauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
)

func TestNewProxyAwareHTTPClientDirectBypassesGlobalProxy(t *testing.T) {
	t.Parallel()

	client := NewProxyAwareHTTPClient(
		context.Background(),
		&config.Config{SDKConfig: sdkconfig.SDKConfig{ProxyURL: "http://global-proxy.example.com:8080"}},
		&cornhubauth.Auth{ProxyURL: "direct"},
		0,
	)

	wrapped, ok := client.Transport.(*egress.RoundTripper)
	if !ok {
		t.Fatalf("transport type = %T, want *egress.RoundTripper", client.Transport)
	}
	transport, ok := wrapped.Base.(*http.Transport)
	if !ok {
		t.Fatalf("wrapped transport type = %T, want *http.Transport", wrapped.Base)
	}
	if transport.Proxy != nil {
		t.Fatal("expected direct transport to disable proxy function")
	}
}

func TestNewProxyAwareHTTPClientProxyStillEnforcesEgress(t *testing.T) {
	t.Parallel()

	client := NewProxyAwareHTTPClient(
		context.Background(),
		&config.Config{
			SDKConfig: sdkconfig.SDKConfig{ProxyURL: "http://127.0.0.1:1"},
			Security: config.SecurityConfig{
				Mode: "enforce",
				Egress: config.SecurityEgressConfig{
					DenyUnregistered: true,
					AllowedHosts:     []string{"api.example.test"},
					AllowedSchemes:   []string{"https"},
				},
			},
		},
		&cornhubauth.Auth{Provider: "test", ID: "cred-1"},
		0,
	)
	request, err := http.NewRequest(http.MethodGet, "https://evil.example.test/v1", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}

	_, err = client.Do(request)
	var denied egress.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if !denied.Target.ViaProxy {
		t.Fatalf("expected proxy target metadata, got %#v", denied.Target)
	}
}

func TestNewUtlsHTTPClientEnforcesEgress(t *testing.T) {
	t.Parallel()

	client := NewUtlsHTTPClient(
		context.Background(),
		&config.Config{
			Security: config.SecurityConfig{
				Mode: "enforce",
				Egress: config.SecurityEgressConfig{
					DenyUnregistered: true,
					AllowedHosts:     []string{"api.example.test"},
					AllowedSchemes:   []string{"https"},
				},
			},
		},
		&cornhubauth.Auth{Provider: "claude", ID: "cred-1"},
		0,
	)
	request, err := http.NewRequest(http.MethodGet, "https://evil.example.test/v1/messages", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}

	_, err = client.Do(request)
	var denied egress.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
}
