package helps

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	cornhubauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
	"github.com/H1d3rOne/CornHub/v7/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
)

// NewProxyAwareHTTPClient creates an HTTP client with proper proxy configuration priority:
// 1. Use auth.ProxyURL if configured (highest priority)
// 2. Use cfg.ProxyURL if auth proxy is not configured
// 3. Use RoundTripper from context if neither are configured
//
// Parameters:
//   - ctx: The context containing optional RoundTripper
//   - cfg: The application configuration
//   - auth: The authentication information
//   - timeout: The client timeout (0 means no timeout)
//
// Returns:
//   - *http.Client: An HTTP client with configured proxy or transport
func NewProxyAwareHTTPClient(ctx context.Context, cfg *config.Config, auth *cornhubauth.Auth, timeout time.Duration) *http.Client {
	httpClient := &http.Client{}
	if timeout > 0 {
		httpClient.Timeout = timeout
	}

	proxyURL, _ := selectedProxySetting(cfg, auth)
	var transport http.RoundTripper

	// If we have a proxy URL configured, set up the transport
	if proxyURL != "" {
		transport := buildProxyTransport(proxyURL)
		if transport != nil {
			httpClient.Transport = wrapProviderEgressTransport(transport, cfg, auth, egress.TargetKindProviderCall)
			return httpClient
		}
		// If proxy setup failed, log and fall through to context RoundTripper
		log.Debugf("failed to setup proxy from URL: %s, falling back to context transport", proxyutil.Redact(proxyURL))
	}

	// Priority 3: Use RoundTripper from context (typically from RoundTripperFor)
	if ctx != nil {
		if rt, ok := ctx.Value("cornhub.roundtripper").(http.RoundTripper); ok && rt != nil {
			transport = rt
		}
	}
	httpClient.Transport = wrapProviderEgressTransport(transport, cfg, auth, egress.TargetKindProviderCall)

	return httpClient
}

func selectedProxySetting(cfg *config.Config, auth *cornhubauth.Auth) (string, string) {
	if auth != nil {
		if proxyURL := strings.TrimSpace(auth.ProxyURL); proxyURL != "" {
			return proxyURL, "auth"
		}
	}
	if cfg != nil {
		if proxyURL := strings.TrimSpace(cfg.ProxyURL); proxyURL != "" {
			return proxyURL, "config"
		}
	}
	return "", ""
}

func wrapProviderEgressTransport(base http.RoundTripper, cfg *config.Config, auth *cornhubauth.Auth, targetKind string) http.RoundTripper {
	return egress.WrapRoundTripper(base, egress.ProviderEvalOptions(cfg, auth, targetKind))
}

// buildProxyTransport creates an HTTP transport configured for the given proxy URL.
// It supports SOCKS5, HTTP, and HTTPS proxy protocols.
//
// Parameters:
//   - proxyURL: The proxy URL string (e.g., "socks5://user:pass@host:port", "http://host:port")
//
// Returns:
//   - *http.Transport: A configured transport, or nil if the proxy URL is invalid
func buildProxyTransport(proxyURL string) *http.Transport {
	transport, _, errBuild := proxyutil.BuildHTTPTransport(proxyURL)
	if errBuild != nil {
		log.Errorf("%v", errBuild)
		return nil
	}
	return transport
}
