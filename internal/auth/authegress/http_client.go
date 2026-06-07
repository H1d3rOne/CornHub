package authegress

import (
	"net/http"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"github.com/H1d3rOne/CornHub/v7/sdk/proxyutil"
)

// WrapClient adds provider egress enforcement to auth and token HTTP clients.
func WrapClient(client *http.Client, cfg *config.Config, providerID, proxyURL string) *http.Client {
	if client == nil {
		client = &http.Client{}
	}
	opts := egress.ProviderEvalOptions(cfg, nil, egress.TargetKindProviderCall)
	if providerID = strings.TrimSpace(providerID); providerID != "" {
		opts.ProviderID = providerID
	}
	opts.ProxyURL = ""
	opts.ProxyRef = ""
	opts.ViaProxy = false
	if proxyURL = strings.TrimSpace(proxyURL); proxyURL != "" {
		if setting, errParse := proxyutil.Parse(proxyURL); errParse == nil && setting.Mode == proxyutil.ModeProxy {
			opts.ProxyURL = proxyURL
			opts.ProxyRef = providerID + "_auth_proxy"
			opts.ViaProxy = true
		}
	}
	client.Transport = egress.WrapRoundTripper(client.Transport, opts)
	return client
}
