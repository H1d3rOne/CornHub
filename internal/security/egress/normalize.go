package egress

import (
	"net"
	"net/url"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

// NormalizeTarget parses an outbound URL into the public redacted egress target
// contract. Raw query values and userinfo are never retained.
func NormalizeTarget(rawURL string, opts EvalOptions) contract.EgressTarget {
	trimmed := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return contract.EgressTarget{
			SchemaVersion: DefaultTargetSchemaVersion,
			TargetKind:    normalizedTargetKind(opts.TargetKind),
			DenyReason:    "invalid_url",
		}
	}

	host := parsed.Hostname()
	port := parsed.Port()
	pathPrefix := "/"

	redactedURL := redactedURLString(parsed)
	ipClass, resolvedIP := classifyHost(host, opts.ResolvedIPs)
	hostHeader := strings.TrimSpace(opts.HostHeader)
	hostOverride := hostHeader != "" && !sameHostHeader(hostHeader, parsed.Host)

	target := contract.EgressTarget{
		SchemaVersion:           DefaultTargetSchemaVersion,
		TargetKind:              normalizedTargetKind(opts.TargetKind),
		OriginalURLHash:         redact.Fingerprint(trimmed),
		RedactedURL:             redactedURL,
		NormalizedURL:           redactedURL,
		Scheme:                  strings.ToLower(parsed.Scheme),
		Host:                    host,
		NormalizedHost:          strings.ToLower(host),
		HostHeader:              hostHeader,
		HostOverrideRequested:   hostOverride,
		Port:                    port,
		PathPrefix:              pathPrefix,
		ResolvedIP:              resolvedIP,
		ResolvedIPs:             copyStrings(opts.ResolvedIPs),
		IPClass:                 ipClass,
		DNSAnswers:              copyStrings(opts.ResolvedIPs),
		ResolutionSource:        resolutionSource(host, opts.ResolvedIPs),
		ProviderID:              opts.ProviderID,
		CredentialID:            opts.CredentialID,
		ViaProxy:                opts.ViaProxy,
		ProxyRef:                opts.ProxyRef,
		TokenSubstitutionUsed:   opts.TokenSubstitutionUsed,
		TokenDestinationAllowed: opts.TokenDestinationBound,
	}
	if opts.ProxyURL != "" {
		target.ProxyURLHash = redact.Fingerprint(opts.ProxyURL)
	}
	return target
}

func redactedURLString(parsed *url.URL) string {
	if parsed == nil {
		return ""
	}
	copyURL := *parsed
	copyURL.User = nil
	query := copyURL.Query()
	for key := range query {
		query.Set(key, redact.Mask)
	}
	copyURL.RawQuery = query.Encode()
	return redact.Text(copyURL.String())
}

func normalizedTargetKind(kind string) string {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return TargetKindProviderCall
	}
	return kind
}

func sameHostHeader(hostHeader, urlHost string) bool {
	headerHost := strings.ToLower(strings.TrimSpace(hostHeader))
	targetHost := strings.ToLower(strings.TrimSpace(urlHost))
	if headerHost == targetHost {
		return true
	}
	if parsedHost, _, err := net.SplitHostPort(headerHost); err == nil {
		headerHost = parsedHost
	}
	if parsedHost, _, err := net.SplitHostPort(targetHost); err == nil {
		targetHost = parsedHost
	}
	return headerHost == targetHost
}

func resolutionSource(host string, resolvedIPs []string) string {
	if ClassifyIP(host) != IPClassUnknown {
		return "literal"
	}
	if len(resolvedIPs) > 0 {
		return "provided"
	}
	return "none"
}

func copyStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}
