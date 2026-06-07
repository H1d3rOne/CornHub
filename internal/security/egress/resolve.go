package egress

import (
	"context"
	"net"
	"strings"
)

// WithResolvedHostIPs adds DNS answers to egress options when private or
// metadata network policy depends on the resolved destination.
func WithResolvedHostIPs(ctx context.Context, host string, opts EvalOptions) EvalOptions {
	if !opts.DenyPrivateNetwork && !opts.DenyMetadata {
		return opts
	}
	resolved := ResolveHostIPs(ctx, host)
	if len(resolved) == 0 {
		return opts
	}
	opts.ResolvedIPs = appendUniqueStrings(opts.ResolvedIPs, resolved...)
	return opts
}

// ResolveHostIPs resolves host to IP strings for egress classification. DNS
// errors are non-fatal because allowlist policy is still evaluated separately.
func ResolveHostIPs(ctx context.Context, host string) []string {
	host = strings.TrimSpace(host)
	if host == "" || ClassifyIP(host) != IPClassUnknown {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP == nil {
			continue
		}
		out = append(out, addr.IP.String())
	}
	return appendUniqueStrings(nil, out...)
}

func appendUniqueStrings(values []string, extra ...string) []string {
	seen := make(map[string]struct{}, len(values)+len(extra))
	out := make([]string, 0, len(values)+len(extra))
	for _, value := range append(values, extra...) {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
