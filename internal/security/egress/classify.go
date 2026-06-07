package egress

import (
	"net"
	"strings"
)

// ClassifyIP classifies an IP literal or parsed DNS answer into the public
// classes used by the security egress contract.
func ClassifyIP(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return IPClassUnknown
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return IPClassUnknown
	}
	if ip.Equal(net.ParseIP("169.254.169.254")) {
		return IPClassMetadata
	}
	if ip.IsLoopback() {
		return IPClassLoopback
	}
	if ip.IsPrivate() {
		return IPClassPrivate
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return IPClassLinkLocal
	}
	if ip.IsMulticast() {
		return IPClassMulticast
	}
	return IPClassPublic
}

func classifyHost(host string, resolvedIPs []string) (string, string) {
	if class := ClassifyIP(host); class != IPClassUnknown {
		return class, host
	}
	for _, resolvedIP := range resolvedIPs {
		class := ClassifyIP(resolvedIP)
		if class != IPClassUnknown {
			return class, strings.TrimSpace(resolvedIP)
		}
	}
	return IPClassUnknown, ""
}
