package egress

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

// Evaluate normalizes an outbound URL and returns the egress PEP decision. In
// monitor mode, deny findings are emitted as monitor decisions and do not block.
func Evaluate(rawURL string, opts EvalOptions) (contract.EgressTarget, contract.PolicyDecision, error) {
	target := NormalizeTarget(rawURL, opts)
	mode := normalizedMode(opts.Mode)
	reasonCode, reason := evaluateReason(target, opts)
	if reasonCode == "" && opts.DenyUnregistered {
		target.AllowlistRule = matchedHostRule(target.Host, opts.AllowedHosts)
	}
	allowed := reasonCode == ""
	action := contract.DecisionActionAllow
	severity := "info"
	if !allowed {
		severity = "high"
		if mode == contract.EnforcementModeEnforce {
			action = contract.DecisionActionDeny
			target.DenyReason = reasonCode
		} else {
			action = contract.DecisionActionMonitor
		}
	}

	decision := contract.PolicyDecision{
		SchemaVersion: DefaultDecisionSchemaVersion,
		DecisionID:    "egress-" + redact.Fingerprint(strings.Join([]string{rawURL, string(mode), reasonCode}, "|")),
		Stage:         contract.PEPStageEgressExecutor,
		PEPLayer:      contract.PEPStageEgressExecutor,
		Action:        action,
		Mode:          mode,
		Allowed:       allowed || mode == contract.EnforcementModeMonitor,
		Severity:      severity,
		Reason:        reason,
		EvaluatedAt:   time.Now().UTC(),
	}
	if reasonCode != "" {
		decision.ReasonCodes = []string{reasonCode}
	}
	target.DecisionID = decision.DecisionID
	return target, decision, nil
}

func evaluateReason(target contract.EgressTarget, opts EvalOptions) (string, string) {
	if target.DenyReason == "invalid_url" {
		return "invalid_url", "egress target URL could not be parsed"
	}
	if target.Scheme == "" || !allowedScheme(target.Scheme, opts.AllowedSchemes) {
		return "deny_dangerous_scheme", fmt.Sprintf("egress scheme is not allowed: %s", target.Scheme)
	}
	if target.HostOverrideRequested {
		return "host_override_requested", "egress host override is not allowed"
	}
	if opts.TokenSubstitutionUsed && !opts.TokenDestinationBound {
		return "token_destination_unbound", "token substitution target is not bound to the credential destination"
	}
	if opts.DenyMetadata && target.IPClass == IPClassMetadata {
		return "deny_metadata_ip", "metadata service egress is not allowed"
	}
	if opts.DenyPrivateNetwork {
		switch target.IPClass {
		case IPClassPrivate, IPClassLoopback, IPClassLinkLocal, IPClassMulticast:
			return "deny_private_network", "private or local network egress is not allowed"
		}
	}
	if opts.DenyUnregistered {
		allowlistRule := matchedHostRule(target.Host, opts.AllowedHosts)
		if allowlistRule == "" {
			return "deny_unregistered_host", "egress host is not registered or allowlisted"
		}
		target.AllowlistRule = allowlistRule
	}
	return "", ""
}

func normalizedMode(mode Mode) contract.EnforcementMode {
	if mode == ModeEnforce {
		return contract.EnforcementModeEnforce
	}
	return contract.EnforcementModeMonitor
}

func allowedScheme(scheme string, allowed []string) bool {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if len(allowed) == 0 {
		return scheme == "https"
	}
	for _, candidate := range allowed {
		if scheme == strings.ToLower(strings.TrimSpace(candidate)) {
			return true
		}
	}
	return false
}

func matchedHostRule(host string, allowed []string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	for _, candidate := range allowed {
		rawCandidate := strings.TrimSpace(candidate)
		candidate = strings.ToLower(rawCandidate)
		if candidate == "" {
			continue
		}
		if strings.HasPrefix(candidate, "http://") || strings.HasPrefix(candidate, "https://") {
			if parsed, err := url.Parse(candidate); err == nil {
				candidate = parsed.Hostname()
			}
		}
		if strings.HasPrefix(candidate, "*.") {
			suffix := strings.TrimPrefix(candidate, "*.")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return rawCandidate
			}
			continue
		}
		if strings.HasPrefix(candidate, "*") {
			suffix := strings.TrimPrefix(candidate, "*")
			if suffix != "" && strings.HasSuffix(host, suffix) {
				return rawCandidate
			}
			continue
		}
		if host == candidate || strings.HasSuffix(host, "."+candidate) {
			return rawCandidate
		}
	}
	return ""
}
