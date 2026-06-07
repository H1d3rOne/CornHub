package hostprobe

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

// ClassifyFindings evaluates a snapshot against monitor-only host-probe policy.
func ClassifyFindings(snapshot Snapshot, cfg Config) []Finding {
	cfg = normalizeConfig(cfg)
	allowedHosts := setFromSlice(cfg.AllowedHosts)
	allowedProcesses := setFromSlice(cfg.AllowedProcesses)
	highRiskProcesses := setFromSlice(cfg.HighRiskProcesses)
	findings := make([]Finding, 0)
	for _, conn := range snapshot.Connections {
		if !isOutbound(conn) {
			continue
		}
		process := normalizeProcessName(conn.Command)
		scope := strings.ToLower(strings.TrimSpace(conn.RemoteScope))
		if scope == "" {
			scope = hostScope(conn.RemoteHost)
		}
		remoteHost := normalizeHost(conn.RemoteHost)
		if remoteHost == "" || remoteHost == "*" || remoteHost == "*.*" {
			continue
		}
		processAllowed := containsSet(allowedProcesses, process)
		highRisk := containsSet(highRiskProcesses, process)
		hostAllowed := containsSet(allowedHosts, remoteHost)
		switch {
		case cfg.DenyMetadata && scope == egress.IPClassMetadata:
			findings = append(findings, newFinding("metadata_egress", "high", "metadata endpoint outbound connection observed", "deny_egress", conn, highRisk))
		case cfg.DenyPrivateNetwork && isPrivateLikeScope(scope):
			severity := "warning"
			if highRisk {
				severity = "high"
			}
			findings = append(findings, newFinding("private_network_egress", severity, "private or local-network outbound connection observed", "deny_egress", conn, highRisk))
		case highRisk && !isLoopbackScope(scope):
			findings = append(findings, newFinding("high_risk_process_egress", "high", "high-risk process opened an outbound connection", "investigate_process", conn, true))
		case cfg.DenyUnregistered && !processAllowed && !hostAllowed && shouldFlagUnregisteredScope(scope):
			findings = append(findings, newFinding("unregistered_host_egress", "notice", "outbound connection to unregistered host observed", "review_allowlist", conn, false))
		}
		if cfg.MaxEvents > 0 && len(findings) >= cfg.MaxEvents {
			break
		}
	}
	if cfg.InspectProcessArgs && (cfg.MaxEvents <= 0 || len(findings) < cfg.MaxEvents) {
		remaining := -1
		if cfg.MaxEvents > 0 {
			remaining = cfg.MaxEvents - len(findings)
		}
		findings = append(findings, classifyProcessFindings(snapshot, cfg, allowedHosts, allowedProcesses, highRiskProcesses, remaining)...)
	}
	return findings
}

func isOutbound(conn Connection) bool {
	if strings.TrimSpace(conn.RemoteAddr) == "" || strings.TrimSpace(conn.RemoteHost) == "" {
		return false
	}
	state := strings.ToUpper(strings.TrimSpace(conn.State))
	return state != "LISTEN"
}

func isPrivateLikeScope(scope string) bool {
	switch scope {
	case egress.IPClassPrivate, egress.IPClassLinkLocal, egress.IPClassMulticast:
		return true
	default:
		return false
	}
}

func isLoopbackScope(scope string) bool {
	return scope == egress.IPClassLoopback
}

func shouldFlagUnregisteredScope(scope string) bool {
	switch scope {
	case egress.IPClassPublic, "domain", egress.IPClassUnknown:
		return true
	default:
		return false
	}
}

func newFinding(ruleID, severity, message, actionHint string, conn Connection, highRiskProcess bool) Finding {
	conn.Command = normalizeProcessName(conn.Command)
	conn.RemoteScope = strings.ToLower(strings.TrimSpace(conn.RemoteScope))
	if conn.RemoteScope == "" {
		conn.RemoteScope = hostScope(conn.RemoteHost)
	}
	labels := []string{"host_probe", ruleID, "egress"}
	if highRiskProcess {
		labels = append(labels, "high_risk_process")
	}
	key := findingKey(ruleID, conn)
	return Finding{
		FindingID:  "hostprobe-" + redact.Fingerprint(key),
		RuleID:     ruleID,
		Severity:   severity,
		Message:    message,
		ActionHint: actionHint,
		Labels:     labels,
		Key:        key,
		Connection: conn,
	}
}

func findingKey(ruleID string, conn Connection) string {
	return strings.Join([]string{
		ruleID,
		normalizeProcessName(conn.Command),
		strconv.Itoa(conn.PID),
		strings.ToLower(strings.TrimSpace(conn.Protocol)),
		normalizeHost(conn.RemoteHost),
		strings.TrimSpace(conn.RemotePort),
	}, "|")
}

func setFromSlice(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		out[value] = struct{}{}
	}
	return out
}

func containsSet(values map[string]struct{}, value string) bool {
	if len(values) == 0 || value == "" {
		return false
	}
	if _, ok := values[value]; ok {
		return true
	}
	return false
}

func connectionResource(conn Connection) string {
	process := normalizeProcessName(conn.Command)
	remote := normalizeHost(conn.RemoteHost)
	if conn.RemotePort != "" {
		remote = netJoinHostPortForDisplay(remote, conn.RemotePort)
	}
	if process == "" {
		return "host/egress/" + remote
	}
	return fmt.Sprintf("host/process/%s/egress/%s", process, remote)
}

func netJoinHostPortForDisplay(host, port string) string {
	if host == "" || port == "" {
		return host
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}
