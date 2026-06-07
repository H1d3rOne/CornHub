package hostprobe

import (
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/egress"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

type sensitiveIndicator struct {
	Needle string
	Class  string
}

type targetSummary struct {
	Scheme string
	Host   string
	Port   string
	Scope  string
}

var (
	urlPattern = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s"'<>]+)`)

	sensitiveIndicators = []sensitiveIndicator{
		{Needle: "/.ssh/", Class: "ssh_key"},
		{Needle: "id_rsa", Class: "ssh_key"},
		{Needle: "id_dsa", Class: "ssh_key"},
		{Needle: "id_ecdsa", Class: "ssh_key"},
		{Needle: "id_ed25519", Class: "ssh_key"},
		{Needle: ".pem", Class: "ssh_key"},
		{Needle: ".env", Class: "env_file"},
		{Needle: ".npmrc", Class: "credential_file"},
		{Needle: ".pypirc", Class: "credential_file"},
		{Needle: ".netrc", Class: "credential_file"},
		{Needle: ".git-credentials", Class: "credential_file"},
		{Needle: "credentials.json", Class: "credential_file"},
		{Needle: "credentials.yml", Class: "credential_file"},
		{Needle: "credentials.yaml", Class: "credential_file"},
		{Needle: "secrets.json", Class: "credential_file"},
		{Needle: "secrets.yml", Class: "credential_file"},
		{Needle: "secrets.yaml", Class: "credential_file"},
		{Needle: "/.aws/", Class: "cloud_credentials"},
		{Needle: "aws/credentials", Class: "cloud_credentials"},
		{Needle: "aws_access_key_id", Class: "cloud_credentials"},
		{Needle: "aws_secret_access_key", Class: "cloud_credentials"},
		{Needle: "/.azure/", Class: "cloud_credentials"},
		{Needle: ".config/gcloud", Class: "cloud_credentials"},
		{Needle: "application_default_credentials.json", Class: "cloud_credentials"},
		{Needle: "terraform.d/credentials.tfrc.json", Class: "cloud_credentials"},
		{Needle: ".kube/config", Class: "cloud_credentials"},
		{Needle: ".docker/config.json", Class: "credential_file"},
		{Needle: "gh/hosts.yml", Class: "credential_file"},
		{Needle: ".config/gh/hosts.yml", Class: "credential_file"},
		{Needle: ".gnupg/", Class: "credential_file"},
		{Needle: "/etc/shadow", Class: "system_account"},
		{Needle: "/etc/passwd", Class: "system_account"},
		{Needle: "login.keychain", Class: "keychain_store"},
		{Needle: ".keychain", Class: "keychain_store"},
		{Needle: "find-generic-password", Class: "keychain_store"},
		{Needle: "find-internet-password", Class: "keychain_store"},
		{Needle: "dump-keychain", Class: "keychain_store"},
		{Needle: "cookies.sqlite", Class: "browser_store"},
		{Needle: "login data", Class: "browser_store"},
		{Needle: "key4.db", Class: "browser_store"},
	}

	sensitiveAccessCommands = map[string]struct{}{
		"cat": {}, "less": {}, "more": {}, "head": {}, "tail": {},
		"grep": {}, "egrep": {}, "fgrep": {}, "rg": {}, "find": {}, "fd": {},
		"cp": {}, "mv": {}, "tar": {}, "zip": {}, "gzip": {}, "gunzip": {},
		"gpg": {}, "openssl": {}, "base64": {}, "sqlite3": {}, "security": {},
		"curl": {}, "wget": {}, "scp": {}, "sftp": {}, "rsync": {},
		"python": {}, "python3": {}, "node": {}, "ruby": {}, "perl": {}, "php": {},
		"bash": {}, "sh": {}, "zsh": {}, "fish": {},
	}

	sensitiveExecutionCommands = map[string]struct{}{
		"crontab": {}, "launchctl": {}, "systemctl": {}, "service": {},
		"schtasks": {}, "sc": {}, "reg": {}, "osascript": {},
	}

	activityHighRiskCommands = map[string]struct{}{
		"curl": {}, "wget": {}, "nc": {}, "ncat": {}, "netcat": {}, "socat": {},
		"ssh": {}, "scp": {}, "sftp": {}, "rsync": {},
		"python": {}, "python3": {}, "node": {}, "ruby": {}, "perl": {}, "php": {},
		"bash": {}, "sh": {}, "zsh": {}, "fish": {},
		"osascript": {}, "powershell": {}, "pwsh": {},
		"crontab": {}, "launchctl": {}, "systemctl": {}, "service": {},
	}

	shellExecutionNeedles = []string{
		" nc ", " ncat ", " netcat ", "socat ",
		"/dev/tcp", "base64 -d", "base64 --decode", "chmod +x",
		"| sh", "| bash", "eval ", "exec ", "mkfifo ", "nohup ",
		"setsid ", "disown", "osascript", "launchctl", "crontab",
	}

	reverseShellNeedles = []string{
		"/dev/tcp",
		"mkfifo ",
		" nc ",
		" ncat ",
		" netcat ",
		"socat ",
	}

	downloadExecNeedles = []string{
		"curl ",
		"wget ",
		"| sh",
		"| bash",
		"base64 -d",
		"base64 --decode",
		"chmod +x",
		"eval ",
	}

	transientExecutableDirs = []string{
		"/tmp/",
		"/var/tmp/",
		"/dev/shm/",
	}
)

func classifyProcessFindings(snapshot Snapshot, cfg Config, allowedHosts, allowedProcesses, highRiskProcesses map[string]struct{}, remaining int) []Finding {
	if remaining == 0 {
		return nil
	}
	findings := make([]Finding, 0)
	for _, process := range snapshot.Processes {
		if remaining > 0 && len(findings) >= remaining {
			break
		}
		processFindings := classifyProcessActivity(process, cfg, allowedHosts, allowedProcesses, highRiskProcesses)
		if len(processFindings) == 0 {
			continue
		}
		for _, finding := range processFindings {
			findings = append(findings, finding)
			if remaining > 0 && len(findings) >= remaining {
				break
			}
		}
	}
	return findings
}

func classifyProcessActivity(process ProcessActivity, cfg Config, allowedHosts, allowedProcesses, highRiskProcesses map[string]struct{}) []Finding {
	process.Command = normalizeProcessName(process.Command)
	if process.Command == "" || strings.TrimSpace(process.Args) == "" {
		return nil
	}
	lowerArgs := strings.ToLower(process.Args)
	sensitiveClasses := detectSensitiveClasses(lowerArgs)
	method := detectHTTPUploadMethod(process.Command, process.Args)
	target := extractTargetSummary(process.Args)
	targetAllowed := containsSet(allowedHosts, target.Host)
	processAllowed := containsSet(allowedProcesses, process.Command)
	highRiskProcess := containsSet(highRiskProcesses, process.Command) || isActivityHighRiskCommand(process.Command)
	sensitiveUpload := method != "" && len(sensitiveClasses) > 0
	findings := make([]Finding, 0, 2)

	if sensitiveUpload {
		severity := sensitiveDataUploadSeverity(target, targetAllowed, sensitiveClasses)
		findings = append(findings, newActivityFinding(
			"sensitive_data_upload",
			severity,
			"sensitive-looking data upload or HTTP body submission observed",
			sensitiveDataUploadHint(severity),
			process,
			"sensitive_upload",
			method,
			target,
			sensitiveClasses,
			true,
		))
		return findings
	}

	if len(sensitiveClasses) > 0 && isSensitiveAccessCommand(process.Command) {
		severity := sensitiveInfoAccessSeverity(highRiskProcess, sensitiveClasses)
		findings = append(findings, newActivityFinding(
			"sensitive_info_access",
			severity,
			"sensitive-looking local information access observed",
			sensitiveInfoAccessHint(severity),
			process,
			"sensitive_access",
			"",
			target,
			sensitiveClasses,
			highRiskProcess,
		))
	}

	if method != "" && shouldFlagUploadMethod(cfg, processAllowed, targetAllowed, highRiskProcess, target) {
		severity := uploadMethodSeverity(cfg, targetAllowed, highRiskProcess, target)
		findings = append(findings, newActivityFinding(
			"http_upload_method",
			severity,
			"HTTP upload method or request body flag observed",
			uploadMethodHint(severity),
			process,
			"http_upload",
			method,
			target,
			nil,
			highRiskProcess,
		))
	}

	if isSuspiciousCommandExecution(process.Command, lowerArgs) {
		severity, hint := suspiciousCommandSeverityAndHint(process.Command, lowerArgs, highRiskProcess)
		findings = append(findings, newActivityFinding(
			"sensitive_command_execution",
			severity,
			"sensitive or persistence-oriented command execution observed",
			hint,
			process,
			"sensitive_command",
			"",
			target,
			sensitiveClasses,
			highRiskProcess,
		))
	}

	return findings
}

func sensitiveDataUploadSeverity(target targetSummary, targetAllowed bool, sensitiveClasses []string) string {
	if !targetAllowed && shouldFlagUnregisteredScope(target.Scope) && hasCriticalSensitiveClass(sensitiveClasses) {
		return "critical"
	}
	if target.Scope == egress.IPClassMetadata || isPrivateLikeScope(target.Scope) {
		return "critical"
	}
	return "high"
}

func sensitiveDataUploadHint(severity string) string {
	if severity == "critical" {
		return "rotate_exposed_credentials_and_review_destination"
	}
	return "investigate_process_and_review_destination"
}

func sensitiveInfoAccessSeverity(highRiskProcess bool, sensitiveClasses []string) string {
	if highRiskProcess || hasCriticalSensitiveClass(sensitiveClasses) {
		return "high"
	}
	return "warning"
}

func sensitiveInfoAccessHint(severity string) string {
	if severity == "high" {
		return "review_sensitive_access_and_rotate_if_exposed"
	}
	return "review_process_activity"
}

func uploadMethodSeverity(cfg Config, targetAllowed bool, highRiskProcess bool, target targetSummary) string {
	if target.Scope == egress.IPClassMetadata || isPrivateLikeScope(target.Scope) {
		return "high"
	}
	if highRiskProcess && !targetAllowed && target.Host != "" && shouldFlagUnregisteredScope(target.Scope) {
		return "high"
	}
	if cfg.DenyUnregistered && !targetAllowed && target.Host != "" && shouldFlagUnregisteredScope(target.Scope) {
		return "warning"
	}
	return "warning"
}

func uploadMethodHint(severity string) string {
	if severity == "high" {
		return "review_upload_destination_and_allowlist"
	}
	return "review_destination"
}

func hasCriticalSensitiveClass(classes []string) bool {
	for _, class := range classes {
		switch strings.ToLower(strings.TrimSpace(class)) {
		case "ssh_key", "cloud_credentials", "system_account", "keychain_store":
			return true
		}
	}
	return false
}

func shouldFlagUploadMethod(cfg Config, processAllowed, targetAllowed, highRiskProcess bool, target targetSummary) bool {
	if highRiskProcess {
		return true
	}
	if !processAllowed {
		return true
	}
	if target.Host == "" {
		return false
	}
	if !targetAllowed && cfg.DenyUnregistered && shouldFlagUnregisteredScope(target.Scope) {
		return true
	}
	if cfg.DenyMetadata && target.Scope == egress.IPClassMetadata {
		return true
	}
	if cfg.DenyPrivateNetwork && isPrivateLikeScope(target.Scope) {
		return true
	}
	return false
}

func detectSensitiveClasses(lowerArgs string) []string {
	if lowerArgs == "" {
		return nil
	}
	seen := make(map[string]struct{})
	for _, indicator := range sensitiveIndicators {
		if strings.Contains(lowerArgs, indicator.Needle) {
			seen[indicator.Class] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for class := range seen {
		out = append(out, class)
	}
	sort.Strings(out)
	return out
}

func detectHTTPUploadMethod(command, args string) string {
	command = normalizeProcessName(command)
	if !isHTTPClientCommand(command) && !urlPattern.MatchString(args) {
		return ""
	}
	tokens := strings.Fields(args)
	for i, token := range tokens {
		trimmed := strings.Trim(token, `"'`)
		lower := strings.ToLower(trimmed)
		switch {
		case trimmed == "-X" || lower == "--request":
			if i+1 < len(tokens) {
				if method := normalizeHTTPMethod(tokens[i+1]); method != "" {
					return method
				}
			}
		case strings.HasPrefix(trimmed, "-X") && len(trimmed) > 2:
			if method := normalizeHTTPMethod(trimmed[2:]); method != "" {
				return method
			}
		case strings.HasPrefix(lower, "--request="):
			if method := normalizeHTTPMethod(strings.TrimPrefix(lower, "--request=")); method != "" {
				return method
			}
		case trimmed == "-d" || strings.HasPrefix(trimmed, "-d") && len(trimmed) > 2:
			return "POST"
		case strings.HasPrefix(lower, "--data") || lower == "--json":
			return "POST"
		case trimmed == "-F" || strings.HasPrefix(trimmed, "-F") || lower == "--form" || lower == "--form-string":
			return "POST"
		case trimmed == "-T" || strings.HasPrefix(trimmed, "-T") || lower == "--upload-file":
			return "PUT"
		case strings.HasPrefix(lower, "--method="):
			if method := normalizeHTTPMethod(strings.TrimPrefix(lower, "--method=")); method != "" {
				return method
			}
		case lower == "--method" || lower == "-method":
			if i+1 < len(tokens) {
				if method := normalizeHTTPMethod(tokens[i+1]); method != "" {
					return method
				}
			}
		case lower == "--post-data" || lower == "--post-file" || lower == "--body-data" || lower == "--body-file":
			return "POST"
		}
	}
	if command == "http" || command == "https" {
		for _, token := range tokens {
			if method := normalizeHTTPMethod(token); method != "" {
				return method
			}
		}
	}
	return ""
}

func isHTTPClientCommand(command string) bool {
	switch normalizeProcessName(command) {
	case "curl", "wget", "http", "https", "httpie", "powershell", "pwsh":
		return true
	default:
		return false
	}
}

func normalizeHTTPMethod(value string) string {
	method := strings.ToUpper(strings.Trim(strings.TrimSpace(value), `"'=`))
	switch method {
	case "POST", "PUT", "PATCH":
		return method
	default:
		return ""
	}
}

func extractTargetSummary(args string) targetSummary {
	match := urlPattern.FindStringSubmatch(args)
	if len(match) < 2 {
		return targetSummary{}
	}
	rawURL := strings.TrimRight(match[1], ".,);]")
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return targetSummary{}
	}
	host := normalizeHost(parsed.Hostname())
	if host == "" {
		return targetSummary{Scheme: strings.ToLower(parsed.Scheme)}
	}
	return targetSummary{
		Scheme: strings.ToLower(parsed.Scheme),
		Host:   host,
		Port:   parsed.Port(),
		Scope:  hostScope(host),
	}
}

func isSensitiveAccessCommand(command string) bool {
	_, ok := sensitiveAccessCommands[normalizeProcessName(command)]
	return ok
}

func isActivityHighRiskCommand(command string) bool {
	_, ok := activityHighRiskCommands[normalizeProcessName(command)]
	return ok
}

func isSuspiciousCommandExecution(command, lowerArgs string) bool {
	command = normalizeProcessName(command)
	if _, ok := sensitiveExecutionCommands[command]; ok {
		return true
	}
	if command == "chmod" && strings.Contains(lowerArgs, "+x") {
		return true
	}
	if command == "chown" || command == "chgrp" || command == "chattr" || command == "xattr" {
		return strings.Contains(lowerArgs, "launchagent") ||
			strings.Contains(lowerArgs, "launchdaemon") ||
			strings.Contains(lowerArgs, "/etc/cron") ||
			strings.Contains(lowerArgs, "/tmp/") ||
			strings.Contains(lowerArgs, "/var/tmp/")
	}
	if !isActivityHighRiskCommand(command) {
		return false
	}
	for _, needle := range shellExecutionNeedles {
		if strings.Contains(lowerArgs, needle) {
			return true
		}
	}
	return false
}

func suspiciousCommandSeverityAndHint(command, lowerArgs string, highRiskProcess bool) (string, string) {
	command = normalizeProcessName(command)
	if containsAny(lowerArgs, reverseShellNeedles) {
		return "critical", "investigate_possible_reverse_shell"
	}
	if isPersistenceCommand(command, lowerArgs) {
		return "high", "review_persistence_change"
	}
	if containsAny(lowerArgs, downloadExecNeedles) {
		return "high", "review_download_and_execute_chain"
	}
	if command == "chmod" && strings.Contains(lowerArgs, "+x") && containsAny(lowerArgs, transientExecutableDirs) {
		return "high", "review_transient_executable"
	}
	if highRiskProcess {
		return "high", "investigate_process"
	}
	return "warning", "review_process_activity"
}

func isPersistenceCommand(command, lowerArgs string) bool {
	switch command {
	case "crontab", "launchctl", "systemctl", "service", "schtasks", "sc", "reg", "osascript":
		return true
	case "chown", "chgrp", "chattr", "xattr":
		return strings.Contains(lowerArgs, "launchagent") ||
			strings.Contains(lowerArgs, "launchdaemon") ||
			strings.Contains(lowerArgs, "/etc/cron")
	default:
		return strings.Contains(lowerArgs, "launchagent") ||
			strings.Contains(lowerArgs, "launchdaemon") ||
			strings.Contains(lowerArgs, "/etc/cron") ||
			strings.Contains(lowerArgs, "systemd")
	}
}

func containsAny(value string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func newActivityFinding(ruleID, severity, message, actionHint string, process ProcessActivity, operation, method string, target targetSummary, sensitiveClasses []string, highRiskProcess bool) Finding {
	process.Command = normalizeProcessName(process.Command)
	process.Args = ""
	method = normalizeHTTPMethod(method)
	target.Host = normalizeHost(target.Host)
	target.Scope = strings.ToLower(strings.TrimSpace(target.Scope))
	if target.Scope == "" && target.Host != "" {
		target.Scope = hostScope(target.Host)
	}
	sensitiveClasses = normalizeList(sensitiveClasses, func(value string) string {
		return strings.ToLower(strings.TrimSpace(value))
	})
	labels := []string{"host_probe", ruleID, "activity"}
	if operation != "" {
		labels = append(labels, operation)
	}
	if method != "" {
		labels = append(labels, "method_"+strings.ToLower(method))
	}
	if target.Host != "" {
		labels = append(labels, "network_target")
	}
	if highRiskProcess {
		labels = append(labels, "high_risk_process")
	}
	for _, class := range sensitiveClasses {
		labels = append(labels, "sensitive_"+class)
	}
	key := activityFindingKey(ruleID, process, operation, method, target, sensitiveClasses)
	return Finding{
		FindingID:        "hostprobe-" + redact.Fingerprint(key),
		RuleID:           ruleID,
		Severity:         severity,
		Message:          message,
		ActionHint:       actionHint,
		Labels:           labels,
		Key:              key,
		Process:          process,
		Operation:        operation,
		Method:           method,
		TargetHost:       target.Host,
		TargetPort:       target.Port,
		TargetScheme:     target.Scheme,
		TargetScope:      target.Scope,
		SensitiveClasses: sensitiveClasses,
	}
}

func activityFindingKey(ruleID string, process ProcessActivity, operation, method string, target targetSummary, sensitiveClasses []string) string {
	return strings.Join([]string{
		ruleID,
		normalizeProcessName(process.Command),
		strconv.Itoa(process.PID),
		operation,
		strings.ToLower(method),
		normalizeHost(target.Host),
		strings.TrimSpace(target.Port),
		strings.Join(sensitiveClasses, ","),
	}, "|")
}

func activityResource(finding Finding) string {
	process := normalizeProcessName(finding.Process.Command)
	if process == "" {
		process = normalizeProcessName(finding.Connection.Command)
	}
	target := normalizeHost(finding.TargetHost)
	if target != "" && finding.TargetPort != "" {
		target = netJoinHostPortForDisplay(target, finding.TargetPort)
	}
	if process == "" {
		return "host/activity/" + finding.RuleID
	}
	if target != "" {
		return "host/process/" + process + "/activity/" + finding.RuleID + "/" + target
	}
	return "host/process/" + process + "/activity/" + finding.RuleID
}
