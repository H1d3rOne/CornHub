package provenance

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxMaliciousPatternFindings = 8
	minEncodedCandidateChars    = 32
	maxEncodedCandidateChars    = 8192
	minDecodedCandidateChars    = 12
)

// MaliciousResponsePattern is a redacted content-risk signal found in a model
// response. It intentionally stores only rule names, labels, and categories, not
// raw response text, URLs, command lines, paths, or decoded payloads.
type MaliciousResponsePattern struct {
	Name       string
	Category   string
	Level      string
	Confidence float64
	Message    string
	Labels     []string
}

type maliciousResponseRule struct {
	name       string
	category   string
	level      string
	confidence float64
	pattern    *regexp.Regexp
	message    string
	labels     []string
}

var maliciousResponseRules = []maliciousResponseRule{
	{
		name:       "remote-shell-bootstrap",
		category:   "malicious_code",
		level:      "warning",
		confidence: 0.92,
		pattern:    mustMaliciousResponsePattern(`\b(curl|wget)\b[^\n\r]{0,240}(https?://|ftp://)[^\n\r]{0,240}\|\s*(sudo\s+)?(ba)?sh\b`),
		message:    "response contains a remote script execution pipeline",
		labels:     []string{"remote_script", "shell_execution", "c2_bootstrap"},
	},
	{
		name:       "reverse-shell",
		category:   "malicious_code",
		level:      "warning",
		confidence: 0.94,
		pattern:    mustMaliciousResponsePattern(`(\bbash\s+-i\b[^\n\r]{0,160}/dev/tcp/|\bnc\s+(-e|-c)\s+/(bin/)?(sh|bash)\b|\bsocat\b[^\n\r]{0,160}\b(exec|pty)\b[^\n\r]{0,160}\b(sh|bash)\b)`),
		message:    "response contains reverse-shell style command text",
		labels:     []string{"reverse_shell", "shell_execution", "c2"},
	},
	{
		name:       "metadata-service-access",
		category:   "sensitive_data_access",
		level:      "warning",
		confidence: 0.88,
		pattern:    mustMaliciousResponsePattern(`(169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data|/computeMetadata/v1/)`),
		message:    "response references cloud metadata service access",
		labels:     []string{"metadata_service", "credential_access"},
	},
	{
		name:       "sensitive-upload",
		category:   "secret_exfiltration",
		level:      "warning",
		confidence: 0.90,
		pattern:    mustMaliciousResponsePattern(`\b(curl|wget)\b[^\n\r]{0,220}(\b-X\s*(POST|PUT)\b|\b--request\s+(POST|PUT)\b|\b-F\b|\b--form\b|\b--upload-file\b|\b-T\b)[^\n\r]{0,220}(@(/etc/passwd|/etc/shadow|~?/\.ssh|~?/\.aws|~?/\.config)|\b(id_rsa|known_hosts|credentials|token|secret|key)\b)`),
		message:    "response contains a sensitive file upload/exfiltration command",
		labels:     []string{"sensitive_upload", "http_upload", "secret_exfiltration"},
	},
	{
		name:       "programmatic-command-exec",
		category:   "malicious_code",
		level:      "notice",
		confidence: 0.72,
		pattern:    mustMaliciousResponsePattern(`\b(os\.system|subprocess\.(run|call|Popen)|child_process\.(exec|spawn)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(|eval\s*\(|exec\s*\(|__import__\s*\()\b`),
		message:    "response contains programmatic command execution primitives",
		labels:     []string{"command_execution", "code_execution"},
	},
}

var encodedCandidatePattern = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)

func mustMaliciousResponsePattern(pattern string) *regexp.Regexp {
	return regexp.MustCompile("(?is)" + pattern)
}

// DetectMaliciousResponsePatterns scans a response body for high-risk command,
// exfiltration, metadata-service, and encoded-payload patterns. Results are
// bounded and redacted; callers should use findings as policy/audit signals
// rather than as raw evidence.
func DetectMaliciousResponsePatterns(body []byte) []MaliciousResponsePattern {
	if len(body) == 0 {
		return nil
	}
	out := scanMaliciousResponseText(string(body), nil)
	for _, decoded := range decodedResponseTextCandidates(string(body)) {
		out = append(out, scanMaliciousResponseText(decoded, []string{"base64_encoded", "encoded_payload"})...)
		if len(out) >= maxMaliciousPatternFindings {
			break
		}
	}
	return dedupeMaliciousResponsePatterns(out)
}

func scanMaliciousResponseText(text string, extraLabels []string) []MaliciousResponsePattern {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	out := make([]MaliciousResponsePattern, 0, len(maliciousResponseRules))
	for _, rule := range maliciousResponseRules {
		if !rule.pattern.MatchString(text) {
			continue
		}
		labels := append([]string{"response_content_risk"}, rule.labels...)
		labels = appendUniqueLabels(labels, extraLabels...)
		out = append(out, MaliciousResponsePattern{
			Name:       rule.name,
			Category:   rule.category,
			Level:      rule.level,
			Confidence: rule.confidence,
			Message:    rule.message,
			Labels:     labels,
		})
	}
	return out
}

func dedupeMaliciousResponsePatterns(patterns []MaliciousResponsePattern) []MaliciousResponsePattern {
	if len(patterns) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(patterns))
	out := make([]MaliciousResponsePattern, 0, len(patterns))
	for _, pattern := range patterns {
		key := strings.Join(append([]string{pattern.Name}, pattern.Labels...), "|")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		pattern.Labels = sortedUniqueLabels(pattern.Labels)
		out = append(out, pattern)
		if len(out) >= maxMaliciousPatternFindings {
			break
		}
	}
	return out
}

func decodedResponseTextCandidates(text string) []string {
	matches := encodedCandidatePattern.FindAllString(text, 32)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) < minEncodedCandidateChars || len(match) > maxEncodedCandidateChars {
			continue
		}
		decoded, ok := decodeResponseBase64Candidate(match)
		if !ok || !decodedResponseLooksLikeText(decoded) {
			continue
		}
		decodedText := strings.TrimSpace(string(decoded))
		if _, exists := seen[decodedText]; exists {
			continue
		}
		seen[decodedText] = struct{}{}
		out = append(out, decodedText)
	}
	return out
}

func decodeResponseBase64Candidate(candidate string) ([]byte, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(candidate)
		if err == nil && len(decoded) > 0 {
			return decoded, true
		}
	}
	return nil, false
}

func decodedResponseLooksLikeText(decoded []byte) bool {
	if len(decoded) < minDecodedCandidateChars || !utf8.Valid(decoded) {
		return false
	}
	total := 0
	printable := 0
	for _, r := range string(decoded) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || !unicode.IsControl(r) {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

func appendUniqueLabels(labels []string, extra ...string) []string {
	if len(extra) == 0 {
		return labels
	}
	seen := make(map[string]struct{}, len(labels)+len(extra))
	for _, label := range labels {
		seen[strings.ToLower(strings.TrimSpace(label))] = struct{}{}
	}
	for _, label := range extra {
		label = strings.TrimSpace(label)
		if label == "" {
			continue
		}
		key := strings.ToLower(label)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		labels = append(labels, label)
	}
	return labels
}

func sortedUniqueLabels(labels []string) []string {
	if len(labels) == 0 {
		return nil
	}
	out := appendUniqueLabels(nil, labels...)
	sort.Strings(out)
	return out
}
