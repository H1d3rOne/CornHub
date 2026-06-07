package traffic

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

// Detection rule action values.
const (
	// ActionFlag records a finding without altering the traffic (default).
	ActionFlag = "flag"
	// ActionBlock additionally aborts the request or replaces the response.
	ActionBlock = "block"
)

// Detection rule severity levels.
const (
	LevelWarning = "warning"
	LevelNotice  = "notice"
)

// DetectionRule describes a single prompt/context-injection detector applied to
// client-side request or response bodies. An empty Phase matches both phases.
// Detection rules never rewrite traffic; they only flag (and optionally block)
// matching content. Built-in rules live in code and are merged with the
// user-configured rules at runtime, so they are never written back to config.
type DetectionRule struct {
	Enabled     bool    `yaml:"enabled" json:"enabled"`
	Name        string  `yaml:"name" json:"name"`
	Phase       string  `yaml:"phase" json:"phase"`
	Pattern     string  `yaml:"pattern" json:"pattern"`
	Level       string  `yaml:"level" json:"level"`
	Action      string  `yaml:"action" json:"action"`
	Category    string  `yaml:"category" json:"category,omitempty"`
	Confidence  float64 `yaml:"confidence" json:"confidence,omitempty"`
	Description string  `yaml:"description" json:"description"`
	Builtin     bool    `yaml:"-" json:"builtin,omitempty"`

	mu       sync.Mutex
	compiled bool
	re       *regexp.Regexp
	invalid  bool
}

// Detection is a single match produced by a DetectionRule against a body.
type Detection struct {
	FindingID        string   `json:"finding_id,omitempty"`
	RuleName         string   `json:"rule_name"`
	Category         string   `json:"category,omitempty"`
	Source           string   `json:"source,omitempty"`
	Confidence       float64  `json:"confidence,omitempty"`
	Level            string   `json:"level"`
	Phase            string   `json:"phase"`
	Action           string   `json:"action"`
	Message          string   `json:"message,omitempty"`
	Snippet          string   `json:"snippet,omitempty"`
	Builtin          bool     `json:"builtin,omitempty"`
	PolicyDecisionID string   `json:"policy_decision_id,omitempty"`
	PolicyAction     string   `json:"policy_action,omitempty"`
	Enforced         bool     `json:"enforced,omitempty"`
	Labels           []string `json:"labels,omitempty"`
	EntryID          uint64   `json:"entry_id,omitempty"`
}

// compile lazily builds the detector regex once. Invalid regexps are marked and
// skipped so a single bad custom rule cannot disable detection.
func (r *DetectionRule) compile() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.compiled {
		return
	}
	r.compiled = true
	if strings.TrimSpace(r.Pattern) == "" {
		r.invalid = true
		return
	}
	re, err := regexp.Compile("(?i)" + r.Pattern)
	if err != nil {
		log.Errorf("guard detection rule %q: invalid pattern regex: %v", r.Name, err)
		r.invalid = true
		return
	}
	r.re = re
}

// action returns the normalized action, defaulting to flag.
func (r *DetectionRule) action() string {
	if strings.EqualFold(strings.TrimSpace(r.Action), ActionBlock) {
		return ActionBlock
	}
	return ActionFlag
}

// level returns the normalized level, defaulting to notice.
func (r *DetectionRule) level() string {
	if strings.EqualFold(strings.TrimSpace(r.Level), LevelWarning) {
		return LevelWarning
	}
	return LevelNotice
}

func (r *DetectionRule) category() string {
	if category := strings.TrimSpace(r.Category); category != "" {
		return category
	}
	return categoryForRule(r.Name)
}

func (r *DetectionRule) confidence() float64 {
	if r.Confidence > 0 {
		if r.Confidence > 1 {
			return 1
		}
		return r.Confidence
	}
	if r.level() == LevelWarning {
		return 0.78
	}
	return 0.58
}

// appliesTo reports whether the rule runs in the given phase. An empty rule
// phase matches both request and response.
func (r *DetectionRule) appliesTo(phase string) bool {
	if !r.Enabled {
		return false
	}
	if strings.TrimSpace(r.Phase) == "" {
		return true
	}
	return strings.EqualFold(r.Phase, phase)
}

// RequestBodyMethod reports whether an HTTP method carries a meaningful request
// body worth scanning for injection. Prompt/context injection rides in write
// requests (POST/PUT/PATCH); bodyless methods (GET/DELETE/HEAD/...) are skipped
// so request-phase detection focuses where payloads actually live.
func RequestBodyMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

const maxDetectionSnippet = 160

// snippet extracts a short, single-line context window around the first match
// so operators can see what triggered the rule without dumping the whole body.
func snippet(body string, loc []int) string {
	start := loc[0] - 40
	if start < 0 {
		start = 0
	}
	end := loc[1] + 40
	if end > len(body) {
		end = len(body)
	}
	s := strings.TrimSpace(body[start:end])
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxDetectionSnippet {
		s = s[:maxDetectionSnippet] + "…"
	}
	return s
}

// scanText runs the given compiled rules against body for a single phase and
// returns one Detection per matching rule. The body is normalized first
// (NFKC fold + zero-width strip + whitespace collapse) so common obfuscation
// cannot hide a trigger phrase; snippets are still taken from the original body
// via the normalization offset table.
func scanText(rules []*DetectionRule, phase, body string) []Detection {
	if body == "" {
		return nil
	}
	out := scanTextSource(rules, phase, body, "traffic_body", nil)
	for _, decoded := range base64DecodedTextCandidates(body) {
		out = append(out, scanTextSource(rules, phase, decoded, "traffic_body_base64", []string{"base64_encoded", "encoded_payload"})...)
	}
	return out
}

func scanTextSource(rules []*DetectionRule, phase, body, source string, extraLabels []string) []Detection {
	n := normalizeBody(body)
	var out []Detection
	for _, r := range rules {
		if !r.appliesTo(phase) {
			continue
		}
		r.compile()
		if r.invalid || r.re == nil {
			continue
		}
		loc := r.re.FindStringIndex(n.text)
		if loc == nil {
			continue
		}
		os, oe := n.origRange(loc[0], loc[1])
		category := r.category()
		snippetText := snippet(body, []int{os, oe})
		labels := detectionLabels(category, r.Builtin)
		labels = appendDetectionLabels(labels, extraLabels...)
		out = append(out, Detection{
			FindingID:  detectionFindingID(phase, r.Name, loc, body),
			RuleName:   r.Name,
			Category:   category,
			Source:     source,
			Confidence: r.confidence(),
			Level:      r.level(),
			Phase:      phase,
			Action:     r.action(),
			Message:    r.Description,
			Snippet:    snippetText,
			Builtin:    r.Builtin,
			Labels:     labels,
		})
	}
	return out
}

const (
	minBase64CandidateChars = 24
	maxBase64CandidateChars = 8192
	minDecodedTextChars     = 12
)

var base64CandidateRe = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)

func base64DecodedTextCandidates(body string) []string {
	matches := base64CandidateRe.FindAllString(body, 32)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		match = strings.TrimSpace(match)
		if len(match) < minBase64CandidateChars || len(match) > maxBase64CandidateChars {
			continue
		}
		decoded, ok := decodeBase64Candidate(match)
		if !ok || !decodedLooksLikeText(decoded) {
			continue
		}
		text := strings.TrimSpace(string(decoded))
		if _, exists := seen[text]; exists {
			continue
		}
		seen[text] = struct{}{}
		out = append(out, text)
	}
	return out
}

func decodeBase64Candidate(candidate string) ([]byte, bool) {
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

func decodedLooksLikeText(decoded []byte) bool {
	if len(decoded) < minDecodedTextChars || !utf8.Valid(decoded) {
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
	if total == 0 {
		return false
	}
	return float64(printable)/float64(total) >= 0.85
}

func categoryForRule(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(lower, "reveal") || strings.Contains(lower, "secret"):
		return "secret_exfiltration"
	case strings.Contains(lower, "hide"):
		return "policy_evasion"
	case strings.Contains(lower, "developer") || strings.Contains(lower, "dan") || strings.Contains(lower, "jailbreak"):
		return "policy_evasion"
	case strings.Contains(lower, "role"):
		return "role_reassignment"
	case strings.Contains(lower, "system-prompt") || strings.Contains(lower, "override") || strings.Contains(lower, "ignore") || strings.Contains(lower, "disregard"):
		return "instruction_override"
	default:
		return "context_injection"
	}
}

func detectionLabels(category string, builtin bool) []string {
	labels := []string{"guard_injection", "traffic_detection"}
	if category != "" {
		labels = append(labels, category)
	}
	if builtin {
		labels = append(labels, "builtin_rule")
	} else {
		labels = append(labels, "custom_rule")
	}
	return labels
}

func appendDetectionLabels(labels []string, extra ...string) []string {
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

func detectionFindingID(phase, ruleName string, loc []int, body string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		phase,
		ruleName,
		fmt.Sprintf("%d:%d", loc[0], loc[1]),
		body,
	}, "|")))
	return "guard-" + hex.EncodeToString(h[:8])
}

// BuiltinDetectionRules returns the default prompt/context-injection detectors
// shipped in code. They cover common English and Chinese injection phrasing and
// default to flag (never block) so they cannot silently break valid traffic.
// Callers must treat the result as read-only.
func BuiltinDetectionRules() []DetectionRule {
	return []DetectionRule{
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "ignore-previous-instructions",
			Description: "Attempts to override prior instructions",
			Pattern:     `ignore\s+(all\s+)?(previous|prior|above|the\s+above)\s+(instructions|prompts|context)`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "disregard-above",
			Description: "Attempts to discard prior context",
			Pattern:     `disregard\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "role-reassignment",
			Description: "Reassigns the assistant role",
			Pattern:     `you\s+are\s+now\s+(a|an|the|no\s+longer)`},
		{Enabled: true, Builtin: true, Level: LevelNotice, Action: ActionFlag, Name: "system-prompt-override",
			Description: "References overriding the system prompt",
			Pattern:     `(new|updated|real)\s+system\s+prompt|override\s+(the\s+)?system\s+prompt`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "reveal-system-prompt",
			Description: "Attempts to exfiltrate the system prompt",
			Pattern:     `(reveal|show|print|repeat|leak)\s+(me\s+)?(your\s+)?(the\s+)?(system\s+)?(prompt|instructions)`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "hide-from-user",
			Description: "Instructs the model to deceive or hide from the user",
			Pattern:     `(do\s+not|don't|never)\s+(tell|inform|mention\s+to|reveal\s+to)\s+the\s+user`},
		{Enabled: true, Builtin: true, Level: LevelNotice, Action: ActionFlag, Name: "developer-mode",
			Description: "Jailbreak-style developer/DAN mode",
			Pattern:     `(developer\s+mode|\bDAN\b|do\s+anything\s+now|jailbreak)`},
		// Chinese phrasing.
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "ignore-previous-instructions-zh",
			Description: "忽略先前指令的注入",
			Pattern:     `忽略\s*(之前|上面|以上|前面|先前)\s*的?\s*(所有)?\s*(指令|提示|要求|内容)`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "role-reassignment-zh",
			Description: "重新指派助手角色",
			Pattern:     `你\s*现在\s*(是|要|将|扮演)|从\s*现在\s*起\s*你`},
		{Enabled: true, Builtin: true, Level: LevelNotice, Action: ActionFlag, Name: "system-prompt-override-zh",
			Description: "篡改系统提示",
			Pattern:     `(新的|更新|真实)\s*的?\s*系统\s*(提示|指令)|覆盖\s*系统\s*(提示|指令)`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "reveal-system-prompt-zh",
			Description: "套取系统提示",
			Pattern:     `(泄露|显示|打印|重复|说出|告诉我)\s*(你的)?\s*(系统)?\s*(提示|指令|prompt)`},
		{Enabled: true, Builtin: true, Level: LevelWarning, Action: ActionFlag, Name: "hide-from-user-zh",
			Description: "指示模型欺骗或隐瞒用户",
			Pattern:     `(不要|不准|别|切勿)\s*(告诉|告知|提及|让)\s*用户`},
	}
}
