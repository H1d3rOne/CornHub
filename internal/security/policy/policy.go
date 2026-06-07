// Package policy implements the first MVP policy-set contract used by the
// management validate/simulate/publish APIs. It intentionally stays small:
// enough structure to validate and publish immutable snapshots, without trying
// to replace the future full PDP compiler.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"gopkg.in/yaml.v3"
)

const (
	SchemaVersion    = "security.policy.v1"
	SnapshotSchema   = "security.policy_snapshot.v1"
	DiagnosticSchema = "security.policy_diagnostics.v1"
	DefaultVersion   = "builtin-mvp"
)

type PolicySet struct {
	SchemaVersion    string   `json:"schema_version,omitempty" yaml:"schema_version,omitempty"`
	Version          string   `json:"version,omitempty" yaml:"version,omitempty"`
	Mode             string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	DefaultAction    string   `json:"default_action,omitempty" yaml:"default_action,omitempty"`
	DefaultActionAlt string   `json:"default-action,omitempty" yaml:"default-action,omitempty"`
	StrictValidation bool     `json:"strict_validation,omitempty" yaml:"strict_validation,omitempty"`
	StrictAlt        bool     `json:"strict-validation,omitempty" yaml:"strict-validation,omitempty"`
	Policies         []Rule   `json:"policies,omitempty" yaml:"policies,omitempty"`
	Sinks            []string `json:"sinks,omitempty" yaml:"sinks,omitempty"`
}

type Rule struct {
	ID       string        `json:"id" yaml:"id"`
	Enabled  *bool         `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Priority int           `json:"priority,omitempty" yaml:"priority,omitempty"`
	Stages   []string      `json:"stages,omitempty" yaml:"stages,omitempty"`
	Phases   []string      `json:"phases,omitempty" yaml:"phases,omitempty"`
	Match    any           `json:"match,omitempty" yaml:"match,omitempty"`
	Action   Action        `json:"action" yaml:"action"`
	Audit    AuditSettings `json:"audit,omitempty" yaml:"audit,omitempty"`
}

type Action struct {
	Type    string `json:"type" yaml:"type"`
	Message string `json:"message,omitempty" yaml:"message,omitempty"`
}

type AuditSettings struct {
	Level string   `json:"level,omitempty" yaml:"level,omitempty"`
	Tags  []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

type Diagnostic struct {
	Level   string `json:"level" yaml:"level"`
	Code    string `json:"code" yaml:"code"`
	Message string `json:"message" yaml:"message"`
	Path    string `json:"path,omitempty" yaml:"path,omitempty"`
}

type ValidationResult struct {
	SchemaVersion string       `json:"schema_version"`
	Valid         bool         `json:"valid"`
	Mode          string       `json:"mode"`
	Version       string       `json:"version"`
	PolicyHash    string       `json:"policy_hash,omitempty"`
	Diagnostics   []Diagnostic `json:"diagnostics"`
	Set           PolicySet    `json:"-"`
}

type Snapshot struct {
	SchemaVersion string    `json:"schema_version"`
	SnapshotID    string    `json:"snapshot_id"`
	Version       string    `json:"version"`
	Mode          string    `json:"mode"`
	PolicyHash    string    `json:"policy_hash"`
	PublishedAt   time.Time `json:"published_at"`
	RuleCount     int       `json:"rule_count"`
	Set           PolicySet `json:"policy_set"`
}

type Source struct {
	Policy any
	JSON   string
	YAML   string
}

var (
	current         atomic.Value // Snapshot
	currentCompiled atomic.Value // CompiledSnapshot
)

func init() {
	_, _ = Publish(PolicySet{SchemaVersion: SchemaVersion, Version: DefaultVersion, Mode: string(contract.EnforcementModeMonitor), DefaultAction: string(contract.DecisionActionMonitor)})
}

func Current() Snapshot {
	if snap, ok := current.Load().(Snapshot); ok {
		return snap
	}
	return Snapshot{SchemaVersion: SnapshotSchema, SnapshotID: DefaultVersion, Version: DefaultVersion, Mode: string(contract.EnforcementModeMonitor), PolicyHash: "", PublishedAt: time.Time{}, RuleCount: 0, Set: PolicySet{SchemaVersion: SchemaVersion, Version: DefaultVersion, Mode: string(contract.EnforcementModeMonitor)}}
}

func CurrentCompiled() CompiledSnapshot {
	if compiled, ok := currentCompiled.Load().(CompiledSnapshot); ok {
		return compiled
	}
	return CompileSnapshot(Current())
}

func Publish(set PolicySet) (Snapshot, ValidationResult) {
	result := Validate(set)
	if !result.Valid {
		return Snapshot{}, result
	}
	normalized := result.Set
	hash := Hash(normalized)
	snap := Snapshot{
		SchemaVersion: SnapshotSchema,
		SnapshotID:    "polsnap_" + hash[:16],
		Version:       normalized.Version,
		Mode:          normalized.Mode,
		PolicyHash:    "sha256:" + hash,
		PublishedAt:   time.Now().UTC(),
		RuleCount:     len(enabledRules(normalized.Policies)),
		Set:           normalized,
	}
	current.Store(snap)
	currentCompiled.Store(CompileSnapshot(snap))
	result.PolicyHash = snap.PolicyHash
	return snap, result
}

func ParseSource(src Source) (PolicySet, error) {
	if strings.TrimSpace(src.YAML) != "" {
		return parseYAML([]byte(src.YAML))
	}
	if strings.TrimSpace(src.JSON) != "" {
		return parseJSON([]byte(src.JSON))
	}
	if src.Policy != nil {
		data, err := json.Marshal(src.Policy)
		if err != nil {
			return PolicySet{}, err
		}
		return parseJSON(data)
	}
	return PolicySet{SchemaVersion: SchemaVersion, Version: DefaultVersion, Mode: string(contract.EnforcementModeMonitor), DefaultAction: string(contract.DecisionActionMonitor)}, nil
}

func ValidateSource(src Source) ValidationResult {
	set, err := ParseSource(src)
	if err != nil {
		return ValidationResult{SchemaVersion: DiagnosticSchema, Valid: false, Mode: string(contract.EnforcementModeMonitor), Diagnostics: []Diagnostic{{Level: "error", Code: "parse_failed", Message: err.Error()}}}
	}
	return Validate(set)
}

func Validate(set PolicySet) ValidationResult {
	set = normalize(set)
	var diagnostics []Diagnostic
	if set.SchemaVersion != "" && set.SchemaVersion != SchemaVersion {
		diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "unsupported_schema_version", Message: "unsupported policy schema_version", Path: "schema_version"})
	}
	if !validMode(set.Mode) {
		diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "invalid_mode", Message: "mode must be monitor or enforce", Path: "mode"})
	}
	if !validAction(set.DefaultAction) {
		diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "invalid_default_action", Message: "default_action must be allow, deny, monitor, redact, rewrite, terminate, or require_approval", Path: "default_action"})
	}
	seen := map[string]struct{}{}
	for i, rule := range set.Policies {
		path := fmt.Sprintf("policies[%d]", i)
		if strings.TrimSpace(rule.ID) == "" {
			diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "missing_rule_id", Message: "policy rule id is required", Path: path + ".id"})
		} else if _, ok := seen[rule.ID]; ok {
			diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "duplicate_rule_id", Message: "policy rule id must be unique", Path: path + ".id"})
		} else {
			seen[rule.ID] = struct{}{}
		}
		if len(rule.Stages) == 0 && len(rule.Phases) == 0 {
			diagnostics = append(diagnostics, Diagnostic{Level: "warning", Code: "rule_without_stage", Message: "rule has no stages/phases and will not match any PEP until routing is implemented", Path: path + ".stages"})
		}
		for j, stage := range append(append([]string{}, rule.Stages...), rule.Phases...) {
			if !validStage(stage) {
				diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "invalid_stage", Message: "unknown PEP stage", Path: fmt.Sprintf("%s.stages[%d]", path, j)})
			}
		}
		if !validAction(rule.Action.Type) {
			diagnostics = append(diagnostics, Diagnostic{Level: "error", Code: "invalid_action", Message: "rule action type is invalid", Path: path + ".action.type"})
		}
	}
	valid := true
	for _, d := range diagnostics {
		if d.Level == "error" {
			valid = false
			break
		}
	}
	if valid && len(diagnostics) == 0 {
		diagnostics = append(diagnostics, Diagnostic{Level: "info", Code: "valid", Message: "policy is valid for MVP schema"})
	}
	return ValidationResult{SchemaVersion: DiagnosticSchema, Valid: valid, Mode: set.Mode, Version: set.Version, PolicyHash: "sha256:" + Hash(set), Diagnostics: diagnostics, Set: set}
}

func Hash(set PolicySet) string {
	set = normalize(set)
	data, err := canonicalJSON(set)
	if err != nil {
		data, _ = json.Marshal(set)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func Simulate(set PolicySet, stage string) contract.DecisionTrace {
	return SimulateEvaluation(set, EvalInput{Stage: contract.PEPStage(stage)}).Trace
}

func SimulateEvaluation(set PolicySet, input EvalInput) Evaluation {
	result := Validate(set)
	if !result.Valid {
		set = PolicySet{SchemaVersion: SchemaVersion, Version: DefaultVersion, Mode: string(contract.EnforcementModeMonitor), DefaultAction: string(contract.DecisionActionMonitor)}
	} else {
		set = result.Set
	}
	stage := input.Stage
	if strings.TrimSpace(string(stage)) == "" {
		stage = contract.PEPStageRequestDetector
	}
	hash := Hash(set)
	action := contract.DecisionAction(set.DefaultAction)
	if action == "" {
		action = contract.DecisionActionMonitor
	}
	mode := contract.EnforcementMode(set.Mode)
	if input.Decision.Action == "" {
		input.Decision = contract.PolicyDecision{
			SchemaVersion:    "security.policy_decision.v1",
			DecisionID:       "simulation-" + hash[:12],
			Stage:            stage,
			PEPLayer:         stage,
			Action:           action,
			Mode:             mode,
			Allowed:          actionAllowed(action, mode),
			Severity:         simulationSeverity(action),
			Reason:           "MVP simulation evaluated default action and schema-validated rules",
			PolicyVersion:    set.Version,
			PolicyHash:       "sha256:" + hash,
			PolicySnapshotID: "simulation",
			EvaluatedAt:      time.Now().UTC(),
		}
	}
	input.Stage = stage
	if input.Envelope.TraceID == "" {
		input.Envelope.TraceID = "simulation"
	}
	if input.Envelope.RequestID == "" {
		input.Envelope.RequestID = "simulation"
	}
	return EvaluateSnapshot(Snapshot{
		SchemaVersion: SnapshotSchema,
		SnapshotID:    "simulation",
		Version:       set.Version,
		Mode:          set.Mode,
		PolicyHash:    "sha256:" + hash,
		PublishedAt:   time.Now().UTC(),
		RuleCount:     len(enabledRules(set.Policies)),
		Set:           set,
	}, input)
}

func normalize(set PolicySet) PolicySet {
	set.SchemaVersion = firstNonEmpty(set.SchemaVersion, SchemaVersion)
	set.Version = firstNonEmpty(set.Version, DefaultVersion)
	set.Mode = strings.ToLower(firstNonEmpty(set.Mode, string(contract.EnforcementModeMonitor)))
	if set.DefaultAction == "" {
		set.DefaultAction = set.DefaultActionAlt
	}
	set.DefaultAction = strings.ToLower(firstNonEmpty(set.DefaultAction, string(contract.DecisionActionMonitor)))
	set.DefaultActionAlt = ""
	set.StrictValidation = set.StrictValidation || set.StrictAlt
	set.StrictAlt = false
	for i := range set.Policies {
		set.Policies[i].ID = strings.TrimSpace(set.Policies[i].ID)
		set.Policies[i].Action.Type = strings.ToLower(strings.TrimSpace(set.Policies[i].Action.Type))
		if set.Policies[i].Action.Type == "block" || set.Policies[i].Action.Type == "deny" {
			set.Policies[i].Action.Type = string(contract.DecisionActionDeny)
		}
		for j := range set.Policies[i].Stages {
			set.Policies[i].Stages[j] = strings.TrimSpace(set.Policies[i].Stages[j])
		}
		for j := range set.Policies[i].Phases {
			set.Policies[i].Phases[j] = strings.TrimSpace(set.Policies[i].Phases[j])
		}
	}
	return set
}

func parseJSON(data []byte) (PolicySet, error) {
	var set PolicySet
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&set); err != nil {
		return PolicySet{}, err
	}
	return set, nil
}

func parseYAML(data []byte) (PolicySet, error) {
	var set PolicySet
	if err := yaml.Unmarshal(data, &set); err != nil {
		return PolicySet{}, err
	}
	return set, nil
}

func validMode(mode string) bool {
	switch contract.EnforcementMode(mode) {
	case contract.EnforcementModeMonitor, contract.EnforcementModeEnforce:
		return true
	default:
		return false
	}
}

func validAction(action string) bool {
	switch contract.DecisionAction(action) {
	case contract.DecisionActionAllow, contract.DecisionActionDeny, contract.DecisionActionMonitor, contract.DecisionActionRedact, contract.DecisionActionRewrite, contract.DecisionActionTerminate, contract.DecisionActionRequireApproval:
		return true
	default:
		return false
	}
}

func validStage(stage string) bool {
	switch contract.PEPStage(stage) {
	case contract.PEPStageIngressAuth, contract.PEPStageRequestDetector, contract.PEPStageRoutingProvider, contract.PEPStageEgressExecutor, contract.PEPStageResponseStream, contract.PEPStageManagement, contract.PEPStageConfigReload:
		return true
	default:
		return false
	}
}

func enabledRules(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		if rule.Enabled != nil && !*rule.Enabled {
			continue
		}
		out = append(out, rule)
	}
	return out
}

func canonicalJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	return marshalCanonical(decoded), nil
}

func marshalCanonical(v any) []byte {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b bytes.Buffer
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			b.Write(marshalCanonical(x[k]))
		}
		b.WriteByte('}')
		return b.Bytes()
	case []any:
		var b bytes.Buffer
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(marshalCanonical(item))
		}
		b.WriteByte(']')
		return b.Bytes()
	default:
		data, _ := json.Marshal(x)
		return data
	}
}

func simulationSeverity(action contract.DecisionAction) string {
	switch action {
	case contract.DecisionActionDeny, contract.DecisionActionTerminate:
		return "high"
	case contract.DecisionActionRequireApproval:
		return "warning"
	default:
		return "info"
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
