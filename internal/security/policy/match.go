package policy

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

type factSet struct {
	strings map[string][]string
	bools   map[string]bool
}

func factsFromInput(stage contract.PEPStage, input EvalInput, decision contract.PolicyDecision) factSet {
	facts := factSet{strings: map[string][]string{}, bools: map[string]bool{}}
	add := func(key string, values ...string) {
		key = canonicalMatchKey(key)
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			facts.strings[key] = appendUnique(facts.strings[key], value)
		}
	}
	addBool := func(key string, value bool) { facts.bools[canonicalMatchKey(key)] = value }

	envelope := input.Envelope
	target := input.EgressTarget
	add("stage", string(stage), string(decision.Stage))
	add("phase", decision.Phase)
	add("action", string(decision.Action))
	add("mode", string(decision.Mode))
	add("severity", decision.Severity)
	add("request_id", decision.RequestID, envelope.RequestID)
	add("trace_id", decision.TraceID, envelope.TraceID)
	add("tenant", envelope.TenantID)
	add("tenant_id", envelope.TenantID)
	add("project", envelope.ProjectID)
	add("project_id", envelope.ProjectID)
	add("client_key", envelope.ClientKeyID)
	add("client_key_id", envelope.ClientKeyID)
	add("principal", envelope.PrincipalID)
	add("principal_id", envelope.PrincipalID)
	add("actor", envelope.ActorID)
	add("actor_id", envelope.ActorID)
	add("route", envelope.Route, stringValue(input.Metadata, "route"))
	add("method", envelope.Method, stringValue(input.Metadata, "method"))
	add("request_class", envelope.RequestClass)
	add("model", envelope.ModelResolved, envelope.ModelRequested, stringValue(input.Metadata, "model"))
	add("model_requested", envelope.ModelRequested)
	add("model_resolved", envelope.ModelResolved)
	add("provider", envelope.ProviderID, stringValue(input.Metadata, "provider"))
	add("provider_id", envelope.ProviderID, stringValue(input.Metadata, "provider_id"))
	add("credential", envelope.CredentialID)
	add("credential_id", envelope.CredentialID)
	add("auth_index", envelope.AuthIndex)
	add("trusted_source", envelope.TrustedSource)
	add("provenance", envelope.Provenance)
	for _, code := range decision.ReasonCodes {
		add("reason_code", code)
	}
	for _, rule := range decision.MatchedRules {
		add("matched_rule", rule)
	}
	for _, obligation := range decision.Obligations {
		add("obligation", obligation)
	}
	for _, label := range envelope.ContentLabels {
		add("content_label", label)
	}
	for _, role := range envelope.Roles {
		add("role", role)
	}
	for _, scope := range envelope.Scopes {
		add("scope", scope)
	}
	addBool("streaming", envelope.Streaming)
	addBool("websocket", envelope.WebSocket)

	if target != nil {
		add("target_kind", target.TargetKind)
		add("host", target.Host, target.NormalizedHost)
		add("target_host", target.Host, target.NormalizedHost)
		add("egress_host", target.Host, target.NormalizedHost)
		add("ip_class", target.IPClass)
		add("scheme", target.Scheme)
		add("port", target.Port)
		add("provider", target.ProviderID)
		add("provider_id", target.ProviderID)
		add("credential", target.CredentialID)
		add("credential_id", target.CredentialID)
		add("proxy_id", target.ProxyID)
		addBool("via_proxy", target.ViaProxy)
		addBool("host_override_requested", target.HostOverrideRequested)
		addBool("token_substitution_used", target.TokenSubstitutionUsed)
		addBool("token_destination_allowed", target.TokenDestinationAllowed)
	}
	for _, finding := range decision.Findings {
		addFindingFacts(add, addBool, finding)
	}
	return facts
}

func addFindingFacts(add func(string, ...string), addBool func(string, bool), finding contract.DetectorFinding) {
	add("finding_id", finding.FindingID)
	add("source", finding.Source)
	add("detector", finding.Detector, finding.DetectorID)
	add("detector_id", finding.DetectorID)
	add("rule_id", finding.RuleID)
	add("rule", finding.RuleName, finding.RuleID)
	add("rule_name", finding.RuleName)
	add("phase", finding.Phase)
	add("stage", string(finding.Stage))
	add("level", finding.Level)
	add("severity", finding.Severity)
	add("action_hint", finding.ActionHint)
	for _, label := range finding.Labels {
		add("label", label)
		add("finding_label", label)
	}
	for key, value := range finding.Metadata {
		add("metadata."+key, value)
	}
	addBool("streaming", finding.Streaming)
	addBool("redacted", finding.Redacted)
}

func ruleMatches(match any, facts factSet) (bool, string) {
	if match == nil {
		return true, "stage matched"
	}
	conditions, ok := normalizeMatchMap(match)
	if !ok {
		return false, "match must be an object"
	}
	if len(conditions) == 0 {
		return true, "empty match"
	}
	for key, expected := range conditions {
		if !matchCondition(canonicalMatchKey(key), expected, facts) {
			return false, "condition not matched: " + key
		}
	}
	return true, "all conditions matched"
}

func normalizeMatchMap(match any) (map[string]any, bool) {
	switch value := match.(type) {
	case map[string]any:
		return value, true
	case map[any]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[fmt.Sprint(key)] = item
		}
		return out, true
	case map[string]string:
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = item
		}
		return out, true
	default:
		data, err := json.Marshal(match)
		if err != nil {
			return nil, false
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			return nil, false
		}
		return out, true
	}
}

func matchCondition(key string, expected any, facts factSet) bool {
	if key == "any" {
		return matchAny(expected, facts)
	}
	if key == "all" {
		return matchAll(expected, facts)
	}
	if key == "not" {
		return !matchAny(expected, facts)
	}
	actual := facts.strings[key]
	if boolExpected, ok := expected.(bool); ok {
		value, exists := facts.bools[key]
		return exists && value == boolExpected
	}
	if object, ok := normalizeMatchMap(expected); ok && hasOperator(object) {
		return matchOperator(actual, facts.bools[key], object)
	}
	return matchExpectedValues(actual, expected)
}

func matchAny(expected any, facts factSet) bool {
	items := listValues(expected)
	for _, item := range items {
		conditions, ok := normalizeMatchMap(item)
		if !ok {
			continue
		}
		matched := true
		for key, value := range conditions {
			if !matchCondition(canonicalMatchKey(key), value, facts) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func matchAll(expected any, facts factSet) bool {
	items := listValues(expected)
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		conditions, ok := normalizeMatchMap(item)
		if !ok {
			return false
		}
		for key, value := range conditions {
			if !matchCondition(canonicalMatchKey(key), value, facts) {
				return false
			}
		}
	}
	return true
}

func hasOperator(values map[string]any) bool {
	for key := range values {
		switch canonicalMatchKey(key) {
		case "equals", "eq", "in", "one_of", "contains", "prefix", "suffix", "glob", "not":
			return true
		}
	}
	return false
}

func matchOperator(actual []string, actualBool bool, values map[string]any) bool {
	for key, expected := range values {
		switch canonicalMatchKey(key) {
		case "equals", "eq", "in", "one_of":
			if !matchExpectedValues(actual, expected) {
				return false
			}
		case "contains":
			if !matchContains(actual, expected) {
				return false
			}
		case "prefix":
			if !matchAffix(actual, expected, strings.HasPrefix) {
				return false
			}
		case "suffix":
			if !matchAffix(actual, expected, strings.HasSuffix) {
				return false
			}
		case "glob":
			if !matchGlob(actual, expected) {
				return false
			}
		case "not":
			if matchExpectedValues(actual, expected) || matchBool(expected, actualBool) {
				return false
			}
		}
	}
	return true
}

func matchExpectedValues(actual []string, expected any) bool {
	for _, candidate := range listValues(expected) {
		if boolValue, ok := candidate.(bool); ok {
			_ = boolValue
			continue
		}
		expectedString := strings.TrimSpace(fmt.Sprint(candidate))
		if expectedString == "" {
			continue
		}
		for _, value := range actual {
			if stringMatches(value, expectedString) {
				return true
			}
		}
	}
	return false
}

func matchContains(actual []string, expected any) bool {
	for _, candidate := range listValues(expected) {
		expectedString := strings.ToLower(strings.TrimSpace(fmt.Sprint(candidate)))
		if expectedString == "" {
			continue
		}
		for _, value := range actual {
			if strings.Contains(strings.ToLower(value), expectedString) {
				return true
			}
		}
	}
	return false
}

func matchAffix(actual []string, expected any, fn func(string, string) bool) bool {
	for _, candidate := range listValues(expected) {
		expectedString := strings.ToLower(strings.TrimSpace(fmt.Sprint(candidate)))
		if expectedString == "" {
			continue
		}
		for _, value := range actual {
			if fn(strings.ToLower(value), expectedString) {
				return true
			}
		}
	}
	return false
}

func matchGlob(actual []string, expected any) bool {
	for _, candidate := range listValues(expected) {
		pattern := strings.ToLower(strings.TrimSpace(fmt.Sprint(candidate)))
		if pattern == "" {
			continue
		}
		for _, value := range actual {
			matched, _ := filepath.Match(pattern, strings.ToLower(value))
			if matched {
				return true
			}
		}
	}
	return false
}

func matchBool(expected any, actual bool) bool {
	value, ok := expected.(bool)
	return ok && value == actual
}

func stringMatches(actual, expected string) bool {
	actual = strings.ToLower(strings.TrimSpace(actual))
	expected = strings.ToLower(strings.TrimSpace(expected))
	if expected == "*" {
		return actual != ""
	}
	if strings.ContainsAny(expected, "*?") {
		matched, _ := filepath.Match(expected, actual)
		return matched
	}
	return actual == expected
}

func listValues(value any) []any {
	switch typed := value.(type) {
	case nil:
		return nil
	case []any:
		return typed
	case []string:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, item)
		}
		return out
	case []int:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, item)
		}
		return out
	default:
		return []any{value}
	}
}

func canonicalMatchKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.ReplaceAll(key, "-", "_")
	switch key {
	case "provider_id", "provider", "providers", "provider_ids":
		return "provider_id"
	case "credential", "credentials", "key", "keys", "api_key", "api_keys", "provider_credential", "provider_credentials", "provider_credential_id", "provider_credential_ids":
		return "credential_id"
	case "tenant", "tenants":
		return "tenant_id"
	case "project", "projects":
		return "project_id"
	case "client_key", "client_keys", "client_api_key", "client_api_keys", "client_api_key_id", "client_api_key_ids":
		return "client_key_id"
	case "target", "targets", "egress_target", "egress_targets", "egress_host", "egress_hosts", "target_host", "target_hosts", "host", "hosts":
		return "target_host"
	case "label", "finding_label", "finding_labels":
		return "finding_label"
	case "rule", "rules", "rule_name", "rule_names":
		return "rule_id"
	default:
		return key
	}
}

func stringValue(values contract.SecurityMetadata, key string) string {
	if len(values) == 0 {
		return ""
	}
	return values[key]
}
