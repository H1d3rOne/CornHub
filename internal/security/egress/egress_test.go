package egress

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	securityaudit "github.com/H1d3rOne/CornHub/v7/internal/security/audit"
	securitycontainment "github.com/H1d3rOne/CornHub/v7/internal/security/containment"
	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/identity"
	"github.com/H1d3rOne/CornHub/v7/internal/security/pdp"
	securitypolicy "github.com/H1d3rOne/CornHub/v7/internal/security/policy"
)

func TestNormalizeTargetRedactsURLUserinfoQueryAndHashesOriginal(t *testing.T) {
	target := NormalizeTarget("https://user:pass@api.example.test/v1/chat?key=secret&model=x", EvalOptions{
		TargetKind:   TargetKindProviderCall,
		ProviderID:   "provider-a",
		CredentialID: "credential-a",
	})

	if target.TargetKind != TargetKindProviderCall {
		t.Fatalf("unexpected target kind: %q", target.TargetKind)
	}
	if target.Host != "api.example.test" || target.NormalizedHost != "api.example.test" {
		t.Fatalf("unexpected host fields: %#v", target)
	}
	if target.OriginalURLHash == "" {
		t.Fatal("expected original URL hash")
	}
	for _, value := range []string{target.RedactedURL, target.NormalizedURL} {
		if value == "" {
			t.Fatal("expected redacted URL")
		}
		if containsAny(value, "secret", "user:pass", "key=secret") {
			t.Fatalf("redacted URL leaked secret material: %q", value)
		}
	}
}

func TestEvaluateDeniesDangerousSchemesAndPrivateRangesInEnforce(t *testing.T) {
	cases := []struct {
		name       string
		url        string
		resolvedIP string
		reason     string
	}{
		{name: "file scheme", url: "file:///etc/passwd", reason: "deny_dangerous_scheme"},
		{name: "ftp scheme", url: "ftp://api.example.test/file", reason: "deny_dangerous_scheme"},
		{name: "loopback", url: "https://127.0.0.1/v1", reason: "deny_private_network"},
		{name: "ipv6 loopback", url: "https://[::1]/v1", reason: "deny_private_network"},
		{name: "private", url: "https://10.0.0.1/v1", reason: "deny_private_network"},
		{name: "metadata", url: "https://169.254.169.254/latest", reason: "deny_metadata_ip"},
		{name: "multicast", url: "https://224.0.0.1/v1", reason: "deny_private_network"},
		{name: "dns private", url: "https://api.example.test/v1", resolvedIP: "10.0.0.2", reason: "deny_private_network"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := strictOptions()
			if tc.resolvedIP != "" {
				options.ResolvedIPs = []string{tc.resolvedIP}
			}
			_, decision, err := Evaluate(tc.url, options)
			if err != nil {
				t.Fatalf("Evaluate returned error: %v", err)
			}
			if !decision.IsDeny() || !decision.Enforced() {
				t.Fatalf("expected enforced deny decision, got %#v", decision)
			}
			if len(decision.ReasonCodes) != 1 || decision.ReasonCodes[0] != tc.reason {
				t.Fatalf("unexpected reason codes: %#v", decision.ReasonCodes)
			}
		})
	}
}

func TestEvaluateAllowsRegisteredProviderHostAndDeniesUnknownPublicHostInEnforce(t *testing.T) {
	allowedTarget, allowedDecision, err := Evaluate("https://api.example.test/v1", strictOptions())
	if err != nil {
		t.Fatalf("Evaluate allowed host returned error: %v", err)
	}
	if allowedDecision.IsDeny() || !allowedDecision.Allowed {
		t.Fatalf("expected allowed decision for registered host: %#v", allowedDecision)
	}
	if allowedTarget.AllowlistRule == "" {
		t.Fatal("expected allowlist rule to be recorded")
	}

	_, deniedDecision, err := Evaluate("https://evil.example.test/v1", strictOptions())
	if err != nil {
		t.Fatalf("Evaluate unknown host returned error: %v", err)
	}
	if !deniedDecision.IsDeny() {
		t.Fatalf("expected unknown public host deny: %#v", deniedDecision)
	}
	if len(deniedDecision.ReasonCodes) != 1 || deniedDecision.ReasonCodes[0] != "deny_unregistered_host" {
		t.Fatalf("unexpected reason codes: %#v", deniedDecision.ReasonCodes)
	}
}

func TestEvaluateAllowsWildcardRegisteredHosts(t *testing.T) {
	options := strictOptions()
	options.AllowedHosts = []string{"*.example.test", "*-aiplatform.googleapis.com"}

	cases := []string{
		"https://api.example.test/v1",
		"https://europe-west4-aiplatform.googleapis.com/v1",
	}
	for _, rawURL := range cases {
		t.Run(rawURL, func(t *testing.T) {
			target, decision, err := Evaluate(rawURL, options)
			if err != nil {
				t.Fatalf("Evaluate returned error: %v", err)
			}
			if decision.IsDeny() || !decision.Allowed {
				t.Fatalf("expected wildcard allow for %s, got %#v", rawURL, decision)
			}
			if target.AllowlistRule == "" {
				t.Fatalf("expected allowlist rule for %s", rawURL)
			}
		})
	}
}

func TestProviderAllowedHostsIncludeBuiltInProviderControlPlanes(t *testing.T) {
	hosts := ProviderAllowedHosts(nil, nil)
	for _, host := range []string{
		"oauth2.googleapis.com",
		"auth.x.ai",
		"auth.kimi.com",
		"europe-west4-aiplatform.googleapis.com",
	} {
		if matchedHostRule(host, hosts) == "" {
			t.Fatalf("built-in provider host %q is not allowlisted: %#v", host, hosts)
		}
	}
}

func TestEvaluateMonitorModeDoesNotBlockDeniedTarget(t *testing.T) {
	options := strictOptions()
	options.Mode = ModeMonitor
	_, decision, err := Evaluate("https://127.0.0.1/v1", options)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if decision.IsDeny() || !decision.Allowed {
		t.Fatalf("expected monitor decision to remain allowed, got %#v", decision)
	}
	if len(decision.ReasonCodes) != 1 || decision.ReasonCodes[0] != "deny_private_network" {
		t.Fatalf("expected monitor finding reason, got %#v", decision.ReasonCodes)
	}
}

func TestEvaluateDeniesHostOverrideAndTokenDestination(t *testing.T) {
	options := strictOptions()
	options.HostHeader = "evil.example.test"
	_, decision, err := Evaluate("https://api.example.test/v1", options)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if len(decision.ReasonCodes) != 1 || decision.ReasonCodes[0] != "host_override_requested" {
		t.Fatalf("expected host override deny, got %#v", decision.ReasonCodes)
	}

	options = strictOptions()
	options.TokenSubstitutionUsed = true
	options.TokenDestinationBound = false
	_, decision, err = Evaluate("https://api.example.test/v1", options)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if len(decision.ReasonCodes) != 1 || decision.ReasonCodes[0] != "token_destination_unbound" {
		t.Fatalf("expected token destination deny, got %#v", decision.ReasonCodes)
	}
}

func TestWrapRoundTripperDeniedTargetDoesNotHitUnderlyingTransport(t *testing.T) {
	base := &countingRoundTripper{}
	transport := WrapRoundTripper(base, strictOptions())
	request, err := http.NewRequest(http.MethodGet, "https://127.0.0.1/v1", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}

	_, err = transport.RoundTrip(request)
	var denied DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if base.hits != 0 {
		t.Fatalf("underlying transport was hit %d times", base.hits)
	}
}

func TestWrapRoundTripperResolvesHostBeforePrivateNetworkDecision(t *testing.T) {
	options := strictOptions()
	options.AllowedHosts = []string{"localhost"}
	base := &countingRoundTripper{}
	transport := WrapRoundTripper(base, options)
	request, err := http.NewRequest(http.MethodGet, "https://localhost/v1", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}

	_, err = transport.RoundTrip(request)
	var denied DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if denied.Target.ResolvedIP == "" || denied.Target.IPClass == IPClassUnknown {
		t.Fatalf("expected resolved private target, got %#v", denied.Target)
	}
	if base.hits != 0 {
		t.Fatalf("underlying transport was hit %d times", base.hits)
	}
}

func TestWrapRoundTripperDeniedPublishesPDPAndEgressAudits(t *testing.T) {
	bus := securityaudit.NewRing(10)
	base := &countingRoundTripper{}
	bridge := pdp.Bridge{
		Audit: bus,
		Snapshot: func() securitypolicy.Snapshot {
			return securitypolicy.Snapshot{
				SnapshotID: "snap-1",
				Version:    "v1",
				Mode:       string(contract.EnforcementModeEnforce),
				PolicyHash: "hash-1",
			}
		},
		EngineVersion: "test-engine",
		PublishAudit:  true,
	}
	transport := WrapRoundTripperWithPDP(base, strictOptions(), bridge, bus)
	request, err := http.NewRequest(http.MethodGet, "https://evil.example.test/v1", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}

	_, err = transport.RoundTrip(request)
	var denied DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if base.hits != 0 {
		t.Fatalf("underlying transport was hit %d times", base.hits)
	}
	if denied.Decision.PolicySnapshotID != "snap-1" || denied.Decision.EngineVersion != "test-engine" {
		t.Fatalf("PDP enrichment missing: %#v", denied.Decision)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventPolicyDecision, Limit: 10})); got != 1 {
		t.Fatalf("policy_decision audit count = %d, want 1", got)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventProviderEgress, Limit: 10})); got != 1 {
		t.Fatalf("provider_egress audit count = %d, want 1", got)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventEgressDenied, Limit: 10})); got != 1 {
		t.Fatalf("egress_denied audit count = %d, want 1", got)
	}
}

func TestWrapRoundTripperDeniedByProviderCredentialContainment(t *testing.T) {
	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelProviderCredential,
		TargetID: "cred-a",
		Action:   securitycontainment.ActionDenyEgress,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	base := &countingRoundTripper{}
	options := strictOptions()
	options.Mode = ModeMonitor
	options.ProviderID = "provider-a"
	options.CredentialID = "cred-a"
	transport := WrapRoundTripper(base, options)
	request, err := http.NewRequest(http.MethodGet, "https://api.example.test/v1", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}

	_, err = transport.RoundTrip(request)
	var denied DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if base.hits != 0 {
		t.Fatalf("underlying transport was hit %d times", base.hits)
	}
	if !containsString(denied.Decision.ReasonCodes, "containment_egress_denied") {
		t.Fatalf("missing containment egress reason: %#v", denied.Decision.ReasonCodes)
	}
	if denied.Decision.Mode != contract.EnforcementModeEnforce || denied.Decision.Allowed {
		t.Fatalf("containment should enforce denial even when egress policy is monitor: %#v", denied.Decision)
	}
	if denied.Target.DenyReason != "containment_active" {
		t.Fatalf("missing containment target deny reason: %#v", denied.Target)
	}
}

func TestEvaluateWithPDPGlobalStrictModeContainmentEnforcesPolicy(t *testing.T) {
	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelGlobal,
		TargetID: "global",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	options := strictOptions()
	options.Mode = ModeMonitor
	_, decision, err := EvaluateWithPDP(context.Background(), "https://evil.example.test/v1", options, nil, securityaudit.NewRing(10))
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected global strict-mode containment to enforce egress policy, got %#v", decision)
	}
	if !containsString(decision.ReasonCodes, "deny_unregistered_host") {
		t.Fatalf("missing base policy reason under strict mode: %#v", decision.ReasonCodes)
	}
	if decision.Metadata["containment_strict_mode"] != "true" {
		t.Fatalf("missing strict-mode containment metadata: %#v", decision.Metadata)
	}
}

func TestEvaluateWithPDPProviderCredentialStrictModeContainmentEnforcesPolicy(t *testing.T) {
	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelProviderCredential,
		TargetID: "provider-a:cred-a",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	options := strictOptions()
	options.Mode = ModeMonitor
	options.ProviderID = "provider-a"
	options.CredentialID = "cred-a"
	_, decision, err := EvaluateWithPDP(context.Background(), "https://evil.example.test/v1", options, nil, securityaudit.NewRing(10))
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected provider strict-mode containment to enforce egress policy, got %#v", decision)
	}
	if !containsString(decision.ReasonCodes, "deny_unregistered_host") {
		t.Fatalf("missing base policy reason under provider strict mode: %#v", decision.ReasonCodes)
	}
	if decision.Metadata["containment_strict_mode"] != "true" {
		t.Fatalf("missing strict-mode containment metadata: %#v", decision.Metadata)
	}
}

func TestEvaluateWithPDPModelStrictModeContainmentEnforcesPolicy(t *testing.T) {
	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelModel,
		TargetID: "provider-a:gpt-5.4",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	options := strictOptions()
	options.Mode = ModeMonitor
	options.ProviderID = "provider-a"
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			ModelRequested: "gpt-5.4",
			Route:          "/v1/chat/completions",
		},
	})
	_, decision, err := EvaluateWithPDP(ctx, "https://evil.example.test/v1", options, nil, securityaudit.NewRing(10))
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected model strict-mode containment to enforce egress policy, got %#v", decision)
	}
	if decision.Metadata["containment_strict_level"] != string(contract.ContainmentLevelModel) {
		t.Fatalf("missing model strict-mode metadata: %#v", decision.Metadata)
	}
}

func TestEvaluateWithPDPRouteStrictModeContainmentEnforcesPolicy(t *testing.T) {
	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelRoute,
		TargetID: "/v1/responses",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}

	options := strictOptions()
	options.Mode = ModeMonitor
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			ModelRequested: "gpt-5.4",
			Route:          "POST /v1/responses",
		},
	})
	_, decision, err := EvaluateWithPDP(ctx, "https://evil.example.test/v1", options, nil, securityaudit.NewRing(10))
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected route strict-mode containment to enforce egress policy, got %#v", decision)
	}
	if decision.Metadata["containment_strict_level"] != string(contract.ContainmentLevelRoute) {
		t.Fatalf("missing route strict-mode metadata: %#v", decision.Metadata)
	}
}

func TestEvaluateWithPDPScopedStrictModeContainmentIgnoresNonMatchingModelAndRoute(t *testing.T) {
	store := securitycontainment.NewMemoryStore()
	previousStore := securitycontainment.SetDefaultStore(store)
	defer securitycontainment.SetDefaultStore(previousStore)

	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelModel,
		TargetID: "provider-a:gpt-5.4",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply containment: %v", err)
	}
	if _, err := store.Apply(contract.ContainmentState{
		Level:    contract.ContainmentLevelRoute,
		TargetID: "/v1/responses",
		Action:   securitycontainment.ActionStrictMode,
	}); err != nil {
		t.Fatalf("apply route containment: %v", err)
	}

	options := strictOptions()
	options.Mode = ModeMonitor
	options.ProviderID = "provider-b"
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			ModelRequested: "claude-sonnet",
			Route:          "/v1/chat/completions",
		},
	})
	_, decision, err := EvaluateWithPDP(ctx, "https://evil.example.test/v1", options, nil, securityaudit.NewRing(10))
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if decision.IsDeny() || decision.Enforced() {
		t.Fatalf("non-matching scoped strict mode should remain monitor-only, got %#v", decision)
	}
	if decision.Metadata["containment_strict_mode"] == "true" {
		t.Fatalf("unexpected strict-mode metadata: %#v", decision.Metadata)
	}
}

func TestWrapRoundTripperMonitorPreservesUnderlyingTransport(t *testing.T) {
	base := &countingRoundTripper{response: &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}}
	options := strictOptions()
	options.Mode = ModeMonitor
	transport := WrapRoundTripper(base, options)
	request, err := http.NewRequest(http.MethodGet, "https://127.0.0.1/v1", nil)
	if err != nil {
		t.Fatalf("failed to build request: %v", err)
	}

	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatalf("RoundTrip returned error: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("unexpected response: %#v", response)
	}
	if base.hits != 1 {
		t.Fatalf("expected underlying transport hit once, got %d", base.hits)
	}
}

func TestEvaluateWithPDPRestrictsGuardRiskEgress(t *testing.T) {
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			RequestID:     "req-guard",
			TraceID:       "trace-guard",
			ContentLabels: []string{"guard_injection"},
		},
	})
	bus := securityaudit.NewRing(10)

	target, decision, err := EvaluateWithPDP(ctx, "https://api.example.test/v1", strictOptions(), nil, bus)
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if target.Host != "api.example.test" {
		t.Fatalf("unexpected target: %#v", target)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected enforced guard-risk egress deny, got %#v", decision)
	}
	if !containsString(decision.ReasonCodes, "guard_risk_egress_restricted") {
		t.Fatalf("missing guard risk reason code: %#v", decision.ReasonCodes)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventEgressDenied, Limit: 10})); got != 1 {
		t.Fatalf("egress denied audit count = %d, want 1", got)
	}
}

func TestEvaluateWithPDPRestrictsLowOriginConfidenceEgress(t *testing.T) {
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			RequestID:     "req-origin",
			TraceID:       "trace-origin",
			ContentLabels: []string{"origin_confidence_low", "response_origin_unverified"},
			Metadata: contract.SecurityMetadata{
				"origin_confidence": "low",
			},
		},
	})
	bus := securityaudit.NewRing(10)

	target, decision, err := EvaluateWithPDP(ctx, "https://api.example.test/v1", strictOptions(), nil, bus)
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if target.Host != "api.example.test" {
		t.Fatalf("unexpected target: %#v", target)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected enforced low-origin egress deny, got %#v", decision)
	}
	if !containsString(decision.ReasonCodes, "low_origin_confidence_egress_restricted") {
		t.Fatalf("missing low-origin reason code: %#v", decision.ReasonCodes)
	}
	if decision.Metadata["origin_confidence"] != "low" {
		t.Fatalf("missing low-origin metadata: %#v", decision.Metadata)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventEgressDenied, Limit: 10})); got != 1 {
		t.Fatalf("egress denied audit count = %d, want 1", got)
	}
}

func TestEvaluateWithPDPMonitorsLowOriginConfidenceEgress(t *testing.T) {
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			RequestID:     "req-origin-monitor",
			TraceID:       "trace-origin-monitor",
			ContentLabels: []string{"upstream_tamper_suspected"},
		},
	})
	bus := securityaudit.NewRing(10)
	options := strictOptions()
	options.Mode = ModeMonitor

	_, decision, err := EvaluateWithPDP(ctx, "https://api.example.test/v1", options, nil, bus)
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if decision.IsDeny() || !decision.Allowed || decision.Action != contract.DecisionActionMonitor {
		t.Fatalf("expected monitored low-origin egress restriction, got %#v", decision)
	}
	if !containsString(decision.ReasonCodes, "low_origin_confidence_egress_restricted") {
		t.Fatalf("missing low-origin reason code: %#v", decision.ReasonCodes)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventEgressDenied, Limit: 10})); got != 0 {
		t.Fatalf("egress denied audit count = %d, want 0 in monitor mode", got)
	}
}

func TestEvaluateWithPDPRestrictsTamperSuspicionEgress(t *testing.T) {
	ctx := identity.WithGatewayContext(context.Background(), contract.GatewayContext{
		Envelope: contract.SecurityEnvelope{
			RequestID:     "req-tamper",
			TraceID:       "trace-tamper",
			ContentLabels: []string{"tamper_suspected", "upstream_tamper_suspected"},
			Metadata: contract.SecurityMetadata{
				"tamper_suspected": "true",
			},
		},
	})
	bus := securityaudit.NewRing(10)

	_, decision, err := EvaluateWithPDP(ctx, "https://api.example.test/v1", strictOptions(), nil, bus)
	if err != nil {
		t.Fatalf("EvaluateWithPDP returned error: %v", err)
	}
	if !decision.IsDeny() || !decision.Enforced() {
		t.Fatalf("expected enforced tamper egress deny, got %#v", decision)
	}
	if !containsString(decision.ReasonCodes, "tamper_suspected_egress_restricted") {
		t.Fatalf("missing tamper reason code: %#v", decision.ReasonCodes)
	}
	if decision.Metadata["tamper_suspected"] != "true" {
		t.Fatalf("missing tamper metadata: %#v", decision.Metadata)
	}
	if got := len(bus.List(securityaudit.ListOptions{EventType: securityaudit.EventEgressDenied, Limit: 10})); got != 1 {
		t.Fatalf("egress denied audit count = %d, want 1", got)
	}
}

type countingRoundTripper struct {
	hits     int
	response *http.Response
}

func (t *countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	t.hits++
	if t.response != nil {
		return t.response, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func strictOptions() EvalOptions {
	return EvalOptions{
		Mode:               ModeEnforce,
		TargetKind:         TargetKindProviderCall,
		AllowedHosts:       []string{"api.example.test"},
		AllowedSchemes:     []string{"https"},
		DenyPrivateNetwork: true,
		DenyMetadata:       true,
		DenyUnregistered:   true,
	}
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if needle != "" && strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
