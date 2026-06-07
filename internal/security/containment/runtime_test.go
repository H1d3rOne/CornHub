package containment

import (
	"testing"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

func TestRuntimeMatchersRespectActiveActionsAndScopes(t *testing.T) {
	now := time.Now().UTC()
	store := NewMemoryStore()
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelClientKey,
		TargetID:  "client-a",
		Action:    ActionDenyNewRequests,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply client containment: %v", err)
	}
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelProviderCredential,
		TargetID:  "provider-a:cred-a",
		Action:    ActionDenyEgress,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply provider containment: %v", err)
	}
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelGlobal,
		TargetID:  "global",
		Action:    ActionStrictMode,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply global containment: %v", err)
	}

	if state, ok := MatchIngress(store, "client-a", "", now); !ok || state.Level != contract.ContainmentLevelClientKey {
		t.Fatalf("expected client ingress containment, got ok=%v state=%#v", ok, state)
	}
	if state, ok := MatchEgress(store, "provider-a", "cred-a", now); !ok || state.Level != contract.ContainmentLevelProviderCredential {
		t.Fatalf("expected provider credential egress containment, got ok=%v state=%#v", ok, state)
	}
	if !GlobalStrictModeActive(store, now) {
		t.Fatal("expected global strict mode to be active")
	}
	if !EgressStrictModeActive(store, "provider-a", "cred-a", now) {
		t.Fatal("expected egress strict mode to be active")
	}
	if _, ok := MatchIngress(store, "client-b", "", now); ok {
		t.Fatal("unexpected ingress containment for non-matching client")
	}
}

func TestRuntimeMatchersIgnoreExpiredContainment(t *testing.T) {
	now := time.Now().UTC()
	store := NewMemoryStore()
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelGlobal,
		TargetID:  "global",
		Action:    ActionDenyEgress,
		CreatedAt: now.Add(-2 * time.Minute),
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("apply expired containment: %v", err)
	}
	if _, ok := MatchEgress(store, "provider-a", "cred-a", now); ok {
		t.Fatal("expired global containment should not match egress")
	}
}

func TestEgressStrictModeActiveMatchesProviderCredentialTarget(t *testing.T) {
	now := time.Now().UTC()
	store := NewMemoryStore()
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelProviderCredential,
		TargetID:  "provider-a:cred-a",
		Action:    ActionStrictMode,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply provider strict-mode containment: %v", err)
	}

	if !EgressStrictModeActive(store, "provider-a", "cred-a", now) {
		t.Fatal("expected provider credential strict mode to be active")
	}
	if EgressStrictModeActive(store, "provider-a", "cred-b", now) {
		t.Fatal("unexpected provider credential strict mode for non-matching credential")
	}
}

func TestEgressStrictModeActiveMatchesModelAndRouteTargets(t *testing.T) {
	now := time.Now().UTC()
	store := NewMemoryStore()
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelModel,
		TargetID:  "provider-a:gpt-5.4",
		Action:    ActionStrictMode,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply model strict-mode containment: %v", err)
	}
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelRoute,
		TargetID:  "POST /v1/responses",
		Action:    ActionStrictMode,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply route strict-mode containment: %v", err)
	}

	if !EgressStrictModeActiveScoped(store, "provider-a", "cred-a", "gpt-5.4", "/v1/chat/completions", now) {
		t.Fatal("expected provider/model strict mode to be active")
	}
	if !EgressStrictModeActiveScoped(store, "provider-b", "cred-b", "other-model", "POST /v1/responses", now) {
		t.Fatal("expected route strict mode to be active")
	}
	if EgressStrictModeActiveScoped(store, "provider-b", "cred-b", "other-model", "/v1/chat/completions", now) {
		t.Fatal("unexpected strict mode for non-matching model and route")
	}
}

func TestMatchEgressScopedMatchesRouteDenyEgress(t *testing.T) {
	now := time.Now().UTC()
	store := NewMemoryStore()
	if _, err := store.Apply(contract.ContainmentState{
		Level:     contract.ContainmentLevelRoute,
		TargetID:  "/v1/responses",
		Action:    ActionDenyEgress,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("apply route deny-egress containment: %v", err)
	}

	state, ok := MatchEgressScoped(store, "provider-a", "cred-a", "gpt-5.4", "POST /v1/responses", now)
	if !ok || state.Level != contract.ContainmentLevelRoute {
		t.Fatalf("expected route egress containment, got ok=%v state=%#v", ok, state)
	}
	if _, ok := MatchEgressScoped(store, "provider-a", "cred-a", "gpt-5.4", "/v1/chat/completions", now); ok {
		t.Fatal("unexpected route containment for non-matching route")
	}
}
