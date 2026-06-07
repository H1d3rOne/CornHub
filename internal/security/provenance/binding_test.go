package provenance

import "testing"

func TestMergeBindingBuildsProviderBindingIDFromAuthHash(t *testing.T) {
	current := Binding{
		RequestedModel: "client-model",
		ResolvedModel:  "route-model",
	}
	update := Binding{
		Provider:         "openai",
		SelectedAuthHash: AuthBindingHash("auth-secret"),
	}

	got := MergeBinding(current, update)
	if got.ProviderBindingID == "" {
		t.Fatalf("provider binding id should be populated: %#v", got)
	}
	if got.ProviderBindingID == "openai:auth:auth-secret" {
		t.Fatalf("provider binding id leaked raw auth id: %q", got.ProviderBindingID)
	}
	if got.RequestedModel != "client-model" || got.ResolvedModel != "route-model" {
		t.Fatalf("model binding was not preserved: %#v", got)
	}
}

func TestNormalizeBindingUsesSingleProviderCandidate(t *testing.T) {
	got := NormalizeBinding(Binding{
		ProviderCandidates: []string{" codex ", "CODEX", ""},
		SelectedAuthHash:   AuthBindingHash("auth-1"),
	})
	if got.Provider != "codex" {
		t.Fatalf("provider = %q, want codex", got.Provider)
	}
	if got.ProviderBindingID == "" {
		t.Fatalf("provider binding id should be derived: %#v", got)
	}
}
