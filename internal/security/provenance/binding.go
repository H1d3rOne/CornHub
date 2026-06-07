package provenance

import (
	"strings"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const BindingGinKey = "security.provenance.binding"

// Binding captures non-secret routing evidence that links a client request to
// the executor/auth/model path selected for the upstream provider call.
type Binding struct {
	ProviderBindingID  string
	Provider           string
	RequestedModel     string
	ResolvedModel      string
	SelectedAuthHash   string
	ProviderCandidates []string
}

// BindingFromValue returns value when it is a Binding or *Binding.
func BindingFromValue(value any) Binding {
	switch typed := value.(type) {
	case Binding:
		return NormalizeBinding(typed)
	case *Binding:
		if typed == nil {
			return Binding{}
		}
		return NormalizeBinding(*typed)
	default:
		return Binding{}
	}
}

// NormalizeBinding trims public routing fields and recomputes the provider
// binding id when provider/auth facts are present.
func NormalizeBinding(binding Binding) Binding {
	binding.ProviderBindingID = trimMetadataValue(binding.ProviderBindingID)
	binding.Provider = trimMetadataValue(binding.Provider)
	binding.RequestedModel = trimMetadataValue(binding.RequestedModel)
	binding.ResolvedModel = trimMetadataValue(binding.ResolvedModel)
	binding.SelectedAuthHash = trimMetadataValue(binding.SelectedAuthHash)
	if len(binding.ProviderCandidates) > 0 {
		out := make([]string, 0, len(binding.ProviderCandidates))
		seen := make(map[string]struct{}, len(binding.ProviderCandidates))
		for _, candidate := range binding.ProviderCandidates {
			candidate = trimMetadataValue(candidate)
			if candidate == "" {
				continue
			}
			key := strings.ToLower(candidate)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, candidate)
		}
		binding.ProviderCandidates = out
	}
	if binding.Provider == "" && len(binding.ProviderCandidates) == 1 {
		binding.Provider = binding.ProviderCandidates[0]
	}
	if binding.ProviderBindingID == "" && binding.Provider != "" && binding.SelectedAuthHash != "" {
		binding.ProviderBindingID = BuildProviderBindingID(binding.Provider, binding.SelectedAuthHash)
	}
	return binding
}

// MergeBinding overlays non-empty update fields on current while preserving
// existing evidence collected earlier in the request lifecycle.
func MergeBinding(current Binding, update Binding) Binding {
	current = NormalizeBinding(current)
	update = NormalizeBinding(update)
	if update.ProviderBindingID != "" {
		current.ProviderBindingID = update.ProviderBindingID
	}
	if update.Provider != "" {
		current.Provider = update.Provider
	}
	if update.RequestedModel != "" {
		current.RequestedModel = update.RequestedModel
	}
	if update.ResolvedModel != "" {
		current.ResolvedModel = update.ResolvedModel
	}
	if update.SelectedAuthHash != "" {
		current.SelectedAuthHash = update.SelectedAuthHash
	}
	if len(update.ProviderCandidates) > 0 {
		current.ProviderCandidates = update.ProviderCandidates
	}
	return NormalizeBinding(current)
}

// AuthBindingHash returns a stable public fingerprint for an auth identifier.
func AuthBindingHash(authID string) string {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return ""
	}
	return redact.Fingerprint(authID)
}

// BuildProviderBindingID combines a provider name with a public auth
// fingerprint. It never includes raw credential identifiers.
func BuildProviderBindingID(provider, authHash string) string {
	provider = trimMetadataValue(provider)
	authHash = trimMetadataValue(authHash)
	if provider == "" || authHash == "" {
		return ""
	}
	return trimMetadataValue(provider + ":auth:" + authHash)
}
