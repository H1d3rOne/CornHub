package identity

import (
	"context"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

// SecurityEnvelope is the lightweight trusted security context shared by PDP,
// audit, egress, provider monitoring, and containment.
type SecurityEnvelope struct {
	RequestID        string            `json:"request_id"`
	TraceID          string            `json:"trace_id"`
	PrincipalID      string            `json:"principal_id"`
	ActorID          string            `json:"actor_id"`
	ClientKeyID      string            `json:"client_key_id"`
	TenantID         string            `json:"tenant_id"`
	ProjectID        string            `json:"project_id"`
	Protocol         string            `json:"protocol"`
	Route            string            `json:"route"`
	Method           string            `json:"method"`
	ModelRequested   string            `json:"model_requested"`
	ModelResolved    string            `json:"model_resolved"`
	Streaming        bool              `json:"streaming"`
	WebSocket        bool              `json:"is_websocket"`
	ToolsSummary     []string          `json:"tools_summary,omitempty"`
	Modalities       []string          `json:"modalities,omitempty"`
	ContentSize      int64             `json:"content_size"`
	ContentHash      string            `json:"content_hash"`
	ContentLabels    []string          `json:"content_labels,omitempty"`
	ProviderID       string            `json:"provider_id"`
	CredentialID     string            `json:"credential_id"`
	AuthIndex        string            `json:"auth_index"`
	EgressTarget     string            `json:"egress_target"`
	PolicyVersion    string            `json:"policy_version"`
	PolicyHash       string            `json:"policy_hash"`
	ConfigGeneration string            `json:"config_generation"`
	PolicySnapshotID string            `json:"policy_snapshot_id"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

type gatewayContextKey struct{}

// WithGatewayContext stores the trusted gateway context in a standard request
// context so lower-level security packages can read it without depending on API
// packages.
func WithGatewayContext(ctx context.Context, gatewayContext contract.GatewayContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, gatewayContextKey{}, gatewayContext)
}

// GatewayContextFromContext reads the trusted gateway context from a request
// context.
func GatewayContextFromContext(ctx context.Context) (contract.GatewayContext, bool) {
	if ctx == nil {
		return contract.GatewayContext{}, false
	}
	gatewayContext, ok := ctx.Value(gatewayContextKey{}).(contract.GatewayContext)
	return gatewayContext, ok
}

// ReservedHeader reports whether a client/upstream header is reserved for
// trusted gateway-generated metadata and must not override SecurityEnvelope.
func ReservedHeader(name string) bool {
	key := canonicalHeader(name)
	if key == "" {
		return false
	}
	for _, prefix := range []string{"x-cornhub", "x-policy", "x-audit", "x-provider"} {
		if key == prefix || len(key) > len(prefix) && key[:len(prefix)+1] == prefix+"-" {
			return true
		}
	}
	return false
}

func canonicalHeader(name string) string {
	out := make([]byte, 0, len(name))
	lastDash := false
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if len(out) == 0 {
				continue
			}
			ch = '-'
		}
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		if ch == '_' {
			ch = '-'
		}
		if ch == '-' {
			if lastDash {
				continue
			}
			lastDash = true
		} else {
			lastDash = false
		}
		out = append(out, ch)
	}
	for len(out) > 0 && out[len(out)-1] == '-' {
		out = out[:len(out)-1]
	}
	return string(out)
}
