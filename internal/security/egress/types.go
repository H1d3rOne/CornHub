package egress

import "github.com/H1d3rOne/CornHub/v7/internal/security/contract"

const (
	IPClassPublic    = "public"
	IPClassPrivate   = "private"
	IPClassLoopback  = "loopback"
	IPClassLinkLocal = "link_local"
	IPClassMetadata  = "metadata"
	IPClassMulticast = "multicast"
	IPClassUnknown   = "unknown"

	TargetKindProviderCall       = "provider_call"
	TargetKindProviderWebSocket  = "provider_websocket"
	TargetKindManagementAPICall  = "management_api_call"
	TargetKindProxy              = "proxy"
	DefaultDecisionSchemaVersion = "security.policy_decision.v1"
	DefaultTargetSchemaVersion   = "security.egress_target.v1"
)

// Target describes an outbound destination after URL parsing and resolution.
// URL-like fields are redacted or hashed because egress URLs can contain query
// secrets, userinfo, or token substitution material.
type Target struct {
	OriginalURLHash       string   `json:"original_url_hash,omitempty"`
	RedactedURL           string   `json:"redacted_url,omitempty"`
	Scheme                string   `json:"scheme"`
	Host                  string   `json:"host"`
	Port                  string   `json:"port"`
	ResolvedIP            string   `json:"resolved_ip"`
	IPClass               string   `json:"ip_class"`
	ProviderID            string   `json:"provider_id"`
	CredentialID          string   `json:"credential_id"`
	ProxyID               string   `json:"proxy_id"`
	RedactedRedirectChain []string `json:"redacted_redirect_chain,omitempty"`
	RedirectChainHash     string   `json:"redirect_chain_hash,omitempty"`
	AllowlistRule         string   `json:"allowlist_rule"`
	DecisionID            string   `json:"decision_id"`
}

// Policy is the MVP egress allow/deny contract for provider calls and
// management api-call. Enforcement wiring is added in later phases.
type Policy struct {
	Scope        string   `json:"scope"`
	Providers    []string `json:"providers,omitempty"`
	Hosts        []string `json:"hosts,omitempty"`
	Schemes      []string `json:"schemes,omitempty"`
	Ports        []string `json:"ports,omitempty"`
	CIDRs        []string `json:"cidrs,omitempty"`
	Action       string   `json:"action"`
	AllowPrivate bool     `json:"allow_private"`
	AllowProxy   bool     `json:"allow_proxy"`
}

// Mode controls whether egress decisions are monitored or actively blocked.
type Mode string

const (
	ModeMonitor Mode = "monitor"
	ModeEnforce Mode = "enforce"
)

// EvalOptions contains the minimal runtime facts needed by the egress PEP.
type EvalOptions struct {
	Mode                  Mode
	TargetKind            string
	ProviderID            string
	CredentialID          string
	ModelID               string
	RouteID               string
	Metadata              contract.SecurityMetadata
	AllowedHosts          []string
	AllowedSchemes        []string
	DenyPrivateNetwork    bool
	DenyMetadata          bool
	DenyUnregistered      bool
	HostHeader            string
	TokenSubstitutionUsed bool
	TokenDestinationBound bool
	ViaProxy              bool
	ProxyRef              string
	ProxyURL              string
	ResolvedIPs           []string
}

// DeniedError is returned by enforcement wrappers when a target is denied before
// any network I/O occurs.
type DeniedError struct {
	Decision contract.PolicyDecision
	Target   contract.EgressTarget
}

func (e DeniedError) Error() string {
	if e.Decision.Reason != "" {
		return e.Decision.Reason
	}
	return "egress target denied"
}
