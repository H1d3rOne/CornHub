package containment

import (
	"strings"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
)

// MatchIngress returns the newest active containment state that should block a
// downstream request at the ingress/auth PEP.
func MatchIngress(store Store, clientKeyID, tenantID string, now time.Time) (contract.ContainmentState, bool) {
	actions := []string{ActionDenyNewRequests, ActionSuspend}
	if state, ok := matchActive(store, contract.ContainmentLevelClientKey, []string{clientKeyID}, actions, now); ok {
		return state, true
	}
	if state, ok := matchActive(store, contract.ContainmentLevelTenant, []string{tenantID}, actions, now); ok {
		return state, true
	}
	return matchActive(store, contract.ContainmentLevelGlobal, nil, actions, now)
}

// MatchEgress returns the newest active containment state that should block a
// provider outbound call before network I/O is attempted.
func MatchEgress(store Store, providerID, credentialID string, now time.Time) (contract.ContainmentState, bool) {
	return MatchEgressScoped(store, providerID, credentialID, "", "", now)
}

// MatchEgressScoped returns the newest active containment state that should
// block a provider outbound call for provider, model, route, or global scopes.
func MatchEgressScoped(store Store, providerID, credentialID, modelID, routeID string, now time.Time) (contract.ContainmentState, bool) {
	actions := []string{ActionDenyEgress, ActionSuspend}
	if state, ok := matchActive(store, contract.ContainmentLevelProviderCredential, egressTargetIDs(providerID, credentialID), actions, now); ok {
		return state, true
	}
	if state, ok := matchActive(store, contract.ContainmentLevelModel, modelTargetIDs(providerID, credentialID, modelID), actions, now); ok {
		return state, true
	}
	if state, ok := matchActive(store, contract.ContainmentLevelRoute, routeTargetIDs(routeID), actions, now); ok {
		return state, true
	}
	return matchActive(store, contract.ContainmentLevelGlobal, nil, actions, now)
}

// EgressStrictModeActive reports whether a provider credential or global
// strict-mode containment should force the egress PEP into enforce mode.
func EgressStrictModeActive(store Store, providerID, credentialID string, now time.Time) bool {
	_, ok := EgressStrictModeMatch(store, providerID, credentialID, "", "", now)
	return ok
}

// EgressStrictModeMatch returns the active strict-mode containment that should
// force the egress PEP into enforce mode for provider, model, route, or global
// scopes.
func EgressStrictModeMatch(store Store, providerID, credentialID, modelID, routeID string, now time.Time) (contract.ContainmentState, bool) {
	if state, ok := matchActive(store, contract.ContainmentLevelProviderCredential, egressTargetIDs(providerID, credentialID), []string{ActionStrictMode}, now); ok {
		return state, true
	}
	if state, ok := matchActive(store, contract.ContainmentLevelModel, modelTargetIDs(providerID, credentialID, modelID), []string{ActionStrictMode}, now); ok {
		return state, true
	}
	if state, ok := matchActive(store, contract.ContainmentLevelRoute, routeTargetIDs(routeID), []string{ActionStrictMode}, now); ok {
		return state, true
	}
	return matchActive(store, contract.ContainmentLevelGlobal, nil, []string{ActionStrictMode}, now)
}

// EgressStrictModeActiveScoped reports whether scoped strict-mode containment
// should force egress enforcement for the supplied provider/model/route facts.
func EgressStrictModeActiveScoped(store Store, providerID, credentialID, modelID, routeID string, now time.Time) bool {
	_, ok := EgressStrictModeMatch(store, providerID, credentialID, modelID, routeID, now)
	return ok
}

// GlobalStrictModeActive reports whether a global strict-mode containment is
// active. Runtime PEPs use it to escalate monitor paths into enforced policy
// decisions without changing persistent configuration.
func GlobalStrictModeActive(store Store, now time.Time) bool {
	_, ok := matchActive(store, contract.ContainmentLevelGlobal, nil, []string{ActionStrictMode}, now)
	return ok
}

func matchActive(store Store, level contract.ContainmentLevel, targets []string, actions []string, now time.Time) (contract.ContainmentState, bool) {
	if store == nil {
		return contract.ContainmentState{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	actionSet := normalizedSet(actions)
	targetSet := normalizedSet(targets)
	states := store.List(ListOptions{
		Status: string(contract.ContainmentStatusActive),
		Level:  string(level),
		Limit:  1000,
		Now:    now,
	})
	for _, state := range states {
		if !stateActiveAt(state, now) {
			continue
		}
		if !containmentActionMatches(state, actionSet) {
			continue
		}
		if level != contract.ContainmentLevelGlobal && !containmentTargetMatches(state, targetSet) {
			continue
		}
		return state, true
	}
	return contract.ContainmentState{}, false
}

func stateActiveAt(state contract.ContainmentState, now time.Time) bool {
	status := state.Status
	if status == "" {
		status = state.State
	}
	if status != contract.ContainmentStatusActive {
		return false
	}
	if !state.EffectiveAt.IsZero() && now.Before(state.EffectiveAt) {
		return false
	}
	if !state.ExpiresAt.IsZero() && !now.Before(state.ExpiresAt) {
		return false
	}
	return true
}

func containmentActionMatches(state contract.ContainmentState, actionSet map[string]struct{}) bool {
	if len(actionSet) == 0 {
		return true
	}
	for _, action := range []string{state.Action, state.ActionLevel} {
		key := strings.ToLower(strings.TrimSpace(action))
		if key == "" {
			continue
		}
		if _, ok := actionSet[key]; ok {
			return true
		}
	}
	return false
}

func containmentTargetMatches(state contract.ContainmentState, targetSet map[string]struct{}) bool {
	if len(targetSet) == 0 {
		return false
	}
	for _, target := range []string{state.TargetID, state.ScopeID} {
		key := strings.ToLower(strings.TrimSpace(target))
		if key == "" {
			continue
		}
		if _, ok := targetSet[key]; ok {
			return true
		}
	}
	return false
}

func egressTargetIDs(providerID, credentialID string) []string {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	credentialID = strings.ToLower(strings.TrimSpace(credentialID))
	targets := make([]string, 0, 3)
	if credentialID != "" {
		targets = append(targets, credentialID)
	}
	if providerID != "" {
		targets = append(targets, providerID)
	}
	if providerID != "" && credentialID != "" {
		targets = append(targets, providerID+":"+credentialID)
	}
	return targets
}

func modelTargetIDs(providerID, credentialID, modelID string) []string {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	credentialID = strings.ToLower(strings.TrimSpace(credentialID))
	modelID = strings.ToLower(strings.TrimSpace(modelID))
	if modelID == "" {
		return nil
	}
	targets := []string{modelID}
	if providerID != "" {
		targets = append(targets, providerID+":"+modelID)
	}
	if providerID != "" && credentialID != "" {
		targets = append(targets, providerID+":"+credentialID+":"+modelID)
	}
	return targets
}

func routeTargetIDs(routeID string) []string {
	routeID = strings.ToLower(strings.TrimSpace(routeID))
	if routeID == "" {
		return nil
	}
	targets := []string{routeID}
	fields := strings.Fields(routeID)
	if len(fields) > 1 && len(fields[0]) <= 8 {
		targets = append(targets, strings.Join(fields[1:], " "))
	}
	return targets
}

func normalizedSet(values []string) map[string]struct{} {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		out[value] = struct{}{}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
