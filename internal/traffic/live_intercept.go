package traffic

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLiveInterceptTimeoutSeconds bounds a manual live-intercept decision.
	DefaultLiveInterceptTimeoutSeconds = 60
	maxLiveInterceptTimeoutSeconds     = 3600
)

// LiveInterceptDecision is the operator decision for one held request/response.
type LiveInterceptDecision string

const (
	// LiveInterceptDecisionAccept lets the held request/response continue.
	LiveInterceptDecisionAccept LiveInterceptDecision = "accept"
	// LiveInterceptDecisionDiscard blocks the held request/response.
	LiveInterceptDecisionDiscard LiveInterceptDecision = "discard"
	// LiveInterceptDecisionRelease lets the request/response continue because
	// settings changed or live intercept was disabled.
	LiveInterceptDecisionRelease LiveInterceptDecision = "release"
	// LiveInterceptDecisionTimeout blocks the request/response because no
	// operator decision arrived in time.
	LiveInterceptDecisionTimeout LiveInterceptDecision = "timeout"
)

// LiveInterceptSettings controls operator-driven request/response holds.
type LiveInterceptSettings struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	Providers         []string `yaml:"providers" json:"providers,omitempty"`
	InterceptRequest  bool     `yaml:"intercept-request" json:"intercept_request"`
	InterceptResponse bool     `yaml:"intercept-response" json:"intercept_response"`
	TimeoutSeconds    int      `yaml:"timeout-seconds" json:"timeout_seconds"`
}

// LiveInterceptModification contains operator edits applied after accepting a
// held request or response. Headers nil means keep the original headers; an
// empty map means replace headers with no headers. BodySet distinguishes an
// intentionally empty body from an omitted body edit.
type LiveInterceptModification struct {
	Headers map[string][]string `json:"headers,omitempty"`
	Body    string              `json:"body,omitempty"`
	BodySet bool                `json:"body_set,omitempty"`
}

// LiveInterceptResult is the decision plus optional request/response edits.
type LiveInterceptResult struct {
	Decision     LiveInterceptDecision
	Modification LiveInterceptModification
}

// LiveInterceptEventView is the management-safe view of one pending hold.
type LiveInterceptEventView struct {
	ID        uint64 `json:"id"`
	Phase     string `json:"phase"`
	Provider  string `json:"provider,omitempty"`
	CreatedAt int64  `json:"created_at"`
	Entry     *Entry `json:"entry,omitempty"`
}

type liveInterceptEvent struct {
	id        uint64
	phase     string
	provider  string
	createdAt int64
	entry     *Entry
	decision  chan LiveInterceptResult
	once      sync.Once
}

// LiveInterceptSettings returns the current live-intercept settings.
func (m *Manager) LiveInterceptSettings() LiveInterceptSettings {
	if m == nil {
		return NormalizeLiveInterceptSettings(LiveInterceptSettings{})
	}
	m.liveMu.Lock()
	defer m.liveMu.Unlock()
	return NormalizeLiveInterceptSettings(m.liveSettings)
}

// NormalizeLiveInterceptSettings returns settings with stable defaults and
// de-duplicated provider names. An empty provider list means all providers.
func NormalizeLiveInterceptSettings(settings LiveInterceptSettings) LiveInterceptSettings {
	settings.TimeoutSeconds = normalizeLiveInterceptTimeout(settings.TimeoutSeconds)
	settings.Providers = normalizeLiveInterceptProviders(settings.Providers)
	if settings.Enabled && !settings.InterceptRequest && !settings.InterceptResponse {
		settings.InterceptRequest = true
		settings.InterceptResponse = true
	}
	return settings
}

// SetLiveInterceptSettings replaces the live-intercept settings. Disabling or
// materially changing the selection releases existing holds so operator changes
// do not strand in-flight requests.
func (m *Manager) SetLiveInterceptSettings(settings LiveInterceptSettings) {
	if m == nil {
		return
	}
	settings = NormalizeLiveInterceptSettings(settings)
	m.liveMu.Lock()
	old := NormalizeLiveInterceptSettings(m.liveSettings)
	m.liveSettings = settings
	release := !settings.Enabled || liveInterceptSelectionChanged(old, settings)
	var pending []*liveInterceptEvent
	if release {
		pending = append(pending, m.liveEvents...)
		m.liveEvents = nil
	}
	m.liveMu.Unlock()
	for _, event := range pending {
		event.release()
	}
}

// LiveInterceptEnabled reports whether any manual hold is active.
func (m *Manager) LiveInterceptEnabled() bool {
	if m == nil {
		return false
	}
	settings := m.LiveInterceptSettings()
	return settings.Enabled && (settings.InterceptRequest || settings.InterceptResponse)
}

// ShouldLiveIntercept reports whether the given phase/provider should be held.
func (m *Manager) ShouldLiveIntercept(phase, provider string) bool {
	if m == nil {
		return false
	}
	settings := m.LiveInterceptSettings()
	if !settings.Enabled {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case PhaseRequest:
		if !settings.InterceptRequest {
			return false
		}
	case PhaseResponse:
		if !settings.InterceptResponse {
			return false
		}
	default:
		return false
	}
	return liveInterceptProviderMatches(settings.Providers, provider)
}

// ShouldLiveInterceptResponse reports whether a response for provider should be held.
func (m *Manager) ShouldLiveInterceptResponse(provider string) bool {
	return m.ShouldLiveIntercept(PhaseResponse, provider)
}

// WaitLiveIntercept creates a pending event and blocks until it is accepted,
// discarded, released by settings changes, timed out, or the request context is
// canceled. It returns true only for pass-through decisions.
func (m *Manager) WaitLiveIntercept(ctx context.Context, phase, provider string, entry *Entry) bool {
	decision := m.WaitLiveInterceptDecision(ctx, phase, provider, entry)
	return decision == LiveInterceptDecisionAccept || decision == LiveInterceptDecisionRelease
}

// WaitLiveInterceptDecision creates a pending event and returns the explicit
// operator/runtime decision.
func (m *Manager) WaitLiveInterceptDecision(ctx context.Context, phase, provider string, entry *Entry) LiveInterceptDecision {
	return m.WaitLiveInterceptResult(ctx, phase, provider, entry).Decision
}

// WaitLiveInterceptResult creates a pending event and returns the explicit
// operator/runtime decision plus optional accepted edits.
func (m *Manager) WaitLiveInterceptResult(ctx context.Context, phase, provider string, entry *Entry) LiveInterceptResult {
	if m == nil || !m.ShouldLiveIntercept(phase, provider) {
		return LiveInterceptResult{Decision: LiveInterceptDecisionAccept}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	settings := m.LiveInterceptSettings()
	timeout := time.Duration(settings.TimeoutSeconds) * time.Second
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	event := &liveInterceptEvent{
		phase:     strings.ToLower(strings.TrimSpace(phase)),
		provider:  strings.TrimSpace(provider),
		createdAt: time.Now().UnixMilli(),
		entry:     cloneEntry(entry),
		decision:  make(chan LiveInterceptResult, 1),
	}
	m.liveMu.Lock()
	// Re-check under the live lock so a concurrent settings change cannot leave a
	// newly-created event outside the pending list.
	if !m.liveShouldInterceptLocked(event.phase, event.provider) {
		m.liveMu.Unlock()
		return LiveInterceptResult{Decision: LiveInterceptDecisionAccept}
	}
	m.liveSeq++
	event.id = m.liveSeq
	m.liveEvents = append(m.liveEvents, event)
	m.liveMu.Unlock()

	select {
	case result := <-event.decision:
		return normalizeLiveInterceptResult(result)
	case <-waitCtx.Done():
		m.removeLiveInterceptEvent(event.id)
		return LiveInterceptResult{Decision: LiveInterceptDecisionTimeout}
	}
}

// LiveInterceptEvents returns pending live-intercept events with id greater than after.
func (m *Manager) LiveInterceptEvents(after uint64, limit int) []LiveInterceptEventView {
	if m == nil {
		return nil
	}
	m.liveMu.Lock()
	defer m.liveMu.Unlock()
	out := make([]LiveInterceptEventView, 0, len(m.liveEvents))
	for _, event := range m.liveEvents {
		if event == nil || event.id <= after {
			continue
		}
		out = append(out, event.view())
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// DecideLiveInterceptEvent releases one pending event by id with a decision.
func (m *Manager) DecideLiveInterceptEvent(id uint64, decision LiveInterceptDecision) bool {
	return m.DecideLiveInterceptEventWithModification(id, decision, LiveInterceptModification{})
}

// DecideLiveInterceptEventWithModification releases one pending event by id with
// a decision and optional accepted edits. Edits are only preserved for accept.
func (m *Manager) DecideLiveInterceptEventWithModification(id uint64, decision LiveInterceptDecision, modification LiveInterceptModification) bool {
	if m == nil || id == 0 {
		return false
	}
	decision = normalizeLiveInterceptDecision(decision)
	if decision == "" {
		return false
	}
	var event *liveInterceptEvent
	m.liveMu.Lock()
	for i, candidate := range m.liveEvents {
		if candidate != nil && candidate.id == id {
			event = candidate
			m.liveEvents = append(m.liveEvents[:i], m.liveEvents[i+1:]...)
			break
		}
	}
	m.liveMu.Unlock()
	if event == nil {
		return false
	}
	event.decide(decision, modification)
	return true
}

// AcceptLiveInterceptEvent lets one pending event continue.
func (m *Manager) AcceptLiveInterceptEvent(id uint64) bool {
	return m.AcceptLiveInterceptEventWithModification(id, LiveInterceptModification{})
}

// AcceptLiveInterceptEventWithModification lets one pending event continue with
// operator-provided edits applied by the HTTP middleware.
func (m *Manager) AcceptLiveInterceptEventWithModification(id uint64, modification LiveInterceptModification) bool {
	return m.DecideLiveInterceptEventWithModification(id, LiveInterceptDecisionAccept, modification)
}

// DiscardLiveInterceptEvent blocks one pending event.
func (m *Manager) DiscardLiveInterceptEvent(id uint64) bool {
	return m.DecideLiveInterceptEvent(id, LiveInterceptDecisionDiscard)
}

func (m *Manager) liveShouldInterceptLocked(phase, provider string) bool {
	settings := NormalizeLiveInterceptSettings(m.liveSettings)
	if !settings.Enabled {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case PhaseRequest:
		if !settings.InterceptRequest {
			return false
		}
	case PhaseResponse:
		if !settings.InterceptResponse {
			return false
		}
	default:
		return false
	}
	return liveInterceptProviderMatches(settings.Providers, provider)
}

func (m *Manager) removeLiveInterceptEvent(id uint64) {
	if m == nil || id == 0 {
		return
	}
	m.liveMu.Lock()
	defer m.liveMu.Unlock()
	for i, event := range m.liveEvents {
		if event != nil && event.id == id {
			m.liveEvents = append(m.liveEvents[:i], m.liveEvents[i+1:]...)
			return
		}
	}
}

func (event *liveInterceptEvent) release() {
	event.decide(LiveInterceptDecisionRelease, LiveInterceptModification{})
}

func (event *liveInterceptEvent) decide(decision LiveInterceptDecision, modification LiveInterceptModification) {
	if event == nil {
		return
	}
	result := normalizeLiveInterceptResult(LiveInterceptResult{
		Decision:     decision,
		Modification: modification,
	})
	if result.Decision == "" {
		result.Decision = LiveInterceptDecisionRelease
	}
	event.once.Do(func() { event.decision <- result })
}

func (event *liveInterceptEvent) view() LiveInterceptEventView {
	if event == nil {
		return LiveInterceptEventView{}
	}
	return LiveInterceptEventView{
		ID:        event.id,
		Phase:     event.phase,
		Provider:  event.provider,
		CreatedAt: event.createdAt,
		Entry:     cloneEntry(event.entry),
	}
}

func normalizeLiveInterceptDecision(decision LiveInterceptDecision) LiveInterceptDecision {
	switch decision {
	case LiveInterceptDecisionAccept,
		LiveInterceptDecisionDiscard,
		LiveInterceptDecisionRelease,
		LiveInterceptDecisionTimeout:
		return decision
	default:
		return ""
	}
}

func normalizeLiveInterceptResult(result LiveInterceptResult) LiveInterceptResult {
	result.Decision = normalizeLiveInterceptDecision(result.Decision)
	if result.Decision != LiveInterceptDecisionAccept {
		result.Modification = LiveInterceptModification{}
		return result
	}
	result.Modification = cloneLiveInterceptModification(result.Modification)
	return result
}

func cloneLiveInterceptModification(modification LiveInterceptModification) LiveInterceptModification {
	out := LiveInterceptModification{
		Body:    modification.Body,
		BodySet: modification.BodySet,
	}
	if modification.Headers != nil {
		out.Headers = make(map[string][]string, len(modification.Headers))
		for key, values := range modification.Headers {
			out.Headers[key] = append([]string(nil), values...)
		}
	}
	return out
}

func liveInterceptSelectionChanged(old, next LiveInterceptSettings) bool {
	if old.InterceptRequest != next.InterceptRequest || old.InterceptResponse != next.InterceptResponse {
		return true
	}
	if len(old.Providers) != len(next.Providers) {
		return true
	}
	for i := range old.Providers {
		if !strings.EqualFold(old.Providers[i], next.Providers[i]) {
			return true
		}
	}
	return false
}

func liveInterceptProviderMatches(providers []string, provider string) bool {
	providers = normalizeLiveInterceptProviders(providers)
	if len(providers) == 0 {
		return true
	}
	provider = strings.TrimSpace(provider)
	if provider == "" {
		return false
	}
	for _, candidate := range providers {
		if candidate == "*" || strings.EqualFold(candidate, provider) {
			return true
		}
	}
	return false
}

func normalizeLiveInterceptProviders(providers []string) []string {
	if len(providers) == 0 {
		return nil
	}
	out := make([]string, 0, len(providers))
	seen := make(map[string]struct{}, len(providers))
	for _, provider := range providers {
		for _, item := range strings.FieldsFunc(provider, func(r rune) bool { return r == ',' || r == '\n' || r == '\t' || r == ' ' }) {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if item == "*" {
				return []string{"*"}
			}
			key := strings.ToLower(item)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func normalizeLiveInterceptTimeout(seconds int) int {
	if seconds <= 0 {
		return DefaultLiveInterceptTimeoutSeconds
	}
	if seconds > maxLiveInterceptTimeoutSeconds {
		return maxLiveInterceptTimeoutSeconds
	}
	return seconds
}

func cloneEntry(entry *Entry) *Entry {
	if entry == nil {
		return nil
	}
	out := *entry
	out.ReqHeaders = cloneHeaderMap(entry.ReqHeaders)
	out.RespHeaders = cloneHeaderMap(entry.RespHeaders)
	out.UpstreamRespHeaders = cloneHeaderMap(entry.UpstreamRespHeaders)
	out.Findings = append([]Detection(nil), entry.Findings...)
	if entry.Provenance != nil {
		prov := *entry.Provenance
		prov.MaliciousPatterns = append([]string(nil), entry.Provenance.MaliciousPatterns...)
		out.Provenance = &prov
	}
	return &out
}

func cloneHeaderMap(headers map[string][]string) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string][]string, len(headers))
	for key, values := range headers {
		out[key] = append([]string(nil), values...)
	}
	return out
}
