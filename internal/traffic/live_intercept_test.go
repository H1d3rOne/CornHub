package traffic

import (
	"context"
	"testing"
	"time"
)

func TestLiveInterceptDisabledDoesNotHold(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:          false,
		InterceptRequest: true,
		TimeoutSeconds:   60,
	})

	if !mgr.WaitLiveIntercept(context.Background(), PhaseRequest, "openai", &Entry{Path: "/v1/chat/completions"}) {
		t.Fatal("disabled live intercept should pass immediately")
	}
	if events := mgr.LiveInterceptEvents(0, 10); len(events) != 0 {
		t.Fatalf("disabled live intercept events = %#v, want none", events)
	}
}

func TestLiveInterceptAcceptReleasesRequest(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:          true,
		InterceptRequest: true,
		Providers:        []string{"openai"},
		TimeoutSeconds:   60,
	})

	done := make(chan bool, 1)
	go func() {
		done <- mgr.WaitLiveIntercept(context.Background(), PhaseRequest, "OPENAI", &Entry{
			Method:   "POST",
			Path:     "/v1/chat/completions",
			Provider: "OPENAI",
		})
	}()

	event := waitForLiveInterceptEvent(t, mgr)
	if event.Phase != PhaseRequest || event.Provider != "OPENAI" || event.Entry == nil {
		t.Fatalf("event = %#v, want request provider with entry", event)
	}
	if !mgr.AcceptLiveInterceptEvent(event.ID) {
		t.Fatalf("AcceptLiveInterceptEvent(%d) returned false", event.ID)
	}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("accepted live intercept returned false")
		}
	case <-time.After(time.Second):
		t.Fatal("accepted live intercept did not release")
	}
}

func TestLiveInterceptProviderFilter(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:           true,
		Providers:         []string{"openai"},
		InterceptRequest:  true,
		InterceptResponse: true,
		TimeoutSeconds:    60,
	})

	if !mgr.WaitLiveIntercept(context.Background(), PhaseRequest, "claude", &Entry{Provider: "claude"}) {
		t.Fatal("non-matching provider should pass immediately")
	}
	if events := mgr.LiveInterceptEvents(0, 10); len(events) != 0 {
		t.Fatalf("non-matching provider events = %#v, want none", events)
	}
	if !mgr.ShouldLiveIntercept(PhaseResponse, "OPENAI") {
		t.Fatal("provider matching should be case-insensitive")
	}
	if mgr.ShouldLiveIntercept(PhaseResponse, "") {
		t.Fatal("specific provider settings should not match an unknown provider")
	}
}

func TestLiveInterceptAllProvidersCanHoldUnknownProvider(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:          true,
		Providers:        nil,
		InterceptRequest: true,
		TimeoutSeconds:   60,
	})

	done := make(chan bool, 1)
	go func() {
		done <- mgr.WaitLiveIntercept(context.Background(), PhaseRequest, "", &Entry{Path: "/v1/responses"})
	}()

	event := waitForLiveInterceptEvent(t, mgr)
	if event.Provider != "" {
		t.Fatalf("unknown provider label = %q, want empty", event.Provider)
	}
	if !mgr.AcceptLiveInterceptEvent(event.ID) {
		t.Fatalf("AcceptLiveInterceptEvent(%d) returned false", event.ID)
	}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("accepted all-provider live intercept returned false")
		}
	case <-time.After(time.Second):
		t.Fatal("all-provider live intercept did not release")
	}
}

func TestLiveInterceptDiscardReleasesWithDiscardDecision(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:          true,
		Providers:        []string{"openai"},
		InterceptRequest: true,
		TimeoutSeconds:   60,
	})

	done := make(chan LiveInterceptDecision, 1)
	go func() {
		done <- mgr.WaitLiveInterceptDecision(context.Background(), PhaseRequest, "openai", &Entry{Provider: "openai"})
	}()

	event := waitForLiveInterceptEvent(t, mgr)
	if !mgr.DiscardLiveInterceptEvent(event.ID) {
		t.Fatalf("DiscardLiveInterceptEvent(%d) returned false", event.ID)
	}
	select {
	case decision := <-done:
		if decision != LiveInterceptDecisionDiscard {
			t.Fatalf("decision = %q, want %q", decision, LiveInterceptDecisionDiscard)
		}
	case <-time.After(time.Second):
		t.Fatal("discarded live intercept did not release")
	}
}

func TestLiveInterceptAcceptCanReturnModification(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:          true,
		Providers:        []string{"openai"},
		InterceptRequest: true,
		TimeoutSeconds:   60,
	})

	done := make(chan LiveInterceptResult, 1)
	go func() {
		done <- mgr.WaitLiveInterceptResult(context.Background(), PhaseRequest, "openai", &Entry{Provider: "openai"})
	}()

	event := waitForLiveInterceptEvent(t, mgr)
	modification := LiveInterceptModification{
		Headers: map[string][]string{"X-Edited": {"yes"}},
		Body:    `{"model":"edited"}`,
		BodySet: true,
	}
	if !mgr.AcceptLiveInterceptEventWithModification(event.ID, modification) {
		t.Fatalf("AcceptLiveInterceptEventWithModification(%d) returned false", event.ID)
	}
	select {
	case result := <-done:
		if result.Decision != LiveInterceptDecisionAccept {
			t.Fatalf("decision = %q, want %q", result.Decision, LiveInterceptDecisionAccept)
		}
		if result.Modification.Body != modification.Body || !result.Modification.BodySet {
			t.Fatalf("modification body = %#v, want %#v", result.Modification, modification)
		}
		if got := result.Modification.Headers["X-Edited"]; len(got) != 1 || got[0] != "yes" {
			t.Fatalf("modification headers = %#v, want X-Edited yes", result.Modification.Headers)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted live intercept with modification did not release")
	}
}

func TestLiveInterceptSettingsChangeReleasesPending(t *testing.T) {
	mgr := NewManager()
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{
		Enabled:          true,
		Providers:        []string{"openai"},
		InterceptRequest: true,
		TimeoutSeconds:   60,
	})

	done := make(chan bool, 1)
	go func() {
		done <- mgr.WaitLiveIntercept(context.Background(), PhaseRequest, "openai", &Entry{Provider: "openai"})
	}()

	_ = waitForLiveInterceptEvent(t, mgr)
	mgr.SetLiveInterceptSettings(LiveInterceptSettings{Enabled: false})
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("settings release should let the request continue")
		}
	case <-time.After(time.Second):
		t.Fatal("settings change did not release pending live intercept")
	}
	if events := mgr.LiveInterceptEvents(0, 10); len(events) != 0 {
		t.Fatalf("events after settings release = %#v, want none", events)
	}
}

func waitForLiveInterceptEvent(t *testing.T, mgr *Manager) LiveInterceptEventView {
	t.Helper()
	deadline := time.After(time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for live intercept event")
		case <-tick.C:
			events := mgr.LiveInterceptEvents(0, 10)
			if len(events) > 0 {
				return events[0]
			}
		}
	}
}
