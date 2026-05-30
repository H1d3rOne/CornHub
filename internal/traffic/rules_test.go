package traffic

import (
	"net/http"
	"testing"
)

func TestRuleMatches(t *testing.T) {
	r := Rule{Enabled: true, Phase: PhaseRequest, MatchPath: `^/v1/chat`, MatchMethod: "POST"}
	if !r.matches(PhaseRequest, "/v1/chat/completions", "POST") {
		t.Fatal("expected match")
	}
	if r.matches(PhaseResponse, "/v1/chat/completions", "POST") {
		t.Fatal("phase mismatch should not match")
	}
	if r.matches(PhaseRequest, "/v1/models", "POST") {
		t.Fatal("path mismatch should not match")
	}
	if r.matches(PhaseRequest, "/v1/chat/completions", "GET") {
		t.Fatal("method mismatch should not match")
	}
}

func TestRuleMatchesEmptyIsWildcard(t *testing.T) {
	r := Rule{Enabled: true, Phase: PhaseRequest}
	if !r.matches(PhaseRequest, "/anything", "DELETE") {
		t.Fatal("empty path/method should match any")
	}
}

func TestRuleDisabledNeverMatches(t *testing.T) {
	r := Rule{Enabled: false, Phase: PhaseRequest}
	if r.matches(PhaseRequest, "/x", "GET") {
		t.Fatal("disabled rule must not match")
	}
}

func TestRuleInvalidRegexSkipped(t *testing.T) {
	r := Rule{Enabled: true, Phase: PhaseRequest, MatchPath: "("}
	if r.matches(PhaseRequest, "/x", "GET") {
		t.Fatal("invalid regex rule must be skipped")
	}
}

func TestRewriteBody(t *testing.T) {
	r := Rule{BodyPattern: `"model":"x"`, BodyReplace: `"model":"y"`}
	r.compile()
	out, changed := r.rewriteBody([]byte(`{"model":"x"}`))
	if !changed || string(out) != `{"model":"y"}` {
		t.Fatalf("expected rewrite, got %q changed=%v", out, changed)
	}
	_, changed = r.rewriteBody([]byte(`{"model":"z"}`))
	if changed {
		t.Fatal("no match should report no change")
	}
}

func TestApplyHeaders(t *testing.T) {
	r := Rule{SetHeaders: map[string]string{"X-Test": "1"}, RemoveHeaders: []string{"X-Drop"}}
	h := http.Header{}
	h.Set("X-Drop", "v")
	if !r.applyHeaders(h) {
		t.Fatal("expected change")
	}
	if h.Get("X-Test") != "1" {
		t.Fatal("set header missing")
	}
	if h.Get("X-Drop") != "" {
		t.Fatal("remove header not removed")
	}
}

func TestManagerApplyRequestAndRecord(t *testing.T) {
	m := NewManager()
	m.SetConfig(Config{
		Enabled:    true,
		MaxEntries: 2,
		Rules: []Rule{
			{Enabled: true, Phase: PhaseRequest, BodyPattern: "a", BodyReplace: "b"},
		},
	}, "")
	body, changed := m.ApplyRequest("/v1/x", "POST", nil, []byte("aaa"))
	if !changed || string(body) != "bbb" {
		t.Fatalf("expected request rewrite, got %q", body)
	}

	for i := 0; i < 3; i++ {
		m.Record(&Entry{ID: m.NextID()})
	}
	entries := m.Entries(0, 0)
	if len(entries) != 2 {
		t.Fatalf("ring buffer should cap at 2, got %d", len(entries))
	}
	if entries[len(entries)-1].ID != 3 {
		t.Fatalf("expected newest id 3, got %d", entries[len(entries)-1].ID)
	}
}

func TestManagerEntriesAfter(t *testing.T) {
	m := NewManager()
	m.SetConfig(Config{Enabled: true, MaxEntries: 10}, "")
	for i := 0; i < 3; i++ {
		m.Record(&Entry{ID: m.NextID()})
	}
	got := m.Entries(0, 1)
	if len(got) != 2 {
		t.Fatalf("expected 2 entries after id 1, got %d", len(got))
	}
}

func TestManagerApplyChunk(t *testing.T) {
	m := NewManager()
	m.SetConfig(Config{Enabled: true, Rules: []Rule{
		{Enabled: true, Phase: PhaseResponse, BodyPattern: "foo", BodyReplace: "bar"},
	}}, "")
	out, changed := m.ApplyChunk("/v1/x", "POST", []byte("data: foo\n"))
	if !changed || string(out) != "data: bar\n" {
		t.Fatalf("expected chunk rewrite, got %q", out)
	}
}
