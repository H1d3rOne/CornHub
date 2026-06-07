package provenance

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileShadowReplayResultStorePersistsDigestOnlyResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultShadowReplayResultsFileName)
	store, err := NewFileShadowReplayResultStore(path)
	if err != nil {
		t.Fatalf("NewFileShadowReplayResultStore returned error: %v", err)
	}

	first := ShadowReplayResult{
		JobID:                "job-1",
		Status:               ShadowReplayStatusCompleted,
		Route:                ShadowReplayRouteDirectProvider,
		Provider:             "direct",
		Reason:               "semantic risk labels match",
		RequestBodyDigest:    "sha256:req",
		ReplayResponseDigest: "sha256:replay",
		Diverged:             false,
	}
	second := ShadowReplayResult{
		JobID:        "job-2",
		Status:       ShadowReplayStatusCompleted,
		Route:        ShadowReplayRouteTrustedBackup,
		Provider:     "backup",
		Reason:       "semantic risk labels diverged",
		ErrorMessage: "Authorization: Bearer sk-live-secret",
		Diverged:     true,
	}

	if errSave := store.Save(context.Background(), first); errSave != nil {
		t.Fatalf("save first result: %v", errSave)
	}
	if errSave := store.Save(context.Background(), second); errSave != nil {
		t.Fatalf("save second result: %v", errSave)
	}

	got, ok, errGet := store.Get(context.Background(), "job-2")
	if errGet != nil {
		t.Fatalf("get result: %v", errGet)
	}
	if !ok || got.JobID != "job-2" || !got.Diverged {
		t.Fatalf("unexpected result: ok=%v result=%#v", ok, got)
	}
	if strings.Contains(got.ErrorMessage, "sk-live-secret") {
		t.Fatalf("stored error message leaked secret: %q", got.ErrorMessage)
	}

	diverged := true
	list, errList := store.List(context.Background(), ShadowReplayResultListOptions{Limit: 1, Diverged: &diverged})
	if errList != nil {
		t.Fatalf("list results: %v", errList)
	}
	if len(list) != 1 || list[0].JobID != "job-2" {
		t.Fatalf("list = %#v, want newest diverged job-2", list)
	}

	data, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("read result file: %v", errRead)
	}
	if strings.Contains(string(data), "sk-live-secret") {
		t.Fatalf("result file leaked secret: %s", data)
	}
}
