package provenance

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileShadowReplayEvidenceStoreEncryptsAndLoadsEvidence(t *testing.T) {
	dir := t.TempDir()
	store, err := NewEncryptedFileShadowReplayEvidenceStore(dir, "test-evidence-key")
	if err != nil {
		t.Fatalf("NewEncryptedFileShadowReplayEvidenceStore returned error: %v", err)
	}
	requestBody := []byte(`{"model":"test","messages":[{"role":"user","content":"client secret token"}]}`)
	originalBody := []byte(`{"object":"unexpected","message":"upstream leaked secret"}`)
	job := shadowReplayJobForTest(t, requestBody, originalBody)
	evidence := ShadowReplayEvidence{
		Method:                 http.MethodPost,
		Path:                   "/v1/chat/completions",
		Header:                 http.Header{"Content-Type": []string{"application/json"}},
		RequestBody:            requestBody,
		RequestBodyDigest:      BodyDigest(requestBody),
		OriginalStatusCode:     http.StatusOK,
		OriginalResponseHeader: http.Header{"Content-Type": []string{"application/json"}},
		OriginalResponseBody:   originalBody,
		OriginalResponseDigest: BodyDigest(originalBody),
	}

	if errSave := store.Save(context.Background(), job, evidence); errSave != nil {
		t.Fatalf("Save returned error: %v", errSave)
	}
	files, errReadDir := os.ReadDir(dir)
	if errReadDir != nil {
		t.Fatalf("read evidence dir: %v", errReadDir)
	}
	if len(files) != 1 {
		t.Fatalf("evidence files = %d, want 1", len(files))
	}
	encoded, errRead := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if errRead != nil {
		t.Fatalf("read evidence file: %v", errRead)
	}
	for _, leaked := range []string{"client secret token", "upstream leaked secret", string(requestBody), string(originalBody)} {
		if strings.Contains(string(encoded), leaked) {
			t.Fatalf("encrypted evidence leaked plaintext %q in %s", leaked, encoded)
		}
	}

	loadedJob, loadedEvidence, ok, errLoad := store.Load(context.Background(), job.JobID)
	if errLoad != nil {
		t.Fatalf("Load returned error: %v", errLoad)
	}
	if !ok {
		t.Fatal("Load did not find stored evidence")
	}
	if loadedJob.JobID != job.JobID || string(loadedEvidence.RequestBody) != string(requestBody) || string(loadedEvidence.OriginalResponseBody) != string(originalBody) {
		t.Fatalf("loaded evidence mismatch: job=%#v evidence=%#v", loadedJob, loadedEvidence)
	}

	status, ok, errStatus := store.Status(context.Background(), job.JobID)
	if errStatus != nil {
		t.Fatalf("Status returned error: %v", errStatus)
	}
	if !ok {
		t.Fatal("Status did not find stored evidence")
	}
	if status.JobID != job.JobID || status.RequestBodyDigest != BodyDigest(requestBody) || status.OriginalResponseDigest != BodyDigest(originalBody) {
		t.Fatalf("unexpected evidence status: %#v", status)
	}
	if status.Algorithm == "" || status.EnvelopeSchemaVersion != ShadowReplayEvidenceEnvelopeSchemaVersion || status.StoredAt.IsZero() {
		t.Fatalf("incomplete evidence status: %#v", status)
	}
}

func TestFileShadowReplayEvidenceStoreRejectsWrongKey(t *testing.T) {
	dir := t.TempDir()
	store, err := NewEncryptedFileShadowReplayEvidenceStore(dir, "correct-key")
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	requestBody := []byte(`{"model":"test"}`)
	originalBody := []byte(`{"object":"unexpected"}`)
	job := shadowReplayJobForTest(t, requestBody, originalBody)
	if errSave := store.Save(context.Background(), job, ShadowReplayEvidence{
		Method:                 http.MethodPost,
		Path:                   "/v1/chat/completions",
		RequestBody:            requestBody,
		RequestBodyDigest:      BodyDigest(requestBody),
		OriginalStatusCode:     http.StatusOK,
		OriginalResponseBody:   originalBody,
		OriginalResponseDigest: BodyDigest(originalBody),
	}); errSave != nil {
		t.Fatalf("Save returned error: %v", errSave)
	}

	wrong, errWrong := NewEncryptedFileShadowReplayEvidenceStore(dir, "wrong-key")
	if errWrong != nil {
		t.Fatalf("create wrong-key store: %v", errWrong)
	}
	_, _, _, errLoad := wrong.Load(context.Background(), job.JobID)
	if errLoad == nil {
		t.Fatal("Load with wrong key succeeded")
	}
}
