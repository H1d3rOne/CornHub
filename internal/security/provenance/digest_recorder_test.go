package provenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

func TestDigestRecorderRecordsUpstreamBytesFromContext(t *testing.T) {
	recorder := NewDigestRecorder()
	ctx := WithUpstreamResponseDigestRecorder(context.Background(), recorder)

	RecordUpstreamResponseBytes(ctx, []byte("data: one\n\n"))
	RecordUpstreamResponseBytes(ctx, []byte("data: two\n\n"))

	sum := sha256.Sum256([]byte("data: one\n\ndata: two\n\n"))
	expected := "sha256:" + hex.EncodeToString(sum[:])
	if got := UpstreamResponseDigestFromContext(ctx); got != expected {
		t.Fatalf("digest = %q, want %q", got, expected)
	}
	if got := UpstreamResponseDigestFromValue(recorder); got != expected {
		t.Fatalf("value digest = %q, want %q", got, expected)
	}
}

func TestRawDigestReaderRecordsByteForByteReads(t *testing.T) {
	recorder := NewDigestRecorder()
	ctx := WithUpstreamRawResponseDigestRecorder(context.Background(), recorder)
	reader := WrapUpstreamRawResponseReader(ctx, strings.NewReader("data: one\n\ndata: two\n\n"))

	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll returned error: %v", err)
	}
	expected := BodyDigest(data)
	if got := UpstreamRawResponseDigestFromContext(ctx); got != expected {
		t.Fatalf("raw digest = %q, want %q", got, expected)
	}
	if got := UpstreamRawResponseDigestFromValue(recorder); got != expected {
		t.Fatalf("raw value digest = %q, want %q", got, expected)
	}
}

func TestRawDigestReadCloserRecordsAndCloses(t *testing.T) {
	recorder := NewDigestRecorder()
	ctx := WithUpstreamRawResponseDigestRecorder(context.Background(), recorder)
	closed := false
	reader := WrapUpstreamRawResponseReadCloser(ctx, closeTracker{
		Reader: strings.NewReader("raw transport bytes"),
		close:  func() { closed = true },
	})

	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll returned error: %v", err)
	}
	if errClose := reader.Close(); errClose != nil {
		t.Fatalf("Close returned error: %v", errClose)
	}
	if !closed {
		t.Fatal("wrapped reader did not close the underlying body")
	}
	expected := BodyDigest(data)
	if got := UpstreamRawResponseDigestFromContext(ctx); got != expected {
		t.Fatalf("raw digest = %q, want %q", got, expected)
	}
}

func TestBodyRecorderKeepsBoundedUpstreamBody(t *testing.T) {
	recorder := NewBodyRecorder(8)
	ctx := WithUpstreamResponseDigestRecorder(context.Background(), recorder)

	RecordUpstreamResponseBytes(ctx, []byte("hello"))
	RecordUpstreamResponseBytes(ctx, []byte("-world"))

	body, truncated := UpstreamResponseBodyFromContext(ctx)
	if string(body) != "hello-wo" || !truncated {
		t.Fatalf("body = %q truncated=%v, want bounded truncated body", string(body), truncated)
	}
	if got := UpstreamResponseDigestFromContext(ctx); got != BodyDigest([]byte("hello-world")) {
		t.Fatalf("digest = %q, want full-body digest", got)
	}
	valueBody, valueTruncated := UpstreamResponseBodyFromValue(recorder)
	if string(valueBody) != string(body) || valueTruncated != truncated {
		t.Fatalf("value body = %q truncated=%v, want %q/%v", string(valueBody), valueTruncated, string(body), truncated)
	}
}

type closeTracker struct {
	io.Reader
	close func()
}

func (c closeTracker) Close() error {
	if c.close != nil {
		c.close()
	}
	return nil
}
