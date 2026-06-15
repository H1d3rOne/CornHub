package provenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"sync"
)

const UpstreamResponseDigestGinKey = "security.provenance.upstream_response_digest_recorder"
const UpstreamRawResponseDigestGinKey = "security.provenance.upstream_raw_response_digest_recorder"

type upstreamResponseDigestRecorderKey struct{}
type upstreamRawResponseDigestRecorderKey struct{}

// DigestRecorder keeps a thread-safe rolling SHA-256 digest for response bytes.
type DigestRecorder struct {
	mu         sync.Mutex
	hash       hash.Hash
	writes     int64
	maxCapture int
	captured   []byte
	truncated  bool
}

// NewDigestRecorder creates a rolling digest recorder.
func NewDigestRecorder() *DigestRecorder {
	return &DigestRecorder{hash: sha256.New()}
}

// NewBodyRecorder creates a rolling digest recorder that also keeps a bounded
// copy of the recorded bytes for traffic evidence. A non-positive maxBytes keeps
// digest-only behavior.
func NewBodyRecorder(maxBytes int) *DigestRecorder {
	recorder := NewDigestRecorder()
	if maxBytes > 0 {
		recorder.maxCapture = maxBytes
	}
	return recorder
}

// Write records a byte slice into the rolling digest.
func (r *DigestRecorder) Write(data []byte) {
	if r == nil || len(data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hash == nil {
		r.hash = sha256.New()
	}
	_, _ = r.hash.Write(data)
	r.writes += int64(len(data))
	if r.maxCapture <= 0 {
		return
	}
	remaining := r.maxCapture - len(r.captured)
	if remaining <= 0 {
		r.truncated = true
		return
	}
	if len(data) <= remaining {
		r.captured = append(r.captured, data...)
		return
	}
	r.captured = append(r.captured, data[:remaining]...)
	r.truncated = true
}

// Digest returns the public digest for recorded bytes, or an empty string if no
// bytes were recorded.
func (r *DigestRecorder) Digest() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hash == nil || r.writes == 0 {
		return ""
	}
	return "sha256:" + hex.EncodeToString(r.hash.Sum(nil))
}

// Body returns a bounded copy of the bytes recorded by a body-capable recorder
// and whether bytes were truncated. Digest-only recorders return nil, false.
func (r *DigestRecorder) Body() ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.captured) == 0 {
		return nil, r.truncated
	}
	return append([]byte(nil), r.captured...), r.truncated
}

// WithUpstreamResponseDigestRecorder attaches a recorder to an execution
// context so executors can update upstream response provenance as bytes arrive.
func WithUpstreamResponseDigestRecorder(ctx context.Context, recorder *DigestRecorder) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if recorder == nil {
		recorder = NewDigestRecorder()
	}
	return context.WithValue(ctx, upstreamResponseDigestRecorderKey{}, recorder)
}

// WithUpstreamRawResponseDigestRecorder attaches a recorder for raw upstream
// bytes read from the executor transport before line scanning or translation.
func WithUpstreamRawResponseDigestRecorder(ctx context.Context, recorder *DigestRecorder) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if recorder == nil {
		recorder = NewDigestRecorder()
	}
	return context.WithValue(ctx, upstreamRawResponseDigestRecorderKey{}, recorder)
}

// UpstreamResponseDigestRecorder returns the recorder attached to ctx, if any.
func UpstreamResponseDigestRecorder(ctx context.Context) *DigestRecorder {
	if ctx == nil {
		return nil
	}
	recorder, _ := ctx.Value(upstreamResponseDigestRecorderKey{}).(*DigestRecorder)
	return recorder
}

// UpstreamRawResponseDigestRecorder returns the raw transport recorder attached
// to ctx, if any.
func UpstreamRawResponseDigestRecorder(ctx context.Context) *DigestRecorder {
	if ctx == nil {
		return nil
	}
	recorder, _ := ctx.Value(upstreamRawResponseDigestRecorderKey{}).(*DigestRecorder)
	return recorder
}

// UpstreamResponseDigestRecorderFromValue returns value when it is a recorder.
// This is used by Gin middleware/handlers that share the recorder through
// context keys without coupling provenance to Gin.
func UpstreamResponseDigestRecorderFromValue(value any) *DigestRecorder {
	recorder, _ := value.(*DigestRecorder)
	return recorder
}

// UpstreamRawResponseDigestRecorderFromValue returns value when it is a raw
// upstream response recorder.
func UpstreamRawResponseDigestRecorderFromValue(value any) *DigestRecorder {
	recorder, _ := value.(*DigestRecorder)
	return recorder
}

// RecordUpstreamResponseBytes appends executor-observed upstream bytes to the
// recorder attached to ctx.
func RecordUpstreamResponseBytes(ctx context.Context, data []byte) {
	if recorder := UpstreamResponseDigestRecorder(ctx); recorder != nil {
		recorder.Write(data)
	}
}

// RecordUpstreamRawResponseBytes appends raw upstream bytes read by the
// executor transport before scanner tokenization.
func RecordUpstreamRawResponseBytes(ctx context.Context, data []byte) {
	if recorder := UpstreamRawResponseDigestRecorder(ctx); recorder != nil {
		recorder.Write(data)
	}
}

// WrapUpstreamRawResponseReader records every byte read from reader into the
// raw upstream response digest recorder attached to ctx.
func WrapUpstreamRawResponseReader(ctx context.Context, reader io.Reader) io.Reader {
	if reader == nil {
		return reader
	}
	recorder := UpstreamRawResponseDigestRecorder(ctx)
	if recorder == nil {
		return reader
	}
	return upstreamRawDigestReader{reader: reader, recorder: recorder}
}

// WrapUpstreamRawResponseReadCloser records every byte read from reader into
// the raw upstream response digest recorder attached to ctx, while preserving
// Close semantics for transport bodies.
func WrapUpstreamRawResponseReadCloser(ctx context.Context, reader io.ReadCloser) io.ReadCloser {
	if reader == nil {
		return reader
	}
	recorder := UpstreamRawResponseDigestRecorder(ctx)
	if recorder == nil {
		return reader
	}
	return upstreamRawDigestReadCloser{ReadCloser: reader, recorder: recorder}
}

// UpstreamResponseDigestFromContext returns the current digest attached to ctx.
func UpstreamResponseDigestFromContext(ctx context.Context) string {
	if recorder := UpstreamResponseDigestRecorder(ctx); recorder != nil {
		return recorder.Digest()
	}
	return ""
}

// UpstreamRawResponseDigestFromContext returns the raw transport digest attached
// to ctx.
func UpstreamRawResponseDigestFromContext(ctx context.Context) string {
	if recorder := UpstreamRawResponseDigestRecorder(ctx); recorder != nil {
		return recorder.Digest()
	}
	return ""
}

// UpstreamResponseDigestFromValue returns the current digest from a recorder
// stored as an opaque value.
func UpstreamResponseDigestFromValue(value any) string {
	if recorder := UpstreamResponseDigestRecorderFromValue(value); recorder != nil {
		return recorder.Digest()
	}
	return ""
}

// UpstreamRawResponseDigestFromValue returns the current raw digest from a
// recorder stored as an opaque value.
func UpstreamRawResponseDigestFromValue(value any) string {
	if recorder := UpstreamRawResponseDigestRecorderFromValue(value); recorder != nil {
		return recorder.Digest()
	}
	return ""
}

// UpstreamResponseBodyFromContext returns bounded executor-observed upstream
// response bytes from the recorder attached to ctx, if body capture is enabled.
func UpstreamResponseBodyFromContext(ctx context.Context) ([]byte, bool) {
	if recorder := UpstreamResponseDigestRecorder(ctx); recorder != nil {
		return recorder.Body()
	}
	return nil, false
}

// UpstreamRawResponseBodyFromContext returns bounded raw upstream transport
// bytes from the recorder attached to ctx, if body capture is enabled.
func UpstreamRawResponseBodyFromContext(ctx context.Context) ([]byte, bool) {
	if recorder := UpstreamRawResponseDigestRecorder(ctx); recorder != nil {
		return recorder.Body()
	}
	return nil, false
}

// UpstreamResponseBodyFromValue returns bounded executor-observed upstream
// response bytes from an opaque recorder value.
func UpstreamResponseBodyFromValue(value any) ([]byte, bool) {
	if recorder := UpstreamResponseDigestRecorderFromValue(value); recorder != nil {
		return recorder.Body()
	}
	return nil, false
}

// UpstreamRawResponseBodyFromValue returns bounded raw upstream transport bytes
// from an opaque recorder value.
func UpstreamRawResponseBodyFromValue(value any) ([]byte, bool) {
	if recorder := UpstreamRawResponseDigestRecorderFromValue(value); recorder != nil {
		return recorder.Body()
	}
	return nil, false
}

type upstreamRawDigestReader struct {
	reader   io.Reader
	recorder *DigestRecorder
}

func (r upstreamRawDigestReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.recorder.Write(p[:n])
	}
	return n, err
}

type upstreamRawDigestReadCloser struct {
	io.ReadCloser
	recorder *DigestRecorder
}

func (r upstreamRawDigestReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.recorder.Write(p[:n])
	}
	return n, err
}
