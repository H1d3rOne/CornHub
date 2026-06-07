package helps

import (
	"bufio"
	"context"
	"io"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
)

// NewUpstreamRawResponseScanner creates a scanner that records byte-for-byte
// raw upstream transport reads into the provenance recorder attached to ctx.
func NewUpstreamRawResponseScanner(ctx context.Context, reader io.Reader) *bufio.Scanner {
	return bufio.NewScanner(provenance.WrapUpstreamRawResponseReader(ctx, reader))
}

// WrapUpstreamRawResponseReadCloser records raw upstream transport reads while
// preserving Close semantics for response bodies that are decoded before use.
func WrapUpstreamRawResponseReadCloser(ctx context.Context, reader io.ReadCloser) io.ReadCloser {
	return provenance.WrapUpstreamRawResponseReadCloser(ctx, reader)
}

// ReadAllUpstreamRawResponse reads a complete upstream response body while
// recording byte-for-byte raw transport reads into the provenance recorder
// attached to ctx.
func ReadAllUpstreamRawResponse(ctx context.Context, reader io.Reader) ([]byte, error) {
	return io.ReadAll(provenance.WrapUpstreamRawResponseReader(ctx, reader))
}
