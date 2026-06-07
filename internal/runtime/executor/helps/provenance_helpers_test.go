package helps

import (
	"context"
	"strings"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/security/provenance"
)

func TestReadAllUpstreamRawResponseRecordsDigest(t *testing.T) {
	recorder := provenance.NewDigestRecorder()
	ctx := provenance.WithUpstreamRawResponseDigestRecorder(context.Background(), recorder)

	data, err := ReadAllUpstreamRawResponse(ctx, strings.NewReader("raw upstream body"))
	if err != nil {
		t.Fatalf("ReadAllUpstreamRawResponse returned error: %v", err)
	}
	expected := provenance.BodyDigest(data)
	if got := provenance.UpstreamRawResponseDigestFromContext(ctx); got != expected {
		t.Fatalf("raw digest = %q, want %q", got, expected)
	}
}
