package provenance

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"testing"
	"time"
)

func TestVerifyResponseAcceptsSignedRelayHeaders(t *testing.T) {
	pub, priv, errKey := ed25519.GenerateKey(nil)
	if errKey != nil {
		t.Fatalf("generate key: %v", errKey)
	}
	now := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	requestDigest := BodyDigest([]byte(`{"model":"gpt-test","messages":[]}`))
	responseBody := []byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	responseDigest := BodyDigest(responseBody)
	header := signedRelayHeader(t, priv, RelaySigningContext{
		Method:         http.MethodPost,
		Path:           "/v1/chat/completions",
		RequestDigest:  requestDigest,
		ResponseDigest: responseDigest,
		Provider:       "openai",
		Model:          "gpt-test",
		Timestamp:      now.Format(time.RFC3339Nano),
		Nonce:          "nonce-1",
	})
	header.Set("Content-Type", "application/json")
	header.Set("X-Request-Id", "req_123")

	result := VerifyResponse(VerifyOptions{
		Path:               "/v1/chat/completions",
		Method:             http.MethodPost,
		Provider:           "openai",
		StatusCode:         http.StatusOK,
		Header:             header,
		Body:               responseBody,
		RequestBodyDigest:  requestDigest,
		ResponseBodyDigest: responseDigest,
		ResolvedModel:      "gpt-test",
		Relay: RelayVerifyOptions{
			PublicKeys: []RelayPublicKey{{KeyID: "relay-test", PublicKey: base64.StdEncoding.EncodeToString(pub)}},
			Now:        now,
		},
	})
	if result.RelaySignatureStatus != RelaySignatureStatusVerified {
		t.Fatalf("relay status = %q (%s), want verified", result.RelaySignatureStatus, result.RelaySignatureMessage)
	}
	if result.OriginConfidence != OriginConfidenceHigh {
		t.Fatalf("origin confidence = %q", result.OriginConfidence)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("unexpected findings: %#v", result.Findings)
	}
}

func TestVerifyResponseFlagsSignedRelayDigestMismatch(t *testing.T) {
	pub, priv, errKey := ed25519.GenerateKey(nil)
	if errKey != nil {
		t.Fatalf("generate key: %v", errKey)
	}
	now := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	requestDigest := BodyDigest([]byte(`{"model":"gpt-test","messages":[]}`))
	responseBody := []byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	relayResponseDigest := BodyDigest([]byte(`{"tampered":false}`))
	header := signedRelayHeader(t, priv, RelaySigningContext{
		Method:         http.MethodPost,
		Path:           "/v1/chat/completions",
		RequestDigest:  requestDigest,
		ResponseDigest: relayResponseDigest,
		Provider:       "openai",
		Model:          "gpt-test",
		Timestamp:      now.Format(time.RFC3339Nano),
		Nonce:          "nonce-2",
	})
	header.Set("Content-Type", "application/json")
	header.Set("X-Request-Id", "req_123")

	result := VerifyResponse(VerifyOptions{
		Path:               "/v1/chat/completions",
		Method:             http.MethodPost,
		Provider:           "openai",
		StatusCode:         http.StatusOK,
		Header:             header,
		Body:               responseBody,
		RequestBodyDigest:  requestDigest,
		ResponseBodyDigest: BodyDigest(responseBody),
		ResolvedModel:      "gpt-test",
		Relay: RelayVerifyOptions{
			PublicKeys: []RelayPublicKey{{KeyID: "relay-test", PublicKey: base64.StdEncoding.EncodeToString(pub)}},
			Now:        now,
		},
	})
	if result.RelaySignatureStatus != RelaySignatureStatusDigestMismatch {
		t.Fatalf("relay status = %q (%s), want digest_mismatch", result.RelaySignatureStatus, result.RelaySignatureMessage)
	}
	if result.OriginConfidence != OriginConfidenceLow {
		t.Fatalf("origin confidence = %q, want low", result.OriginConfidence)
	}
	if !hasFinding(result.Findings, RuleUpstreamTamperSuspected) {
		t.Fatalf("expected tamper finding, got %#v", result.Findings)
	}
	if result.ShadowReplay == nil {
		t.Fatal("expected relay digest mismatch to queue shadow replay")
	}
	if result.ShadowReplay.RoutePreference != ShadowReplayRouteDirectProvider {
		t.Fatalf("shadow replay route = %q, want direct provider", result.ShadowReplay.RoutePreference)
	}
	if !hasReplayReason(result.ShadowReplay, "relay_signature_failure") || !hasReplayReason(result.ShadowReplay, RuleUpstreamTamperSuspected) {
		t.Fatalf("shadow replay reasons = %#v", result.ShadowReplay.ReasonCodes)
	}
	for _, finding := range result.Findings {
		if finding.RuleName == RuleUpstreamTamperSuspected && finding.Metadata["shadow_replay_job_id"] != result.ShadowReplay.JobID {
			t.Fatalf("tamper finding missing shadow replay metadata: %#v", finding.Metadata)
		}
	}
}

func TestVerifyResponseChecksRelayDigestBeforeLocalRewrite(t *testing.T) {
	pub, priv, errKey := ed25519.GenerateKey(nil)
	if errKey != nil {
		t.Fatalf("generate key: %v", errKey)
	}
	now := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	requestDigest := BodyDigest([]byte(`{"model":"gpt-test","messages":[]}`))
	translatedBody := []byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	finalBody := []byte(`{"error":{"message":"response blocked by guard injection rule","type":"guard_injection_blocked"}}`)
	translatedDigest := BodyDigest(translatedBody)
	header := signedRelayHeader(t, priv, RelaySigningContext{
		Method:         http.MethodPost,
		Path:           "/v1/chat/completions",
		RequestDigest:  requestDigest,
		ResponseDigest: translatedDigest,
		Provider:       "openai",
		Model:          "gpt-test",
		Timestamp:      now.Format(time.RFC3339Nano),
		Nonce:          "nonce-local-rewrite",
	})
	header.Set("Content-Type", "application/json")

	result := VerifyResponse(VerifyOptions{
		Path:                     "/v1/chat/completions",
		Method:                   http.MethodPost,
		Provider:                 "openai",
		StatusCode:               http.StatusOK,
		Header:                   header,
		Body:                     translatedBody,
		RequestBodyDigest:        requestDigest,
		ResponseBodyDigest:       BodyDigest(finalBody),
		TranslatedResponseDigest: translatedDigest,
		ResolvedModel:            "gpt-test",
		Relay: RelayVerifyOptions{
			PublicKeys: []RelayPublicKey{{KeyID: "relay-test", PublicKey: base64.StdEncoding.EncodeToString(pub)}},
			Now:        now,
		},
	})
	if result.RelaySignatureStatus != RelaySignatureStatusVerified {
		t.Fatalf("relay status = %q (%s), want verified", result.RelaySignatureStatus, result.RelaySignatureMessage)
	}
	if result.ResponseBodyDigest == result.TranslatedResponseDigest {
		t.Fatalf("test setup should use distinct final and translated digests")
	}
}

func TestVerifySignedRelayRejectsNonceReplay(t *testing.T) {
	pub, priv, errKey := ed25519.GenerateKey(nil)
	if errKey != nil {
		t.Fatalf("generate key: %v", errKey)
	}
	now := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	ctx := RelaySigningContext{
		Method:         http.MethodPost,
		Path:           "/v1/chat/completions",
		RequestDigest:  BodyDigest([]byte(`{"model":"gpt-test"}`)),
		ResponseDigest: BodyDigest([]byte(`{"ok":true}`)),
		Provider:       "openai",
		Model:          "gpt-test",
		Timestamp:      now.Format(time.RFC3339Nano),
		Nonce:          "nonce-replay",
	}
	header := signedRelayHeader(t, priv, ctx)
	cache := NewRelayNonceCache()
	opts := RelayVerifyOptions{
		PublicKeys:  []RelayPublicKey{{KeyID: "relay-test", PublicKey: base64.StdEncoding.EncodeToString(pub)}},
		NonceStore:  cache,
		NonceWindow: time.Minute,
		Now:         now,
	}
	first := VerifySignedRelay(header, ctx, opts)
	if first.Status != RelaySignatureStatusVerified {
		t.Fatalf("first status = %q (%s), want verified", first.Status, first.Message)
	}
	second := VerifySignedRelay(header, ctx, opts)
	if second.Status != RelaySignatureStatusReplay {
		t.Fatalf("second status = %q (%s), want replay", second.Status, second.Message)
	}
}

func signedRelayHeader(t *testing.T, priv ed25519.PrivateKey, ctx RelaySigningContext) http.Header {
	t.Helper()
	if ctx.Timestamp == "" {
		ctx.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ctx.Nonce == "" {
		ctx.Nonce = "nonce"
	}
	signature := ed25519.Sign(priv, RelaySigningPayload(ctx))
	header := http.Header{}
	header.Set(RelayHeaderRequestDigest, ctx.RequestDigest)
	header.Set(RelayHeaderResponseDigest, ctx.ResponseDigest)
	header.Set(RelayHeaderKeyID, "relay-test")
	header.Set(RelayHeaderTimestamp, ctx.Timestamp)
	header.Set(RelayHeaderNonce, ctx.Nonce)
	header.Set(RelayHeaderSignature, base64.StdEncoding.EncodeToString(signature))
	if ctx.UpstreamRequestID != "" {
		header.Set(RelayHeaderUpstreamRequestID, ctx.UpstreamRequestID)
	}
	return header
}
