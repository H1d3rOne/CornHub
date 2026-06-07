package provenance

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	RelayHeaderRequestDigest     = "X-CornHub-Request-Digest"
	RelayHeaderResponseDigest    = "X-CornHub-Response-Digest"
	RelayHeaderSignature         = "X-CornHub-Signature"
	RelayHeaderKeyID             = "X-CornHub-Key-Id"
	RelayHeaderTimestamp         = "X-CornHub-Timestamp"
	RelayHeaderNonce             = "X-CornHub-Nonce"
	RelayHeaderUpstreamRequestID = "X-CornHub-Upstream-Request-Id"

	RelaySignatureStatusAbsent         = "absent"
	RelaySignatureStatusVerified       = "verified"
	RelaySignatureStatusInvalid        = "invalid"
	RelaySignatureStatusUnconfigured   = "unconfigured"
	RelaySignatureStatusDigestMismatch = "digest_mismatch"
	RelaySignatureStatusStale          = "stale"
	RelaySignatureStatusReplay         = "replay"
)

const defaultRelayMaxClockSkew = 5 * time.Minute

// RelayPublicKey is a configured Ed25519 relay verification key.
type RelayPublicKey struct {
	KeyID     string `json:"key_id,omitempty" yaml:"key-id,omitempty"`
	PublicKey string `json:"public_key,omitempty" yaml:"public-key,omitempty"`
}

// RelayVerifyOptions configures optional signed relay header verification.
type RelayVerifyOptions struct {
	PublicKeys   []RelayPublicKey
	Required     bool
	MaxClockSkew time.Duration
	NonceWindow  time.Duration
	NonceStore   RelayNonceStore
	Now          time.Time
}

// RelaySigningContext is the canonical set of fields signed by an upstream
// relay. Public helpers use it for tests and for future relay-side signing.
type RelaySigningContext struct {
	Method            string
	Path              string
	RequestDigest     string
	ResponseDigest    string
	Provider          string
	Model             string
	Timestamp         string
	Nonce             string
	UpstreamRequestID string
}

// RelayVerificationResult is a bounded public summary of signed relay evidence.
type RelayVerificationResult struct {
	Status              string
	KeyID               string
	Timestamp           string
	NonceHash           string
	Message             string
	RequestDigestMatch  bool
	ResponseDigestMatch bool
}

// RelayNonceStore tracks accepted nonces inside a timestamp window.
type RelayNonceStore interface {
	UseRelayNonce(keyID, nonce string, expiresAt time.Time) bool
}

type relayNonceStoreWithClock interface {
	UseRelayNonceAt(keyID, nonce string, expiresAt time.Time, now time.Time) bool
}

// RelayNonceCache is an in-memory replay cache for signed relay nonces.
type RelayNonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewRelayNonceCache creates an empty replay cache.
func NewRelayNonceCache() *RelayNonceCache {
	return &RelayNonceCache{seen: make(map[string]time.Time)}
}

// UseRelayNonce records a nonce until expiresAt and returns false if it was
// already present and unexpired.
func (c *RelayNonceCache) UseRelayNonce(keyID, nonce string, expiresAt time.Time) bool {
	return c.UseRelayNonceAt(keyID, nonce, expiresAt, time.Now().UTC())
}

// UseRelayNonceAt records a nonce using the supplied clock value. It is used by
// deterministic relay verification tests and by callers that verify historical
// signed relay material with a trusted clock source.
func (c *RelayNonceCache) UseRelayNonceAt(keyID, nonce string, expiresAt time.Time, now time.Time) bool {
	if c == nil {
		return true
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := relayNonceCacheKey(keyID, nonce)
	if key == "" {
		return false
	}
	if expiresAt.IsZero() {
		expiresAt = now.Add(defaultRelayMaxClockSkew)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	for existing, expires := range c.seen {
		if !expires.IsZero() && !expires.After(now) {
			delete(c.seen, existing)
		}
	}
	if expires, ok := c.seen[key]; ok && expires.After(now) {
		return false
	}
	c.seen[key] = expiresAt
	return true
}

// RelaySigningPayload returns the byte-for-byte canonical payload signed with
// Ed25519 by trusted relay nodes.
func RelaySigningPayload(ctx RelaySigningContext) []byte {
	lines := []string{
		"cornhub-relay-v1",
		"method=" + strings.ToUpper(strings.TrimSpace(ctx.Method)),
		"path=" + strings.TrimSpace(ctx.Path),
		"request_digest=" + strings.TrimSpace(ctx.RequestDigest),
		"response_digest=" + strings.TrimSpace(ctx.ResponseDigest),
		"provider=" + trimMetadataValue(ctx.Provider),
		"model=" + trimMetadataValue(ctx.Model),
		"timestamp=" + strings.TrimSpace(ctx.Timestamp),
		"nonce=" + strings.TrimSpace(ctx.Nonce),
		"upstream_request_id=" + trimMetadataValue(ctx.UpstreamRequestID),
	}
	return []byte(strings.Join(lines, "\n"))
}

// VerifySignedRelay validates signed relay headers when they are present. When
// no relay headers are present, the status is absent unless the route requires a
// signed relay.
func VerifySignedRelay(header http.Header, ctx RelaySigningContext, opts RelayVerifyOptions) RelayVerificationResult {
	values := relayHeaderValues(header)
	result := RelayVerificationResult{
		Status:              RelaySignatureStatusAbsent,
		KeyID:               trimMetadataValue(values.keyID),
		Timestamp:           trimMetadataValue(values.timestamp),
		NonceHash:           nonceHash(values.nonce),
		RequestDigestMatch:  true,
		ResponseDigestMatch: true,
	}
	if !values.any() {
		if opts.Required {
			result.Message = "signed relay headers are required but absent"
		} else {
			result.Message = "signed relay headers absent"
		}
		return result
	}
	if len(opts.PublicKeys) == 0 {
		result.Status = RelaySignatureStatusUnconfigured
		result.Message = "signed relay headers are present but no relay public keys are configured"
		return result
	}
	if missing := values.missingRequired(); len(missing) > 0 {
		result.Status = RelaySignatureStatusInvalid
		result.Message = "signed relay headers are incomplete: " + strings.Join(missing, ",")
		return result
	}

	ctx.RequestDigest = strings.TrimSpace(ctx.RequestDigest)
	ctx.ResponseDigest = strings.TrimSpace(ctx.ResponseDigest)
	result.RequestDigestMatch = digestMatches(values.requestDigest, ctx.RequestDigest)
	result.ResponseDigestMatch = digestMatches(values.responseDigest, ctx.ResponseDigest)
	if !result.RequestDigestMatch || !result.ResponseDigestMatch {
		result.Status = RelaySignatureStatusDigestMismatch
		result.Message = "signed relay digest headers do not match observed request/response digests"
		return result
	}

	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := opts.MaxClockSkew
	if skew <= 0 {
		skew = defaultRelayMaxClockSkew
	}
	signedAt, ok := parseRelayTimestamp(values.timestamp)
	if !ok {
		result.Status = RelaySignatureStatusInvalid
		result.Message = "signed relay timestamp is invalid"
		return result
	}
	if signedAt.Before(now.Add(-skew)) || signedAt.After(now.Add(skew)) {
		result.Status = RelaySignatureStatusStale
		result.Message = "signed relay timestamp is outside the accepted clock-skew window"
		return result
	}

	publicKey, ok := relayPublicKey(opts.PublicKeys, values.keyID)
	if !ok {
		result.Status = RelaySignatureStatusInvalid
		result.Message = "signed relay key id is not configured"
		return result
	}
	signature, errSignature := decodeRelayBinary(values.signature, ed25519.SignatureSize)
	if errSignature != nil {
		result.Status = RelaySignatureStatusInvalid
		result.Message = "signed relay signature is not valid base64 or hex"
		return result
	}

	ctx.RequestDigest = values.requestDigest
	ctx.ResponseDigest = values.responseDigest
	ctx.Timestamp = values.timestamp
	ctx.Nonce = values.nonce
	ctx.UpstreamRequestID = firstNonEmpty(values.upstreamRequestID, ctx.UpstreamRequestID)
	if !ed25519.Verify(publicKey, RelaySigningPayload(ctx), signature) {
		result.Status = RelaySignatureStatusInvalid
		result.Message = "signed relay signature verification failed"
		return result
	}

	if opts.NonceStore != nil {
		nonceWindow := opts.NonceWindow
		if nonceWindow <= 0 {
			nonceWindow = skew
		}
		expiresAt := signedAt.Add(nonceWindow)
		if expiresAt.Before(now.Add(nonceWindow)) {
			expiresAt = now.Add(nonceWindow)
		}
		nonceAccepted := false
		if storeWithClock, ok := opts.NonceStore.(relayNonceStoreWithClock); ok {
			nonceAccepted = storeWithClock.UseRelayNonceAt(values.keyID, values.nonce, expiresAt, now)
		} else {
			nonceAccepted = opts.NonceStore.UseRelayNonce(values.keyID, values.nonce, expiresAt)
		}
		if !nonceAccepted {
			result.Status = RelaySignatureStatusReplay
			result.Message = "signed relay nonce was replayed"
			return result
		}
	}

	result.Status = RelaySignatureStatusVerified
	result.Message = "signed relay signature verified"
	return result
}

type relayHeaderSet struct {
	requestDigest     string
	responseDigest    string
	signature         string
	keyID             string
	timestamp         string
	nonce             string
	upstreamRequestID string
}

func relayHeaderValues(header http.Header) relayHeaderSet {
	if header == nil {
		return relayHeaderSet{}
	}
	return relayHeaderSet{
		requestDigest:     strings.TrimSpace(header.Get(RelayHeaderRequestDigest)),
		responseDigest:    strings.TrimSpace(header.Get(RelayHeaderResponseDigest)),
		signature:         strings.TrimSpace(header.Get(RelayHeaderSignature)),
		keyID:             strings.TrimSpace(header.Get(RelayHeaderKeyID)),
		timestamp:         strings.TrimSpace(header.Get(RelayHeaderTimestamp)),
		nonce:             strings.TrimSpace(header.Get(RelayHeaderNonce)),
		upstreamRequestID: strings.TrimSpace(header.Get(RelayHeaderUpstreamRequestID)),
	}
}

func (h relayHeaderSet) any() bool {
	return h.requestDigest != "" || h.responseDigest != "" || h.signature != "" || h.keyID != "" || h.timestamp != "" || h.nonce != "" || h.upstreamRequestID != ""
}

func (h relayHeaderSet) missingRequired() []string {
	var missing []string
	if h.requestDigest == "" {
		missing = append(missing, RelayHeaderRequestDigest)
	}
	if h.responseDigest == "" {
		missing = append(missing, RelayHeaderResponseDigest)
	}
	if h.signature == "" {
		missing = append(missing, RelayHeaderSignature)
	}
	if h.keyID == "" {
		missing = append(missing, RelayHeaderKeyID)
	}
	if h.timestamp == "" {
		missing = append(missing, RelayHeaderTimestamp)
	}
	if h.nonce == "" {
		missing = append(missing, RelayHeaderNonce)
	}
	return missing
}

func relayPublicKey(keys []RelayPublicKey, keyID string) (ed25519.PublicKey, bool) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return nil, false
	}
	for _, key := range keys {
		if strings.TrimSpace(key.KeyID) != keyID {
			continue
		}
		decoded, errDecode := decodeRelayBinary(key.PublicKey, ed25519.PublicKeySize)
		if errDecode != nil {
			return nil, false
		}
		return ed25519.PublicKey(decoded), true
	}
	return nil, false
}

func decodeRelayBinary(value string, wantLen int) ([]byte, error) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "base64:")
	if decoded, errDecode := base64.StdEncoding.DecodeString(value); errDecode == nil && len(decoded) == wantLen {
		return decoded, nil
	}
	if decoded, errDecode := base64.RawStdEncoding.DecodeString(value); errDecode == nil && len(decoded) == wantLen {
		return decoded, nil
	}
	if decoded, errDecode := base64.URLEncoding.DecodeString(value); errDecode == nil && len(decoded) == wantLen {
		return decoded, nil
	}
	if decoded, errDecode := base64.RawURLEncoding.DecodeString(value); errDecode == nil && len(decoded) == wantLen {
		return decoded, nil
	}
	value = strings.TrimPrefix(value, "hex:")
	if decoded, errDecode := hex.DecodeString(value); errDecode == nil && len(decoded) == wantLen {
		return decoded, nil
	}
	return nil, fmt.Errorf("expected %d encoded bytes", wantLen)
}

func parseRelayTimestamp(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	if ts, errParse := time.Parse(time.RFC3339Nano, value); errParse == nil {
		return ts.UTC(), true
	}
	numeric, errParse := strconv.ParseInt(value, 10, 64)
	if errParse != nil {
		return time.Time{}, false
	}
	switch {
	case numeric > 1_000_000_000_000:
		return time.UnixMilli(numeric).UTC(), true
	case numeric > 0:
		return time.Unix(numeric, 0).UTC(), true
	default:
		return time.Time{}, false
	}
}

func digestMatches(headerDigest, observedDigest string) bool {
	headerDigest = strings.ToLower(strings.TrimSpace(headerDigest))
	observedDigest = strings.ToLower(strings.TrimSpace(observedDigest))
	if headerDigest == "" || observedDigest == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(headerDigest), []byte(observedDigest)) == 1
}

func nonceHash(nonce string) string {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return ""
	}
	return redact.Fingerprint(nonce)
}

func relayNonceCacheKey(keyID, nonce string) string {
	keyID = strings.TrimSpace(keyID)
	nonce = strings.TrimSpace(nonce)
	if keyID == "" || nonce == "" {
		return ""
	}
	return keyID + ":" + redact.Fingerprint(nonce)
}
