package redact

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHeadersRedactSensitiveValues(t *testing.T) {
	headers := http.Header{
		"Authorization":         {"Bearer secret"},
		"Proxy-Authorization":   {"Basic secret"},
		"X-Api-Key":             {"client-key"},
		"X-Goog-Api-Key":        {"goog-key"},
		"X-Management-Key":      {"management-key"},
		"X-Custom-Access-Token": {"access-token"},
		"Cookie":                {"session=secret"},
		"Content-Type":          {"application/json"},
	}

	redacted := Headers(headers)

	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Api-Key", "X-Goog-Api-Key", "X-Management-Key", "X-Custom-Access-Token", "Cookie"} {
		if got := redacted.Get(name); got != Mask {
			t.Fatalf("expected %s to be redacted, got %q", name, got)
		}
	}
	if got := redacted.Get("Content-Type"); got != "application/json" {
		t.Fatalf("expected non-sensitive header to be preserved, got %q", got)
	}
}

func TestHeaderMapRedactsSensitiveValues(t *testing.T) {
	redacted := HeaderMap(map[string]string{
		"client_secret": "secret",
		"x-token":       "token",
		"accept":        "application/json",
	})
	if redacted["client_secret"] != Mask || redacted["x-token"] != Mask {
		t.Fatalf("expected sensitive header map values to be redacted: %#v", redacted)
	}
	if redacted["accept"] != "application/json" {
		t.Fatalf("expected ordinary value to be preserved: %#v", redacted)
	}
}

func TestURLQueryRedactsSensitiveValues(t *testing.T) {
	raw := "https://example.com/v1?key=secret&auth_token=auth&access_token=access&client_secret=client&password=pass&model=test"
	redacted := URLQuery(raw)
	parsed, err := url.Parse(redacted)
	if err != nil {
		t.Fatalf("parse redacted URL: %v", err)
	}
	query := parsed.Query()
	for _, name := range []string{"key", "auth_token", "access_token", "client_secret", "password"} {
		if got := query.Get(name); got != Mask {
			t.Fatalf("expected query %s to be redacted, got %q in %s", name, got, redacted)
		}
	}
	if got := query.Get("model"); got != "test" {
		t.Fatalf("expected non-sensitive query value to be preserved, got %q in %s", got, redacted)
	}
}

func TestURLQueryRedactsUserinfo(t *testing.T) {
	redacted := URLQuery("https://user:password@example.com/v1")
	if strings.Contains(redacted, "password") || strings.Contains(redacted, "user:") {
		t.Fatalf("redacted URL still contains userinfo: %s", redacted)
	}
}

func TestTextRedactsObviousCredentials(t *testing.T) {
	input := "api_key=secret-token authorization: Bearer abc private_key: value password=hunter2 client_secret=client-secret"
	redacted := Text(input)

	for _, secret := range []string{"secret-token", "Bearer abc", "value", "hunter2", "client-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted text still contains %q: %s", secret, redacted)
		}
	}
}

func TestTextRedactsBearerBasicAndJSONCredentials(t *testing.T) {
	input := `Authorization: Bearer sk-live-secret-value
Proxy-Authorization: Basic dXNlcjpwYXNz
{"api_key":"json-secret","client_secret":"client-json-secret","Authorization":"Bearer json-bearer-secret","password":"json-password"}`
	redacted := Text(input)

	for _, leaked := range []string{"sk-live-secret-value", "dXNlcjpwYXNz", "json-secret", "client-json-secret", "json-bearer-secret", "json-password"} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("redacted text still contains %q: %s", leaked, redacted)
		}
	}
	if !strings.Contains(redacted, Mask) {
		t.Fatalf("expected mask in redacted text: %s", redacted)
	}
}

func TestTextRedactsMultilinePrivateKey(t *testing.T) {
	input := "before\n-----BEGIN PRIVATE KEY-----\nvery-secret-key-material\n-----END PRIVATE KEY-----\nafter"
	redacted := Text(input)
	if strings.Contains(redacted, "very-secret-key-material") || strings.Contains(redacted, "BEGIN PRIVATE KEY") {
		t.Fatalf("private key leaked after redaction: %s", redacted)
	}
}

func TestFingerprintIsStableAndDoesNotExposeInput(t *testing.T) {
	first := Fingerprint("secret-value")
	second := Fingerprint("secret-value")
	if first != second {
		t.Fatalf("fingerprint should be stable: %q != %q", first, second)
	}
	if strings.Contains(first, "secret") || len(first) != 16 {
		t.Fatalf("unexpected fingerprint %q", first)
	}
}

func TestHMACFingerprintUsesKey(t *testing.T) {
	first := HMACFingerprint([]byte("key-a"), "secret-value")
	second := HMACFingerprint([]byte("key-b"), "secret-value")
	if first == second {
		t.Fatal("expected different HMAC fingerprints for different keys")
	}
}
