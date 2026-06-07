package management

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/H1d3rOne/CornHub/v7/internal/config"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
	sdkaccess "github.com/H1d3rOne/CornHub/v7/sdk/access"
	"github.com/gin-gonic/gin"
)

func TestPutAPIKeysRefreshesAccessManager(t *testing.T) {

	manager := sdkaccess.NewManager()
	h := &Handler{
		cfg:            &config.Config{},
		configFilePath: writeTestConfigFile(t),
		accessManager:  manager,
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/api-keys", bytes.NewBufferString(`["sk-refresh-test"]`))

	h.PutAPIKeys(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer sk-refresh-test")
	result, authErr := manager.Authenticate(context.Background(), req)
	if authErr != nil {
		t.Fatalf("Authenticate returned error: %v", authErr)
	}
	if result == nil || result.Principal != "sk-refresh-test" {
		t.Fatalf("principal = %#v, want sk-refresh-test", result)
	}
}

func TestGetAPIKeysRedactsKeysAndReturnsFingerprints(t *testing.T) {
	h := &Handler{
		cfg: &config.Config{SDKConfig: config.SDKConfig{APIKeys: []string{"sk-downstream-secret"}}},
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v0/management/api-keys", nil)

	h.GetAPIKeys(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sk-downstream-secret") {
		t.Fatalf("api key leaked in response: %s", rec.Body.String())
	}
	var body struct {
		APIKeys            []string `json:"api-keys"`
		APIKeyFingerprints []string `json:"api-key-fingerprints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.APIKeys) != 1 || body.APIKeys[0] != redact.Mask {
		t.Fatalf("api-keys = %#v, want redacted mask", body.APIKeys)
	}
	if len(body.APIKeyFingerprints) != 1 || body.APIKeyFingerprints[0] != secretFingerprint("sk-downstream-secret") {
		t.Fatalf("fingerprints = %#v", body.APIKeyFingerprints)
	}
}

func TestPutAPIKeysPreservesRedactedExistingKey(t *testing.T) {
	h := &Handler{
		cfg:            &config.Config{SDKConfig: config.SDKConfig{APIKeys: []string{"sk-existing-secret"}}},
		configFilePath: writeTestConfigFile(t),
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPut, "/v0/management/api-keys", bytes.NewBufferString(`["[REDACTED]"]`))

	h.PutAPIKeys(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(h.cfg.APIKeys) != 1 || h.cfg.APIKeys[0] != "sk-existing-secret" {
		t.Fatalf("api keys = %#v, want preserved original key", h.cfg.APIKeys)
	}
}
