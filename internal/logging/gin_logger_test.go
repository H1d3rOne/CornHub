package logging

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

func TestGinLogrusRecoveryRepanicsErrAbortHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)

	engine := gin.New()
	engine.Use(GinLogrusRecovery())
	engine.GET("/abort", func(c *gin.Context) {
		panic(http.ErrAbortHandler)
	})

	req := httptest.NewRequest(http.MethodGet, "/abort", nil)
	recorder := httptest.NewRecorder()

	defer func() {
		recovered := recover()
		if recovered == nil {
			t.Fatalf("expected panic, got nil")
		}
		err, ok := recovered.(error)
		if !ok {
			t.Fatalf("expected error panic, got %T", recovered)
		}
		if !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("expected ErrAbortHandler, got %v", err)
		}
		if err != http.ErrAbortHandler {
			t.Fatalf("expected exact ErrAbortHandler sentinel, got %v", err)
		}
	}()

	engine.ServeHTTP(recorder, req)
}

func TestGinLogrusRecoveryHandlesRegularPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)

	engine := gin.New()
	engine.Use(GinLogrusRecovery())
	engine.GET("/panic", func(c *gin.Context) {
		panic("boom")
	})

	req := httptest.NewRequest(http.MethodGet, "/panic", nil)
	recorder := httptest.NewRecorder()

	engine.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", recorder.Code)
	}
}

func TestIsAIAPIPathProviderRoutesOnly(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "admin page", path: "/admin", want: false},
		{name: "management api", path: "/v0/management/traffic", want: false},
		{name: "health", path: "/healthz", want: false},
		{name: "gateway root", path: "/", want: false},
		{name: "model list", path: "/v1/models", want: false},
		{name: "gemini model list", path: "/v1beta/models", want: false},
		{name: "openai chat", path: "/v1/chat/completions", want: true},
		{name: "openai image generations", path: "/v1/images/generations", want: true},
		{name: "openai image edits", path: "/v1/images/edits", want: true},
		{name: "openai videos create", path: "/v1/videos", want: true},
		{name: "openai videos retrieve", path: "/v1/videos/video_123", want: true},
		{name: "claude messages", path: "/v1/messages", want: true},
		{name: "gemini generate", path: "/v1beta/models/gemini-pro:generateContent", want: true},
		{name: "amp provider", path: "/api/provider/openai/v1/chat/completions", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAIAPIPath(tc.path); got != tc.want {
				t.Fatalf("isAIAPIPath(%q) = %t, want %t", tc.path, got, tc.want)
			}
		})
	}
}

func TestGinLogrusLoggerSkipsGatewayRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	hook := test.NewLocal(log.StandardLogger())
	defer hook.Reset()

	engine := gin.New()
	engine.Use(GinLogrusLogger())
	engine.Any("/*route", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	gatewayReq := httptest.NewRequest(http.MethodGet, "/management.html", nil)
	gatewayRecorder := httptest.NewRecorder()
	engine.ServeHTTP(gatewayRecorder, gatewayReq)
	if gatewayRecorder.Code != http.StatusOK {
		t.Fatalf("gateway status = %d, want 200", gatewayRecorder.Code)
	}
	if len(hook.Entries) != 0 {
		t.Fatalf("gateway route should not emit access logs, got %d entries", len(hook.Entries))
	}

	providerReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"test"}`))
	providerRecorder := httptest.NewRecorder()
	engine.ServeHTTP(providerRecorder, providerReq)
	if providerRecorder.Code != http.StatusOK {
		t.Fatalf("provider status = %d, want 200", providerRecorder.Code)
	}
	if len(hook.Entries) != 1 {
		t.Fatalf("provider route should emit one access log, got %d entries", len(hook.Entries))
	}
	if got := hook.LastEntry().Data["request_id"]; got == "" || got == "--------" {
		t.Fatalf("provider access log missing request_id: %#v", hook.LastEntry().Data)
	}
}
