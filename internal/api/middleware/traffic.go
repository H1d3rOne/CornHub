// Package middleware provides HTTP middleware components for the CLI Proxy API server.
// This file contains the traffic middleware that intercepts client-side requests and
// responses, applies rewrite rules, and records them into the traffic manager.
package middleware

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/traffic"
)

// TrafficMiddleware creates a Gin middleware that intercepts client-side traffic.
// When the manager is disabled, requests pass through untouched.
func TrafficMiddleware(mgr *traffic.Manager) gin.HandlerFunc {
	return func(c *gin.Context) {
		if mgr == nil || !mgr.Enabled() {
			c.Next()
			return
		}

		path := c.Request.URL.Path
		if !shouldInterceptTraffic(path) {
			c.Next()
			return
		}

		method := c.Request.Method

		// Capture and optionally rewrite the request body.
		var reqBody []byte
		if c.Request.Body != nil {
			if raw, err := io.ReadAll(c.Request.Body); err == nil {
				reqBody = raw
			}
		}
		newReqBody, reqChanged := mgr.ApplyRequest(path, method, c.Request.Header, reqBody)
		if reqChanged {
			reqBody = newReqBody
			c.Request.ContentLength = int64(len(reqBody))
			c.Request.Header.Del("Content-Length")
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(reqBody))

		wrapper := &trafficResponseWriter{
			ResponseWriter: c.Writer,
			mgr:            mgr,
			path:           path,
			method:         method,
		}
		c.Writer = wrapper

		start := time.Now()
		c.Next()
		duration := time.Since(start).Milliseconds()

		respBody, respChanged := wrapper.finalize()

		entry := &traffic.Entry{
			ID:          mgr.NextID(),
			Timestamp:   start.UnixMilli(),
			Method:      method,
			Path:        path,
			Status:      wrapper.status(),
			DurationMs:  duration,
			ReqHeaders:  traffic.HeaderMap(c.Request.Header),
			ReqBody:     string(reqBody),
			RespHeaders: traffic.HeaderMap(wrapper.Header()),
			RespBody:    string(respBody),
			Streaming:   wrapper.streaming,
			Rewritten:   reqChanged || respChanged || wrapper.chunkRewritten,
		}
		mgr.Record(entry)
	}
}

// shouldInterceptTraffic mirrors shouldLogRequest: skip management endpoints and
// internal /api routes except /api/provider.
func shouldInterceptTraffic(path string) bool {
	if strings.HasPrefix(path, "/v0/management") || strings.HasPrefix(path, "/management") {
		return false
	}
	if strings.HasPrefix(path, "/api") {
		return strings.HasPrefix(path, "/api/provider")
	}
	return true
}

const maxBufferedResponseBytes = 8 << 20 // 8 MiB

// trafficResponseWriter buffers non-streaming responses so they can be rewritten
// before being flushed to the client. Streaming responses are rewritten per-chunk
// and written immediately.
type trafficResponseWriter struct {
	gin.ResponseWriter
	mgr            *traffic.Manager
	path           string
	method         string
	statusCode     int
	wroteHeader    bool
	streaming      bool
	detected       bool
	buf            bytes.Buffer
	overflow       bool
	chunkRewritten bool
	captured       bytes.Buffer // copy of bytes sent to client, for the log entry
}

func (w *trafficResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.statusCode = code
	w.detectStreaming()
	if w.streaming {
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(code)
	}
	// For non-streaming, defer the real WriteHeader until finalize so header
	// rules can still modify headers.
}

func (w *trafficResponseWriter) detectStreaming() {
	if w.detected {
		return
	}
	w.detected = true
	ct := w.ResponseWriter.Header().Get("Content-Type")
	w.streaming = strings.Contains(ct, "text/event-stream")
}

func (w *trafficResponseWriter) Write(data []byte) (int, error) {
	w.detectStreaming()
	if w.streaming {
		if !w.wroteHeader {
			w.WriteHeader(http.StatusOK)
		}
		out, changed := w.mgr.ApplyChunk(w.path, w.method, data)
		if changed {
			w.chunkRewritten = true
		}
		w.captured.Write(out)
		n, err := w.ResponseWriter.Write(out)
		if err != nil {
			return n, err
		}
		return len(data), nil
	}

	// Non-streaming: buffer for rewrite. Cap memory; on overflow, flush as-is.
	if w.overflow {
		w.captured.Write(data)
		return w.ResponseWriter.Write(data)
	}
	if w.buf.Len()+len(data) > maxBufferedResponseBytes {
		w.overflow = true
		if !w.wroteHeader {
			w.wroteHeader = true
			w.ResponseWriter.WriteHeader(w.effectiveStatus())
		}
		if w.buf.Len() > 0 {
			flushed := w.buf.Bytes()
			w.captured.Write(flushed)
			if _, err := w.ResponseWriter.Write(flushed); err != nil {
				return 0, err
			}
			w.buf.Reset()
		}
		w.captured.Write(data)
		return w.ResponseWriter.Write(data)
	}
	return w.buf.Write(data)
}

func (w *trafficResponseWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *trafficResponseWriter) effectiveStatus() int {
	if w.statusCode != 0 {
		return w.statusCode
	}
	return http.StatusOK
}

func (w *trafficResponseWriter) status() int {
	return w.effectiveStatus()
}

// finalize flushes the buffered non-streaming body (after applying response rules)
// to the client. It returns the body recorded for the log entry and whether the
// response was rewritten.
func (w *trafficResponseWriter) finalize() ([]byte, bool) {
	if w.streaming {
		return w.captured.Bytes(), w.chunkRewritten
	}
	if w.overflow {
		return w.captured.Bytes(), false
	}

	body := w.buf.Bytes()
	newBody, changed := w.mgr.ApplyResponse(w.path, w.method, w.ResponseWriter.Header(), body)
	if changed {
		w.ResponseWriter.Header().Del("Content-Length")
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(w.effectiveStatus())
	}
	if len(newBody) > 0 {
		_, _ = w.ResponseWriter.Write(newBody)
	}
	return newBody, changed
}
