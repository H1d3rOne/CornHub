package provenance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	DefaultShadowReplayMaxResponseBytes = int64(1 << 20)
	MaxShadowReplayMaxResponseBytes     = int64(8 << 20)

	shadowReplayMarkerHeader = "X-CornHub-Shadow-Replay"
	shadowReplayJobIDHeader  = "X-CornHub-Shadow-Replay-Job-ID"
)

var defaultShadowReplayForwardHeaders = []string{"Accept", "Content-Type"}

// ShadowReplayHTTPRoute describes one explicit HTTP replay target. Route
// credentials belong in Header; client Authorization/Cookie-style headers from
// evidence are not forwarded by default.
type ShadowReplayHTTPRoute struct {
	Route                 string
	Endpoint              string
	BaseURL               string
	Path                  string
	Provider              string
	Header                http.Header
	ForwardRequestHeaders []string
	MaxResponseBytes      int64
}

// ShadowReplayHTTPRouteHosts returns the configured endpoint/base-url hosts
// used by replay routes. Empty or invalid URLs are ignored; route validation
// still happens when a replay request is built.
func ShadowReplayHTTPRouteHosts(routes []ShadowReplayHTTPRoute) []string {
	seen := make(map[string]struct{}, len(routes))
	out := make([]string, 0, len(routes))
	for _, route := range routes {
		for _, raw := range []string{route.Endpoint, route.BaseURL} {
			parsed, err := url.Parse(strings.TrimSpace(raw))
			if err != nil || parsed == nil {
				continue
			}
			host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
			if host == "" {
				continue
			}
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	return out
}

// HTTPShadowReplayExecutor replays opt-in evidence to explicit direct-provider
// or trusted-backup HTTP routes. It performs no persistence and returns only the
// bounded response material needed by RunShadowReplay.
type HTTPShadowReplayExecutor struct {
	Client    *http.Client
	Transport http.RoundTripper
	Routes    map[string]ShadowReplayHTTPRoute
}

// NewHTTPShadowReplayExecutor creates an HTTP replay executor from configured
// route targets. Empty route names are ignored.
func NewHTTPShadowReplayExecutor(routes []ShadowReplayHTTPRoute) *HTTPShadowReplayExecutor {
	return NewHTTPShadowReplayExecutorWithTransport(routes, nil)
}

// NewHTTPShadowReplayExecutorWithTransport creates an HTTP replay executor with
// an operator-supplied outbound transport. Callers can pass an egress-aware
// transport without coupling provenance replay logic to a specific PEP package.
func NewHTTPShadowReplayExecutorWithTransport(routes []ShadowReplayHTTPRoute, transport http.RoundTripper) *HTTPShadowReplayExecutor {
	executor := &HTTPShadowReplayExecutor{
		Routes:    make(map[string]ShadowReplayHTTPRoute, len(routes)),
		Transport: transport,
	}
	for _, route := range routes {
		name := normalizeShadowReplayRouteName(route.Route)
		if name == "" {
			continue
		}
		route.Route = name
		route.Header = cloneHeader(route.Header)
		route.ForwardRequestHeaders = append([]string(nil), route.ForwardRequestHeaders...)
		executor.Routes[name] = route
	}
	return executor
}

func (e *HTTPShadowReplayExecutor) Replay(ctx context.Context, job ShadowReplayJob, evidence ShadowReplayEvidence) (ShadowReplayResponse, error) {
	if e == nil {
		return ShadowReplayResponse{}, errors.New("missing HTTP shadow replay executor")
	}
	route, ok := e.routeFor(job)
	if !ok {
		return ShadowReplayResponse{}, errors.New("shadow replay route unavailable")
	}
	target, err := route.TargetURL(evidence.Path)
	if err != nil {
		return ShadowReplayResponse{}, err
	}
	method := replayEvidenceMethod(evidence.Method)
	req, err := http.NewRequestWithContext(ctxOrBackground(ctx), method, target, bytes.NewReader(evidence.RequestBody))
	if err != nil {
		return ShadowReplayResponse{}, fmt.Errorf("build shadow replay request: %w", err)
	}
	req.Header = replayRequestHeader(route, evidence, job.JobID)

	resp, err := e.client().Do(req)
	if err != nil {
		return ShadowReplayResponse{}, errors.New("shadow replay HTTP request failed")
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	body, truncated, err := readBoundedReplayBody(resp.Body, route.MaxResponseBytes)
	if err != nil {
		return ShadowReplayResponse{}, errors.New("read shadow replay response failed")
	}
	return ShadowReplayResponse{
		StatusCode:    resp.StatusCode,
		Header:        cloneHeader(resp.Header),
		Body:          body,
		Provider:      firstNonEmpty(route.Provider, job.Provider),
		Route:         route.Route,
		BodyTruncated: truncated,
	}, nil
}

// TargetURL returns the full replay endpoint. Endpoint is treated as an exact
// target; otherwise BaseURL is joined with route.Path or the evidence path.
func (r ShadowReplayHTTPRoute) TargetURL(evidencePath string) (string, error) {
	endpoint := strings.TrimSpace(r.Endpoint)
	if endpoint != "" {
		if _, err := validateReplayHTTPURL(endpoint); err != nil {
			return "", err
		}
		return endpoint, nil
	}
	base, err := validateReplayHTTPURL(r.BaseURL)
	if err != nil {
		return "", err
	}
	path := firstNonEmpty(r.Path, evidencePath, "/")
	base.Path = joinReplayURLPath(base.Path, path)
	return base.String(), nil
}

func (e *HTTPShadowReplayExecutor) routeFor(job ShadowReplayJob) (ShadowReplayHTTPRoute, bool) {
	name := normalizeShadowReplayRouteName(job.RoutePreference)
	if name == "" {
		name = ShadowReplayRouteDirectProvider
	}
	route, ok := e.Routes[name]
	return route, ok
}

func (e *HTTPShadowReplayExecutor) client() *http.Client {
	checkRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if e.Client != nil {
		client := *e.Client
		if e.Transport != nil {
			client.Transport = e.Transport
		}
		if client.CheckRedirect == nil {
			client.CheckRedirect = checkRedirect
		}
		return &client
	}
	return &http.Client{
		Transport:     e.Transport,
		CheckRedirect: checkRedirect,
	}
}

func replayEvidenceMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return http.MethodPost
	}
	return method
}

func replayRequestHeader(route ShadowReplayHTTPRoute, evidence ShadowReplayEvidence, jobID string) http.Header {
	out := http.Header{}
	for _, name := range replayForwardHeaders(route.ForwardRequestHeaders) {
		if replayHeaderForbidden(name) {
			continue
		}
		for _, value := range evidence.Header.Values(name) {
			out.Add(name, value)
		}
	}
	for key, values := range route.Header {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		out.Del(key)
		for _, value := range values {
			out.Add(key, value)
		}
	}
	out.Set(shadowReplayMarkerHeader, "true")
	if jobID = strings.TrimSpace(jobID); jobID != "" {
		out.Set(shadowReplayJobIDHeader, jobID)
	}
	return out
}

func replayForwardHeaders(configured []string) []string {
	if len(configured) == 0 {
		return defaultShadowReplayForwardHeaders
	}
	return configured
}

func replayHeaderForbidden(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-goog-api-key", "auth-token", "access-token":
		return true
	default:
		return false
	}
}

func validateReplayHTTPURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("missing shadow replay HTTP route URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid shadow replay HTTP route URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New("shadow replay HTTP route URL must use http or https")
	}
	if parsed.Host == "" {
		return nil, errors.New("shadow replay HTTP route URL missing host")
	}
	return parsed, nil
}

func joinReplayURLPath(basePath, replayPath string) string {
	basePath = strings.TrimSpace(basePath)
	replayPath = strings.TrimSpace(replayPath)
	if replayPath == "" {
		replayPath = "/"
	}
	if !strings.HasPrefix(replayPath, "/") {
		replayPath = "/" + replayPath
	}
	if basePath == "" || basePath == "/" {
		return replayPath
	}
	return strings.TrimRight(basePath, "/") + replayPath
}

func readBoundedReplayBody(body io.Reader, maxBytes int64) ([]byte, bool, error) {
	if body == nil {
		return nil, false, nil
	}
	maxBytes = normalizedReplayMaxResponseBytes(maxBytes)
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) <= maxBytes {
		return data, false, nil
	}
	return data[:maxBytes], true, nil
}

func normalizedReplayMaxResponseBytes(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return DefaultShadowReplayMaxResponseBytes
	}
	if maxBytes > MaxShadowReplayMaxResponseBytes {
		return MaxShadowReplayMaxResponseBytes
	}
	return maxBytes
}

func normalizeShadowReplayRouteName(route string) string {
	switch strings.TrimSpace(route) {
	case ShadowReplayRouteDirectProvider:
		return ShadowReplayRouteDirectProvider
	case ShadowReplayRouteTrustedBackup:
		return ShadowReplayRouteTrustedBackup
	default:
		return strings.TrimSpace(route)
	}
}

func cloneHeader(header http.Header) http.Header {
	if len(header) == 0 {
		return http.Header{}
	}
	out := make(http.Header, len(header))
	for key, values := range header {
		out[key] = append([]string(nil), values...)
	}
	return out
}

func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
