package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const defaultWebhookCooldown = 30 * time.Second

var (
	defaultDispatcherMu sync.RWMutex
	defaultDispatcher   = NewDispatcher(DefaultStore(), Config{})
)

// ConfigureDefault applies runtime alert delivery configuration.
func ConfigureDefault(cfg Config) {
	defaultDispatcherMu.Lock()
	defer defaultDispatcherMu.Unlock()
	store := DefaultStore()
	if cfg.MaxEvents > 0 {
		if current, ok := store.(*MemoryStore); !ok || current.capacity != cfg.MaxEvents {
			store = SetDefaultStore(NewMemoryStore(cfg.MaxEvents))
		}
	}
	if defaultDispatcher == nil {
		defaultDispatcher = NewDispatcher(store, cfg)
		return
	}
	defaultDispatcher.store = store
	defaultDispatcher.Configure(cfg)
}

// DefaultDispatcherStatus returns safe webhook state for management APIs.
func DefaultDispatcherStatus() DispatcherStatus {
	defaultDispatcherMu.RLock()
	dispatcher := defaultDispatcher
	defaultDispatcherMu.RUnlock()
	if dispatcher == nil {
		return DispatcherStatus{}
	}
	return dispatcher.Status()
}

// Publish sends an alert into the default store and optional webhook dispatcher.
func Publish(ctx context.Context, input Alert) Alert {
	defaultDispatcherMu.RLock()
	dispatcher := defaultDispatcher
	defaultDispatcherMu.RUnlock()
	if dispatcher == nil {
		return DefaultStore().Publish(input)
	}
	return dispatcher.Publish(ctx, input)
}

// Dispatcher writes alerts to history and optionally sends redacted webhooks.
type Dispatcher struct {
	mu             sync.Mutex
	store          Store
	client         *http.Client
	cfg            Config
	lastAttemptAt  *time.Time
	lastSuccessAt  *time.Time
	cooldownUntil  *time.Time
	lastStatus     string
	lastErrorClass string
}

// NewDispatcher creates a dispatcher around a store. The HTTP client must not
// carry raw prompt/body data; payloads are reconstructed from Alert only.
func NewDispatcher(store Store, cfg Config) *Dispatcher {
	if store == nil {
		store = DefaultStore()
	}
	d := &Dispatcher{store: store, client: http.DefaultClient}
	d.Configure(cfg)
	return d
}

// Configure updates delivery configuration.
func (d *Dispatcher) Configure(cfg Config) {
	if d == nil {
		return
	}
	cfg.Webhook.URL = strings.TrimSpace(cfg.Webhook.URL)
	if cfg.Webhook.Cooldown <= 0 {
		cfg.Webhook.Cooldown = defaultWebhookCooldown
	}
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
}

// Publish stores an alert and attempts non-local delivery if configured.
func (d *Dispatcher) Publish(ctx context.Context, input Alert) Alert {
	if d == nil {
		return DefaultStore().Publish(input)
	}
	alert := normalizeAlert(input)
	alert.Delivery = d.deliver(ctx, alert)
	if d.store == nil {
		d.store = DefaultStore()
	}
	return d.store.Publish(alert)
}

// Status returns a safe dispatcher summary.
func (d *Dispatcher) Status() DispatcherStatus {
	if d == nil {
		return DispatcherStatus{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cooldownSeconds := int(d.cfg.Webhook.Cooldown / time.Second)
	return DispatcherStatus{
		WebhookEnabled:  d.cfg.Webhook.Enabled,
		WebhookTarget:   sanitizeWebhookTarget(d.cfg.Webhook.URL),
		CooldownSeconds: cooldownSeconds,
		LastAttemptAt:   cloneTimePtr(d.lastAttemptAt),
		LastSuccessAt:   cloneTimePtr(d.lastSuccessAt),
		CooldownUntil:   cloneTimePtr(d.cooldownUntil),
		LastStatus:      d.lastStatus,
		LastErrorClass:  d.lastErrorClass,
	}
}

func (d *Dispatcher) deliver(ctx context.Context, input Alert) DeliveryState {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	d.mu.Lock()
	cfg := d.cfg
	state := DeliveryState{
		WebhookEnabled: cfg.Webhook.Enabled,
		Target:         sanitizeWebhookTarget(cfg.Webhook.URL),
	}
	if !cfg.Webhook.Enabled {
		state.Status = DeliveryStatusDisabled
		d.lastStatus = state.Status
		d.lastErrorClass = ""
		d.mu.Unlock()
		return state
	}
	if !validWebhookURL(cfg.Webhook.URL) {
		state.Status = DeliveryStatusInvalidTarget
		state.ErrorClass = "invalid_webhook_url"
		d.lastStatus = state.Status
		d.lastErrorClass = state.ErrorClass
		d.mu.Unlock()
		return state
	}
	if d.cooldownUntil != nil && now.Before(*d.cooldownUntil) {
		state.Status = DeliveryStatusCooldownSuppressed
		state.CooldownUntil = cloneTimePtr(d.cooldownUntil)
		d.lastStatus = state.Status
		d.lastErrorClass = ""
		d.mu.Unlock()
		return state
	}
	attemptAt := now
	d.lastAttemptAt = &attemptAt
	state.LastAttemptAt = &attemptAt
	state.Attempts = 1
	d.mu.Unlock()

	payload, err := json.Marshal(redactedWebhookPayload(input))
	if err != nil {
		return d.finishDelivery(state, DeliveryStatusFailed, "marshal_failed", time.Time{})
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Webhook.URL, bytes.NewReader(payload))
	if err != nil {
		return d.finishDelivery(state, DeliveryStatusFailed, "request_build_failed", time.Time{})
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "CornHub-Security-Alerts/1")
	resp, err := d.client.Do(req)
	if err != nil {
		log.WithError(err).Debug("security alert webhook delivery failed")
		return d.finishDelivery(state, DeliveryStatusFailed, "webhook_request_failed", time.Time{})
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.WithError(errClose).Debug("security alert webhook response close failed")
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return d.finishDelivery(state, DeliveryStatusFailed, "webhook_non_2xx", time.Time{})
	}
	return d.finishDelivery(state, DeliveryStatusDelivered, "", attemptAt.Add(cfg.Webhook.Cooldown))
}

func (d *Dispatcher) finishDelivery(state DeliveryState, status, errorClass string, cooldownUntil time.Time) DeliveryState {
	now := time.Now().UTC()
	d.mu.Lock()
	defer d.mu.Unlock()
	state.Status = status
	state.ErrorClass = errorClass
	if status == DeliveryStatusDelivered {
		state.LastSuccessAt = &now
		d.lastSuccessAt = &now
		if !cooldownUntil.IsZero() {
			state.CooldownUntil = &cooldownUntil
			d.cooldownUntil = &cooldownUntil
		}
	}
	d.lastStatus = status
	d.lastErrorClass = errorClass
	return state
}

func redactedWebhookPayload(input Alert) map[string]any {
	alert := normalizeAlert(input)
	return map[string]any{
		"schema_version":         "security.alert_webhook.v1",
		"alert_id":               alert.AlertID,
		"type":                   alert.Type,
		"source":                 alert.Source,
		"severity":               alert.Severity,
		"status":                 alert.Status,
		"title":                  alert.Title,
		"message":                alert.Message,
		"audit_event_id":         alert.AuditEventID,
		"host_probe_finding_id":  alert.HostProbeFindingID,
		"request_id":             alert.RequestID,
		"provider_id":            alert.ProviderID,
		"resource":               alert.Resource,
		"operation":              alert.Operation,
		"alert_key":              alert.AlertKey,
		"dedupe_key":             alert.DedupeKey,
		"metadata":               alert.Metadata,
		"labels":                 alert.Labels,
		"created_at":             alert.CreatedAt,
		"redaction_status":       "redacted",
		"raw_available":          false,
		"contains_raw_arguments": false,
	}
}

func validWebhookURL(rawURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	return scheme == "http" || scheme == "https"
}

func sanitizeWebhookTarget(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func cloneTimePtr(input *time.Time) *time.Time {
	if input == nil || input.IsZero() {
		return nil
	}
	cloned := *input
	return &cloned
}
