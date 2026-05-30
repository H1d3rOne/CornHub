package traffic

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	log "github.com/sirupsen/logrus"
)

const trafficLogFileName = "traffic.log"

// Entry is a single captured client-side request/response pair.
type Entry struct {
	ID          uint64              `json:"id"`
	Timestamp   int64               `json:"timestamp"`
	Method      string              `json:"method"`
	Path        string              `json:"path"`
	Status      int                 `json:"status"`
	DurationMs  int64               `json:"duration-ms"`
	ReqHeaders  map[string][]string `json:"req-headers"`
	ReqBody     string              `json:"req-body"`
	RespHeaders map[string][]string `json:"resp-headers"`
	RespBody    string              `json:"resp-body"`
	Streaming   bool                `json:"streaming"`
	Rewritten   bool                `json:"rewritten"`
}

// Config holds the runtime configuration applied to a Manager.
type Config struct {
	Enabled       bool
	MaxEntries    int
	PersistToDisk bool
	Rules         []Rule
}

// Manager owns the rewrite rules and the in-memory (optionally disk-backed)
// traffic log. It is safe for concurrent use.
type Manager struct {
	mu         sync.RWMutex
	enabled    bool
	maxEntries int
	persist    bool
	logDir     string
	rules      []*Rule
	entries    []*Entry
	seq        uint64
}

// NewManager creates an empty disabled Manager.
func NewManager() *Manager {
	return &Manager{maxEntries: 500}
}

// SetConfig applies cfg and the log directory. Rules are copied so callers can
// reuse the slice. Existing recorded entries are kept.
func (m *Manager) SetConfig(cfg Config, logDir string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = cfg.Enabled
	m.maxEntries = cfg.MaxEntries
	if m.maxEntries <= 0 {
		m.maxEntries = 500
	}
	m.persist = cfg.PersistToDisk
	m.logDir = logDir
	rules := make([]*Rule, 0, len(cfg.Rules))
	for i := range cfg.Rules {
		r := cfg.Rules[i]
		rules = append(rules, &r)
	}
	m.rules = rules
	// Trim entries if the new cap is smaller.
	if len(m.entries) > m.maxEntries {
		m.entries = m.entries[len(m.entries)-m.maxEntries:]
	}
}

// Enabled reports whether interception is active.
func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled
}

// Rules returns a copy of the current rules for display.
func (m *Manager) Rules() []Rule {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Rule, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, Rule{
			Enabled:       r.Enabled,
			Name:          r.Name,
			Phase:         r.Phase,
			MatchPath:     r.MatchPath,
			MatchMethod:   r.MatchMethod,
			BodyPattern:   r.BodyPattern,
			BodyReplace:   r.BodyReplace,
			SetHeaders:    r.SetHeaders,
			RemoveHeaders: r.RemoveHeaders,
		})
	}
	return out
}

// Entries returns up to limit entries with ID greater than after, newest last.
func (m *Manager) Entries(limit int, after uint64) []*Entry {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Entry, 0, len(m.entries))
	for _, e := range m.entries {
		if e.ID > after {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Get returns the entry with the given ID, or nil.
func (m *Manager) Get(id uint64) *Entry {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, e := range m.entries {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// Clear removes all in-memory entries.
func (m *Manager) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = nil
}

// NextID reserves and returns the next entry sequence number.
func (m *Manager) NextID() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	return m.seq
}

// Record appends an entry to the ring buffer and optionally to disk.
func (m *Manager) Record(e *Entry) {
	if m == nil || e == nil {
		return
	}
	m.mu.Lock()
	m.entries = append(m.entries, e)
	if len(m.entries) > m.maxEntries {
		m.entries = m.entries[len(m.entries)-m.maxEntries:]
	}
	persist := m.persist
	logDir := m.logDir
	m.mu.Unlock()

	if persist && logDir != "" {
		m.appendDisk(logDir, e)
	}
}

func (m *Manager) appendDisk(logDir string, e *Entry) {
	data, err := json.Marshal(e)
	if err != nil {
		log.Errorf("traffic: marshal entry: %v", err)
		return
	}
	path := filepath.Join(logDir, trafficLogFileName)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		log.Errorf("traffic: open %s: %v", path, err)
		return
	}
	defer func() {
		if errClose := f.Close(); errClose != nil {
			log.Errorf("traffic: close %s: %v", path, errClose)
		}
	}()
	w := bufio.NewWriter(f)
	if _, errWrite := w.Write(append(data, '\n')); errWrite != nil {
		log.Errorf("traffic: write %s: %v", path, errWrite)
		return
	}
	if errFlush := w.Flush(); errFlush != nil {
		log.Errorf("traffic: flush %s: %v", path, errFlush)
	}
}

// ApplyRequest runs request-phase rules against the body and headers. It
// returns the possibly-rewritten body and whether any change occurred.
func (m *Manager) ApplyRequest(path, method string, headers http.Header, body []byte) ([]byte, bool) {
	if m == nil {
		return body, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	changed := false
	for _, r := range rules {
		if !r.matches(PhaseRequest, path, method) {
			continue
		}
		if newBody, ok := r.rewriteBody(body); ok {
			body = newBody
			changed = true
		}
		if headers != nil && r.applyHeaders(headers) {
			changed = true
		}
	}
	return body, changed
}

// ApplyResponse runs response-phase rules against a complete (non-streaming)
// body and headers. It returns the possibly-rewritten body and whether any
// change occurred.
func (m *Manager) ApplyResponse(path, method string, headers http.Header, body []byte) ([]byte, bool) {
	if m == nil {
		return body, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	changed := false
	for _, r := range rules {
		if !r.matches(PhaseResponse, path, method) {
			continue
		}
		if newBody, ok := r.rewriteBody(body); ok {
			body = newBody
			changed = true
		}
		if headers != nil && r.applyHeaders(headers) {
			changed = true
		}
	}
	return body, changed
}

// ApplyChunk runs response-phase body rewrites against a single streaming
// chunk. Header rules do not apply to chunks.
func (m *Manager) ApplyChunk(path, method string, chunk []byte) ([]byte, bool) {
	if m == nil {
		return chunk, false
	}
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()
	changed := false
	for _, r := range rules {
		if !r.matches(PhaseResponse, path, method) {
			continue
		}
		if newChunk, ok := r.rewriteBody(chunk); ok {
			chunk = newChunk
			changed = true
		}
	}
	return chunk, changed
}

// SetRules replaces the rule set at runtime (used by the management API after
// validation). It does not persist to disk.
func (m *Manager) SetRules(rules []Rule) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Rule, 0, len(rules))
	for i := range rules {
		r := rules[i]
		out = append(out, &r)
	}
	m.rules = out
}

// SetEnabled toggles interception at runtime.
func (m *Manager) SetEnabled(enabled bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.enabled = enabled
	m.mu.Unlock()
}

// HeaderMap converts an http.Header to a plain map for entry storage.
func HeaderMap(h http.Header) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}
