package containment

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/contract"
	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const SchemaVersion = "security.containment.v1"

// ListOptions filters containment states returned from a store snapshot.
type ListOptions struct {
	Status   string
	Level    string
	TargetID string
	Action   string
	Limit    int
	Now      time.Time
}

// ReleaseOptions records release actor context.
type ReleaseOptions struct {
	ReleasedBy    string
	ReleaseReason string
	Now           time.Time
}

// Store is the gateway-local containment state contract.
type Store interface {
	Apply(state contract.ContainmentState) (contract.ContainmentState, error)
	Release(containmentID string, opts ReleaseOptions) (contract.ContainmentState, bool)
	Get(containmentID string, now time.Time) (contract.ContainmentState, bool)
	List(opts ListOptions) []contract.ContainmentState
	ActiveCount(now time.Time) int
}

var (
	defaultStoreMu sync.RWMutex
	defaultStore   Store = NewMemoryStore()
)

// DefaultStore returns the process-local gateway containment store used by
// runtime PEPs and management handlers.
func DefaultStore() Store {
	defaultStoreMu.RLock()
	defer defaultStoreMu.RUnlock()
	return defaultStore
}

// SetDefaultStore replaces the process-local containment store and returns the
// previous store. Passing nil installs a fresh in-memory store.
func SetDefaultStore(store Store) Store {
	if store == nil {
		store = NewMemoryStore()
	}
	defaultStoreMu.Lock()
	defer defaultStoreMu.Unlock()
	previous := defaultStore
	defaultStore = store
	return previous
}

// MemoryStore keeps the current gateway containment state in memory.
type MemoryStore struct {
	mu    sync.RWMutex
	items map[string]contract.ContainmentState
	order []string
}

// NewMemoryStore creates an empty in-memory containment store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: map[string]contract.ContainmentState{}}
}

// Apply inserts or replaces a containment state.
func (s *MemoryStore) Apply(state contract.ContainmentState) (contract.ContainmentState, error) {
	if s == nil {
		return contract.ContainmentState{}, errors.New("containment store is nil")
	}
	state = Normalize(state, time.Now().UTC())
	if strings.TrimSpace(state.TargetID) == "" || strings.TrimSpace(string(state.Level)) == "" {
		return contract.ContainmentState{}, errors.New("containment level and target_id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.items[state.ContainmentID]; !exists {
		s.order = append(s.order, state.ContainmentID)
	}
	s.items[state.ContainmentID] = state
	return state, nil
}

// Release marks an active containment state as released.
func (s *MemoryStore) Release(containmentID string, opts ReleaseOptions) (contract.ContainmentState, bool) {
	if s == nil || strings.TrimSpace(containmentID) == "" {
		return contract.ContainmentState{}, false
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	state, ok := s.items[containmentID]
	if !ok {
		return contract.ContainmentState{}, false
	}
	state.Status = contract.ContainmentStatusReleased
	state.State = contract.ContainmentStatusReleased
	state.ReleasedAt = now
	state.ReleasedBy = firstNonEmpty(strings.TrimSpace(opts.ReleasedBy), "management")
	state.ReleaseReason = redact.Text(strings.TrimSpace(opts.ReleaseReason))
	s.items[containmentID] = state
	return state, true
}

// Get returns a containment state by id.
func (s *MemoryStore) Get(containmentID string, now time.Time) (contract.ContainmentState, bool) {
	if s == nil || strings.TrimSpace(containmentID) == "" {
		return contract.ContainmentState{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	state, ok := s.items[containmentID]
	return state, ok
}

// List returns newest-first containment states matching opts.
func (s *MemoryStore) List(opts ListOptions) []contract.ContainmentState {
	if s == nil {
		return nil
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	out := make([]contract.ContainmentState, 0, minInt(limit, len(s.order)))
	for i := len(s.order) - 1; i >= 0; i-- {
		state, ok := s.items[s.order[i]]
		if !ok || !matches(state, opts) {
			continue
		}
		out = append(out, state)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// ActiveCount returns the number of states active at now.
func (s *MemoryStore) ActiveCount(now time.Time) int {
	if s == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	count := 0
	for _, state := range s.items {
		if state.Status == contract.ContainmentStatusActive {
			count++
		}
	}
	return count
}

func (s *MemoryStore) expireLocked(now time.Time) {
	for id, state := range s.items {
		if state.Status != contract.ContainmentStatusActive || state.ExpiresAt.IsZero() || now.Before(state.ExpiresAt) {
			continue
		}
		state.Status = contract.ContainmentStatusExpired
		state.State = contract.ContainmentStatusExpired
		s.items[id] = state
	}
}

// FileStore persists containment state transitions as JSONL while serving the
// current snapshot from an in-memory store.
type FileStore struct {
	*MemoryStore
	path string
	mu   sync.Mutex
}

// NewFileStore opens or creates a JSONL-backed containment store.
func NewFileStore(path string) (*FileStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("containment store path is required")
	}
	store := &FileStore{MemoryStore: NewMemoryStore(), path: path}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

// Apply persists the applied state after updating memory.
func (s *FileStore) Apply(state contract.ContainmentState) (contract.ContainmentState, error) {
	applied, err := s.MemoryStore.Apply(state)
	if err != nil {
		return applied, err
	}
	if err := s.append(applied); err != nil {
		return applied, err
	}
	return applied, nil
}

// Release persists the released state after updating memory.
func (s *FileStore) Release(containmentID string, opts ReleaseOptions) (contract.ContainmentState, bool) {
	released, ok := s.MemoryStore.Release(containmentID, opts)
	if !ok {
		return released, false
	}
	_ = s.append(released)
	return released, true
}

func (s *FileStore) load() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var state contract.ContainmentState
		if err := json.Unmarshal([]byte(line), &state); err != nil {
			continue
		}
		state = Normalize(state, state.CreatedAt)
		if _, exists := s.MemoryStore.items[state.ContainmentID]; !exists {
			s.MemoryStore.order = append(s.MemoryStore.order, state.ContainmentID)
		}
		s.MemoryStore.items[state.ContainmentID] = state
	}
	return scanner.Err()
}

func (s *FileStore) append(state contract.ContainmentState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		return err
	}
	return nil
}

// Normalize fills defaults and redacts operator-provided free text.
func Normalize(state contract.ContainmentState, now time.Time) contract.ContainmentState {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if state.SchemaVersion == "" {
		state.SchemaVersion = SchemaVersion
	}
	if state.Level == "" {
		state.Level = state.ScopeType
	}
	if state.ScopeType == "" {
		state.ScopeType = state.Level
	}
	if strings.TrimSpace(state.TargetID) == "" {
		state.TargetID = strings.TrimSpace(state.ScopeID)
	}
	if strings.TrimSpace(state.ScopeID) == "" {
		state.ScopeID = strings.TrimSpace(state.TargetID)
	}
	if state.Status == "" {
		state.Status = contract.ContainmentStatusActive
	}
	if state.State == "" {
		state.State = state.Status
	}
	if strings.TrimSpace(state.Action) == "" {
		state.Action = ActionDenyNewRequests
	}
	if state.Mode == "" {
		state.Mode = "runtime"
	}
	if state.ContainmentMode == "" {
		state.ContainmentMode = state.Mode
	}
	if state.CreatedAt.IsZero() {
		state.CreatedAt = now
	}
	if state.EffectiveAt.IsZero() {
		state.EffectiveAt = state.CreatedAt
	}
	if state.TTLSeconds > 0 && state.ExpiresAt.IsZero() {
		state.ExpiresAt = state.CreatedAt.Add(time.Duration(state.TTLSeconds) * time.Second)
	}
	state.Reason = redact.Text(strings.TrimSpace(state.Reason))
	state.ReleaseReason = redact.Text(strings.TrimSpace(state.ReleaseReason))
	if strings.TrimSpace(state.CreatedBy) == "" {
		state.CreatedBy = "management"
	}
	if strings.TrimSpace(state.ContainmentID) == "" || state.ContainmentID == "preview" {
		state.ContainmentID = "cont-" + redact.Fingerprint(strings.Join([]string{
			string(state.Level),
			state.TargetID,
			state.Action,
			state.CreatedAt.Format(time.RFC3339Nano),
		}, "|"))
	}
	return state
}

func matches(state contract.ContainmentState, opts ListOptions) bool {
	if opts.Status != "" && string(state.Status) != opts.Status && string(state.State) != opts.Status {
		return false
	}
	if opts.Level != "" && string(state.Level) != opts.Level && string(state.ScopeType) != opts.Level {
		return false
	}
	if opts.TargetID != "" && state.TargetID != opts.TargetID && state.ScopeID != opts.TargetID {
		return false
	}
	if opts.Action != "" && state.Action != opts.Action {
		return false
	}
	return true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
