package provenance

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const DefaultShadowReplayResultsFileName = "shadow_replay_results.log"

// ShadowReplayResultListOptions filters durable replay result snapshots.
type ShadowReplayResultListOptions struct {
	Limit    int
	Status   string
	Diverged *bool
}

// ShadowReplayResultStore persists digest-only replay outcomes.
type ShadowReplayResultStore interface {
	Save(ctx context.Context, result ShadowReplayResult) error
	List(ctx context.Context, opts ShadowReplayResultListOptions) ([]ShadowReplayResult, error)
	Get(ctx context.Context, jobID string) (ShadowReplayResult, bool, error)
}

// FileShadowReplayResultStore appends digest-only replay results as JSONL.
type FileShadowReplayResultStore struct {
	mu   sync.Mutex
	path string
}

// NewFileShadowReplayResultStore creates an append-only JSONL result store.
func NewFileShadowReplayResultStore(path string) (*FileShadowReplayResultStore, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("missing shadow replay result path")
	}
	return &FileShadowReplayResultStore{path: path}, nil
}

// Path returns the configured JSONL file path.
func (s *FileShadowReplayResultStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Save appends a safe-to-persist replay result. It does not store raw evidence.
func (s *FileShadowReplayResultStore) Save(ctx context.Context, result ShadowReplayResult) (err error) {
	if s == nil {
		return errors.New("missing shadow replay result store")
	}
	if err := ctxErr(ctx); err != nil {
		return err
	}
	result = sanitizeShadowReplayResultForStore(result)
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshal shadow replay result: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if errMkdir := os.MkdirAll(filepath.Dir(s.path), 0o700); errMkdir != nil {
		return fmt.Errorf("create shadow replay result directory: %w", errMkdir)
	}
	file, errOpen := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if errOpen != nil {
		return fmt.Errorf("open shadow replay result store: %w", errOpen)
	}
	defer func() {
		if errClose := file.Close(); errClose != nil && err == nil {
			err = fmt.Errorf("close shadow replay result store: %w", errClose)
		}
	}()
	if _, errWrite := file.Write(append(data, '\n')); errWrite != nil {
		return fmt.Errorf("write shadow replay result: %w", errWrite)
	}
	return nil
}

// List returns newest-first results matching opts.
func (s *FileShadowReplayResultStore) List(ctx context.Context, opts ShadowReplayResultListOptions) ([]ShadowReplayResult, error) {
	if s == nil {
		return nil, errors.New("missing shadow replay result store")
	}
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	results, err := s.readAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ShadowReplayResult, 0, len(results))
	for i := len(results) - 1; i >= 0; i-- {
		if errCtx := ctxErr(ctx); errCtx != nil {
			return nil, errCtx
		}
		result := results[i]
		if !shadowReplayResultMatches(result, opts) {
			continue
		}
		out = append(out, result)
		if opts.Limit > 0 && len(out) >= opts.Limit {
			break
		}
	}
	return out, nil
}

// Get returns the newest persisted result for a replay job id.
func (s *FileShadowReplayResultStore) Get(ctx context.Context, jobID string) (ShadowReplayResult, bool, error) {
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return ShadowReplayResult{}, false, nil
	}
	results, err := s.List(ctx, ShadowReplayResultListOptions{})
	if err != nil {
		return ShadowReplayResult{}, false, err
	}
	for _, result := range results {
		if result.JobID == jobID {
			return result, true, nil
		}
	}
	return ShadowReplayResult{}, false, nil
}

func (s *FileShadowReplayResultStore) readAll(ctx context.Context) (results []ShadowReplayResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, errOpen := os.Open(s.path)
	if errOpen != nil {
		if os.IsNotExist(errOpen) {
			return nil, nil
		}
		return nil, fmt.Errorf("open shadow replay result store: %w", errOpen)
	}
	defer func() {
		if errClose := file.Close(); errClose != nil && err == nil {
			err = fmt.Errorf("close shadow replay result store: %w", errClose)
		}
	}()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		if err := ctxErr(ctx); err != nil {
			return nil, err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var result ShadowReplayResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			return nil, fmt.Errorf("decode shadow replay result: %w", err)
		}
		results = append(results, sanitizeShadowReplayResultForStore(result))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read shadow replay result store: %w", err)
	}
	return results, nil
}

func shadowReplayResultMatches(result ShadowReplayResult, opts ShadowReplayResultListOptions) bool {
	if opts.Status != "" && !strings.EqualFold(strings.TrimSpace(result.Status), strings.TrimSpace(opts.Status)) {
		return false
	}
	if opts.Diverged != nil && result.Diverged != *opts.Diverged {
		return false
	}
	return true
}

func sanitizeShadowReplayResultForStore(result ShadowReplayResult) ShadowReplayResult {
	if result.SchemaVersion == "" {
		result.SchemaVersion = ShadowReplayResultSchemaVersion
	}
	result.JobID = strings.TrimSpace(result.JobID)
	result.Status = strings.TrimSpace(result.Status)
	result.Route = strings.TrimSpace(result.Route)
	result.Provider = redact.Text(strings.TrimSpace(result.Provider))
	result.Reason = redact.Text(strings.TrimSpace(result.Reason))
	result.ErrorMessage = redact.Text(strings.TrimSpace(result.ErrorMessage))
	for i := range result.Findings {
		result.Findings[i].Snippet = redact.Text(result.Findings[i].Snippet)
		result.Findings[i].Message = redact.Text(result.Findings[i].Message)
		if len(result.Findings[i].Metadata) == 0 {
			continue
		}
		metadata := make(map[string]string, len(result.Findings[i].Metadata))
		for key, value := range result.Findings[i].Metadata {
			key = strings.TrimSpace(key)
			if key == "" {
				continue
			}
			metadata[key] = redact.Text(value)
		}
		result.Findings[i].Metadata = metadata
	}
	return result
}

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
