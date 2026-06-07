package provenance

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/H1d3rOne/CornHub/v7/internal/security/redact"
)

const (
	ShadowReplayEvidenceSchemaVersion         = "security.shadow_replay_evidence.v1"
	ShadowReplayEvidenceEnvelopeSchemaVersion = "security.shadow_replay_evidence_envelope.v1"
	DefaultShadowReplayEvidenceDirName        = "shadow_replay_evidence"

	shadowReplayEvidenceAlgorithm = "AES-256-GCM"
	shadowReplayEvidenceKeyPrefix = "base64:"
)

// ShadowReplayEvidenceStore persists opt-in raw replay evidence outside public
// traffic/audit records. Implementations must protect raw request/response
// material at rest and must not expose it through management result APIs.
type ShadowReplayEvidenceStore interface {
	Save(ctx context.Context, job ShadowReplayJob, evidence ShadowReplayEvidence) error
	Load(ctx context.Context, jobID string) (ShadowReplayJob, ShadowReplayEvidence, bool, error)
}

// ShadowReplayEvidenceStatusStore reports digest-only evidence availability
// without decrypting or exposing raw request/response material.
type ShadowReplayEvidenceStatusStore interface {
	Status(ctx context.Context, jobID string) (ShadowReplayEvidenceStatus, bool, error)
}

// ShadowReplayEvidenceStatus is a safe management summary for an encrypted
// evidence envelope.
type ShadowReplayEvidenceStatus struct {
	JobID                  string    `json:"job_id,omitempty"`
	EnvelopeSchemaVersion  string    `json:"envelope_schema_version,omitempty"`
	Algorithm              string    `json:"algorithm,omitempty"`
	StoredAt               time.Time `json:"stored_at,omitempty"`
	RequestBodyDigest      string    `json:"request_body_digest,omitempty"`
	OriginalResponseDigest string    `json:"original_response_digest,omitempty"`
}

// ShadowReplayStoredEvidence is the plaintext payload encrypted by the file
// evidence store. It is never written outside the encrypted envelope.
type ShadowReplayStoredEvidence struct {
	SchemaVersion string               `json:"schema_version,omitempty"`
	Job           ShadowReplayJob      `json:"job,omitempty"`
	Evidence      ShadowReplayEvidence `json:"evidence,omitempty"`
	StoredAt      time.Time            `json:"stored_at,omitempty"`
}

// FileShadowReplayEvidenceStore writes one AES-GCM encrypted evidence envelope
// per job id.
type FileShadowReplayEvidenceStore struct {
	mu    sync.Mutex
	dir   string
	key   []byte
	keyID string
}

type encryptedShadowReplayEvidenceEnvelope struct {
	SchemaVersion      string    `json:"schema_version,omitempty"`
	JobID              string    `json:"job_id,omitempty"`
	Algorithm          string    `json:"algorithm,omitempty"`
	KeyID              string    `json:"key_id,omitempty"`
	Nonce              string    `json:"nonce,omitempty"`
	Ciphertext         string    `json:"ciphertext,omitempty"`
	StoredAt           time.Time `json:"stored_at,omitempty"`
	RequestBodyDigest  string    `json:"request_body_digest,omitempty"`
	ResponseBodyDigest string    `json:"response_body_digest,omitempty"`
}

// NewEncryptedFileShadowReplayEvidenceStore creates an encrypted raw evidence
// store. keyMaterial may be an arbitrary passphrase or a base64: prefixed
// 32-byte key; public config should prefer resolving it from an environment
// variable.
func NewEncryptedFileShadowReplayEvidenceStore(dir string, keyMaterial string) (*FileShadowReplayEvidenceStore, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("missing shadow replay evidence directory")
	}
	key, keyID, err := shadowReplayEvidenceKey(keyMaterial)
	if err != nil {
		return nil, err
	}
	return &FileShadowReplayEvidenceStore{dir: dir, key: key, keyID: keyID}, nil
}

// Path returns the configured evidence directory.
func (s *FileShadowReplayEvidenceStore) Path() string {
	if s == nil {
		return ""
	}
	return s.dir
}

// Status returns digest-only metadata from the encrypted evidence envelope.
// It does not decrypt the payload and does not expose raw headers, paths, or
// bodies.
func (s *FileShadowReplayEvidenceStore) Status(ctx context.Context, jobID string) (ShadowReplayEvidenceStatus, bool, error) {
	if s == nil {
		return ShadowReplayEvidenceStatus{}, false, errors.New("missing shadow replay evidence store")
	}
	if errCtx := ctxErr(ctx); errCtx != nil {
		return ShadowReplayEvidenceStatus{}, false, errCtx
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return ShadowReplayEvidenceStatus{}, false, nil
	}
	envelope, ok, errEnvelope := s.readEnvelope(jobID)
	if errEnvelope != nil || !ok {
		return ShadowReplayEvidenceStatus{}, ok, errEnvelope
	}
	return ShadowReplayEvidenceStatus{
		JobID:                  strings.TrimSpace(envelope.JobID),
		EnvelopeSchemaVersion:  strings.TrimSpace(envelope.SchemaVersion),
		Algorithm:              strings.TrimSpace(envelope.Algorithm),
		StoredAt:               envelope.StoredAt,
		RequestBodyDigest:      strings.TrimSpace(envelope.RequestBodyDigest),
		OriginalResponseDigest: strings.TrimSpace(envelope.ResponseBodyDigest),
	}, true, nil
}

// Save encrypts and stores raw evidence for a digest-only replay job.
func (s *FileShadowReplayEvidenceStore) Save(ctx context.Context, job ShadowReplayJob, evidence ShadowReplayEvidence) (err error) {
	if s == nil {
		return errors.New("missing shadow replay evidence store")
	}
	if errCtx := ctxErr(ctx); errCtx != nil {
		return errCtx
	}
	jobID := strings.TrimSpace(job.JobID)
	if jobID == "" {
		return errors.New("missing shadow replay job id")
	}
	if reason := validateShadowReplayEvidence(job, evidence); reason != "" {
		return fmt.Errorf("invalid shadow replay evidence: %s", reason)
	}
	record := ShadowReplayStoredEvidence{
		SchemaVersion: ShadowReplayEvidenceSchemaVersion,
		Job:           sanitizeShadowReplayJobForEvidence(job),
		Evidence:      cloneShadowReplayEvidence(evidence),
		StoredAt:      time.Now().UTC(),
	}
	plaintext, errMarshal := json.Marshal(record)
	if errMarshal != nil {
		return fmt.Errorf("marshal shadow replay evidence: %w", errMarshal)
	}
	block, errCipher := aes.NewCipher(s.key)
	if errCipher != nil {
		return fmt.Errorf("create shadow replay evidence cipher: %w", errCipher)
	}
	gcm, errGCM := cipher.NewGCM(block)
	if errGCM != nil {
		return fmt.Errorf("create shadow replay evidence gcm: %w", errGCM)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, errRead := rand.Read(nonce); errRead != nil {
		return fmt.Errorf("create shadow replay evidence nonce: %w", errRead)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(jobID))
	envelope := encryptedShadowReplayEvidenceEnvelope{
		SchemaVersion:      ShadowReplayEvidenceEnvelopeSchemaVersion,
		JobID:              jobID,
		Algorithm:          shadowReplayEvidenceAlgorithm,
		KeyID:              s.keyID,
		Nonce:              base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:         base64.StdEncoding.EncodeToString(ciphertext),
		StoredAt:           record.StoredAt,
		RequestBodyDigest:  strings.TrimSpace(job.RequestBodyDigest),
		ResponseBodyDigest: firstNonEmpty(strings.TrimSpace(evidence.OriginalResponseDigest), digestIfBodyPresent(evidence.OriginalResponseBody), strings.TrimSpace(job.ResponseBodyDigest)),
	}
	data, errEnvelope := json.Marshal(envelope)
	if errEnvelope != nil {
		return fmt.Errorf("marshal shadow replay evidence envelope: %w", errEnvelope)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if errMkdir := os.MkdirAll(s.dir, 0o700); errMkdir != nil {
		return fmt.Errorf("create shadow replay evidence directory: %w", errMkdir)
	}
	path := s.filePath(jobID)
	tmp, errCreate := os.CreateTemp(s.dir, ".shadow-replay-evidence-*.tmp")
	if errCreate != nil {
		return fmt.Errorf("create shadow replay evidence temp file: %w", errCreate)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if errChmod := tmp.Chmod(0o600); errChmod != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod shadow replay evidence temp file: %w", errChmod)
	}
	if _, errWrite := tmp.Write(append(data, '\n')); errWrite != nil {
		_ = tmp.Close()
		return fmt.Errorf("write shadow replay evidence temp file: %w", errWrite)
	}
	if errClose := tmp.Close(); errClose != nil {
		return fmt.Errorf("close shadow replay evidence temp file: %w", errClose)
	}
	if errRename := os.Rename(tmpPath, path); errRename != nil {
		return fmt.Errorf("commit shadow replay evidence file: %w", errRename)
	}
	return nil
}

// Load decrypts raw evidence for a job id. Callers should immediately run a
// digest-gated replay and avoid exposing the returned material.
func (s *FileShadowReplayEvidenceStore) Load(ctx context.Context, jobID string) (ShadowReplayJob, ShadowReplayEvidence, bool, error) {
	if s == nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errors.New("missing shadow replay evidence store")
	}
	if errCtx := ctxErr(ctx); errCtx != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errCtx
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, nil
	}

	envelope, ok, errEnvelope := s.readEnvelope(jobID)
	if errEnvelope != nil || !ok {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, ok, errEnvelope
	}
	if strings.TrimSpace(envelope.Algorithm) != shadowReplayEvidenceAlgorithm {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errors.New("unsupported shadow replay evidence algorithm")
	}
	nonce, errNonce := base64.StdEncoding.DecodeString(strings.TrimSpace(envelope.Nonce))
	if errNonce != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errors.New("invalid shadow replay evidence nonce")
	}
	ciphertext, errCiphertext := base64.StdEncoding.DecodeString(strings.TrimSpace(envelope.Ciphertext))
	if errCiphertext != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errors.New("invalid shadow replay evidence ciphertext")
	}
	block, errCipher := aes.NewCipher(s.key)
	if errCipher != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, fmt.Errorf("create shadow replay evidence cipher: %w", errCipher)
	}
	gcm, errGCM := cipher.NewGCM(block)
	if errGCM != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, fmt.Errorf("create shadow replay evidence gcm: %w", errGCM)
	}
	plaintext, errOpen := gcm.Open(nil, nonce, ciphertext, []byte(jobID))
	if errOpen != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errors.New("decrypt shadow replay evidence failed")
	}
	var record ShadowReplayStoredEvidence
	if errRecord := json.Unmarshal(plaintext, &record); errRecord != nil {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, fmt.Errorf("decode shadow replay evidence payload: %w", errRecord)
	}
	if strings.TrimSpace(record.Job.JobID) != jobID {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, errors.New("shadow replay evidence payload job id mismatch")
	}
	job := sanitizeShadowReplayJobForEvidence(record.Job)
	evidence := cloneShadowReplayEvidence(record.Evidence)
	if reason := validateShadowReplayEvidence(job, evidence); reason != "" {
		return ShadowReplayJob{}, ShadowReplayEvidence{}, false, fmt.Errorf("invalid stored shadow replay evidence: %s", reason)
	}
	return job, evidence, true, nil
}

func (s *FileShadowReplayEvidenceStore) readEnvelope(jobID string) (encryptedShadowReplayEvidenceEnvelope, bool, error) {
	if s == nil {
		return encryptedShadowReplayEvidenceEnvelope{}, false, errors.New("missing shadow replay evidence store")
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return encryptedShadowReplayEvidenceEnvelope{}, false, nil
	}
	s.mu.Lock()
	data, errRead := os.ReadFile(s.filePath(jobID))
	s.mu.Unlock()
	if errRead != nil {
		if os.IsNotExist(errRead) {
			return encryptedShadowReplayEvidenceEnvelope{}, false, nil
		}
		return encryptedShadowReplayEvidenceEnvelope{}, false, fmt.Errorf("read shadow replay evidence file: %w", errRead)
	}
	var envelope encryptedShadowReplayEvidenceEnvelope
	if errUnmarshal := json.Unmarshal(data, &envelope); errUnmarshal != nil {
		return encryptedShadowReplayEvidenceEnvelope{}, false, fmt.Errorf("decode shadow replay evidence envelope: %w", errUnmarshal)
	}
	if strings.TrimSpace(envelope.JobID) != jobID {
		return encryptedShadowReplayEvidenceEnvelope{}, false, errors.New("shadow replay evidence job id mismatch")
	}
	return envelope, true, nil
}

func (s *FileShadowReplayEvidenceStore) filePath(jobID string) string {
	return filepath.Join(s.dir, shadowReplayEvidenceFileName(jobID))
}

func shadowReplayEvidenceFileName(jobID string) string {
	return redact.Fingerprint(strings.TrimSpace(jobID)) + ".json"
}

func shadowReplayEvidenceKey(keyMaterial string) ([]byte, string, error) {
	keyMaterial = strings.TrimSpace(keyMaterial)
	if keyMaterial == "" {
		return nil, "", errors.New("missing shadow replay evidence encryption key")
	}
	var raw []byte
	if strings.HasPrefix(strings.ToLower(keyMaterial), shadowReplayEvidenceKeyPrefix) {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyMaterial[len(shadowReplayEvidenceKeyPrefix):]))
		if err != nil {
			return nil, "", errors.New("invalid shadow replay evidence base64 key")
		}
		if len(decoded) == 32 {
			raw = decoded
		} else {
			sum := sha256.Sum256(decoded)
			raw = sum[:]
		}
	} else {
		sum := sha256.Sum256([]byte(keyMaterial))
		raw = sum[:]
	}
	key := append([]byte(nil), raw...)
	return key, redact.Fingerprint(base64.StdEncoding.EncodeToString(key)), nil
}

func sanitizeShadowReplayJobForEvidence(job ShadowReplayJob) ShadowReplayJob {
	job.SchemaVersion = firstNonEmpty(strings.TrimSpace(job.SchemaVersion), ShadowReplaySchemaVersion)
	job.JobID = strings.TrimSpace(job.JobID)
	job.Provider = trimMetadataValue(job.Provider)
	job.ProviderBindingID = trimMetadataValue(job.ProviderBindingID)
	job.RequestedModel = trimMetadataValue(job.RequestedModel)
	job.ResolvedModel = trimMetadataValue(job.ResolvedModel)
	job.RouteFamily = trimMetadataValue(job.RouteFamily)
	job.ReasonCodes = uniqueSortedStrings(job.ReasonCodes)
	job.FindingIDs = uniqueSortedStrings(job.FindingIDs)
	return job
}

func cloneShadowReplayEvidence(evidence ShadowReplayEvidence) ShadowReplayEvidence {
	return ShadowReplayEvidence{
		Method:                    strings.TrimSpace(evidence.Method),
		Path:                      strings.TrimSpace(evidence.Path),
		Header:                    cloneHeader(evidence.Header),
		RequestBody:               append([]byte(nil), evidence.RequestBody...),
		RequestBodyDigest:         strings.TrimSpace(evidence.RequestBodyDigest),
		OriginalStatusCode:        evidence.OriginalStatusCode,
		OriginalResponseHeader:    cloneHeader(evidence.OriginalResponseHeader),
		OriginalResponseBody:      append([]byte(nil), evidence.OriginalResponseBody...),
		OriginalResponseDigest:    strings.TrimSpace(evidence.OriginalResponseDigest),
		OriginalResponseTruncated: evidence.OriginalResponseTruncated,
	}
}
