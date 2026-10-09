package execution

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	SubmissionSchemaVersion = "1.0.0"
	SignatureEd25519        = "Ed25519"
	LegacySignatureProfile  = "Ed25519-v1"
)

//go:embed scan-result-submission.schema.json
var submissionSchemaBytes []byte

var idempotencyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{31,127}$`)

// ResultSubmission is the signed runner-to-control-plane transport wrapper.
// Signature covers every claim plus a digest of the result envelope.
type ResultSubmission struct {
	SchemaVersion  string             `json:"schema_version"`
	LeaseID        string             `json:"lease_id"`
	LeaseAttempt   uint64             `json:"lease_attempt"`
	IdempotencyKey string             `json:"idempotency_key"`
	KeyID          string             `json:"key_id"`
	Algorithm      string             `json:"algorithm"`
	SignedAt       time.Time          `json:"signed_at"`
	Envelope       ScanResultEnvelope `json:"envelope"`
	Signature      []byte             `json:"signature"`
}

// ResultLease is authoritative control-plane state, not runner input.
type ResultLease struct {
	ID                      string
	Attempt                 uint64
	JobID                   string
	OrganizationID          string
	RunnerID                string
	SignatureProfile        string
	Signers                 [2]SignatureKeyRef
	SourceContextCapability *SourceContextCapability
	AcquiredAt              time.Time
	ExpiresAt               time.Time
	Active                  bool
}

// RunnerVerificationKey is an organization-scoped registered runner key.
type RunnerVerificationKey struct {
	OrganizationID string
	RunnerID       string
	KeyID          string
	Algorithm      string
	PublicKey      []byte
	ValidFrom      time.Time
	ValidUntil     time.Time
	RevokedAt      time.Time
}

// CompatibilityPolicy is used both before leasing and again at acceptance.
// Empty allowlists fail closed.
type CompatibilityPolicy struct {
	ResultSchemaVersions []string
	ReportSchemaVersions []string
	RunnerVersions       []string
	MaxClockSkew         time.Duration
}

type AcceptanceStatus string

const (
	AcceptanceNew       AcceptanceStatus = "ACCEPTED"
	AcceptanceDuplicate AcceptanceStatus = "DUPLICATE"
)

// ResultReceipt is server-authored and must be inserted atomically with the
// terminal job transition. AcceptedAt is never supplied by a runner.
type ResultReceipt struct {
	JobID            string
	OrganizationID   string
	RunnerID         string
	LeaseID          string
	LeaseAttempt     uint64
	IdempotencyKey   string
	SubmissionDigest string
	EnvelopeDigest   string
	Outcome          ResultOutcome
	KeyID            string
	SignatureProfile string
	Signers          [2]SignatureKeyRef
	AcceptedAt       time.Time
}

type AcceptanceInput struct {
	ReceivedAt      time.Time
	JobState        JobState
	Job             ScanJob
	Lease           ResultLease
	Key             RunnerVerificationKey
	Compatibility   CompatibilityPolicy
	ExistingReceipt *ResultReceipt
}

type AcceptanceDecision struct {
	Status  AcceptanceStatus
	Receipt ResultReceipt
}

// SignResultSubmission constructs the exact signed transport object a runner
// retries verbatim when delivery outcome is unknown.
func SignResultSubmission(privateKey ed25519.PrivateKey, leaseID string, leaseAttempt uint64, idempotencyKey, keyID string, signedAt time.Time, envelope ScanResultEnvelope) (ResultSubmission, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return ResultSubmission{}, errors.New("sign result submission: invalid Ed25519 private key")
	}
	submission := ResultSubmission{
		SchemaVersion:  SubmissionSchemaVersion,
		LeaseID:        leaseID,
		LeaseAttempt:   leaseAttempt,
		IdempotencyKey: idempotencyKey,
		KeyID:          keyID,
		Algorithm:      SignatureEd25519,
		SignedAt:       signedAt,
		Envelope:       envelope,
	}
	if err := validateSubmissionShape(submission, false); err != nil {
		return ResultSubmission{}, err
	}
	claims, _, err := submissionClaims(submission)
	if err != nil {
		return ResultSubmission{}, err
	}
	submission.Signature = ed25519.Sign(privateKey, claims)
	return submission, nil
}

func ParseResultSubmission(data []byte) (ResultSubmission, error) {
	if err := validateSignedResultJSON(data); err != nil {
		return ResultSubmission{}, err
	}
	if err := validateJSONAgainstSchema(submissionSchemaBytes, data); err != nil {
		return ResultSubmission{}, fmt.Errorf("validate result submission: %w", err)
	}
	var raw struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return ResultSubmission{}, fmt.Errorf("decode result submission envelope: %w", err)
	}
	envelope, err := ParseResult(raw.Envelope)
	if err != nil {
		return ResultSubmission{}, err
	}
	var submission ResultSubmission
	if err := decodeStrict(data, &submission); err != nil {
		return ResultSubmission{}, fmt.Errorf("decode result submission: %w", err)
	}
	submission.Envelope = envelope
	if err := validateSubmissionShape(submission, true); err != nil {
		return ResultSubmission{}, err
	}
	return submission, nil
}

// AcceptResultSubmission returns a deterministic decision over authoritative
// state. The caller must persist a new receipt and terminal transition in one
// transaction guarded by the current job and lease versions.
func AcceptResultSubmission(input AcceptanceInput, submission ResultSubmission) (AcceptanceDecision, error) {
	if input.Job.SchemaVersion == PolicyJobSchemaVersion || input.Job.SchemaVersion == NPMJobSchemaVersion {
		return AcceptanceDecision{}, errors.New("accept result submission: policy-bound jobs require hybrid policy result acceptance")
	}
	if err := validateAcceptanceInput(input); err != nil {
		return AcceptanceDecision{}, err
	}
	if err := validateSubmissionShape(submission, true); err != nil {
		return AcceptanceDecision{}, err
	}
	if err := ValidateResultForJob(input.Job, submission.Envelope); err != nil {
		return AcceptanceDecision{}, err
	}
	if submission.LeaseID != input.Lease.ID || submission.LeaseAttempt != input.Lease.Attempt {
		return AcceptanceDecision{}, errors.New("accept result submission: lease identity or attempt does not match")
	}
	if input.Lease.JobID != input.Job.JobID || input.Lease.OrganizationID != input.Job.OrganizationID || input.Lease.RunnerID != submission.Envelope.Runner.ID {
		return AcceptanceDecision{}, errors.New("accept result submission: lease job, organization, or runner binding does not match")
	}
	if input.Key.OrganizationID != input.Job.OrganizationID || input.Key.RunnerID != submission.Envelope.Runner.ID || input.Key.KeyID != submission.KeyID || input.Key.Algorithm != submission.Algorithm {
		return AcceptanceDecision{}, errors.New("accept result submission: runner key binding does not match")
	}
	if submission.SignedAt.Before(input.Key.ValidFrom) || submission.SignedAt.After(input.Key.ValidUntil) {
		return AcceptanceDecision{}, errors.New("accept result submission: signature time is outside runner key validity")
	}
	claims, envelopeDigest, err := submissionClaims(submission)
	if err != nil {
		return AcceptanceDecision{}, err
	}
	if !ed25519.Verify(ed25519.PublicKey(input.Key.PublicKey), claims, submission.Signature) {
		return AcceptanceDecision{}, errors.New("accept result submission: invalid signature")
	}
	submissionDigest := digestBytes(claims)

	if input.ExistingReceipt != nil {
		receipt := *input.ExistingReceipt
		if receipt.JobID != input.Job.JobID || receipt.OrganizationID != input.Job.OrganizationID || receipt.RunnerID != submission.Envelope.Runner.ID || receipt.LeaseID != input.Lease.ID || receipt.LeaseAttempt != input.Lease.Attempt || receipt.IdempotencyKey != submission.IdempotencyKey || receipt.KeyID != submission.KeyID || receipt.SignatureProfile != LegacySignatureProfile || receipt.Signers != [2]SignatureKeyRef{} || receipt.Outcome != submission.Envelope.Outcome || receipt.AcceptedAt.IsZero() || !isUTC(receipt.AcceptedAt) {
			return AcceptanceDecision{}, errors.New("accept result submission: existing receipt binding does not match")
		}
		if receipt.SubmissionDigest != submissionDigest || receipt.EnvelopeDigest != envelopeDigest {
			return AcceptanceDecision{}, errors.New("accept result submission: idempotency key was already used for different content")
		}
		if !input.Key.RevokedAt.IsZero() && !receipt.AcceptedAt.Before(input.Key.RevokedAt) {
			return AcceptanceDecision{}, errors.New("accept result submission: existing receipt was accepted after key revocation")
		}
		return AcceptanceDecision{Status: AcceptanceDuplicate, Receipt: receipt}, nil
	}
	if !compatible(input.Compatibility.ResultSchemaVersions, submission.Envelope.SchemaVersion) || !compatible(input.Compatibility.ReportSchemaVersions, submission.Envelope.Report.SchemaVersion) || !compatible(input.Compatibility.RunnerVersions, submission.Envelope.Runner.Version) {
		return AcceptanceDecision{}, errors.New("accept result submission: result schema, report schema, or runner version is incompatible")
	}

	if input.JobState != JobRunning {
		return AcceptanceDecision{}, errors.New("accept result submission: job is not running")
	}
	if !input.Lease.Active {
		return AcceptanceDecision{}, errors.New("accept result submission: lease is not active")
	}
	if input.ReceivedAt.Before(input.Lease.AcquiredAt) || input.ReceivedAt.After(input.Lease.ExpiresAt) {
		return AcceptanceDecision{}, errors.New("accept result submission: server receipt time is outside the active lease")
	}
	if !input.Key.RevokedAt.IsZero() && !input.ReceivedAt.Before(input.Key.RevokedAt) {
		return AcceptanceDecision{}, errors.New("accept result submission: runner key is revoked")
	}
	if submission.SignedAt.Before(submission.Envelope.CompletedAt) || submission.SignedAt.After(input.ReceivedAt.Add(input.Compatibility.MaxClockSkew)) || submission.SignedAt.After(input.Lease.ExpiresAt) {
		return AcceptanceDecision{}, errors.New("accept result submission: signature chronology is invalid")
	}
	if submission.Envelope.StartedAt.Before(input.Lease.AcquiredAt.Add(-input.Compatibility.MaxClockSkew)) || submission.Envelope.CompletedAt.After(input.Lease.ExpiresAt) || submission.Envelope.CompletedAt.After(input.Job.Deadline) {
		return AcceptanceDecision{}, errors.New("accept result submission: runner chronology is outside the lease or job deadline")
	}

	receipt := ResultReceipt{
		JobID:            input.Job.JobID,
		OrganizationID:   input.Job.OrganizationID,
		RunnerID:         submission.Envelope.Runner.ID,
		LeaseID:          input.Lease.ID,
		LeaseAttempt:     input.Lease.Attempt,
		IdempotencyKey:   submission.IdempotencyKey,
		SubmissionDigest: submissionDigest,
		EnvelopeDigest:   envelopeDigest,
		Outcome:          submission.Envelope.Outcome,
		KeyID:            submission.KeyID,
		SignatureProfile: LegacySignatureProfile,
		AcceptedAt:       input.ReceivedAt,
	}
	return AcceptanceDecision{Status: AcceptanceNew, Receipt: receipt}, nil
}

func validateSubmissionShape(submission ResultSubmission, requireSignature bool) error {
	if submission.SchemaVersion != SubmissionSchemaVersion {
		return errors.New("validate result submission: unsupported schema version")
	}
	if submission.Algorithm != SignatureEd25519 {
		return errors.New("validate result submission: unsupported signature algorithm")
	}
	if submission.LeaseAttempt == 0 || !idempotencyPattern.MatchString(submission.IdempotencyKey) {
		return errors.New("validate result submission: lease attempt and 32-128 character idempotency key are required")
	}
	if submission.SignedAt.IsZero() || !isUTC(submission.SignedAt) {
		return errors.New("validate result submission: signed_at must be a non-zero UTC timestamp")
	}
	if requireSignature && len(submission.Signature) != ed25519.SignatureSize {
		return errors.New("validate result submission: invalid Ed25519 signature size")
	}
	if err := ValidateResult(submission.Envelope); err != nil {
		return err
	}
	return nil
}

func validateAcceptanceInput(input AcceptanceInput) error {
	if input.ReceivedAt.IsZero() || !isUTC(input.ReceivedAt) {
		return errors.New("accept result submission: received_at must be a non-zero server UTC timestamp")
	}
	if input.Lease.ID == "" || input.Lease.Attempt == 0 || input.Lease.AcquiredAt.IsZero() || input.Lease.ExpiresAt.IsZero() || !isUTC(input.Lease.AcquiredAt) || !isUTC(input.Lease.ExpiresAt) || !input.Lease.ExpiresAt.After(input.Lease.AcquiredAt) {
		return errors.New("accept result submission: authoritative lease is invalid")
	}
	if input.Lease.SourceContextCapability != nil {
		return errors.New("accept result submission: report 1.7 lease capability is not enabled")
	}
	if input.Lease.SignatureProfile != LegacySignatureProfile || input.Lease.Signers != [2]SignatureKeyRef{} {
		return errors.New("accept result submission: lease does not authorize the legacy signature profile")
	}
	if input.Key.Algorithm != SignatureEd25519 || ValidateRunnerPublicKey(input.Key.Algorithm, input.Key.PublicKey) != nil || input.Key.KeyID == "" || input.Key.ValidFrom.IsZero() || input.Key.ValidUntil.IsZero() || !isUTC(input.Key.ValidFrom) || !isUTC(input.Key.ValidUntil) || !input.Key.ValidUntil.After(input.Key.ValidFrom) {
		return errors.New("accept result submission: runner verification key is invalid")
	}
	if !input.Key.RevokedAt.IsZero() && !isUTC(input.Key.RevokedAt) {
		return errors.New("accept result submission: runner key revocation time must be UTC")
	}
	if input.Compatibility.MaxClockSkew < 0 || input.Compatibility.MaxClockSkew > 5*time.Minute || len(input.Compatibility.ResultSchemaVersions) == 0 || len(input.Compatibility.ReportSchemaVersions) == 0 || len(input.Compatibility.RunnerVersions) == 0 {
		return errors.New("accept result submission: compatibility policy is invalid")
	}
	return nil
}

func submissionClaims(submission ResultSubmission) ([]byte, string, error) {
	envelopeJSON, err := json.Marshal(submission.Envelope)
	if err != nil {
		return nil, "", fmt.Errorf("result submission claims: encode envelope: %w", err)
	}
	envelopeDigest := digestBytes(envelopeJSON)
	claims := struct {
		SchemaVersion  string    `json:"schema_version"`
		LeaseID        string    `json:"lease_id"`
		LeaseAttempt   uint64    `json:"lease_attempt"`
		IdempotencyKey string    `json:"idempotency_key"`
		KeyID          string    `json:"key_id"`
		Algorithm      string    `json:"algorithm"`
		SignedAt       time.Time `json:"signed_at"`
		EnvelopeDigest string    `json:"envelope_digest"`
	}{submission.SchemaVersion, submission.LeaseID, submission.LeaseAttempt, submission.IdempotencyKey, submission.KeyID, submission.Algorithm, submission.SignedAt, envelopeDigest}
	data, err := json.Marshal(claims)
	if err != nil {
		return nil, "", fmt.Errorf("result submission claims: encode claims: %w", err)
	}
	return data, envelopeDigest, nil
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func compatible(allowed []string, value string) bool {
	for _, candidate := range allowed {
		if strings.TrimSpace(candidate) == value {
			return true
		}
	}
	return false
}
