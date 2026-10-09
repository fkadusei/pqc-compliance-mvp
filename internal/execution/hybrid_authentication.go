package execution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/policyresult"
)

const (
	HybridSubmissionSchemaVersion = "1.1.0"
	SignatureMLDSA65              = "ML-DSA-65"
	HybridSignatureProfile        = "ML-DSA-65+Ed25519-v1"
)

var hybridSignatureContext = []byte("pqcscan-result-submission-v1")

// ValidateRunnerPublicKey enforces the algorithm-to-encoding contract used at
// every runner-key registration boundary. It accepts public verification keys
// only; private key encodings are a different size and are never persisted.
func ValidateRunnerPublicKey(algorithm string, publicKey []byte) error {
	switch algorithm {
	case SignatureEd25519:
		if len(publicKey) != ed25519.PublicKeySize {
			return errors.New("validate runner public key: Ed25519 keys must be 32 bytes")
		}
	case SignatureMLDSA65:
		if len(publicKey) != mldsa65.PublicKeySize {
			return fmt.Errorf("validate runner public key: ML-DSA-65 keys must be %d bytes", mldsa65.PublicKeySize)
		}
		var parsed mldsa65.PublicKey
		if err := parsed.UnmarshalBinary(publicKey); err != nil {
			return fmt.Errorf("validate runner public key: decode ML-DSA-65 key: %w", err)
		}
	default:
		return errors.New("validate runner public key: unsupported signature algorithm")
	}
	return nil
}

//go:embed scan-result-submission-hybrid.schema.json
var hybridSubmissionSchemaBytes []byte

// SubmissionSignature is one independently verifiable signature over the
// same canonical claims. Order is part of the v1 profile: ML-DSA-65 first,
// Ed25519 second.
type SubmissionSignature struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Signature []byte `json:"signature"`
}

// SignatureKeyRef identifies public verification material without carrying
// key bytes. Its order is part of the hybrid profile and is lease-bound.
type SignatureKeyRef struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
}

func HybridSignatureKeyRefs(mlKeyID, edKeyID string) [2]SignatureKeyRef {
	return [2]SignatureKeyRef{{KeyID: mlKeyID, Algorithm: SignatureMLDSA65}, {KeyID: edKeyID, Algorithm: SignatureEd25519}}
}

func ValidateHybridSignatureKeyRefs(profile string, signers []SignatureKeyRef) error {
	if profile != HybridSignatureProfile || len(signers) != 2 || signers[0].Algorithm != SignatureMLDSA65 || signers[1].Algorithm != SignatureEd25519 || signers[0].KeyID == "" || signers[1].KeyID == "" || signers[0].KeyID == signers[1].KeyID {
		return errors.New("validate hybrid signature keys: profile requires distinct ordered ML-DSA-65 and Ed25519 keys")
	}
	return nil
}

// HybridResultSubmission is the migration-safe v1.1 transport. The profile
// requires both its PQC and classical component to verify.
type HybridResultSubmission struct {
	SchemaVersion    string                `json:"schema_version"`
	SignatureProfile string                `json:"signature_profile"`
	LeaseID          string                `json:"lease_id"`
	LeaseAttempt     uint64                `json:"lease_attempt"`
	IdempotencyKey   string                `json:"idempotency_key"`
	SignedAt         time.Time             `json:"signed_at"`
	Envelope         ScanResultEnvelope    `json:"envelope"`
	Signatures       []SubmissionSignature `json:"signatures"`
}

type HybridAcceptanceInput struct {
	Context              context.Context
	ReceivedAt           time.Time
	JobState             JobState
	Job                  ScanJob
	Lease                ResultLease
	Keys                 [2]RunnerVerificationKey
	Compatibility        CompatibilityPolicy
	ExistingReceipt      *ResultReceipt
	PolicyProfile        *policyprofile.Profile
	PolicyRegistryDigest string
}

// HybridResultSigningPlan owns the canonical claims that every custody
// provider must sign. Its fields are deliberately private so an adapter can
// neither rewrite the authorized submission nor choose a different signing
// representation.
type HybridResultSigningPlan struct {
	submission HybridResultSubmission
	claims     []byte
}

// PrepareHybridResultSigning creates the unsigned, canonical submission and
// signing inputs without accepting or exposing any private key material.
func PrepareHybridResultSigning(leaseID string, leaseAttempt uint64, idempotencyKey, mlKeyID, edKeyID string, signedAt time.Time, envelope ScanResultEnvelope) (HybridResultSigningPlan, error) {
	ownedEnvelope, err := cloneResultEnvelope(envelope)
	if err != nil {
		return HybridResultSigningPlan{}, err
	}
	submission := HybridResultSubmission{
		SchemaVersion: HybridSubmissionSchemaVersion, SignatureProfile: HybridSignatureProfile,
		LeaseID: leaseID, LeaseAttempt: leaseAttempt, IdempotencyKey: idempotencyKey, SignedAt: signedAt, Envelope: ownedEnvelope,
		Signatures: []SubmissionSignature{{KeyID: mlKeyID, Algorithm: SignatureMLDSA65}, {KeyID: edKeyID, Algorithm: SignatureEd25519}},
	}
	if err := validateHybridSubmissionShape(submission, false); err != nil {
		return HybridResultSigningPlan{}, err
	}
	claims, _, err := hybridSubmissionClaims(submission)
	if err != nil {
		return HybridResultSigningPlan{}, err
	}
	return HybridResultSigningPlan{submission: submission, claims: append([]byte(nil), claims...)}, nil
}

// MLDSA65Input returns defensive copies of the canonical message and domain
// separation context required by the v1 hybrid profile.
func (plan HybridResultSigningPlan) MLDSA65Input() (message, signatureContext []byte) {
	return append([]byte(nil), plan.claims...), append([]byte(nil), hybridSignatureContext...)
}

// Ed25519Input returns a defensive copy of the same canonical claims. Ed25519
// does not use the separate ML-DSA context parameter.
func (plan HybridResultSigningPlan) Ed25519Input() []byte {
	return append([]byte(nil), plan.claims...)
}

// Complete attaches exactly the two ordered component signatures to the
// immutable plan. Cryptographic verification remains the caller's
// responsibility because verification keys are held at the custody boundary.
func (plan HybridResultSigningPlan) Complete(mlSignature, edSignature []byte) (HybridResultSubmission, error) {
	if len(plan.claims) == 0 || len(plan.submission.Signatures) != 2 {
		return HybridResultSubmission{}, errors.New("complete hybrid result submission: signing plan is invalid")
	}
	submission := plan.submission
	ownedEnvelope, err := cloneResultEnvelope(plan.submission.Envelope)
	if err != nil {
		return HybridResultSubmission{}, err
	}
	submission.Envelope = ownedEnvelope
	submission.Signatures = append([]SubmissionSignature(nil), submission.Signatures...)
	submission.Signatures[0].Signature = append([]byte(nil), mlSignature...)
	submission.Signatures[1].Signature = append([]byte(nil), edSignature...)
	if err := validateHybridSubmissionShape(submission, true); err != nil {
		return HybridResultSubmission{}, err
	}
	return submission, nil
}

func cloneResultEnvelope(envelope ScanResultEnvelope) (ScanResultEnvelope, error) {
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return ScanResultEnvelope{}, errors.New("hybrid result signing plan: encode result envelope")
	}
	owned, err := ParseResult(encoded)
	if err != nil {
		return ScanResultEnvelope{}, err
	}
	return owned, nil
}

// SignHybridResultSubmission signs identical canonical claims with ML-DSA-65
// and Ed25519. Private keys remain runner-local and are never serialized.
func SignHybridResultSubmission(mlPrivate *mldsa65.PrivateKey, edPrivate ed25519.PrivateKey, leaseID string, leaseAttempt uint64, idempotencyKey, mlKeyID, edKeyID string, signedAt time.Time, envelope ScanResultEnvelope) (HybridResultSubmission, error) {
	if mlPrivate == nil || len(edPrivate) != ed25519.PrivateKeySize {
		return HybridResultSubmission{}, errors.New("sign hybrid result submission: valid ML-DSA-65 and Ed25519 private keys are required")
	}
	plan, err := PrepareHybridResultSigning(leaseID, leaseAttempt, idempotencyKey, mlKeyID, edKeyID, signedAt, envelope)
	if err != nil {
		return HybridResultSubmission{}, err
	}
	claims, signatureContext := plan.MLDSA65Input()
	mlSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPrivate, claims, signatureContext, true, mlSignature); err != nil {
		return HybridResultSubmission{}, fmt.Errorf("sign hybrid result submission: ML-DSA-65: %w", err)
	}
	return plan.Complete(mlSignature, ed25519.Sign(edPrivate, plan.Ed25519Input()))
}

func ParseHybridResultSubmission(data []byte) (HybridResultSubmission, error) {
	if err := validateSignedResultJSON(data); err != nil {
		return HybridResultSubmission{}, err
	}
	if err := validateJSONAgainstSchema(hybridSubmissionSchemaBytes, data); err != nil {
		return HybridResultSubmission{}, fmt.Errorf("validate hybrid result submission: %w", err)
	}
	var raw struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return HybridResultSubmission{}, fmt.Errorf("decode hybrid result envelope: %w", err)
	}
	envelope, err := ParseResult(raw.Envelope)
	if err != nil {
		return HybridResultSubmission{}, err
	}
	var submission HybridResultSubmission
	if err := decodeStrict(data, &submission); err != nil {
		return HybridResultSubmission{}, fmt.Errorf("decode hybrid result submission: %w", err)
	}
	submission.Envelope = envelope
	if err := validateHybridSubmissionShape(submission, true); err != nil {
		return HybridResultSubmission{}, err
	}
	return submission, nil
}

// VerifyHybridResultSubmission requires both component signatures. It does
// not perform lease, replay, chronology, or job-state checks; those remain the
// control-plane acceptance transaction's responsibility.
func VerifyHybridResultSubmission(submission HybridResultSubmission, mlPublic *mldsa65.PublicKey, edPublic ed25519.PublicKey) error {
	if err := validateHybridSubmissionShape(submission, true); err != nil {
		return err
	}
	if mlPublic == nil || len(edPublic) != ed25519.PublicKeySize {
		return errors.New("verify hybrid result submission: valid verification keys are required")
	}
	claims, _, err := hybridSubmissionClaims(submission)
	if err != nil {
		return err
	}
	if !mldsa65.Verify(mlPublic, claims, hybridSignatureContext, submission.Signatures[0].Signature) {
		return errors.New("verify hybrid result submission: invalid ML-DSA-65 signature")
	}
	if !ed25519.Verify(edPublic, claims, submission.Signatures[1].Signature) {
		return errors.New("verify hybrid result submission: invalid Ed25519 signature")
	}
	return nil
}

// AcceptHybridResultSubmission makes the deterministic acceptance decision for
// a lease-bound all-of submission. Its caller must persist a new receipt and
// terminal transition atomically while holding authoritative database locks.
func AcceptHybridResultSubmission(input HybridAcceptanceInput, submission HybridResultSubmission) (AcceptanceDecision, error) {
	if err := validateHybridAcceptanceInput(input); err != nil {
		return AcceptanceDecision{}, err
	}
	if err := validateHybridSubmissionShape(submission, true); err != nil {
		return AcceptanceDecision{}, err
	}
	if err := ValidateResultForJob(input.Job, submission.Envelope); err != nil {
		return AcceptanceDecision{}, err
	}
	if submission.LeaseID != input.Lease.ID || submission.LeaseAttempt != input.Lease.Attempt {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: lease identity or attempt does not match")
	}
	if input.Lease.JobID != input.Job.JobID || input.Lease.OrganizationID != input.Job.OrganizationID || input.Lease.RunnerID != submission.Envelope.Runner.ID {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: lease job, organization, or runner binding does not match")
	}
	submissionSigners := HybridSignatureKeyRefs(submission.Signatures[0].KeyID, submission.Signatures[1].KeyID)
	if input.Lease.SignatureProfile != submission.SignatureProfile || input.Lease.Signers != submissionSigners {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: signer pair does not match the lease")
	}
	for index, key := range input.Keys {
		if key.OrganizationID != input.Job.OrganizationID || key.RunnerID != submission.Envelope.Runner.ID || key.KeyID != submissionSigners[index].KeyID || key.Algorithm != submissionSigners[index].Algorithm {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: runner key binding does not match")
		}
		if submission.SignedAt.Before(key.ValidFrom) || submission.SignedAt.After(key.ValidUntil) {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: signature time is outside runner key validity")
		}
	}
	var mlPublic mldsa65.PublicKey
	if err := mlPublic.UnmarshalBinary(input.Keys[0].PublicKey); err != nil {
		return AcceptanceDecision{}, fmt.Errorf("accept hybrid result submission: decode ML-DSA-65 public key: %w", err)
	}
	if err := VerifyHybridResultSubmission(submission, &mlPublic, ed25519.PublicKey(input.Keys[1].PublicKey)); err != nil {
		return AcceptanceDecision{}, err
	}
	if input.Job.SchemaVersion == PolicyJobSchemaVersion || input.Job.SchemaVersion == NPMJobSchemaVersion {
		if input.PolicyProfile == nil || input.PolicyRegistryDigest == "" || input.PolicyProfile.Issuer.Type != policyprofile.AuthorityOrganization || input.PolicyProfile.Issuer.ID != input.Job.OrganizationID || policyprofile.VerifyDigest(*input.PolicyProfile, input.Job.Policy.Digest) != nil || policyprofile.VerifyDigest(*input.PolicyProfile, input.PolicyRegistryDigest) != nil {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: authoritative policy is unavailable or substituted")
		}
		if !policyprofile.ActiveAt(*input.PolicyProfile, submission.Envelope.CompletedAt) || !policyprofile.ActiveAt(*input.PolicyProfile, submission.SignedAt) || (input.ExistingReceipt == nil && !policyprofile.ActiveAt(*input.PolicyProfile, input.ReceivedAt)) {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: policy is no longer active for the signed result")
		}
		evalContext := input.Context
		if evalContext == nil {
			evalContext = context.Background()
		}
		expected, err := policyeval.EvaluateHosted(evalContext, policyeval.Request{Profile: *input.PolicyProfile, ExpectedProfileDigest: input.PolicyRegistryDigest, Report: submission.Envelope.Report, At: submission.Envelope.Report.GeneratedAt}, input.Job.SchemaVersion, input.Job.Ruleset.Digest, input.Job.Ruleset.Version)
		if err != nil {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: authoritative policy evaluation failed")
		}
		want, err := policyresult.Marshal(expected)
		if err != nil {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: authoritative policy result is invalid")
		}
		got, err := policyresult.Marshal(*submission.Envelope.PolicyDecision)
		if err != nil || !bytes.Equal(want, got) {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: policy decision does not match authoritative evaluation")
		}
	}
	_, envelopeDigest, err := hybridSubmissionClaims(submission)
	if err != nil {
		return AcceptanceDecision{}, err
	}
	encodedSubmission, err := json.Marshal(submission)
	if err != nil {
		return AcceptanceDecision{}, fmt.Errorf("accept hybrid result submission: encode submission digest: %w", err)
	}
	submissionDigest := digestBytes(encodedSubmission)

	if input.ExistingReceipt != nil {
		receipt := *input.ExistingReceipt
		if receipt.JobID != input.Job.JobID || receipt.OrganizationID != input.Job.OrganizationID || receipt.RunnerID != submission.Envelope.Runner.ID || receipt.LeaseID != input.Lease.ID || receipt.LeaseAttempt != input.Lease.Attempt || receipt.IdempotencyKey != submission.IdempotencyKey || receipt.SignatureProfile != HybridSignatureProfile || receipt.Signers != submissionSigners || receipt.KeyID != "" || receipt.Outcome != submission.Envelope.Outcome || receipt.AcceptedAt.IsZero() || !isUTC(receipt.AcceptedAt) {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: existing receipt binding does not match")
		}
		if receipt.SubmissionDigest != submissionDigest || receipt.EnvelopeDigest != envelopeDigest {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: idempotency key was already used for different content")
		}
		for _, key := range input.Keys {
			if !key.RevokedAt.IsZero() && !receipt.AcceptedAt.Before(key.RevokedAt) {
				return AcceptanceDecision{}, errors.New("accept hybrid result submission: existing receipt was accepted after key revocation")
			}
		}
		return AcceptanceDecision{Status: AcceptanceDuplicate, Receipt: receipt}, nil
	}
	if !compatible(input.Compatibility.ResultSchemaVersions, submission.Envelope.SchemaVersion) || !compatible(input.Compatibility.ReportSchemaVersions, submission.Envelope.Report.SchemaVersion) || !compatible(input.Compatibility.RunnerVersions, submission.Envelope.Runner.Version) {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: result schema, report schema, or runner version is incompatible")
	}
	if input.JobState != JobRunning {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: job is not running")
	}
	if !input.Lease.Active {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: lease is not active")
	}
	if input.ReceivedAt.Before(input.Lease.AcquiredAt) || input.ReceivedAt.After(input.Lease.ExpiresAt) {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: server receipt time is outside the active lease")
	}
	for _, key := range input.Keys {
		if !key.RevokedAt.IsZero() && (!input.ReceivedAt.Before(key.RevokedAt) || !submission.SignedAt.Before(key.RevokedAt)) {
			return AcceptanceDecision{}, errors.New("accept hybrid result submission: runner key is revoked")
		}
	}
	if submission.SignedAt.Before(submission.Envelope.CompletedAt) || submission.SignedAt.After(input.ReceivedAt.Add(input.Compatibility.MaxClockSkew)) || submission.SignedAt.After(input.Lease.ExpiresAt) {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: signature chronology is invalid")
	}
	if submission.Envelope.StartedAt.Before(input.Lease.AcquiredAt.Add(-input.Compatibility.MaxClockSkew)) || submission.Envelope.CompletedAt.After(input.Lease.ExpiresAt) || submission.Envelope.CompletedAt.After(input.Job.Deadline) {
		return AcceptanceDecision{}, errors.New("accept hybrid result submission: runner chronology is outside the lease or job deadline")
	}
	receipt := ResultReceipt{
		JobID: input.Job.JobID, OrganizationID: input.Job.OrganizationID, RunnerID: submission.Envelope.Runner.ID,
		LeaseID: input.Lease.ID, LeaseAttempt: input.Lease.Attempt, IdempotencyKey: submission.IdempotencyKey,
		SubmissionDigest: submissionDigest, EnvelopeDigest: envelopeDigest, Outcome: submission.Envelope.Outcome,
		SignatureProfile: HybridSignatureProfile, Signers: submissionSigners, AcceptedAt: input.ReceivedAt,
	}
	return AcceptanceDecision{Status: AcceptanceNew, Receipt: receipt}, nil
}

func validateHybridAcceptanceInput(input HybridAcceptanceInput) error {
	if input.ReceivedAt.IsZero() || !isUTC(input.ReceivedAt) {
		return errors.New("accept hybrid result submission: received_at must be a non-zero server UTC timestamp")
	}
	if input.Lease.ID == "" || input.Lease.Attempt == 0 || input.Lease.AcquiredAt.IsZero() || input.Lease.ExpiresAt.IsZero() || !isUTC(input.Lease.AcquiredAt) || !isUTC(input.Lease.ExpiresAt) || !input.Lease.ExpiresAt.After(input.Lease.AcquiredAt) {
		return errors.New("accept hybrid result submission: authoritative lease is invalid")
	}
	if input.Lease.SourceContextCapability != nil {
		return errors.New("accept hybrid result submission: report 1.7 lease capability is not enabled")
	}
	if err := ValidateHybridSignatureKeyRefs(input.Lease.SignatureProfile, input.Lease.Signers[:]); err != nil {
		return errors.New("accept hybrid result submission: lease signature profile is invalid")
	}
	for index, key := range input.Keys {
		if key.KeyID != input.Lease.Signers[index].KeyID || key.Algorithm != input.Lease.Signers[index].Algorithm || ValidateRunnerPublicKey(key.Algorithm, key.PublicKey) != nil || key.ValidFrom.IsZero() || key.ValidUntil.IsZero() || !isUTC(key.ValidFrom) || !isUTC(key.ValidUntil) || !key.ValidUntil.After(key.ValidFrom) {
			return errors.New("accept hybrid result submission: runner verification key pair is invalid")
		}
		if !key.RevokedAt.IsZero() && !isUTC(key.RevokedAt) {
			return errors.New("accept hybrid result submission: runner key revocation time must be UTC")
		}
	}
	if input.Compatibility.MaxClockSkew < 0 || input.Compatibility.MaxClockSkew > 5*time.Minute || len(input.Compatibility.ResultSchemaVersions) == 0 || len(input.Compatibility.ReportSchemaVersions) == 0 || len(input.Compatibility.RunnerVersions) == 0 {
		return errors.New("accept hybrid result submission: compatibility policy is invalid")
	}
	return nil
}

func validateHybridSubmissionShape(submission HybridResultSubmission, requireSignatures bool) error {
	if submission.SchemaVersion != HybridSubmissionSchemaVersion || submission.SignatureProfile != HybridSignatureProfile {
		return errors.New("validate hybrid result submission: unsupported schema version or signature profile")
	}
	if submission.LeaseAttempt == 0 || !idempotencyPattern.MatchString(submission.IdempotencyKey) {
		return errors.New("validate hybrid result submission: lease attempt and 32-128 character idempotency key are required")
	}
	if submission.SignedAt.IsZero() || !isUTC(submission.SignedAt) {
		return errors.New("validate hybrid result submission: signed_at must be a non-zero UTC timestamp")
	}
	if len(submission.Signatures) != 2 || submission.Signatures[0].Algorithm != SignatureMLDSA65 || submission.Signatures[1].Algorithm != SignatureEd25519 || submission.Signatures[0].KeyID == "" || submission.Signatures[1].KeyID == "" || submission.Signatures[0].KeyID == submission.Signatures[1].KeyID {
		return errors.New("validate hybrid result submission: profile requires distinct ordered ML-DSA-65 and Ed25519 keys")
	}
	if requireSignatures && (len(submission.Signatures[0].Signature) != mldsa65.SignatureSize || len(submission.Signatures[1].Signature) != ed25519.SignatureSize) {
		return errors.New("validate hybrid result submission: invalid component signature size")
	}
	return ValidateResult(submission.Envelope)
}

func hybridSubmissionClaims(submission HybridResultSubmission) ([]byte, string, error) {
	envelopeJSON, err := json.Marshal(submission.Envelope)
	if err != nil {
		return nil, "", fmt.Errorf("hybrid result submission claims: encode envelope: %w", err)
	}
	envelopeDigest := digestBytes(envelopeJSON)
	type signer struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
	}
	claims := struct {
		SchemaVersion    string    `json:"schema_version"`
		SignatureProfile string    `json:"signature_profile"`
		LeaseID          string    `json:"lease_id"`
		LeaseAttempt     uint64    `json:"lease_attempt"`
		IdempotencyKey   string    `json:"idempotency_key"`
		SignedAt         time.Time `json:"signed_at"`
		EnvelopeDigest   string    `json:"envelope_digest"`
		Signers          []signer  `json:"signers"`
	}{submission.SchemaVersion, submission.SignatureProfile, submission.LeaseID, submission.LeaseAttempt, submission.IdempotencyKey, submission.SignedAt, envelopeDigest, []signer{{submission.Signatures[0].KeyID, submission.Signatures[0].Algorithm}, {submission.Signatures[1].KeyID, submission.Signatures[1].Algorithm}}}
	data, err := json.Marshal(claims)
	if err != nil {
		return nil, "", fmt.Errorf("hybrid result submission claims: encode claims: %w", err)
	}
	return data, envelopeDigest, nil
}
