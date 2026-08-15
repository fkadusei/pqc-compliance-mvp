package worker

import (
	"context"
	"crypto/ed25519"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
)

const ResultSigningPurpose = "pqcscan.result-submission.v1"

// ErrCustodyProviderResponse marks a structurally valid provider call that
// returned cryptographically invalid output. Retrying the same untrusted
// provider response must not create an unbounded signing loop.
var ErrCustodyProviderResponse = errors.New("worker custody: provider returned unverifiable signing output")

type CustodyProtection string

const (
	// CustodyProviderAssertedNonExportable means the configured provider states
	// that private key material cannot be exported through its interface. This
	// is a configuration claim, not remote attestation; deployments must still
	// approve and audit the concrete provider adapter.
	CustodyProviderAssertedNonExportable CustodyProtection = "PROVIDER_ASSERTED_NON_EXPORTABLE"
)

var custodyProviderPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,63}$`)

// CustodyKeyDescriptor pins the public identity and declared protection of one
// external signing key. PublicKey must be an algorithm-native verification key
// and can never contain private material.
type CustodyKeyDescriptor struct {
	KeyID      string
	Algorithm  string
	Provider   string
	Protection CustodyProtection
	PublicKey  []byte
}

// ResultSigningRequest is an immutable, purpose-bound primitive request. A
// provider can read defensive copies but cannot change the worker's canonical
// signing plan.
type ResultSigningRequest struct {
	algorithm string
	message   []byte
	context   []byte
}

func (request ResultSigningRequest) Purpose() string   { return ResultSigningPurpose }
func (request ResultSigningRequest) Algorithm() string { return request.algorithm }
func (request ResultSigningRequest) Message() []byte   { return append([]byte(nil), request.message...) }
func (request ResultSigningRequest) Context() []byte   { return append([]byte(nil), request.context...) }

// ResultCustodyKey is the provider-neutral production signing boundary. It
// exposes only public metadata and a closed signing operation; the worker does
// not request, receive, or serialize private key bytes.
type ResultCustodyKey interface {
	Descriptor() CustodyKeyDescriptor
	Sign(context.Context, ResultSigningRequest) ([]byte, error)
}

// CustodyHybridSigner adapts two independently protected provider keys to the
// worker's all-of hybrid result contract. Every provider response is verified
// against the public key pinned at construction before it can reach the outbox.
type CustodyHybridSigner struct {
	mlSigner ResultCustodyKey
	edSigner ResultCustodyKey
	ml       CustodyKeyDescriptor
	ed       CustodyKeyDescriptor
	mlPublic mldsa65.PublicKey
	edPublic ed25519.PublicKey
}

func NewCustodyHybridSigner(mlSigner, edSigner ResultCustodyKey) (*CustodyHybridSigner, error) {
	if mlSigner == nil || edSigner == nil {
		return nil, errors.New("worker custody: both signing keys are required")
	}
	ml := cloneCustodyDescriptor(mlSigner.Descriptor())
	ed := cloneCustodyDescriptor(edSigner.Descriptor())
	if err := validateCustodyDescriptor(ml, execution.SignatureMLDSA65); err != nil {
		return nil, err
	}
	if err := validateCustodyDescriptor(ed, execution.SignatureEd25519); err != nil {
		return nil, err
	}
	refs := execution.HybridSignatureKeyRefs(ml.KeyID, ed.KeyID)
	if err := execution.ValidateHybridSignatureKeyRefs(execution.HybridSignatureProfile, refs[:]); err != nil {
		return nil, errors.New("worker custody: invalid hybrid key pair")
	}
	var mlPublic mldsa65.PublicKey
	if err := mlPublic.UnmarshalBinary(ml.PublicKey); err != nil {
		return nil, errors.New("worker custody: invalid ML-DSA-65 public key")
	}
	return &CustodyHybridSigner{mlSigner: mlSigner, edSigner: edSigner, ml: ml, ed: ed,
		mlPublic: mlPublic, edPublic: append(ed25519.PublicKey(nil), ed.PublicKey...)}, nil
}

func (signer *CustodyHybridSigner) Signers() [2]execution.SignatureKeyRef {
	if signer == nil {
		return [2]execution.SignatureKeyRef{}
	}
	return execution.HybridSignatureKeyRefs(signer.ml.KeyID, signer.ed.KeyID)
}

func (signer *CustodyHybridSigner) Sign(ctx context.Context, leaseID string, leaseAttempt uint64, idempotencyKey string, signedAt time.Time, envelope execution.ScanResultEnvelope) (execution.HybridResultSubmission, error) {
	if signer == nil || ctx == nil || ctx.Err() != nil {
		return execution.HybridResultSubmission{}, errors.New("worker custody: active signing context is required")
	}
	plan, err := execution.PrepareHybridResultSigning(leaseID, leaseAttempt, idempotencyKey, signer.ml.KeyID, signer.ed.KeyID, signedAt, envelope)
	if err != nil {
		return execution.HybridResultSubmission{}, err
	}
	mlMessage, mlContext := plan.MLDSA65Input()
	mlSignature, err := signer.mlSigner.Sign(ctx, ResultSigningRequest{algorithm: execution.SignatureMLDSA65, message: mlMessage, context: mlContext})
	if err != nil {
		if ctx.Err() != nil {
			return execution.HybridResultSubmission{}, ctx.Err()
		}
		return execution.HybridResultSubmission{}, errors.New("worker custody: ML-DSA-65 signing failed")
	}
	if len(mlSignature) != mldsa65.SignatureSize || !mldsa65.Verify(&signer.mlPublic, mlMessage, mlContext, mlSignature) {
		return execution.HybridResultSubmission{}, ErrCustodyProviderResponse
	}
	edMessage := plan.Ed25519Input()
	edSignature, err := signer.edSigner.Sign(ctx, ResultSigningRequest{algorithm: execution.SignatureEd25519, message: edMessage})
	if err != nil {
		if ctx.Err() != nil {
			return execution.HybridResultSubmission{}, ctx.Err()
		}
		return execution.HybridResultSubmission{}, errors.New("worker custody: Ed25519 signing failed")
	}
	if len(edSignature) != ed25519.SignatureSize || !ed25519.Verify(signer.edPublic, edMessage, edSignature) {
		return execution.HybridResultSubmission{}, ErrCustodyProviderResponse
	}
	submission, err := plan.Complete(mlSignature, edSignature)
	if err != nil {
		return execution.HybridResultSubmission{}, err
	}
	if err := execution.VerifyHybridResultSubmission(submission, &signer.mlPublic, signer.edPublic); err != nil {
		return execution.HybridResultSubmission{}, ErrCustodyProviderResponse
	}
	return submission, nil
}

func validateCustodyDescriptor(descriptor CustodyKeyDescriptor, expectedAlgorithm string) error {
	if !signingKeyIDPattern.MatchString(descriptor.KeyID) || descriptor.Algorithm != expectedAlgorithm ||
		!custodyProviderPattern.MatchString(strings.TrimSpace(descriptor.Provider)) ||
		descriptor.Protection != CustodyProviderAssertedNonExportable ||
		execution.ValidateRunnerPublicKey(descriptor.Algorithm, descriptor.PublicKey) != nil {
		return errors.New("worker custody: invalid or exportable signing key descriptor")
	}
	return nil
}

func cloneCustodyDescriptor(descriptor CustodyKeyDescriptor) CustodyKeyDescriptor {
	descriptor.PublicKey = append([]byte(nil), descriptor.PublicKey...)
	return descriptor
}

var _ HybridSigner = (*CustodyHybridSigner)(nil)
