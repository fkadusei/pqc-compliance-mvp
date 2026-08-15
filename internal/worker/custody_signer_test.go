package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
)

type testCustodyKey struct {
	descriptor CustodyKeyDescriptor
	sign       func(ResultSigningRequest) ([]byte, error)
	requests   []ResultSigningRequest
}

func (key *testCustodyKey) Descriptor() CustodyKeyDescriptor { return key.descriptor }

func (key *testCustodyKey) Sign(ctx context.Context, request ResultSigningRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key.requests = append(key.requests, request)
	return key.sign(request)
}

func TestCustodyHybridSignerUsesCanonicalPlanAndVerifiesProviderOutput(t *testing.T) {
	mlPublic, edPrivate, mlKey, edKey := testCustodyPair(t)
	signer, err := NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatal(err)
	}
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.runner.config.Signer = signer
	fixture.runner.signers = signer.Signers()
	fixture.control.grant.Lease.Signers = signer.Signers()
	if _, err := fixture.runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(mlKey.requests) != 1 || len(edKey.requests) != 1 || mlKey.requests[0].Purpose() != ResultSigningPurpose ||
		mlKey.requests[0].Algorithm() != execution.SignatureMLDSA65 || edKey.requests[0].Algorithm() != execution.SignatureEd25519 ||
		len(mlKey.requests[0].Context()) == 0 || len(edKey.requests[0].Context()) != 0 ||
		!bytes.Equal(mlKey.requests[0].Message(), edKey.requests[0].Message()) {
		t.Fatalf("unexpected custody requests: ml=%+v ed=%+v", mlKey.requests, edKey.requests)
	}
	if len(fixture.control.submissions) != 1 {
		t.Fatalf("submissions=%d", len(fixture.control.submissions))
	}
	if err := execution.VerifyHybridResultSubmission(fixture.control.submissions[0], mlPublic, edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("custody-backed submission did not verify: %v", err)
	}
}

func TestCustodyHybridSignerRejectsExportableOrSubstitutedKeys(t *testing.T) {
	_, _, mlKey, edKey := testCustodyPair(t)
	mlKey.descriptor.Protection = "DEVELOPMENT_EXPORTABLE"
	if _, err := NewCustodyHybridSigner(mlKey, edKey); err == nil {
		t.Fatal("exportable provider key accepted")
	}
	mlKey.descriptor.Protection = CustodyProviderAssertedNonExportable
	edKey.descriptor.PublicKey = append([]byte(nil), mlKey.descriptor.PublicKey...)
	if _, err := NewCustodyHybridSigner(mlKey, edKey); err == nil {
		t.Fatal("algorithm-substituted public key accepted")
	}
}

func TestCustodyHybridSignerRedactsErrorsAndRejectsUnverifiableSignatures(t *testing.T) {
	_, _, mlKey, edKey := testCustodyPair(t)
	secret := "PRIVATE-KEY-CANARY"
	edKey.sign = func(ResultSigningRequest) ([]byte, error) { return nil, errors.New("provider failed " + secret) }
	signer, err := NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatal(err)
	}
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.runner.config.Signer = signer
	fixture.runner.signers = signer.Signers()
	fixture.control.grant.Lease.Signers = signer.Signers()
	result, err := fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureCode != execution.FailureSigning || result.FailureDisposition != execution.FailureRetryQueued {
		t.Fatalf("custody error was not safely classified: result=%+v error=%v", result, err)
	}
	encodedFailures := []byte{}
	for _, failure := range fixture.control.failures {
		encodedFailures = append(encodedFailures, []byte(failure.Code)...)
	}
	if strings.Contains(string(encodedFailures), secret) {
		t.Fatal("custody provider error crossed the classified failure boundary")
	}

	_, _, mlKey, edKey = testCustodyPair(t)
	edKey.sign = func(ResultSigningRequest) ([]byte, error) { return make([]byte, ed25519.SignatureSize), nil }
	signer, err = NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatal(err)
	}
	fixture = workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.runner.config.Signer = signer
	fixture.runner.signers = signer.Signers()
	fixture.control.grant.Lease.Signers = signer.Signers()
	result, err = fixture.runner.RunOnce(t.Context())
	if err != nil || result.FailureCode != execution.FailureSigning || result.FailureDisposition != execution.FailureTerminal || fixture.control.submitCalls != 0 {
		t.Fatalf("unverifiable provider signature was accepted: result=%+v error=%v", result, err)
	}
}

func testCustodyPair(t *testing.T) (*mldsa65.PublicKey, ed25519.PrivateKey, *testCustodyKey, *testCustodyKey) {
	t.Helper()
	var seed [mldsa65.SeedSize]byte
	for index := range seed {
		seed[index] = byte(index + 71)
	}
	mlPublic, mlPrivate := mldsa65.NewKeyFromSeed(&seed)
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
	mlKey := &testCustodyKey{descriptor: CustodyKeyDescriptor{KeyID: "ml-custody-001", Algorithm: execution.SignatureMLDSA65,
		Provider: "test-hsm", Protection: CustodyProviderAssertedNonExportable, PublicKey: mlPublic.Bytes()}}
	mlKey.sign = func(request ResultSigningRequest) ([]byte, error) {
		signature := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(mlPrivate, request.Message(), request.Context(), true, signature); err != nil {
			return nil, err
		}
		return signature, nil
	}
	edKey := &testCustodyKey{descriptor: CustodyKeyDescriptor{KeyID: "ed-custody-001", Algorithm: execution.SignatureEd25519,
		Provider: "test-hsm", Protection: CustodyProviderAssertedNonExportable, PublicKey: edPrivate.Public().(ed25519.PublicKey)}}
	edKey.sign = func(request ResultSigningRequest) ([]byte, error) {
		return ed25519.Sign(edPrivate, request.Message()), nil
	}
	return mlPublic, edPrivate, mlKey, edKey
}
