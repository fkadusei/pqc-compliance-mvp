package worker

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
)

// MemoryHybridSigner is an explicit local-development and test adapter. A
// production worker should implement HybridSigner with non-exportable keys in
// a KMS, HSM, Vault, or platform keystore.
type MemoryHybridSigner struct {
	MLKeyID   string
	EdKeyID   string
	MLPrivate *mldsa65.PrivateKey
	EdPrivate ed25519.PrivateKey
}

func (signer MemoryHybridSigner) Signers() [2]execution.SignatureKeyRef {
	return execution.HybridSignatureKeyRefs(signer.MLKeyID, signer.EdKeyID)
}

func (signer MemoryHybridSigner) Sign(ctx context.Context, leaseID string, leaseAttempt uint64, idempotencyKey string, signedAt time.Time, envelope execution.ScanResultEnvelope) (execution.HybridResultSubmission, error) {
	if err := ctx.Err(); err != nil {
		return execution.HybridResultSubmission{}, err
	}
	if signer.MLPrivate == nil || len(signer.EdPrivate) != ed25519.PrivateKeySize {
		return execution.HybridResultSubmission{}, errors.New("worker: local hybrid signer requires both private keys")
	}
	return execution.SignHybridResultSubmission(signer.MLPrivate, signer.EdPrivate, leaseID, leaseAttempt,
		idempotencyKey, signer.MLKeyID, signer.EdKeyID, signedAt, envelope)
}
